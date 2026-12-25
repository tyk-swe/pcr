// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use super::{
    Budget, DEFAULT_MAX_INTERFACES_PER_SECTION, Error, Format, Interface, Limits, PcapNgOptions,
    PcapOptions, Reader, TimestampResolution, Writer,
};
use crate::error::BoundaryError;
use crate::frame::{DEFAULT_MAX_SIZE, Direction, Frame};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NormalizeOptions {
    pub max_size: usize,
    pub max_interfaces: usize,
    pub stream_limits: Limits,
    pub preserve_decryption_secrets: bool,
}

impl Default for NormalizeOptions {
    fn default() -> Self {
        Self {
            max_size: DEFAULT_MAX_SIZE,
            max_interfaces: DEFAULT_MAX_INTERFACES_PER_SECTION,
            stream_limits: Limits::default(),
            preserve_decryption_secrets: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizeReport {
    pub format: Format,
    pub frames_read: u64,
    pub frames_selected: u64,
    pub captured_bytes_read: u64,
    pub captured_bytes_selected: u64,
    pub interfaces: usize,
}

/// Normalizes selected frames from `reader` into a fresh `format` capture stream.
///
/// Every read frame (selected or not) is charged to `options.stream_limits` and checked
/// against declared frame check sequences. The predicate receives the one-based source
/// frame number.
pub fn normalize<R: Read, W: Write, F>(
    reader: &mut Reader<R>,
    destination: W,
    format: Format,
    options: NormalizeOptions,
    predicate: F,
) -> Result<(W, NormalizeReport), Error>
where
    F: FnMut(u64, &Frame) -> Result<bool, BoundaryError>,
{
    normalize_with_secrets(
        reader,
        destination,
        format,
        options,
        None,
        |_, _| Ok(()),
        predicate,
    )
}

/// [`normalize`], additionally injecting an optional PCAPNG Decryption Secrets Block
/// `(secrets_type, data)` and notifying `on_secret` for every input DSB encountered.
pub fn normalize_with_secrets<R: Read, W: Write, S, F>(
    reader: &mut Reader<R>,
    destination: W,
    format: Format,
    options: NormalizeOptions,
    inject_secret: Option<(u32, &[u8])>,
    on_secret: S,
    predicate: F,
) -> Result<(W, NormalizeReport), Error>
where
    S: FnMut(u32, &[u8]) -> Result<(), Error>,
    F: FnMut(u64, &Frame) -> Result<bool, BoundaryError>,
{
    reader.refuse_declared_fcs()?;
    match format {
        Format::PcapNg => normalize_to_pcapng(
            reader,
            destination,
            options,
            inject_secret,
            on_secret,
            predicate,
        ),
        Format::Pcap => {
            if inject_secret.is_some() || options.preserve_decryption_secrets {
                return Err(Error::WrongWriterFormat {
                    expected: Format::PcapNg,
                    actual: Format::Pcap,
                });
            }
            normalize_to_pcap(reader, destination, options, on_secret, predicate)
        }
    }
}

fn next_selected<R: Read>(
    reader: &mut Reader<R>,
    budget: &mut Budget,
    on_secret: &mut impl FnMut(u32, &[u8]) -> Result<(), Error>,
    predicate: &mut impl FnMut(u64, &Frame) -> Result<bool, BoundaryError>,
) -> Result<Option<(u64, Frame)>, Error> {
    loop {
        let next = reader.next_exact_frame_observing_secrets(&mut *on_secret)?;
        reader.refuse_declared_fcs()?;
        let Some(frame) = next else {
            return Ok(None);
        };
        budget.charge(frame.captured_length())?;
        let source_frame = budget.frames();
        if !predicate(source_frame, &frame).map_err(|source| Error::Predicate {
            number: source_frame,
            source,
        })? {
            continue;
        }
        return Ok(Some((source_frame, frame)));
    }
}

fn source_description<R: Read>(reader: &Reader<R>, source_interface: u32) -> &Interface {
    let source_index = usize::try_from(source_interface)
        .expect("reader interface IDs fit the in-memory interface table");
    reader
        .interfaces()
        .get(source_index)
        .expect("reader registers each frame interface before returning the frame")
}

fn normalize_to_pcapng<R: Read, W: Write>(
    reader: &mut Reader<R>,
    destination: W,
    options: NormalizeOptions,
    inject_secret: Option<(u32, &[u8])>,
    mut on_secret: impl FnMut(u32, &[u8]) -> Result<(), Error>,
    mut predicate: impl FnMut(u64, &Frame) -> Result<bool, BoundaryError>,
) -> Result<(W, NormalizeReport), Error> {
    let mut writer = Writer::pcapng_with_options(
        destination,
        PcapNgOptions {
            max_size: options.max_size,
            max_interfaces: options.max_interfaces,
            stream_limits: options.stream_limits,
            ..PcapNgOptions::default()
        },
    )?;
    if let Some((secrets_type, data)) = inject_secret {
        writer.write_decryption_secrets(secrets_type, data)?;
    }
    let mut budget = Budget::new(options.stream_limits)?;
    let mut interface_map: BTreeMap<u32, u32> = BTreeMap::new();
    let mut interfaces = 0;
    loop {
        let mut handle_secret = |secrets_type: u32, data: &[u8]| -> Result<(), Error> {
            on_secret(secrets_type, data)?;
            if options.preserve_decryption_secrets {
                writer.write_decryption_secrets(secrets_type, data)?;
            }
            Ok(())
        };
        let Some((_, mut frame)) =
            next_selected(reader, &mut budget, &mut handle_secret, &mut predicate)?
        else {
            break;
        };
        // Classic PCAP exposes its single interface at zero; PCAPNG frame IDs are global.
        let source_interface = frame.interface.unwrap_or(0);
        let simple = frame.timestamp.is_none();
        if simple {
            let (base, section) = writer.pcapng_section()?;
            if !section.is_empty() && interface_map.get(&source_interface) != Some(&base) {
                writer.start_section()?;
                interface_map.clear();
            }
        }
        let output_interface = match interface_map.get(&source_interface) {
            Some(&id) => id,
            None => {
                if interfaces == options.max_interfaces {
                    return Err(Error::InterfaceLimit {
                        limit: options.max_interfaces,
                    });
                }
                let description = source_description(reader, source_interface).clone();
                let id = writer.add_interface_description_with_options(description, &[])?;
                interface_map.insert(source_interface, id);
                interfaces += 1;
                id
            }
        };
        frame.interface = Some(output_interface);
        if simple {
            writer.write_simple_frame(&frame)?;
        } else {
            writer.write_frame(&frame)?;
        }
    }
    finish(writer, &budget, interfaces)
}

/// Classic PCAP fixes its header before the first record, so the writer opens at the first
/// selected frame, and a later conflict can leave the earlier records already written.
fn normalize_to_pcap<R: Read, W: Write>(
    reader: &mut Reader<R>,
    destination: W,
    options: NormalizeOptions,
    mut on_secret: impl FnMut(u32, &[u8]) -> Result<(), Error>,
    mut predicate: impl FnMut(u64, &Frame) -> Result<bool, BoundaryError>,
) -> Result<(W, NormalizeReport), Error> {
    let mut budget = Budget::new(options.stream_limits)?;
    let mut destination = Some(destination);
    let mut open: Option<(u32, Writer<W>)> = None;
    while let Some((source_frame, mut frame)) =
        next_selected(reader, &mut budget, &mut on_secret, &mut predicate)?
    {
        let source_interface = frame.interface.unwrap_or(0);
        if open.is_none() {
            let opened = open_classic_writer(
                destination.take().expect("the writer opens once"),
                source_description(reader, source_interface),
                options,
            )?;
            open = Some((source_interface, opened));
        }
        let Some((first_interface, writer)) = open.as_mut() else {
            unreachable!("the writer opened above");
        };
        if source_interface != *first_interface {
            return Err(Error::PcapNormalizeInterfaceConflict {
                number: source_frame,
                first_interface: *first_interface,
                first_link_type: source_description(reader, *first_interface).link_type.0,
                other_interface: source_interface,
                other_link_type: source_description(reader, source_interface).link_type.0,
            });
        }
        match frame.direction {
            None | Some(Direction::Unknown) => frame.direction = None,
            Some(_) => {
                return Err(Error::PcapNormalizeDirection {
                    number: source_frame,
                });
            }
        }
        frame.interface = None;
        writer.write_frame(&frame)?;
    }
    let (_, writer) = open.ok_or(Error::EmptyPcapNormalization)?;
    finish(writer, &budget, 1)
}

fn finish<W: Write>(
    mut writer: Writer<W>,
    input: &Budget,
    interfaces: usize,
) -> Result<(W, NormalizeReport), Error> {
    writer.flush()?;
    let report = NormalizeReport {
        format: writer.format(),
        frames_read: input.frames(),
        frames_selected: writer.frames_written(),
        captured_bytes_read: input.captured_bytes(),
        captured_bytes_selected: writer.captured_bytes_written(),
        interfaces,
    };
    Ok((writer.into_inner(), report))
}

fn open_classic_writer<W: Write>(
    destination: W,
    description: &Interface,
    options: NormalizeOptions,
) -> Result<Writer<W>, Error> {
    let timestamp_resolution = match description.timestamp_resolution {
        resolution @ (TimestampResolution::Decimal(6) | TimestampResolution::Decimal(9)) => {
            resolution
        }
        resolution => return Err(Error::PcapNormalizeTimestampResolution { resolution }),
    };
    // PCAPNG marks an unlimited snapshot with zero; classic PCAP needs a finite header value.
    let snap_len = match description.snap_len {
        0 => options.max_size,
        snap_len => usize::try_from(snap_len).unwrap_or(usize::MAX),
    };
    Writer::pcap_with_options(
        destination,
        description.link_type,
        PcapOptions {
            timestamp_resolution,
            snap_len,
            max_size: options.max_size,
            stream_limits: options.stream_limits,
            ..PcapOptions::default()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{Classified, Code, Coordinate};
    use crate::frame::LinkType;
    use bytes::Bytes;
    use std::io::Cursor;
    use std::time::{Duration, UNIX_EPOCH};

    fn pcapng_capture(
        frames: &[(u32, LinkType, Option<Direction>, TimestampResolution)],
    ) -> Vec<u8> {
        let mut writer = Writer::pcapng_with_options(Vec::new(), PcapNgOptions::default()).unwrap();
        let mut added = BTreeMap::new();
        for (idx, &(source_id, link_type, direction, timestamp_resolution)) in
            frames.iter().enumerate()
        {
            let id = *added.entry(source_id).or_insert_with(|| {
                writer
                    .add_interface_description_with_options(
                        Interface {
                            link_type,
                            snap_len: 0,
                            timestamp_resolution,
                            timestamp_offset: 0,
                        },
                        &[],
                    )
                    .unwrap()
            });
            let mut frame = Frame::new(
                Some(UNIX_EPOCH + Duration::from_secs(idx as u64 + 1)),
                link_type,
                Bytes::from_static(&[1, 2, 3, 4]),
            )
            .unwrap();
            frame.interface = Some(id);
            frame.direction = direction;
            writer.write_frame(&frame).unwrap();
        }
        writer.into_inner()
    }

    #[test]
    fn normalization_rejects_per_packet_fcs_before_selection() {
        use crate::capture_file::{Endianness, reader::DECLARED_FCS};

        for endianness in [Endianness::Little, Endianness::Big] {
            let mut writer = Writer::pcapng_with_options(
                Vec::new(),
                PcapNgOptions {
                    endianness,
                    ..Default::default()
                },
            )
            .unwrap();
            let mut frame =
                Frame::new(Some(UNIX_EPOCH), LinkType::ETHERNET, vec![1, 2, 3, 4]).unwrap();
            frame.direction = Some(Direction::Inbound);
            writer.write_frame(&frame).unwrap();
            let mut input = writer.into_inner();
            let mut reader = Reader::with_limits(input.as_slice(), Default::default()).unwrap();
            let (plain, report) = normalize(
                &mut reader,
                Vec::new(),
                Format::PcapNg,
                NormalizeOptions::default(),
                |_, _| Ok(true),
            )
            .unwrap();
            assert_eq!(report.frames_selected, 1);
            let mut reader = Reader::with_limits(plain.as_slice(), Default::default()).unwrap();
            assert_eq!(
                reader.next_frame().unwrap().unwrap().direction,
                Some(Direction::Inbound)
            );

            let flags = 1_u32 | (4 << 5);
            let encoded = match endianness {
                Endianness::Little => flags.to_le_bytes(),
                Endianness::Big => flags.to_be_bytes(),
            };
            let offset = input.len() - 12;
            input[offset..offset + 4].copy_from_slice(&encoded);
            let mut reader = Reader::with_limits(input.as_slice(), Default::default()).unwrap();
            assert!(matches!(
                normalize(
                    &mut reader,
                    Vec::new(),
                    Format::PcapNg,
                    NormalizeOptions::default(),
                    |_, _| Ok(false)
                ),
                Err(Error::TransformMetadata(DECLARED_FCS))
            ));
        }
    }

    #[test]
    fn normalizes_selected_frames_to_pcapng_and_deduplicates_interfaces() {
        let input = pcapng_capture(&[
            (0, LinkType::ETHERNET, None, TimestampResolution::Decimal(6)),
            (
                1,
                LinkType::IPV4,
                Some(Direction::Inbound),
                TimestampResolution::Decimal(9),
            ),
            (1, LinkType::IPV4, None, TimestampResolution::Decimal(9)),
        ]);
        let mut reader = Reader::with_limits(input.as_slice(), Default::default()).unwrap();
        let (out, report) = normalize(
            &mut reader,
            Vec::new(),
            Format::PcapNg,
            NormalizeOptions::default(),
            |number, _| Ok(number >= 2),
        )
        .unwrap();
        assert_eq!(report.format, Format::PcapNg);
        assert_eq!(report.frames_read, 3);
        assert_eq!(report.frames_selected, 2);
        assert_eq!(report.interfaces, 1);

        let mut check = Reader::with_limits(Cursor::new(out), Default::default()).unwrap();
        assert_eq!(check.format(), Format::PcapNg);
        let first = check.next_exact_frame().unwrap().unwrap();
        assert_eq!(first.interface, Some(0));
        assert_eq!(first.link_type, LinkType::IPV4);
        assert_eq!(first.direction, Some(Direction::Inbound));
        let second = check.next_exact_frame().unwrap().unwrap();
        assert!(check.next_exact_frame().unwrap().is_none());
        let selected_bytes = u64::from(first.captured_length() + second.captured_length());
        assert_eq!(report.captured_bytes_selected, selected_bytes);
        let skipped = Reader::with_limits(input.as_slice(), Default::default())
            .unwrap()
            .next_exact_frame()
            .unwrap()
            .unwrap();
        assert_eq!(
            report.captured_bytes_read,
            selected_bytes + u64::from(skipped.captured_length())
        );
    }

    #[test]
    fn normalizes_untimed_frames_after_timed_frames_on_another_interface() {
        let mut input = Writer::pcapng_with_options(Vec::new(), PcapNgOptions::default()).unwrap();
        let simple_interface = Interface {
            link_type: LinkType::ETHERNET,
            snap_len: 3,
            timestamp_resolution: TimestampResolution::Decimal(9),
            timestamp_offset: 2,
        };
        let first_id = input
            .add_interface_description_with_options(simple_interface.clone(), &[])
            .unwrap();
        let timed_interface = Interface {
            link_type: LinkType::IPV4,
            snap_len: 8,
            timestamp_resolution: TimestampResolution::Decimal(6),
            timestamp_offset: 0,
        };
        let second_id = input
            .add_interface_description_with_options(timed_interface.clone(), &[])
            .unwrap();
        let mut timed = Frame::new(Some(UNIX_EPOCH), LinkType::IPV4, vec![1, 2, 3]).unwrap();
        timed.interface = Some(second_id);
        let mut simple = Frame::new(None, LinkType::ETHERNET, vec![4, 5, 6, 7])
            .unwrap()
            .truncated(3);
        simple.interface = Some(first_id);
        input.write_frame(&timed).unwrap();
        input.write_simple_frame(&simple).unwrap();
        input.write_frame(&timed).unwrap();

        let mut reader =
            Reader::with_limits(Cursor::new(input.into_inner()), Default::default()).unwrap();
        let (capture, report) = normalize(
            &mut reader,
            Vec::new(),
            Format::PcapNg,
            NormalizeOptions::default(),
            |_, _| Ok(true),
        )
        .unwrap();
        let mut output = Reader::with_limits(capture.as_slice(), Default::default()).unwrap();
        for (mut expected, interface) in [
            (timed.clone(), &timed_interface),
            (simple, &simple_interface),
            (timed, &timed_interface),
        ] {
            let actual = output.next_exact_frame().unwrap().unwrap();
            assert_eq!(
                &output.interfaces()[actual.interface.unwrap() as usize],
                interface
            );
            expected.interface = actual.interface;
            assert_eq!(actual, expected);
        }
        assert!(output.next_exact_frame().unwrap().is_none());
        assert_eq!(report.frames_selected, 3);
        assert_eq!(report.interfaces, output.interfaces().len());
    }

    #[test]
    fn normalizes_single_interface_to_classic_pcap_and_rejects_unrepresentable_metadata() {
        let ok_input = pcapng_capture(&[(
            0,
            LinkType::IPV4,
            Some(Direction::Unknown),
            TimestampResolution::Decimal(6),
        )]);
        let mut reader = Reader::with_limits(Cursor::new(ok_input), Default::default()).unwrap();
        let (out, report) = normalize(
            &mut reader,
            Vec::new(),
            Format::Pcap,
            NormalizeOptions::default(),
            |_, _| Ok(true),
        )
        .unwrap();
        assert_eq!(report.format, Format::Pcap);
        assert_eq!(report.frames_selected, 1);
        let mut check = Reader::with_limits(Cursor::new(out), Default::default()).unwrap();
        assert_eq!(check.format(), Format::Pcap);
        let written = check.next_exact_frame().unwrap().unwrap();
        assert_eq!(written.direction, None);
        assert!(check.next_exact_frame().unwrap().is_none());
        assert_eq!(
            report.captured_bytes_selected,
            u64::from(written.captured_length())
        );
        assert_eq!(report.captured_bytes_read, report.captured_bytes_selected);

        let empty_input =
            pcapng_capture(&[(0, LinkType::IPV4, None, TimestampResolution::Decimal(6))]);
        let mut reader = Reader::with_limits(Cursor::new(empty_input), Default::default()).unwrap();
        let err = normalize(
            &mut reader,
            Vec::new(),
            Format::Pcap,
            NormalizeOptions::default(),
            |_, _| Ok(false),
        )
        .unwrap_err();
        assert!(matches!(err, Error::EmptyPcapNormalization));
        assert_eq!(err.classification().code, Code::CliCaptureOption);

        let dir_input = pcapng_capture(&[(
            0,
            LinkType::IPV4,
            Some(Direction::Outbound),
            TimestampResolution::Decimal(6),
        )]);
        let mut reader = Reader::with_limits(Cursor::new(dir_input), Default::default()).unwrap();
        let err = normalize(
            &mut reader,
            Vec::new(),
            Format::Pcap,
            NormalizeOptions::default(),
            |_, _| Ok(true),
        )
        .unwrap_err();
        assert!(matches!(err, Error::PcapNormalizeDirection { number: 1 }));
        assert_eq!(
            err.classification().code,
            Code::PacketCaptureTransformMetadata
        );
        assert_eq!(err.context(), Some(Coordinate::SourceFrame(1)));

        let conflict_input = pcapng_capture(&[
            (0, LinkType::ETHERNET, None, TimestampResolution::Decimal(6)),
            (1, LinkType::IPV4, None, TimestampResolution::Decimal(6)),
        ]);
        let mut reader =
            Reader::with_limits(Cursor::new(conflict_input), Default::default()).unwrap();
        let err = normalize(
            &mut reader,
            Vec::new(),
            Format::Pcap,
            NormalizeOptions::default(),
            |_, _| Ok(true),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::PcapNormalizeInterfaceConflict {
                number: 2,
                first_interface: 0,
                other_interface: 1,
                ..
            }
        ));
        assert_eq!(
            err.classification().code,
            Code::PacketCaptureTransformMetadata
        );
        assert_eq!(err.context(), Some(Coordinate::SourceFrame(2)));

        let res_input =
            pcapng_capture(&[(0, LinkType::IPV4, None, TimestampResolution::Decimal(3))]);
        let mut reader = Reader::with_limits(Cursor::new(res_input), Default::default()).unwrap();
        let err = normalize(
            &mut reader,
            Vec::new(),
            Format::Pcap,
            NormalizeOptions::default(),
            |_, _| Ok(true),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::PcapNormalizeTimestampResolution {
                resolution: TimestampResolution::Decimal(3)
            }
        ));
        assert_eq!(
            err.classification().code,
            Code::PacketCaptureTransformMetadata
        );
    }

    #[test]
    fn rejects_preserving_decryption_secrets_when_normalizing_to_pcap() {
        let input = pcapng_capture(&[(0, LinkType::IPV4, None, TimestampResolution::Decimal(6))]);
        let mut reader = Reader::with_limits(Cursor::new(input), Default::default()).unwrap();
        let err = normalize(
            &mut reader,
            Vec::new(),
            Format::Pcap,
            NormalizeOptions {
                preserve_decryption_secrets: true,
                ..NormalizeOptions::default()
            },
            |_, _| Ok(true),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::WrongWriterFormat {
                expected: Format::PcapNg,
                actual: Format::Pcap,
            }
        ));
    }
}
