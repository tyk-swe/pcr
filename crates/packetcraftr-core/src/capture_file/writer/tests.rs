// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Cursor;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::Writer;
use crate::capture_file::{
    DEFAULT_MAX_STREAM_BYTES, DEFAULT_MAX_STREAM_FRAMES, Error, Format, Limits, PcapOptions, Reader,
};
use crate::frame::{Frame, Lengths, LinkType};

fn timestamp(seconds: u64, nanoseconds: u32) -> SystemTime {
    UNIX_EPOCH + Duration::new(seconds, nanoseconds)
}

fn frame(seconds: u64, nanoseconds: u32, fill: u8, length: usize) -> Frame {
    Frame::new(
        Some(timestamp(seconds, nanoseconds)),
        LinkType::ETHERNET,
        vec![fill; length],
    )
    .unwrap()
}

fn truncated_frame(seconds: u64, nanoseconds: u32, fill: u8, captured: usize) -> Frame {
    let captured_length = u32::try_from(captured).unwrap();
    Frame::try_with_optional_timestamp(
        Some(timestamp(seconds, nanoseconds)),
        LinkType::ETHERNET,
        Lengths {
            captured: captured_length,
            original: captured_length + 100,
        },
        vec![fill; captured],
    )
    .unwrap()
}

fn read_frames(bytes: Vec<u8>) -> (Format, Vec<Frame>) {
    let mut reader = Reader::with_limits(Cursor::new(bytes), Default::default()).unwrap();
    let format = reader.format();
    let mut frames = Vec::new();
    while let Some(frame) = reader.next_frame().unwrap() {
        frames.push(frame);
    }
    (format, frames)
}

fn assert_same_packet(actual: &Frame, expected: &Frame) {
    assert_eq!(actual.bytes(), expected.bytes());
    assert_eq!(actual.link_type, expected.link_type);
    assert_eq!(actual.timestamp, expected.timestamp);
    assert_eq!(actual.captured_length(), expected.captured_length());
    assert_eq!(actual.original_length(), expected.original_length());
}

#[test]
fn pcap_frames_round_trip() {
    let expected = vec![
        frame(1_700_000_000, 123_456_789, 0x11, 60),
        truncated_frame(1_700_000_001, 987_654_321, 0x22, 14),
        frame(1_700_000_002, 1, 0x33, 0),
    ];
    let mut writer =
        Writer::pcap_with_options(Vec::new(), LinkType::ETHERNET, Default::default()).unwrap();
    for frame in &expected {
        writer.write_frame(frame).unwrap();
    }
    let captured_bytes: u64 = expected
        .iter()
        .map(|frame| u64::from(frame.captured_length()))
        .sum();
    assert_eq!(writer.frames_written(), expected.len() as u64);
    assert_eq!(writer.captured_bytes_written(), captured_bytes);

    let (format, actual) = read_frames(writer.into_inner());
    assert_eq!(format, Format::Pcap);
    assert_eq!(actual, expected);
}

#[test]
fn pcapng_preserves_bytes_link_type_and_timestamps() {
    let expected = vec![
        frame(1_700_000_100, 123_456_789, 0x44, 61),
        truncated_frame(1_700_000_101, 987_654_321, 0x55, 15),
    ];
    let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::ETHERNET).unwrap();
    for frame in &expected {
        writer.write_frame(frame).unwrap();
    }
    let captured_bytes: u64 = expected
        .iter()
        .map(|frame| u64::from(frame.captured_length()))
        .sum();
    assert_eq!(writer.frames_written(), expected.len() as u64);
    assert_eq!(writer.captured_bytes_written(), captured_bytes);

    let mut reader =
        Reader::with_limits(Cursor::new(writer.into_inner()), Default::default()).unwrap();
    assert_eq!(reader.format(), Format::PcapNg);
    let mut actual = Vec::new();
    while let Some(frame) = reader.next_frame().unwrap() {
        actual.push(frame);
    }
    assert_eq!(actual.len(), expected.len());
    for (actual, expected) in actual.iter().zip(&expected) {
        assert_same_packet(actual, expected);
        assert_eq!(actual.interface, Some(0));
        assert_eq!(actual.direction, None);
    }
    assert_eq!(reader.interfaces().len(), 1);
    assert_eq!(reader.interfaces()[0].link_type, LinkType::ETHERNET);
}

#[test]
fn stream_limits_reject_excess_before_writing() {
    let frames = [
        frame(1_700_000_200, 0, 0x66, 20),
        frame(1_700_000_201, 0, 0x77, 30),
        frame(1_700_000_202, 0, 0x88, 1),
    ];

    let frame_limit = Limits {
        max_frames: 2,
        max_bytes: DEFAULT_MAX_STREAM_BYTES,
    };
    let options = PcapOptions {
        stream_limits: frame_limit,
        ..PcapOptions::default()
    };
    let mut writer = Writer::pcap_with_options(Vec::new(), LinkType::ETHERNET, options).unwrap();
    writer.write_frame(&frames[0]).unwrap();
    writer.write_frame(&frames[1]).unwrap();
    assert!(matches!(
        writer.write_frame(&frames[2]),
        Err(Error::FrameLimitExceeded {
            actual: 3,
            limit: 2
        })
    ));
    assert_eq!(writer.frames_written(), 2);
    let (_, written) = read_frames(writer.into_inner());
    assert_eq!(written.as_slice(), &frames[..2]);

    let exact_bytes =
        u64::from(frames[0].captured_length()) + u64::from(frames[1].captured_length());
    let byte_limit = Limits {
        max_frames: DEFAULT_MAX_STREAM_FRAMES,
        max_bytes: exact_bytes,
    };
    let options = PcapOptions {
        stream_limits: byte_limit,
        ..PcapOptions::default()
    };
    let mut writer = Writer::pcap_with_options(Vec::new(), LinkType::ETHERNET, options).unwrap();
    writer.write_frame(&frames[0]).unwrap();
    writer.write_frame(&frames[1]).unwrap();
    assert_eq!(writer.captured_bytes_written(), exact_bytes);
    assert!(matches!(
        writer.write_frame(&frames[2]),
        Err(Error::StreamByteLimitExceeded { actual, limit })
            if actual == exact_bytes + 1 && limit == exact_bytes
    ));
    assert_eq!(writer.frames_written(), 2);
    assert_eq!(writer.captured_bytes_written(), exact_bytes);
}

#[test]
fn mapping_reports_wire_length_changes_without_packet_byte_changes() {
    use crate::capture_file::map_frames_without_metadata;

    let first = frame(1, 0, 0x11, 60);
    let second = frame(2, 0, 0x22, 60);
    let adjusted = truncated_frame(1, 0, 0x11, 60);
    let mut source = Writer::new(Vec::new(), Format::Pcap, LinkType::ETHERNET).unwrap();
    source.write_frame(&first).unwrap();
    source.write_frame(&second).unwrap();
    let mut reader =
        Reader::with_limits(Cursor::new(source.into_inner()), Default::default()).unwrap();
    let mut output = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();

    let report = map_frames_without_metadata(
        &mut reader,
        &mut output,
        Limits::default(),
        0,
        |number, frame| {
            Ok(if number == 1 {
                adjusted.clone()
            } else {
                frame.clone()
            })
        },
    )
    .unwrap();

    let empty = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
    let mut empty =
        Reader::with_limits(Cursor::new(empty.into_inner()), Default::default()).unwrap();
    let empty_report =
        map_frames_without_metadata(&mut empty, &mut output, Limits::default(), 0, |_, frame| {
            Ok(frame.clone())
        })
        .unwrap();

    let (_, written) = read_frames(output.into_inner());
    assert_eq!(written.len(), 2);
    assert_same_packet(&written[0], &adjusted);
    assert_same_packet(&written[1], &second);
    assert_eq!(report.frames_changed, 1);
    assert_eq!(
        report.captured_bytes_written,
        written
            .iter()
            .map(|frame| u64::from(frame.captured_length()))
            .sum::<u64>()
    );
    assert_eq!(empty_report.captured_bytes_written, 0);
}

#[test]
fn mapped_sections_keep_global_interface_ids_and_full_interface_options() {
    use crate::capture_file::{
        DEFAULT_MAX_OPTIONS_PER_BLOCK, Endianness, Interface, MetadataBlockKind, PcapNgOption,
        PcapNgOptions, RecordKind, TimestampResolution, map_frames_preserving_metadata,
    };

    let options = PcapNgOptions {
        endianness: Endianness::Little,
        max_interfaces: 1,
        ..Default::default()
    };
    let interface = Interface {
        link_type: LinkType::ETHERNET,
        snap_len: 0,
        timestamp_resolution: TimestampResolution::Decimal(6),
        timestamp_offset: 0,
    };
    let comments = vec![
        PcapNgOption {
            code: 1,
            value: bytes::Bytes::from_static(b"note")
        };
        DEFAULT_MAX_OPTIONS_PER_BLOCK
    ];
    let section = |value: u8| {
        let mut writer = Writer::pcapng_with_options(Vec::new(), options).unwrap();
        writer
            .add_interface_description_with_options(interface.clone(), &comments)
            .unwrap();
        writer
            .write_frame(&frame(u64::from(value), 0, value, 4))
            .unwrap();
        writer.into_inner()
    };
    let input = [section(1), section(2)].concat();
    let mut source = Reader::with_limits(input.as_slice(), Default::default()).unwrap();
    let (bytes, _) = map_frames_preserving_metadata(
        &mut source,
        Vec::new(),
        options,
        Default::default(),
        |_, frame| Ok(frame.clone()),
    )
    .unwrap();
    let mut reader = Reader::with_limits(bytes.as_slice(), Default::default()).unwrap();
    let mut expected = 0;
    while let Some(record) = reader.next_record().unwrap() {
        match record.kind {
            RecordKind::Metadata(MetadataBlockKind::InterfaceDescription { options, .. }) => {
                assert_eq!(options, comments);
            }
            RecordKind::Packet { .. } => {
                let frame = record.frame.unwrap();
                assert_eq!(frame.interface, Some(expected));
                assert_eq!(frame.bytes().as_ref(), &[expected as u8 + 1; 4]);
                expected += 1;
            }
            _ => {}
        }
    }
    assert_eq!(reader.interfaces(), &[interface.clone(), interface]);
    assert_eq!(expected, 2);
}
