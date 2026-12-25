// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Cursor;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;

use crate::capture_file::{
    Error, Format, Interface, Limits, MetadataBlockKind, PacketBlockKind, PcapNgOption,
    PcapNgOptions, Reader, ReaderLimits, RecordKind, SplitOptions, TimestampResolution, Writer,
    split,
};
use crate::frame::{Frame, LinkType};

fn frame_at(ms: u64, payload: &[u8], link_type: LinkType, interface: Option<u32>) -> Frame {
    let mut frame = Frame::new(
        Some(UNIX_EPOCH + Duration::from_millis(ms)),
        link_type,
        Bytes::copy_from_slice(payload),
    )
    .unwrap();
    frame.interface = interface;
    frame
}

fn write_pcap(frames: &[Frame], link_type: LinkType) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut writer = Writer::new(&mut buf, Format::Pcap, link_type).unwrap();
    for frame in frames {
        writer.write_frame(frame).unwrap();
    }
    writer.flush().unwrap();
    buf
}

fn write_multi_interface_pcapng(frames: &[Frame]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut writer = Writer::pcapng_with_options(&mut buf, PcapNgOptions::default()).unwrap();
    writer
        .add_interface_description_with_options(
            Interface {
                link_type: LinkType::ETHERNET,
                snap_len: 65_535,
                timestamp_resolution: TimestampResolution::Decimal(6),
                timestamp_offset: 0,
            },
            &[PcapNgOption {
                code: 2,
                value: Bytes::from_static(b"eth0"),
            }],
        )
        .unwrap();
    writer
        .add_interface_description_with_options(
            Interface {
                link_type: LinkType::RAW,
                snap_len: 65_535,
                timestamp_resolution: TimestampResolution::Decimal(9),
                timestamp_offset: 0,
            },
            &[PcapNgOption {
                code: 2,
                value: Bytes::from_static(b"tun0"),
            }],
        )
        .unwrap();
    for frame in frames {
        writer.write_frame(frame).unwrap();
    }
    writer.flush().unwrap();
    buf
}

fn read_all(bytes: &[u8]) -> (Format, Vec<Interface>, Vec<Frame>) {
    let mut reader = Reader::with_limits(Cursor::new(bytes), ReaderLimits::default()).unwrap();
    let format = reader.header().format();
    let mut frames = Vec::new();
    while let Some(frame) = reader.next_frame().unwrap() {
        frames.push(frame);
    }
    let interfaces = reader.interfaces().to_vec();
    (format, interfaces, frames)
}

#[test]
fn splits_classic_pcap_by_packet_count_and_preserves_format() {
    let frames: Vec<Frame> = (0..5)
        .map(|i| frame_at(1000 + i * 10, &[i as u8; 32], LinkType::ETHERNET, None))
        .collect();
    let input = write_pcap(&frames, LinkType::ETHERNET);
    let mut reader = Reader::with_limits(Cursor::new(input), ReaderLimits::default()).unwrap();
    let mut outputs: Vec<Vec<u8>> = Vec::new();

    let report = split(
        &mut reader,
        SplitOptions {
            max_packets: Some(2),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, buf, _chunk| {
            let len = buf.len() as u64;
            outputs.push(buf);
            Ok(Some(len))
        },
    )
    .unwrap();

    assert_eq!(report.frames_read, 5);
    assert_eq!(report.frames_written, 5);
    assert_eq!(report.chunks.len(), 3);
    assert_eq!(report.chunks[0].frames, 2);
    assert_eq!(report.chunks[0].first_source_frame, 1);
    assert_eq!(report.chunks[0].last_source_frame, 2);
    assert_eq!(report.chunks[1].frames, 2);
    assert_eq!(report.chunks[1].first_source_frame, 3);
    assert_eq!(report.chunks[1].last_source_frame, 4);
    assert_eq!(report.chunks[2].frames, 1);
    assert_eq!(report.chunks[2].first_source_frame, 5);
    assert_eq!(report.chunks[2].last_source_frame, 5);

    let mut reassembled = Vec::new();
    for chunk in &outputs {
        let (format, interfaces, chunk_frames) = read_all(chunk);
        assert_eq!(format, Format::Pcap);
        assert_eq!(interfaces.len(), 1);
        assert_eq!(interfaces[0].link_type, LinkType::ETHERNET);
        reassembled.extend(chunk_frames);
    }
    assert_eq!(reassembled.len(), 5);
    for (i, frame) in reassembled.iter().enumerate() {
        assert_eq!(frame.bytes().as_ref(), &[i as u8; 32]);
    }
}

#[test]
fn splits_multi_interface_pcapng_preserving_all_interfaces_per_chunk() {
    let frames = vec![
        frame_at(1000, &[1u8; 40], LinkType::ETHERNET, Some(0)),
        frame_at(1010, &[2u8; 40], LinkType::RAW, Some(1)),
        frame_at(1020, &[3u8; 40], LinkType::RAW, Some(1)),
        frame_at(1030, &[4u8; 40], LinkType::ETHERNET, Some(0)),
    ];
    let input = write_multi_interface_pcapng(&frames);
    let mut reader = Reader::with_limits(Cursor::new(input), ReaderLimits::default()).unwrap();
    let mut outputs: Vec<Vec<u8>> = Vec::new();

    let report = split(
        &mut reader,
        SplitOptions {
            max_packets: Some(2),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, buf, _chunk| {
            let len = buf.len() as u64;
            outputs.push(buf);
            Ok(Some(len))
        },
    )
    .unwrap();

    assert_eq!(report.chunks.len(), 2);
    for chunk in &outputs {
        let (format, interfaces, chunk_frames) = read_all(chunk);
        assert_eq!(format, Format::PcapNg);
        assert_eq!(interfaces.len(), 2);
        assert_eq!(interfaces[0].link_type, LinkType::ETHERNET);
        assert_eq!(interfaces[1].link_type, LinkType::RAW);
        assert_eq!(chunk_frames.len(), 2);
    }
    let (_, _, second_frames) = read_all(&outputs[1]);
    assert_eq!(second_frames[0].interface, Some(1));
    assert_eq!(second_frames[0].link_type, LinkType::RAW);
    assert_eq!(second_frames[1].interface, Some(0));
    assert_eq!(second_frames[1].link_type, LinkType::ETHERNET);
}

#[test]
fn splits_by_byte_limit_and_rejects_oversized_single_frame() {
    // Classic PCAP: 24-byte global header + (16 + 32) = 48 bytes per frame.
    // Limit of 120 bytes fits 2 frames (24 + 96 = 120), 3rd frame rotates.
    let frames: Vec<Frame> = (0..5)
        .map(|i| frame_at(1000 + i * 10, &[i as u8; 32], LinkType::ETHERNET, None))
        .collect();
    let input = write_pcap(&frames, LinkType::ETHERNET);
    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let mut outputs = Vec::new();

    let report = split(
        &mut reader,
        SplitOptions {
            max_bytes: Some(120),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, buf, _chunk| {
            let len = buf.len() as u64;
            outputs.push(buf);
            Ok(Some(len))
        },
    )
    .unwrap();

    assert_eq!(report.chunks.len(), 3);
    assert_eq!(report.chunks[0].capture_bytes, 120);
    assert_eq!(report.chunks[1].capture_bytes, 120);
    assert_eq!(report.chunks[2].capture_bytes, 72);

    // Limit smaller than header + 1 frame (72 bytes) fails cleanly.
    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let err = split(
        &mut reader,
        SplitOptions {
            max_bytes: Some(60),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, _buf, _chunk| Ok(None),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        Error::SplitFrameTooLarge {
            required: 72,
            limit: 60
        }
    ));
}

#[test]
fn splits_by_interval_and_rejects_clock_regression() {
    let frames = vec![
        frame_at(1000, &[1u8; 20], LinkType::ETHERNET, None),
        frame_at(1050, &[2u8; 20], LinkType::ETHERNET, None),
        frame_at(1100, &[3u8; 20], LinkType::ETHERNET, None),
        frame_at(1199, &[4u8; 20], LinkType::ETHERNET, None),
        frame_at(1250, &[5u8; 20], LinkType::ETHERNET, None),
    ];
    let input = write_pcap(&frames, LinkType::ETHERNET);
    let mut reader = Reader::with_limits(Cursor::new(input), ReaderLimits::default()).unwrap();

    let report = split(
        &mut reader,
        SplitOptions {
            interval: Some(Duration::from_millis(100)),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, buf, _chunk| Ok(Some(buf.len() as u64)),
    )
    .unwrap();

    // [1000, 1050], [1100, 1199], [1250]
    assert_eq!(report.chunks.len(), 3);
    assert_eq!(report.chunks[0].frames, 2);
    assert_eq!(report.chunks[1].frames, 2);
    assert_eq!(report.chunks[2].frames, 1);

    // Regression at frame 3
    let regressed = vec![
        frame_at(1000, &[1u8; 20], LinkType::ETHERNET, None),
        frame_at(1050, &[2u8; 20], LinkType::ETHERNET, None),
        frame_at(1040, &[3u8; 20], LinkType::ETHERNET, None),
    ];
    let input = write_pcap(&regressed, LinkType::ETHERNET);
    let mut reader = Reader::with_limits(Cursor::new(input), ReaderLimits::default()).unwrap();
    let err = split(
        &mut reader,
        SplitOptions {
            interval: Some(Duration::from_millis(100)),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, _buf, _chunk| Ok(None),
    )
    .unwrap_err();
    assert!(matches!(err, Error::SplitClockRegression { frame: 3 }));
}

#[test]
fn enforces_max_files_and_stream_limits_and_rejects_invalid_options() {
    let frames: Vec<Frame> = (0..4)
        .map(|i| frame_at(1000 + i * 10, &[i as u8; 20], LinkType::ETHERNET, None))
        .collect();
    let input = write_pcap(&frames, LinkType::ETHERNET);

    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let err = split(
        &mut reader,
        SplitOptions {
            max_packets: Some(1),
            max_files: Some(2),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, _buf, _chunk| Ok(None),
    )
    .unwrap_err();
    assert!(matches!(err, Error::SplitFileLimit { limit: 2 }));

    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let err = split(
        &mut reader,
        SplitOptions {
            max_packets: Some(2),
            stream_limits: Limits {
                max_frames: 3,
                max_bytes: 1024 * 1024,
            },
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, _buf, _chunk| Ok(None),
    )
    .unwrap_err();
    assert!(matches!(err, Error::FrameLimitExceeded { limit: 3, .. }));

    assert!(matches!(
        SplitOptions::default().validate(),
        Err(Error::SplitOption(_))
    ));
    assert!(matches!(
        SplitOptions {
            max_packets: Some(0),
            ..Default::default()
        }
        .validate(),
        Err(Error::SplitOption(_))
    ));
}

#[test]
fn rotates_before_late_pcapng_interface_block_exceeds_byte_limit() {
    let first_frame = frame_at(1000, &[0x11; 64], LinkType::ETHERNET, Some(0));
    let small_second = frame_at(1010, &[0x22; 16], LinkType::RAW, Some(1));
    let large_second = frame_at(1010, &[0x22; 64], LinkType::RAW, Some(1));

    let build_input = |second: Option<&Frame>| {
        let mut writer = Writer::pcapng_with_options(Vec::new(), PcapNgOptions::default()).unwrap();
        writer
            .add_interface_description_with_options(
                Interface {
                    link_type: LinkType::ETHERNET,
                    snap_len: 65_535,
                    timestamp_resolution: TimestampResolution::Decimal(6),
                    timestamp_offset: 0,
                },
                &[],
            )
            .unwrap();
        writer.write_frame(&first_frame).unwrap();
        writer.flush().unwrap();
        let bytes_before_late_idb = writer.get_ref().len() as u64;
        writer
            .add_interface_description_with_options(
                Interface {
                    link_type: LinkType::RAW,
                    snap_len: 65_535,
                    timestamp_resolution: TimestampResolution::Decimal(6),
                    timestamp_offset: 0,
                },
                &[],
            )
            .unwrap();
        writer.flush().unwrap();
        let bytes_after_late_idb = writer.get_ref().len() as u64;
        if let Some(frame) = second {
            writer.write_frame(frame).unwrap();
        }
        writer.flush().unwrap();
        (
            writer.into_inner(),
            bytes_before_late_idb,
            bytes_after_late_idb,
        )
    };

    let (trailing_idb_input, first_chunk_size, with_late_idb) = build_input(None);
    assert!(with_late_idb > first_chunk_size);
    let mut reader =
        Reader::with_limits(Cursor::new(&trailing_idb_input), ReaderLimits::default()).unwrap();
    let mut outputs = Vec::new();
    let report = split(
        &mut reader,
        SplitOptions {
            max_bytes: Some(first_chunk_size),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, buf, _chunk| {
            let len = buf.len() as u64;
            outputs.push(buf);
            Ok(Some(len))
        },
    )
    .unwrap();
    assert_eq!(report.chunks.len(), 1);
    assert_eq!(report.chunks[0].capture_bytes, first_chunk_size);
    assert_eq!(outputs[0].len() as u64, first_chunk_size);

    let (continued_input, _, _) = build_input(Some(&small_second));
    let limit = with_late_idb - 1;
    let mut reader =
        Reader::with_limits(Cursor::new(&continued_input), ReaderLimits::default()).unwrap();
    let mut outputs = Vec::new();
    let report = split(
        &mut reader,
        SplitOptions {
            max_bytes: Some(limit),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, buf, _chunk| {
            let len = buf.len() as u64;
            outputs.push(buf);
            Ok(Some(len))
        },
    )
    .unwrap();
    assert_eq!(report.chunks.len(), 2);
    assert!(
        report
            .chunks
            .iter()
            .all(|chunk| chunk.capture_bytes <= limit)
    );
    let (_, interfaces_0, frames_0) = read_all(&outputs[0]);
    assert_eq!(interfaces_0.len(), 1);
    assert_eq!(frames_0.len(), 1);
    let (_, interfaces_1, frames_1) = read_all(&outputs[1]);
    assert_eq!(interfaces_1.len(), 2);
    assert_eq!(frames_1.len(), 1);
    assert_eq!(frames_1[0].interface, Some(1));
    assert_eq!(frames_1[0].link_type, LinkType::RAW);

    let (oversized_input, _, _) = build_input(Some(&large_second));
    let mut reader =
        Reader::with_limits(Cursor::new(&oversized_input), ReaderLimits::default()).unwrap();
    let err = split(
        &mut reader,
        SplitOptions {
            max_bytes: Some(first_chunk_size),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, _buf, _chunk| Ok(None),
    )
    .unwrap_err();
    assert!(matches!(err, Error::SplitFrameTooLarge { .. }));
}

fn nrb_block_le() -> Vec<u8> {
    let mut block = Vec::new();
    block.extend_from_slice(&4u32.to_le_bytes());
    block.extend_from_slice(&32u32.to_le_bytes());
    block.extend_from_slice(&1u16.to_le_bytes());
    block.extend_from_slice(&12u16.to_le_bytes());
    block.extend_from_slice(&[192, 0, 2, 1]);
    block.extend_from_slice(b"host.ex\0");
    block.extend_from_slice(&0u16.to_le_bytes());
    block.extend_from_slice(&0u16.to_le_bytes());
    block.extend_from_slice(&32u32.to_le_bytes());
    block
}

fn isb_block_le() -> Vec<u8> {
    let mut block = Vec::new();
    block.extend_from_slice(&5u32.to_le_bytes());
    block.extend_from_slice(&24u32.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes());
    block.extend_from_slice(&24u32.to_le_bytes());
    block
}

#[test]
fn preserves_name_resolution_across_chunks_and_rejects_unsupported_metadata() {
    let mut header = Vec::new();
    let mut writer = Writer::pcapng_with_options(&mut header, PcapNgOptions::default()).unwrap();
    writer
        .add_interface_description_with_options(
            Interface {
                link_type: LinkType::ETHERNET,
                snap_len: 65_535,
                timestamp_resolution: TimestampResolution::Decimal(6),
                timestamp_offset: 0,
            },
            &[],
        )
        .unwrap();
    writer.flush().unwrap();

    let mut packet_writer =
        Writer::pcapng_with_options(Vec::new(), PcapNgOptions::default()).unwrap();
    packet_writer
        .add_interface_description_with_options(
            Interface {
                link_type: LinkType::ETHERNET,
                snap_len: 65_535,
                timestamp_resolution: TimestampResolution::Decimal(6),
                timestamp_offset: 0,
            },
            &[],
        )
        .unwrap();
    packet_writer.flush().unwrap();
    let packets_offset = packet_writer.get_ref().len();
    for i in 0..2 {
        packet_writer
            .write_frame(&frame_at(
                1000 + i * 10,
                &[i as u8; 32],
                LinkType::ETHERNET,
                Some(0),
            ))
            .unwrap();
    }
    packet_writer.flush().unwrap();
    let packet_stream = packet_writer.into_inner();

    let mut with_nrb = header.clone();
    with_nrb.extend_from_slice(&nrb_block_le());
    with_nrb.extend_from_slice(&packet_stream[packets_offset..]);

    let mut reader = Reader::with_limits(Cursor::new(&with_nrb), ReaderLimits::default()).unwrap();
    let mut outputs = Vec::new();
    let report = split(
        &mut reader,
        SplitOptions {
            max_packets: Some(1),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, buf, _chunk| {
            let len = buf.len() as u64;
            outputs.push(buf);
            Ok(Some(len))
        },
    )
    .unwrap();
    assert_eq!(report.chunks.len(), 2);
    for chunk in &outputs {
        let mut out_reader =
            Reader::with_limits(Cursor::new(chunk), ReaderLimits::default()).unwrap();
        let mut nrb_count = 0usize;
        let mut frame_count = 0usize;
        while let Some(record) = out_reader.next_record().unwrap() {
            match record.kind {
                RecordKind::Metadata(MetadataBlockKind::NameResolution { .. }) => nrb_count += 1,
                RecordKind::Packet { .. } => frame_count += 1,
                _ => {}
            }
        }
        assert_eq!(nrb_count, 1);
        assert_eq!(frame_count, 1);
    }

    let mut with_isb = packet_stream;
    with_isb.extend_from_slice(&isb_block_le());
    let mut reader = Reader::with_limits(Cursor::new(&with_isb), ReaderLimits::default()).unwrap();
    let err = split(
        &mut reader,
        SplitOptions {
            max_packets: Some(1),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, _buf, _chunk| Ok(None),
    )
    .unwrap_err();
    assert!(matches!(err, Error::TransformMetadata(_)));
}

fn obsolete_packet_block_le(timestamp_us: u64, payload: &[u8], comment: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&((timestamp_us >> 32) as u32).to_le_bytes());
    body.extend_from_slice(&(timestamp_us as u32).to_le_bytes());
    body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    body.extend_from_slice(payload);
    body.resize(body.len().next_multiple_of(4), 0);
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    body.extend_from_slice(comment);
    body.resize(body.len().next_multiple_of(4), 0);
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());

    let total_length = (12 + body.len()) as u32;
    let mut block = Vec::with_capacity(total_length as usize);
    block.extend_from_slice(&0x0000_0002u32.to_le_bytes());
    block.extend_from_slice(&total_length.to_le_bytes());
    block.extend_from_slice(&body);
    block.extend_from_slice(&total_length.to_le_bytes());
    block
}

#[test]
fn preserves_obsolete_packet_block_options_across_chunks() {
    let mut input = Vec::new();
    let mut writer = Writer::pcapng_with_options(&mut input, PcapNgOptions::default()).unwrap();
    writer
        .add_interface_description_with_options(
            Interface {
                link_type: LinkType::ETHERNET,
                snap_len: 65_535,
                timestamp_resolution: TimestampResolution::Decimal(6),
                timestamp_offset: 0,
            },
            &[],
        )
        .unwrap();
    writer.flush().unwrap();

    input.extend_from_slice(&obsolete_packet_block_le(
        1_000_000,
        b"first-pkt",
        b"note-1",
    ));
    input.extend_from_slice(&obsolete_packet_block_le(
        2_000_000,
        b"second-pkt",
        b"note-2",
    ));

    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let mut outputs = Vec::new();
    let report = split(
        &mut reader,
        SplitOptions {
            max_packets: Some(1),
            ..Default::default()
        },
        |_slot| Ok(Vec::new()),
        |_slot, buf, _chunk| {
            let len = buf.len() as u64;
            outputs.push(buf);
            Ok(Some(len))
        },
    )
    .unwrap();
    assert_eq!(report.chunks.len(), 2);

    for (chunk, expected_comment) in outputs.iter().zip([b"note-1".as_slice(), b"note-2"]) {
        let mut out_reader =
            Reader::with_limits(Cursor::new(chunk), ReaderLimits::default()).unwrap();
        let mut seen = Vec::new();
        while let Some(record) = out_reader.next_record().unwrap() {
            if let RecordKind::Packet { block, options, .. } = record.kind {
                assert_eq!(block, PacketBlockKind::Obsolete);
                seen.push(options);
            }
        }
        assert_eq!(seen.len(), 1);
        assert!(
            seen[0]
                .iter()
                .any(|option| option.code == 1 && option.value.as_ref() == expected_comment)
        );
    }
}
