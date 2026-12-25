// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Cursor;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;

use crate::capture_file::{
    DedupOptions, Error, Format, Limits, PcapNgOptions, Reader, ReaderLimits, Writer, dedup,
};
use crate::frame::{Frame, LinkType};

fn frame_at(ms: u64, payload: &[u8]) -> Frame {
    Frame::new(
        Some(UNIX_EPOCH + Duration::from_millis(ms)),
        LinkType::ETHERNET,
        Bytes::copy_from_slice(payload),
    )
    .unwrap()
}

fn write_pcap(frames: &[Frame]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut writer = Writer::new(&mut buf, Format::Pcap, LinkType::ETHERNET).unwrap();
    for frame in frames {
        writer.write_frame(frame).unwrap();
    }
    writer.flush().unwrap();
    buf
}

fn read_frames(bytes: &[u8]) -> Vec<Frame> {
    let mut reader = Reader::with_limits(Cursor::new(bytes), ReaderLimits::default()).unwrap();
    let mut out = Vec::new();
    while let Some(frame) = reader.next_frame().unwrap() {
        out.push(frame);
    }
    out
}

#[test]
fn deduplicates_within_packet_window_and_evicts_strictly() {
    // Sequence: A, B, C, A, B, D, A
    // With window_frames = 2:
    //   1: A (kept) -> [A]
    //   2: B (kept) -> [A, B]
    //   3: C (kept, A evicted) -> [B, C]
    //   4: A (kept, B evicted) -> [C, A]
    //   5: B (kept, C evicted) -> [A, B]
    //   6: A (duplicate in [A, B], dropped!)
    let frames = vec![
        frame_at(100, b"packet-A"),
        frame_at(110, b"packet-B"),
        frame_at(120, b"packet-C"),
        frame_at(130, b"packet-A"),
        frame_at(140, b"packet-B"),
        frame_at(150, b"packet-A"),
    ];
    let input = write_pcap(&frames);
    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let (out, report) = dedup(
        &mut reader,
        Vec::new(),
        PcapNgOptions::default(),
        DedupOptions {
            window_frames: Some(2),
            ..Default::default()
        },
        |_, _| Ok(true),
    )
    .unwrap();

    assert_eq!(report.frames_read, 6);
    assert_eq!(report.frames_kept, 5);
    assert_eq!(report.frames_removed, 1);
    let kept = read_frames(&out);
    assert_eq!(kept.len(), 5);
    assert_eq!(kept[0].bytes().as_ref(), b"packet-A");
    assert_eq!(kept[1].bytes().as_ref(), b"packet-B");
    assert_eq!(kept[2].bytes().as_ref(), b"packet-C");
    assert_eq!(kept[3].bytes().as_ref(), b"packet-A");
    assert_eq!(kept[4].bytes().as_ref(), b"packet-B");

    // With window_frames = 3:
    //   1: A -> [A]
    //   2: B -> [A, B]
    //   3: C -> [A, B, C]
    //   4: A (duplicate!) -> dropped
    //   5: B (duplicate!) -> dropped
    //   6: A (duplicate!) -> dropped
    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let (out, report) = dedup(
        &mut reader,
        Vec::new(),
        PcapNgOptions::default(),
        DedupOptions {
            window_frames: Some(3),
            ..Default::default()
        },
        |_, _| Ok(true),
    )
    .unwrap();
    assert_eq!(report.frames_kept, 3);
    assert_eq!(report.frames_removed, 3);
    assert_eq!(read_frames(&out).len(), 3);
}

#[test]
fn packet_window_counts_dropped_duplicates_for_both_retention_and_eviction() {
    let retained = vec![
        frame_at(100, b"packet-A"),
        frame_at(110, b"packet-B"),
        frame_at(120, b"packet-A"),
        frame_at(130, b"packet-A"),
        frame_at(140, b"packet-C"),
        frame_at(150, b"packet-A"),
    ];
    let input = write_pcap(&retained);
    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let (out, report) = dedup(
        &mut reader,
        Vec::new(),
        PcapNgOptions::default(),
        DedupOptions {
            window_frames: Some(2),
            ..Default::default()
        },
        |_, _| Ok(true),
    )
    .unwrap();
    assert_eq!(report.frames_read, 6);
    assert_eq!(report.frames_kept, 3);
    assert_eq!(report.frames_removed, 3);
    let kept_frames = read_frames(&out);
    let kept_payloads: Vec<&[u8]> = kept_frames
        .iter()
        .map(|frame| frame.bytes().as_ref())
        .collect();
    assert_eq!(
        kept_payloads,
        vec![&b"packet-A"[..], &b"packet-B"[..], &b"packet-C"[..]]
    );

    let evicted = vec![
        frame_at(100, b"packet-A"),
        frame_at(110, b"packet-B"),
        frame_at(120, b"packet-B"),
        frame_at(130, b"packet-B"),
        frame_at(140, b"packet-A"),
    ];
    let input = write_pcap(&evicted);
    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let (out, report) = dedup(
        &mut reader,
        Vec::new(),
        PcapNgOptions::default(),
        DedupOptions {
            window_frames: Some(2),
            ..Default::default()
        },
        |_, _| Ok(true),
    )
    .unwrap();
    assert_eq!(report.frames_read, 5);
    assert_eq!(report.frames_kept, 3);
    assert_eq!(report.frames_removed, 2);
    let kept_frames = read_frames(&out);
    let kept_payloads: Vec<&[u8]> = kept_frames
        .iter()
        .map(|frame| frame.bytes().as_ref())
        .collect();
    assert_eq!(
        kept_payloads,
        vec![&b"packet-A"[..], &b"packet-B"[..], &b"packet-A"[..]]
    );
}

#[test]
fn deduplicates_by_time_window_and_rejects_regression() {
    let frames = vec![
        frame_at(1000, b"dup-payload"),
        frame_at(1050, b"dup-payload"), // +50ms <= 100ms -> dropped
        frame_at(1100, b"dup-payload"), // +100ms <= 100ms -> dropped
        frame_at(1101, b"dup-payload"), // +101ms > 100ms -> kept
    ];
    let input = write_pcap(&frames);
    let mut reader = Reader::with_limits(Cursor::new(input), ReaderLimits::default()).unwrap();
    let (out, report) = dedup(
        &mut reader,
        Vec::new(),
        PcapNgOptions::default(),
        DedupOptions {
            window_frames: None,
            window_duration: Some(Duration::from_millis(100)),
            ..Default::default()
        },
        |_, _| Ok(true),
    )
    .unwrap();
    assert_eq!(report.frames_read, 4);
    assert_eq!(report.frames_kept, 2);
    assert_eq!(report.frames_removed, 2);
    assert_eq!(read_frames(&out).len(), 2);

    let regressed = vec![frame_at(1000, b"pkt-1"), frame_at(990, b"pkt-2")];
    let input = write_pcap(&regressed);
    let mut reader = Reader::with_limits(Cursor::new(input), ReaderLimits::default()).unwrap();
    let err = dedup(
        &mut reader,
        Vec::new(),
        PcapNgOptions::default(),
        DedupOptions {
            window_frames: None,
            window_duration: Some(Duration::from_millis(100)),
            ..Default::default()
        },
        |_, _| Ok(true),
    )
    .unwrap_err();
    assert!(matches!(err, Error::DedupClockRegression { frame: 2 }));
}

#[test]
fn ignore_bytes_excludes_prefix_and_trailer_and_handles_short_frames_safely() {
    let frames = vec![
        frame_at(100, b"HDR1payload-body"),
        frame_at(110, b"HDR2payload-body"), // same after ignoring 4 leading bytes
        frame_at(120, b"ab"),               // shorter than ignore_bytes (4) -> empty slice
        frame_at(130, b"xy"),               // shorter than ignore_bytes (4) -> empty slice (dup)
    ];
    let input = write_pcap(&frames);
    let mut reader = Reader::with_limits(Cursor::new(input), ReaderLimits::default()).unwrap();
    let (out, report) = dedup(
        &mut reader,
        Vec::new(),
        PcapNgOptions::default(),
        DedupOptions {
            ignore_bytes: 4,
            ..Default::default()
        },
        |_, _| Ok(true),
    )
    .unwrap();
    assert_eq!(report.frames_read, 4);
    assert_eq!(report.frames_kept, 2);
    assert_eq!(report.frames_removed, 2);
    let kept = read_frames(&out);
    assert_eq!(kept[0].bytes().as_ref(), b"HDR1payload-body");
    assert_eq!(kept[1].bytes().as_ref(), b"ab");

    // Trailing bytes ignored
    let trailing_frames = vec![
        frame_at(100, b"body-data-1111"),
        frame_at(110, b"body-data-2222"),
    ];
    let input = write_pcap(&trailing_frames);
    let mut reader = Reader::with_limits(Cursor::new(input), ReaderLimits::default()).unwrap();
    let (_out, report) = dedup(
        &mut reader,
        Vec::new(),
        PcapNgOptions::default(),
        DedupOptions {
            ignore_trailing_bytes: 4,
            ..Default::default()
        },
        |_, _| Ok(true),
    )
    .unwrap();
    assert_eq!(report.frames_kept, 1);
    assert_eq!(report.frames_removed, 1);
}

#[test]
fn predicate_limits_dedup_scope_and_enforces_window_and_stream_bounds() {
    let frames = vec![
        frame_at(100, b"keep-me"),
        frame_at(110, b"keep-me"),
        frame_at(120, b"dedup-me"),
        frame_at(130, b"dedup-me"),
    ];
    let input = write_pcap(&frames);
    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let (out, report) = dedup(
        &mut reader,
        Vec::new(),
        PcapNgOptions::default(),
        DedupOptions::default(),
        |_number, frame| Ok(frame.bytes().starts_with(b"dedup-")),
    )
    .unwrap();
    assert_eq!(report.frames_read, 4);
    assert_eq!(report.frames_kept, 3);
    assert_eq!(report.frames_removed, 1);
    assert_eq!(read_frames(&out).len(), 3);

    // Hard window entry bound enforced for time-window dedup
    let distinct: Vec<Frame> = (0..4).map(|i| frame_at(1000 + i, &[i as u8; 16])).collect();
    let input = write_pcap(&distinct);
    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let err = dedup(
        &mut reader,
        Vec::new(),
        PcapNgOptions::default(),
        DedupOptions {
            window_frames: None,
            window_duration: Some(Duration::from_secs(60)),
            max_window_entries: 2,
            ..Default::default()
        },
        |_, _| Ok(true),
    )
    .unwrap_err();
    assert!(matches!(err, Error::DedupWindowLimit { limit: 2 }));

    // Stream frame limit enforced
    let mut reader = Reader::with_limits(Cursor::new(&input), ReaderLimits::default()).unwrap();
    let err = dedup(
        &mut reader,
        Vec::new(),
        PcapNgOptions::default(),
        DedupOptions {
            stream_limits: Limits {
                max_frames: 2,
                max_bytes: 1024 * 1024,
            },
            ..Default::default()
        },
        |_, _| Ok(true),
    )
    .unwrap_err();
    assert!(matches!(err, Error::FrameLimitExceeded { limit: 2, .. }));
}
