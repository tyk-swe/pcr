// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::File;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use packetcraftr_core::capture_file::{
    Format, Interface, PcapNgOption, PcapNgOptions, TimestampResolution, Writer,
};
use packetcraftr_core::frame::{Frame, LinkType};
use serde_json::Value;
use tempfile::TempDir;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
}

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

fn write_pcap(path: &Path, frames: &[Frame]) {
    let file = File::create(path).unwrap();
    let mut writer = Writer::new(file, Format::Pcap, LinkType::ETHERNET).unwrap();
    for frame in frames {
        writer.write_frame(frame).unwrap();
    }
    writer.flush().unwrap();
}

fn write_multi_interface_pcapng(path: &Path, frames: &[Frame]) {
    let file = File::create(path).unwrap();
    let mut writer = Writer::pcapng_with_options(file, PcapNgOptions::default()).unwrap();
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
}

#[test]
fn files_split_creates_readable_chunks_with_compression_and_json_ndjson_contracts() {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("multi.pcapng");
    let frames = vec![
        frame_at(1000, &[0x11; 48], LinkType::ETHERNET, Some(0)),
        frame_at(1010, &[0x22; 48], LinkType::RAW, Some(1)),
        frame_at(1020, &[0x33; 48], LinkType::ETHERNET, Some(0)),
        frame_at(1030, &[0x44; 48], LinkType::RAW, Some(1)),
        frame_at(1040, &[0x55; 48], LinkType::ETHERNET, Some(0)),
    ];
    write_multi_interface_pcapng(&input, &frames);

    for (compression, ext) in [
        ("none", "pcapng"),
        ("gzip", "pcapng.gz"),
        ("zstd", "pcapng.zst"),
    ] {
        let sub = dir.path().join(compression);
        std::fs::create_dir(&sub).unwrap();
        let base = sub.join(format!("chunk.{ext}"));
        let output = cli()
            .args([
                "--output",
                "json",
                "files",
                "split",
                input.to_str().unwrap(),
                "--write",
                base.to_str().unwrap(),
                "--packets",
                "2",
                "--compression",
                compression,
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "split failed for {compression}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(doc["command"], "split");
        assert_eq!(doc["payload_schema"], "packetcraftr.output.split/v1");
        assert_eq!(doc["status"], "success");
        assert_eq!(doc["result"]["frames_read"], 5);
        assert_eq!(doc["result"]["frames_written"], 5);
        let files = doc["result"]["files"].as_array().unwrap();
        assert_eq!(files.len(), 3);

        for file in files {
            let chunk_path = file["path"].as_str().unwrap();
            let read_out = cli()
                .args([
                    "--output",
                    "json",
                    "files",
                    "read",
                    chunk_path,
                    "--field",
                    "frame.number",
                ])
                .output()
                .unwrap();
            assert!(
                read_out.status.success(),
                "files read failed on {chunk_path}: stdout={} stderr={}",
                String::from_utf8_lossy(&read_out.stdout),
                String::from_utf8_lossy(&read_out.stderr)
            );
            let read_doc: Value = serde_json::from_slice(&read_out.stdout).unwrap();
            assert_eq!(
                read_doc["result"]["rows"].as_array().unwrap().len() as u64,
                file["frames"].as_u64().unwrap()
            );
        }
    }

    // NDJSON stream contract
    let ndjson_dir = dir.path().join("ndjson");
    std::fs::create_dir(&ndjson_dir).unwrap();
    let base = ndjson_dir.join("part.pcapng");
    let output = cli()
        .args([
            "--output",
            "ndjson",
            "files",
            "split",
            input.to_str().unwrap(),
            "--write",
            base.to_str().unwrap(),
            "--packets",
            "3",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let line = String::from_utf8(output.stdout).unwrap();
    let doc: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(doc["command"], "split");
    assert_eq!(doc["mode"], "stream");
    assert_eq!(doc["event"], "complete");
    assert_eq!(doc["result"]["files"].as_array().unwrap().len(), 2);
}

#[test]
fn files_split_refuses_overwrite_and_invalid_options_and_enforces_limits() {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("in.pcap");
    let frames: Vec<Frame> = (0..4)
        .map(|i| frame_at(1000 + i * 10, &[i as u8; 32], LinkType::ETHERNET, None))
        .collect();
    write_pcap(&input, &frames);

    // Pre-existing slot 1 refused
    let existing = dir.path().join("out.000001.pcap");
    std::fs::write(&existing, b"keep-me").unwrap();
    let base = dir.path().join("out.pcap");
    let out = cli()
        .args([
            "files",
            "split",
            input.to_str().unwrap(),
            "--write",
            base.to_str().unwrap(),
            "--packets",
            "2",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&existing).unwrap(), b"keep-me");

    // Missing threshold refused
    let fresh = dir.path().join("fresh.pcap");
    let out = cli()
        .args([
            "files",
            "split",
            input.to_str().unwrap(),
            "--write",
            fresh.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    let out = cli()
        .args([
            "files",
            "split",
            input.to_str().unwrap(),
            "--write",
            fresh.to_str().unwrap(),
            "--packets",
            "2",
            "--max-frames",
            "3",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!dir.path().join("fresh.000001.pcap").exists());
    assert!(!dir.path().join("fresh.000002.pcap").exists());
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".packetcraftr-split-")
        })
        .collect();
    assert!(leftovers.is_empty());

    let conflict_base = dir.path().join("conflict.pcap");
    let conflict_slot2 = dir.path().join("conflict.000002.pcap");
    std::fs::write(&conflict_slot2, b"keep-slot2").unwrap();
    let out = cli()
        .args([
            "files",
            "split",
            input.to_str().unwrap(),
            "--write",
            conflict_base.to_str().unwrap(),
            "--packets",
            "2",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!dir.path().join("conflict.000001.pcap").exists());
    assert_eq!(std::fs::read(&conflict_slot2).unwrap(), b"keep-slot2");

    let retry = cli()
        .args([
            "files",
            "split",
            input.to_str().unwrap(),
            "--write",
            fresh.to_str().unwrap(),
            "--packets",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        retry.status.success(),
        "retry split failed: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert!(dir.path().join("fresh.000001.pcap").exists());
    assert!(dir.path().join("fresh.000002.pcap").exists());
}

#[test]
fn files_dedup_removes_duplicates_supports_ignore_bytes_and_refuses_overwrite() {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("tap.pcap");
    let frames = vec![
        frame_at(1000, b"AAAAsame-payload", LinkType::ETHERNET, None),
        frame_at(1010, b"BBBBsame-payload", LinkType::ETHERNET, None),
        frame_at(1020, b"CCCCother-packet", LinkType::ETHERNET, None),
        frame_at(1030, b"CCCCother-packet", LinkType::ETHERNET, None),
        frame_at(1040, b"hi", LinkType::ETHERNET, None),
    ];
    write_pcap(&input, &frames);

    let clean = dir.path().join("clean.pcapng.zst");
    let out = cli()
        .args([
            "--output",
            "json",
            "files",
            "dedup",
            input.to_str().unwrap(),
            "--write",
            clean.to_str().unwrap(),
            "--ignore-bytes",
            "4",
            "--compression",
            "zstd",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "dedup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["command"], "dedup");
    assert_eq!(doc["payload_schema"], "packetcraftr.output.dedup/v1");
    assert_eq!(doc["status"], "success");
    assert_eq!(doc["result"]["frames_read"], 5);
    assert_eq!(doc["result"]["frames_kept"], 3);
    assert_eq!(doc["result"]["frames_removed"], 2);

    // Output opens cleanly in files read
    let read_out = cli()
        .args([
            "--output",
            "json",
            "files",
            "read",
            clean.to_str().unwrap(),
            "--field",
            "frame.number",
        ])
        .output()
        .unwrap();
    assert!(
        read_out.status.success(),
        "files read failed on {}: stdout={} stderr={}",
        clean.display(),
        String::from_utf8_lossy(&read_out.stdout),
        String::from_utf8_lossy(&read_out.stderr)
    );
    let read_doc: Value = serde_json::from_slice(&read_out.stdout).unwrap();
    assert_eq!(read_doc["result"]["rows"].as_array().unwrap().len(), 3);

    // Overwrite refused
    let out = cli()
        .args([
            "files",
            "dedup",
            input.to_str().unwrap(),
            "--write",
            clean.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    // NDJSON contract with --window-ms
    let ndjson_out = dir.path().join("window-ms.pcapng");
    let out = cli()
        .args([
            "--output",
            "ndjson",
            "files",
            "dedup",
            input.to_str().unwrap(),
            "--write",
            ndjson_out.to_str().unwrap(),
            "--window-ms",
            "50",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let line = String::from_utf8(out.stdout).unwrap();
    let doc: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(doc["command"], "dedup");
    assert_eq!(doc["mode"], "stream");
    assert_eq!(doc["event"], "complete");
    assert_eq!(doc["result"]["frames_kept"], 4);
    assert_eq!(doc["result"]["frames_removed"], 1);
}

#[cfg(unix)]
#[test]
fn files_split_closes_completed_chunks_under_low_fd_limit() {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("many.pcap");
    let frames: Vec<Frame> = (0..100)
        .map(|i| frame_at(1000 + i * 10, &[i as u8; 24], LinkType::ETHERNET, None))
        .collect();
    write_pcap(&input, &frames);

    let out_dir = dir.path().join("chunks");
    std::fs::create_dir(&out_dir).unwrap();
    let base = out_dir.join("part.pcap");

    let output = Command::new("sh")
        .args([
            "-c",
            r#"ulimit -n 64 && exec "$@""#,
            "--",
            env!("CARGO_BIN_EXE_packetcraftr"),
            "--output",
            "json",
            "files",
            "split",
            input.to_str().unwrap(),
            "--write",
            base.to_str().unwrap(),
            "--packets",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "split under low fd limit failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["result"]["files"].as_array().unwrap().len(), 100);
    assert!(out_dir.join("part.000001.pcap").exists());
    assert!(out_dir.join("part.000100.pcap").exists());
    let leftovers: Vec<_> = std::fs::read_dir(&out_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".packetcraftr-split-")
        })
        .collect();
    assert!(leftovers.is_empty());
}
