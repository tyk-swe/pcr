// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use packetcraftr_core::build::Builder;
use packetcraftr_core::capture_file::{Format, Writer};
use packetcraftr_core::frame::{Frame, LinkType};
use packetcraftr_core::layer::Raw;
use packetcraftr_core::packet::Packet;
use packetcraftr_core::protocol::application::http2::CLIENT_PREFACE;
use packetcraftr_core::protocol::builtin;
use packetcraftr_core::protocol::link::Ethernet;
use packetcraftr_core::protocol::network::Ipv4;
use packetcraftr_core::protocol::transport::Tcp;
use std::ffi::OsStr;
use std::fmt::Debug;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, UNIX_EPOCH};

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);
const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

const H2_DATA: u8 = 0x0;
const H2_HEADERS: u8 = 0x1;
const H2_SETTINGS: u8 = 0x4;
const H2_END_STREAM: u8 = 0x1;
const H2_ACK: u8 = 0x1;
const H2_END_HEADERS: u8 = 0x4;
const H2_PADDED: u8 = 0x8;

fn run(args: &[impl AsRef<OsStr> + Debug]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("failed to run packetcraftr {args:?}: {error}"))
}

fn capture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/captures")
        .join(name)
}

fn assert_success(output: &Output, args: &[impl Debug]) -> String {
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "packetcraftr {args:?} failed with {:?}\nstdout:\n{text}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    text
}

fn assert_error_kind(output: &Output, expected_kind: &str) -> serde_json::Value {
    assert!(
        !output.status.success(),
        "expected {expected_kind} error, got success:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "expected JSON error: {error}\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    assert_eq!(report["error"]["kind"], expected_kind, "{report}");
    report
}

struct TcpFlowWriter {
    builder: Builder,
    writer: Writer<std::fs::File>,
    time_ms: u64,
}

impl TcpFlowWriter {
    fn create(path: &Path) -> Self {
        let file = std::fs::File::create(path).expect("create synthetic pcap");
        let writer = Writer::new(file, Format::Pcap, LinkType::ETHERNET).expect("pcap writer");
        Self {
            builder: Builder::new(builtin::registry()),
            writer,
            time_ms: 1_000,
        }
    }

    fn write_segment(
        &mut self,
        client_to_server: bool,
        ports: (u16, u16),
        seq: u32,
        ack: u32,
        flags: u16,
        payload: &[u8],
    ) {
        let (client_port, server_port) = ports;
        let (src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port) = if client_to_server {
            (
                CLIENT_MAC,
                SERVER_MAC,
                CLIENT_IP,
                SERVER_IP,
                client_port,
                server_port,
            )
        } else {
            (
                SERVER_MAC,
                CLIENT_MAC,
                SERVER_IP,
                CLIENT_IP,
                server_port,
                client_port,
            )
        };
        let mut packet = Packet::default();
        packet.push(Ethernet {
            source: src_mac,
            destination: dst_mac,
            ..Default::default()
        });
        packet.push(Ipv4 {
            source: src_ip,
            destination: dst_ip,
            ttl: 64,
            ..Default::default()
        });
        packet.push(Tcp {
            source_port: src_port,
            destination_port: dst_port,
            sequence: seq,
            acknowledgment: ack,
            flags,
            window: 65535,
            ..Default::default()
        });
        if !payload.is_empty() {
            packet.push(Raw::new(payload.to_vec()));
        }
        let built = self
            .builder
            .build(packet, Default::default(), Default::default())
            .expect("build tcp segment");
        let ts = UNIX_EPOCH + Duration::from_millis(self.time_ms);
        self.time_ms += 10;
        let frame = Frame::new(Some(ts), LinkType::ETHERNET, built.bytes).expect("build frame");
        self.writer.write_frame(&frame).expect("write frame");
    }

    fn write_conversation(
        &mut self,
        client_port: u16,
        server_port: u16,
        segments: &[(bool, &[u8])],
        close_cleanly: bool,
    ) {
        let ports = (client_port, server_port);
        let mut c_seq = 1_000u32;
        let mut s_seq = 5_000u32;
        self.write_segment(true, ports, c_seq, 0, Tcp::SYN, &[]);
        c_seq += 1;
        self.write_segment(false, ports, s_seq, c_seq, Tcp::SYN | Tcp::ACK, &[]);
        s_seq += 1;
        self.write_segment(true, ports, c_seq, s_seq, Tcp::ACK, &[]);

        for (from_client, data) in segments {
            if *from_client {
                self.write_segment(true, ports, c_seq, s_seq, Tcp::ACK, data);
                c_seq = c_seq.wrapping_add(u32::try_from(data.len()).unwrap());
            } else {
                self.write_segment(false, ports, s_seq, c_seq, Tcp::ACK, data);
                s_seq = s_seq.wrapping_add(u32::try_from(data.len()).unwrap());
            }
        }

        if close_cleanly {
            self.write_segment(false, ports, s_seq, c_seq, Tcp::FIN | Tcp::ACK, &[]);
            s_seq += 1;
            self.write_segment(true, ports, c_seq, s_seq, Tcp::FIN | Tcp::ACK, &[]);
            c_seq += 1;
            self.write_segment(false, ports, s_seq, c_seq, Tcp::ACK, &[]);
        }
    }

    fn finish(mut self) {
        self.writer.flush().expect("flush pcap");
    }
}

fn h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).expect("24-bit h2 frame length");
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&length.to_be_bytes()[1..]);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn h2_literal(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, u8::try_from(name.len()).unwrap()];
    out.extend_from_slice(name);
    out.push(u8::try_from(value.len()).unwrap());
    out.extend_from_slice(value);
    out
}

fn h2_authority(value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x01, u8::try_from(value.len()).unwrap()];
    out.extend_from_slice(value);
    out
}

fn h2_request(path: &[u8]) -> Vec<u8> {
    let mut block = vec![0x82, 0x86]; // :method GET, :scheme http
    block.extend_from_slice(&h2_literal(b":path", path));
    block.extend_from_slice(&h2_authority(b"example.test"));
    block
}

fn h2_response(content_type: &[u8], content_disposition: Option<&[u8]>) -> Vec<u8> {
    let mut block = vec![0x88]; // :status 200
    block.extend_from_slice(&h2_literal(b"content-type", content_type));
    if let Some(cd) = content_disposition {
        block.extend_from_slice(&h2_literal(b"content-disposition", cd));
    }
    block
}

#[test]
fn http_export_objects_handles_length_chunked_and_close_bodies_and_manifest() {
    let temp = tempfile::tempdir().expect("tempdir");
    let pcap = temp.path().join("http1-bodies.pcap");
    let mut writer = TcpFlowWriter::create(&pcap);

    let req1 = b"GET /assets/report.txt HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let resp1 = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Disposition: attachment; filename=\"summary.txt\"\r\nContent-Length: 13\r\n\r\nlength-body!!";
    let req2 = b"GET /api/data.json?v=1 HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let resp2_a = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"ok\": \r\n";
    let resp2_b = b"5\r\ntrue}\r\n0\r\n\r\n";
    writer.write_conversation(
        41000,
        80,
        &[
            (true, req1),
            (false, resp1),
            (true, req2),
            (false, resp2_a),
            (false, resp2_b),
        ],
        true,
    );

    let req3 = b"GET /stream/raw.bin HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
    let resp3 =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nclose-delimited-bytes";
    writer.write_conversation(41001, 80, &[(true, req3), (false, resp3)], true);
    writer.finish();

    // 1. JSON mode export
    let json_dir = temp.path().join("out-json");
    std::fs::create_dir(&json_dir).unwrap();
    let args = [
        "--output",
        "json",
        "analyze",
        "http",
        pcap.to_str().unwrap(),
        "--export-objects",
        json_dir.to_str().unwrap(),
    ];
    let stdout = assert_success(&run(&args), &args);
    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    let exported = &doc["result"]["exported_objects"];
    assert_eq!(exported["count"], 3);
    assert_eq!(exported["bytes"], 13 + 12 + 21);
    assert_eq!(
        exported["manifest"],
        json_dir.join("http-objects.json").to_str().unwrap()
    );
    let paths = exported["paths"].as_array().expect("paths array");
    assert_eq!(paths.len(), 3);

    // Verify manifest contents and exported file bytes.
    let manifest_bytes = std::fs::read(json_dir.join("http-objects.json")).expect("read manifest");
    let manifest: serde_json::Value =
        serde_json::from_slice(&manifest_bytes).expect("parse manifest");
    assert_eq!(manifest["schema"], "packetcraftr.http-objects/v1");
    let objects = manifest["objects"].as_array().expect("manifest objects");
    assert_eq!(objects.len(), 3);

    let by_name = |suffix: &str| {
        objects
            .iter()
            .find(|obj| obj["path"].as_str().unwrap().ends_with(suffix))
            .unwrap_or_else(|| panic!("missing exported object ending with {suffix}: {objects:?}"))
    };

    let obj1 = by_name("summary.txt");
    assert_eq!(obj1["status"], 200);
    assert_eq!(obj1["method"], "GET");
    assert_eq!(obj1["uri"], "/assets/report.txt");
    assert_eq!(obj1["content_type"], "text/plain; charset=utf-8");
    assert_eq!(obj1["bytes"], 13);
    assert_eq!(obj1["complete"], true);
    assert_eq!(
        std::fs::read(json_dir.join(obj1["path"].as_str().unwrap())).unwrap(),
        b"length-body!!"
    );

    let obj2 = by_name("data.json");
    assert_eq!(obj2["uri"], "/api/data.json?v=1");
    assert_eq!(obj2["content_type"], "application/json");
    assert_eq!(obj2["bytes"], 12);
    assert_eq!(obj2["complete"], true);
    assert_eq!(
        std::fs::read(json_dir.join(obj2["path"].as_str().unwrap())).unwrap(),
        br#"{"ok": true}"#
    );

    let obj3 = by_name("raw.bin");
    assert_eq!(obj3["uri"], "/stream/raw.bin");
    assert_eq!(obj3["bytes"], 21);
    assert_eq!(obj3["complete"], true);
    assert_eq!(
        std::fs::read(json_dir.join(obj3["path"].as_str().unwrap())).unwrap(),
        b"close-delimited-bytes"
    );

    // Verify message records reference exported_object for responses with bodies and omit it on bodyless requests.
    let messages = doc["result"]["messages"].as_array().unwrap();
    let exported_message_count = messages
        .iter()
        .filter(|msg| msg.get("exported_object").is_some())
        .count();
    assert_eq!(exported_message_count, 3);

    // 2. NDJSON mode export
    let ndjson_dir = temp.path().join("out-ndjson");
    std::fs::create_dir(&ndjson_dir).unwrap();
    let ndjson_args = [
        "--output",
        "ndjson",
        "analyze",
        "http",
        pcap.to_str().unwrap(),
        "--export-objects",
        ndjson_dir.to_str().unwrap(),
    ];
    let ndjson_stdout = assert_success(&run(&ndjson_args), &ndjson_args);
    let lines: Vec<serde_json::Value> = ndjson_stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("valid ndjson line"))
        .collect();
    let msg_with_path = lines
        .iter()
        .filter(|line| {
            line["event"] == "http_message" && line["result"].get("exported_object").is_some()
        })
        .count();
    assert_eq!(msg_with_path, 3);
    let complete = lines
        .iter()
        .find(|line| line["event"] == "complete")
        .expect("complete event");
    assert_eq!(complete["result"]["exported_objects"]["count"], 3);

    // 3. Text mode export
    let text_dir = temp.path().join("out-text");
    std::fs::create_dir(&text_dir).unwrap();
    let text_args = [
        "analyze",
        "http",
        pcap.to_str().unwrap(),
        "--export-objects",
        text_dir.to_str().unwrap(),
    ];
    let text_stdout = assert_success(&run(&text_args), &text_args);
    assert!(
        text_stdout.contains("exported 3 HTTP/1 object(s) (46 bytes)"),
        "expected exported object summary in text output:\n{text_stdout}"
    );
    assert!(text_stdout.contains("http-objects.json"));
}

#[test]
fn http_default_run_omits_export_fields_and_writes_no_files() {
    let capture = capture_path("http-stream.pcap");
    for mode in ["json", "ndjson"] {
        let args = [
            "--output",
            mode,
            "analyze",
            "http",
            capture.to_str().unwrap(),
        ];
        let stdout = assert_success(&run(&args), &args);
        assert!(
            !stdout.contains("exported_object"),
            "default {mode} output must not contain export fields:\n{stdout}"
        );
    }
}

#[test]
fn http_export_objects_marks_incomplete_body_and_sanitizes_traversal_uri() {
    let temp = tempfile::tempdir().expect("tempdir");
    let pcap = temp.path().join("http1-truncated.pcap");
    let mut writer = TcpFlowWriter::create(&pcap);
    let req = b"GET /../../etc/passwd?token=1 HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\npartial-body";
    writer.write_conversation(42000, 80, &[(true, req), (false, resp)], false);
    writer.finish();

    let out_dir = temp.path().join("out");
    std::fs::create_dir(&out_dir).unwrap();
    let args = [
        "--output",
        "json",
        "analyze",
        "http",
        pcap.to_str().unwrap(),
        "--export-objects",
        out_dir.to_str().unwrap(),
    ];
    let stdout = assert_success(&run(&args), &args);
    let doc: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(doc["result"]["exported_objects"]["count"], 1);

    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out_dir.join("http-objects.json")).unwrap()).unwrap();
    let obj = &manifest["objects"][0];
    let file_name = obj["file_name"].as_str().unwrap();
    let full_path = PathBuf::from(obj["path"].as_str().unwrap());
    assert!(!file_name.contains(".."));
    assert!(!file_name.contains('/'));
    assert!(!file_name.contains('\\'));
    assert_eq!(full_path.parent(), Some(out_dir.as_path()));
    assert_eq!(obj["complete"], false);
    assert_eq!(obj["bytes"], 12);
    assert_eq!(std::fs::read(&full_path).unwrap(), b"partial-body");
}

#[test]
fn http_export_objects_guardrails_nonexistent_dir_collision_and_budget() {
    let temp = tempfile::tempdir().expect("tempdir");
    let pcap = temp.path().join("http1-guardrails.pcap");
    let mut writer = TcpFlowWriter::create(&pcap);
    let req = b"GET /file.bin HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let body = vec![b'A'; 4096];
    let mut resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    resp.extend_from_slice(&body);
    writer.write_conversation(43000, 80, &[(true, req), (false, &resp)], true);
    writer.finish();

    // 1. Non-existent directory -> usage error.
    let missing = temp.path().join("does-not-exist");
    let missing_args = [
        "--output",
        "json",
        "analyze",
        "http",
        pcap.to_str().unwrap(),
        "--export-objects",
        missing.to_str().unwrap(),
    ];
    assert_error_kind(&run(&missing_args), "usage");

    // 2. Existing manifest collision -> io error, existing file untouched.
    let collision_dir = temp.path().join("collision");
    std::fs::create_dir(&collision_dir).unwrap();
    let sentinel = collision_dir.join("http-objects.json");
    std::fs::write(&sentinel, b"existing-manifest").unwrap();
    let collision_args = [
        "--output",
        "json",
        "analyze",
        "http",
        pcap.to_str().unwrap(),
        "--export-objects",
        collision_dir.to_str().unwrap(),
    ];
    assert_error_kind(&run(&collision_args), "io");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"existing-manifest");

    // 3. Exceeding --max-application-output-bytes -> policy error, zero files published.
    let budget_dir = temp.path().join("budget");
    std::fs::create_dir(&budget_dir).unwrap();
    let budget_args = [
        "--output",
        "json",
        "analyze",
        "http",
        pcap.to_str().unwrap(),
        "--export-objects",
        budget_dir.to_str().unwrap(),
        "--max-application-output-bytes",
        "1024",
    ];
    assert_error_kind(&run(&budget_args), "policy");
    let entries: Vec<_> = std::fs::read_dir(&budget_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(
        entries.is_empty(),
        "exceeded budget must leave target directory empty, found {entries:?}"
    );
}

#[test]
fn http2_export_objects_handles_concurrent_padded_and_unpadded_streams() {
    let temp = tempfile::tempdir().expect("tempdir");
    let pcap = temp.path().join("http2-concurrent.pcap");
    let mut writer = TcpFlowWriter::create(&pcap);

    let mut client_init = CLIENT_PREFACE.to_vec();
    client_init.extend_from_slice(&h2_frame(H2_SETTINGS, 0, 0, &[]));
    let server_settings = h2_frame(H2_SETTINGS, 0, 0, &[]);
    let server_ack = h2_frame(H2_SETTINGS, H2_ACK, 0, &[]);
    let client_ack = h2_frame(H2_SETTINGS, H2_ACK, 0, &[]);

    let mut client_reqs = h2_frame(
        H2_HEADERS,
        H2_END_HEADERS | H2_END_STREAM,
        1,
        &h2_request(b"/downloads/archive.bin"),
    );
    client_reqs.extend_from_slice(&h2_frame(
        H2_HEADERS,
        H2_END_HEADERS | H2_END_STREAM,
        3,
        &h2_request(b"/docs/readme.txt"),
    ));

    let mut server_resps = h2_frame(
        H2_HEADERS,
        H2_END_HEADERS,
        1,
        &h2_response(
            b"application/octet-stream",
            Some(b"attachment; filename=\"payload.bin\""),
        ),
    );
    server_resps.extend_from_slice(&h2_frame(
        H2_HEADERS,
        H2_END_HEADERS,
        3,
        &h2_response(b"text/plain", None),
    ));

    // Interleaved padded and unpadded DATA frames on streams 1 and 3.
    let mut data_s1_padded = vec![5u8];
    data_s1_padded.extend_from_slice(b"H2-PART1-");
    data_s1_padded.extend_from_slice(&[0u8; 5]);

    let mut data_s3_padded = vec![3u8];
    data_s3_padded.extend_from_slice(b"DONE");
    data_s3_padded.extend_from_slice(&[0u8; 3]);

    let mut server_data = h2_frame(H2_DATA, H2_PADDED, 1, &data_s1_padded);
    server_data.extend_from_slice(&h2_frame(H2_DATA, 0, 3, b"README-"));
    server_data.extend_from_slice(&h2_frame(H2_DATA, H2_END_STREAM, 1, b"PART2"));
    server_data.extend_from_slice(&h2_frame(
        H2_DATA,
        H2_PADDED | H2_END_STREAM,
        3,
        &data_s3_padded,
    ));

    writer.write_conversation(
        44000,
        80,
        &[
            (true, &client_init),
            (false, &server_settings),
            (false, &server_ack),
            (true, &client_ack),
            (true, &client_reqs),
            (false, &server_resps),
            (false, &server_data),
        ],
        true,
    );
    writer.finish();

    // JSON mode export
    let out_dir = temp.path().join("h2-out");
    std::fs::create_dir(&out_dir).unwrap();
    let args = [
        "--output",
        "json",
        "analyze",
        "http2",
        pcap.to_str().unwrap(),
        "--export-objects",
        out_dir.to_str().unwrap(),
    ];
    let stdout = assert_success(&run(&args), &args);
    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(doc["result"]["exported_objects"]["count"], 2);
    assert_eq!(doc["result"]["exported_objects"]["bytes"], 14 + 11);

    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out_dir.join("http2-objects.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["schema"], "packetcraftr.http2-objects/v1");
    let objects = manifest["objects"].as_array().unwrap();
    assert_eq!(objects.len(), 2);

    let s1 = objects
        .iter()
        .find(|obj| obj["http2_stream_id"] == 1)
        .expect("stream 1 object");
    assert!(s1["path"].as_str().unwrap().ends_with("payload.bin"));
    assert_eq!(s1["status"], 200);
    assert_eq!(s1["method"], "GET");
    assert_eq!(s1["uri"], "/downloads/archive.bin");
    assert_eq!(s1["bytes"], 14);
    assert_eq!(s1["complete"], true);
    assert_eq!(
        std::fs::read(out_dir.join(s1["path"].as_str().unwrap())).unwrap(),
        b"H2-PART1-PART2"
    );

    let s3 = objects
        .iter()
        .find(|obj| obj["http2_stream_id"] == 3)
        .expect("stream 3 object");
    assert!(s3["path"].as_str().unwrap().ends_with("readme.txt"));
    assert_eq!(s3["uri"], "/docs/readme.txt");
    assert_eq!(s3["bytes"], 11);
    assert_eq!(s3["complete"], true);
    assert_eq!(
        std::fs::read(out_dir.join(s3["path"].as_str().unwrap())).unwrap(),
        b"README-DONE"
    );

    // Text mode export
    let text_dir = temp.path().join("h2-text");
    std::fs::create_dir(&text_dir).unwrap();
    let text_args = [
        "analyze",
        "http2",
        pcap.to_str().unwrap(),
        "--export-objects",
        text_dir.to_str().unwrap(),
    ];
    let text_stdout = assert_success(&run(&text_args), &text_args);
    assert!(
        text_stdout.contains("exported 2 HTTP/2 object(s) (25 bytes)"),
        "expected exported object summary in text output:\n{text_stdout}"
    );
    assert!(text_stdout.contains("http2-objects.json"));

    // Default run without --export-objects omits export fields.
    let example = capture_path("http2-multiplexed.pcapng");
    let default_args = [
        "--output",
        "json",
        "analyze",
        "http2",
        example.to_str().unwrap(),
    ];
    let default_stdout = assert_success(&run(&default_args), &default_args);
    assert!(!default_stdout.contains("exported_object"));
}

#[test]
fn http2_export_objects_guardrails_incomplete_stream_and_budget() {
    let temp = tempfile::tempdir().expect("tempdir");
    let pcap = temp.path().join("http2-incomplete.pcap");
    let mut writer = TcpFlowWriter::create(&pcap);

    let mut client_init = CLIENT_PREFACE.to_vec();
    client_init.extend_from_slice(&h2_frame(H2_SETTINGS, 0, 0, &[]));
    let server_settings = h2_frame(H2_SETTINGS, 0, 0, &[]);
    let server_ack = h2_frame(H2_SETTINGS, H2_ACK, 0, &[]);
    let client_ack = h2_frame(H2_SETTINGS, H2_ACK, 0, &[]);
    let client_req = h2_frame(
        H2_HEADERS,
        H2_END_HEADERS | H2_END_STREAM,
        1,
        &h2_request(b"/partial/blob.dat"),
    );
    let mut server_resp = h2_frame(
        H2_HEADERS,
        H2_END_HEADERS,
        1,
        &h2_response(b"application/octet-stream", None),
    );
    // DATA without END_STREAM -> stream finishes incomplete.
    server_resp.extend_from_slice(&h2_frame(H2_DATA, 0, 1, &[b'Z'; 2048]));

    writer.write_conversation(
        45000,
        80,
        &[
            (true, &client_init),
            (false, &server_settings),
            (false, &server_ack),
            (true, &client_ack),
            (true, &client_req),
            (false, &server_resp),
        ],
        false,
    );
    writer.finish();

    let out_dir = temp.path().join("incomplete");
    std::fs::create_dir(&out_dir).unwrap();
    let args = [
        "--output",
        "json",
        "analyze",
        "http2",
        pcap.to_str().unwrap(),
        "--export-objects",
        out_dir.to_str().unwrap(),
    ];
    assert_success(&run(&args), &args);
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out_dir.join("http2-objects.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["objects"][0]["complete"], false);
    assert_eq!(manifest["objects"][0]["bytes"], 2048);

    // Budget exceeded leaves directory empty.
    let budget_dir = temp.path().join("budget");
    std::fs::create_dir(&budget_dir).unwrap();
    let budget_args = [
        "--output",
        "json",
        "analyze",
        "http2",
        pcap.to_str().unwrap(),
        "--export-objects",
        budget_dir.to_str().unwrap(),
        "--max-application-output-bytes",
        "512",
    ];
    assert_error_kind(&run(&budget_args), "policy");
    assert_eq!(std::fs::read_dir(&budget_dir).unwrap().count(), 0);
}

#[test]
fn http_export_objects_charges_exported_paths_to_output_budget() {
    let temp = tempfile::tempdir().expect("tempdir");
    let pcap = temp.path().join("http1-many.pcap");
    let mut writer = TcpFlowWriter::create(&pcap);
    let mut segments: Vec<(bool, Vec<u8>)> = Vec::new();
    for i in 0..20 {
        segments.push((
            true,
            format!("GET /obj-{i:02}.bin HTTP/1.1\r\nHost: example.test\r\n\r\n").into_bytes(),
        ));
        segments.push((
            false,
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1\r\n\r\nx"
                .to_vec(),
        ));
    }
    let refs: Vec<(bool, &[u8])> = segments
        .iter()
        .map(|(from_client, data)| (*from_client, data.as_slice()))
        .collect();
    writer.write_conversation(46000, 80, &refs, true);
    writer.finish();

    let suffix = "x".repeat(160);
    let baseline_dir = temp.path().join(format!("base-{suffix}"));
    let json_dir = temp.path().join(format!("json-{suffix}"));
    let ndjson_dir = temp.path().join(format!("ndjs-{suffix}"));
    for dir in [&baseline_dir, &json_dir, &ndjson_dir] {
        std::fs::create_dir(dir).unwrap();
    }

    let baseline_args = [
        "--output",
        "json",
        "analyze",
        "http",
        pcap.to_str().unwrap(),
        "--export-objects",
        baseline_dir.to_str().unwrap(),
    ];
    let baseline_stdout = assert_success(&run(&baseline_args), &baseline_args);
    let doc: serde_json::Value = serde_json::from_str(&baseline_stdout).unwrap();
    let messages_compact_bytes: usize = doc["result"]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|msg| serde_json::to_vec(msg).unwrap().len())
        .sum();
    let body_bytes =
        usize::try_from(doc["result"]["exported_objects"]["bytes"].as_u64().unwrap()).unwrap();
    let manifest_bytes = std::fs::read(baseline_dir.join("http-objects.json"))
        .unwrap()
        .len();
    let exported_meta_compact = serde_json::to_vec(&doc["result"]["exported_objects"])
        .unwrap()
        .len();
    assert!(exported_meta_compact > 2000);

    let tight_budget = (messages_compact_bytes + body_bytes + manifest_bytes + 512).to_string();
    let json_args = [
        "--output",
        "json",
        "analyze",
        "http",
        pcap.to_str().unwrap(),
        "--export-objects",
        json_dir.to_str().unwrap(),
        "--max-application-output-bytes",
        &tight_budget,
    ];
    let json_err = assert_error_kind(&run(&json_args), "policy");
    assert_eq!(
        json_err["error"]["message"],
        "HTTP object export exceeds --max-application-output-bytes"
    );
    assert_eq!(std::fs::read_dir(&json_dir).unwrap().count(), 0);

    let ndjson_args = [
        "--output",
        "ndjson",
        "analyze",
        "http",
        pcap.to_str().unwrap(),
        "--export-objects",
        ndjson_dir.to_str().unwrap(),
        "--max-application-output-bytes",
        &tight_budget,
    ];
    let ndjson_output = run(&ndjson_args);
    assert!(!ndjson_output.status.success());
    let ndjson_stdout = String::from_utf8_lossy(&ndjson_output.stdout);
    let last_line: serde_json::Value =
        serde_json::from_str(ndjson_stdout.lines().last().expect("ndjson error line")).unwrap();
    assert_eq!(last_line["event"], "error");
    assert_eq!(last_line["error"]["kind"], "policy");
    assert_eq!(
        last_line["error"]["message"],
        "HTTP object export exceeds --max-application-output-bytes"
    );
    assert_eq!(std::fs::read_dir(&ndjson_dir).unwrap().count(), 0);
}

#[test]
fn http_and_http2_export_preserve_early_response_request_meta_and_quoted_semicolon_filename() {
    let temp = tempfile::tempdir().expect("tempdir");

    let h1_pcap = temp.path().join("http1-early-response.pcap");
    let mut h1_writer = TcpFlowWriter::create(&h1_pcap);
    let req_part1 =
        b"POST /uploads/early.bin HTTP/1.1\r\nHost: example.test\r\nContent-Length: 10\r\n\r\n12345";
    let early_resp = b"HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=\"error;detail.txt\"\r\nContent-Length: 9\r\n\r\ntoo large";
    let req_part2 = b"67890";
    h1_writer.write_conversation(
        47000,
        80,
        &[(true, req_part1), (false, early_resp), (true, req_part2)],
        true,
    );
    h1_writer.finish();

    let h1_dir = temp.path().join("h1-early");
    std::fs::create_dir(&h1_dir).unwrap();
    let h1_args = [
        "--output",
        "json",
        "analyze",
        "http",
        h1_pcap.to_str().unwrap(),
        "--export-objects",
        h1_dir.to_str().unwrap(),
    ];
    let h1_stdout = assert_success(&run(&h1_args), &h1_args);
    let h1_doc: serde_json::Value = serde_json::from_str(&h1_stdout).unwrap();
    let h1_messages = h1_doc["result"]["messages"].as_array().unwrap();
    assert_eq!(h1_messages[0]["start"]["type"], "response");
    assert_eq!(h1_messages[1]["start"]["type"], "request");

    let h1_manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h1_dir.join("http-objects.json")).unwrap()).unwrap();
    let h1_resp_obj = h1_manifest["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|obj| obj["status"] == 413)
        .expect("early HTTP/1 response object");
    assert_eq!(h1_resp_obj["method"], "POST");
    assert_eq!(h1_resp_obj["uri"], "/uploads/early.bin");
    assert!(
        h1_resp_obj["file_name"]
            .as_str()
            .unwrap()
            .ends_with("error_detail.txt"),
        "unexpected filename: {h1_resp_obj}"
    );
    assert_eq!(
        std::fs::read(h1_resp_obj["path"].as_str().unwrap()).unwrap(),
        b"too large"
    );

    let h2_pcap = temp.path().join("http2-early-response.pcap");
    let mut h2_writer = TcpFlowWriter::create(&h2_pcap);
    let mut client_init = CLIENT_PREFACE.to_vec();
    client_init.extend_from_slice(&h2_frame(H2_SETTINGS, 0, 0, &[]));
    let server_settings = h2_frame(H2_SETTINGS, 0, 0, &[]);
    let server_ack = h2_frame(H2_SETTINGS, H2_ACK, 0, &[]);
    let client_ack = h2_frame(H2_SETTINGS, H2_ACK, 0, &[]);

    let mut post_headers = vec![0x83, 0x86]; // :method POST, :scheme http
    post_headers.extend_from_slice(&h2_literal(b":path", b"/uploads/early-h2.bin"));
    post_headers.extend_from_slice(&h2_authority(b"example.test"));
    let mut client_req_part1 = h2_frame(H2_HEADERS, H2_END_HEADERS, 1, &post_headers);
    client_req_part1.extend_from_slice(&h2_frame(H2_DATA, 0, 1, b"12345"));

    let mut resp_headers = h2_literal(b":status", b"413");
    resp_headers.extend_from_slice(&h2_literal(b"content-type", b"text/plain"));
    let mut server_early_resp = h2_frame(H2_HEADERS, H2_END_HEADERS, 1, &resp_headers);
    server_early_resp.extend_from_slice(&h2_frame(H2_DATA, H2_END_STREAM, 1, b"too large"));
    let client_req_part2 = h2_frame(H2_DATA, H2_END_STREAM, 1, b"67890");

    h2_writer.write_conversation(
        47001,
        80,
        &[
            (true, &client_init),
            (false, &server_settings),
            (false, &server_ack),
            (true, &client_ack),
            (true, &client_req_part1),
            (false, &server_early_resp),
            (true, &client_req_part2),
        ],
        true,
    );
    h2_writer.finish();

    let h2_dir = temp.path().join("h2-early");
    std::fs::create_dir(&h2_dir).unwrap();
    let h2_args = [
        "--output",
        "json",
        "analyze",
        "http2",
        h2_pcap.to_str().unwrap(),
        "--export-objects",
        h2_dir.to_str().unwrap(),
    ];
    let h2_stdout = assert_success(&run(&h2_args), &h2_args);
    let h2_doc: serde_json::Value = serde_json::from_str(&h2_stdout).unwrap();
    let h2_messages = h2_doc["result"]["messages"].as_array().unwrap();
    assert_eq!(h2_messages[0]["kind"], "response");
    assert_eq!(h2_messages[1]["kind"], "request");

    let h2_manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h2_dir.join("http2-objects.json")).unwrap()).unwrap();
    let h2_resp_obj = h2_manifest["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|obj| obj["status"] == 413)
        .expect("early HTTP/2 response object");
    assert_eq!(h2_resp_obj["method"], "POST");
    assert_eq!(h2_resp_obj["uri"], "/uploads/early-h2.bin");
    assert_eq!(
        std::fs::read(h2_resp_obj["path"].as_str().unwrap()).unwrap(),
        b"too large"
    );
}
