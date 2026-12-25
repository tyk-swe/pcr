// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fmt::Debug;
use std::net::Ipv4Addr;
use std::process::{Command, Output};
use std::time::{Duration, UNIX_EPOCH};

use packetcraftr_core::build::Builder;
use packetcraftr_core::capture_file::{Format, PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, Writer};
use packetcraftr_core::frame::{Frame, LinkType};
use packetcraftr_core::layer::Raw;
use packetcraftr_core::packet::Packet;
use packetcraftr_core::protocol::builtin;
use packetcraftr_core::protocol::network::Ipv4;
use packetcraftr_core::protocol::transport::Tcp;
use tempfile::tempdir;

const KEYLOG_TEXT: &str = "\
CLIENT_HANDSHAKE_TRAFFIC_SECRET aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1111111111111111111111111111111111111111111111111111111111111111
SERVER_HANDSHAKE_TRAFFIC_SECRET aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 2222222222222222222222222222222222222222222222222222222222222222
CLIENT_TRAFFIC_SECRET_0 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 3333333333333333333333333333333333333333333333333333333333333333
SERVER_TRAFFIC_SECRET_0 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 4444444444444444444444444444444444444444444444444444444444444444
";

const SECRET_SENTINELS: &[&str] = &[
    "1111111111111111111111111111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "3333333333333333333333333333333333333333333333333333333333333333",
    "4444444444444444444444444444444444444444444444444444444444444444",
];

// Independent OpenSSL/cryptography RFC 8446 AES-128-GCM test vectors.
const H1_C1: &str = "1603030036010000320303aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa000002130101000007002b0003020304";
const H1_S1: &str = "16030300320200002e0303bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb001301000006002b00020304140303000101170303004a68a117039e0eb326ab657fe18ac0cd6c98e2f0f828b2ea2849a9a8cfc3ee03555a440af7a5cf97a9e0998edcebe7212f4e3a63a60f0c673e8579fea71276a4626ddb2bb88171d9e9106c";
const H1_C2: &str = "17030300351b11b666d16b756503d8f97c169cf38035060c47c9889f5d9711c56edcecdea3c9feab4e918ced77f13ee4e6ccce0a04fcd80ed49b1703030040b1a56efa78db16b1b06f0b8bc57b178829590d3b5cef014fccb2a632c63cc79ba2eedb4f1e4dabfbe0bbb7e6e8f3d93ac96b3ad4b2bb066e6765cede2d201e13";
const H1_S2: &str = "17030300391ae5f258ed086524d92c6ca3b0e5b8929dfc61c30f412b48c51e4847398f9880ce2098e0ec64ac76eab28be8eb4af4218deae5326268c8891f";

const H2_S1: &str = "16030300320200002e0303bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb001301000006002b00020304170303004468a117199e08b326ab6b7feb80c08b0ce8cde1834cf3bf7d3ca9a8cfc3ee03555a440af7a5cf97a9e0998edcebe7212f4e3a63e580a169e683e766ab553ea66720c36f61";
const H2_C2: &str = "17030300351b11b666d16b756503d8f97c169cf38035060c47c9889f5d9711c56edcecdea3c9feab4e918ced77f13ee4e6ccce0a04fcd80ed49b1703030032a6b273fa7d9f3b86964654cd8e2f3aca70070e5960cb3d48c6fac945b206e7feda980848153d33234e6ecc3e339166c71c15";
const H2_S2: &str = "170303001a52b1a60cc2394b15f909c2adc48fe020e4ce677a14f3c690faad";

const ALERT_S1: &str = "16030300320200002e0303bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb001301000006002b000203041703030013628f02dd636d8cd3311df0ba5828154c840e03";

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn build_tcp_pcapng(segments: &[(bool, &str)], dsb: Option<&[u8]>) -> Vec<u8> {
    let builder = Builder::new(builtin::registry());
    let mut writer = Writer::new(Vec::new(), Format::PcapNg, LinkType::IPV4).unwrap();
    if let Some(secrets) = dsb {
        writer
            .write_decryption_secrets(PCAPNG_SECRETS_TYPE_TLS_KEY_LOG, secrets)
            .unwrap();
    }
    let client_ip = Ipv4Addr::new(192, 0, 2, 10);
    let server_ip = Ipv4Addr::new(192, 0, 2, 20);
    let mut c_seq: u32 = 1000;
    let mut s_seq: u32 = 2000;
    let mut time_ms: u64 = 1000;

    let mut push = |from_client: bool, flags: u16, payload: &[u8]| {
        let (src_ip, dst_ip, src_port, dst_port, seq, ack) = if from_client {
            (client_ip, server_ip, 50000, 443, c_seq, s_seq)
        } else {
            (server_ip, client_ip, 443, 50000, s_seq, c_seq)
        };
        let mut packet = Packet::default();
        packet
            .push(Ipv4 {
                source: src_ip,
                destination: dst_ip,
                ..Default::default()
            })
            .push(Tcp {
                source_port: src_port,
                destination_port: dst_port,
                sequence: seq,
                acknowledgment: ack,
                flags,
                window: 65535,
                ..Default::default()
            })
            .push(Raw::new(payload.to_vec()));
        let built = builder
            .build(packet, Default::default(), Default::default())
            .unwrap();
        let ts = UNIX_EPOCH + Duration::from_millis(time_ms);
        time_ms += 10;
        writer
            .write_frame(&Frame::new(Some(ts), LinkType::IPV4, built.bytes).unwrap())
            .unwrap();
        let adv = (payload.len() as u32)
            .wrapping_add(u32::from(flags & Tcp::SYN != 0))
            .wrapping_add(u32::from(flags & Tcp::FIN != 0));
        if from_client {
            c_seq = c_seq.wrapping_add(adv);
        } else {
            s_seq = s_seq.wrapping_add(adv);
        }
    };

    push(true, Tcp::SYN, &[]);
    push(false, Tcp::SYN | Tcp::ACK, &[]);
    push(true, Tcp::ACK, &[]);
    for (from_client, hex_payload) in segments {
        push(*from_client, Tcp::ACK, &unhex(hex_payload));
    }
    push(true, Tcp::FIN | Tcp::ACK, &[]);
    push(false, Tcp::FIN | Tcp::ACK, &[]);
    writer.into_inner()
}

fn run(args: &[impl AsRef<OsStr> + Debug]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run packetcraftr {args:?}: {e}"))
}

fn assert_ok(output: &Output, label: &str) -> String {
    let out = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{label} failed with {:?}\nstdout:\n{out}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    for secret in SECRET_SENTINELS {
        assert!(
            !out.contains(secret),
            "{label} leaked raw keylog secret material in output"
        );
    }
    out
}

#[test]
fn files_read_inject_extract_and_preserve_secrets_round_trip() {
    let dir = tempdir().unwrap();
    let plain_path = dir.path().join("plain.pcapng");
    let keylog_path = dir.path().join("keys.log");
    let injected_path = dir.path().join("injected.pcapng");
    let extracted_path = dir.path().join("extracted.log");
    let stripped_path = dir.path().join("stripped.pcapng");
    let stripped_extract_path = dir.path().join("stripped.log");
    let preserved_path = dir.path().join("preserved.pcapng");
    let preserved_extract_path = dir.path().join("preserved.log");

    let pcapng = build_tcp_pcapng(&[(true, H1_C1), (false, H1_S1)], None);
    std::fs::write(&plain_path, &pcapng).unwrap();
    std::fs::write(&keylog_path, KEYLOG_TEXT).unwrap();

    // Inject secrets into PCAPNG (capture output is written to stdout)
    let out = run(&[
        "--output",
        "pcapng",
        "files",
        "read",
        plain_path.to_str().unwrap(),
        "--inject-secrets",
        keylog_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "files read --inject-secrets failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::write(&injected_path, &out.stdout).unwrap();

    // Extract secrets back out
    let out = run(&[
        "--output",
        "ndjson",
        "files",
        "read",
        injected_path.to_str().unwrap(),
        "--extract-secrets",
        extracted_path.to_str().unwrap(),
    ]);
    assert_ok(&out, "files read --extract-secrets");
    assert_eq!(
        std::fs::read_to_string(&extracted_path).unwrap(),
        KEYLOG_TEXT
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&extracted_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Normalize strips DSB by default
    let out = run(&[
        "--output",
        "pcapng",
        "files",
        "read",
        injected_path.to_str().unwrap(),
        "--normalize",
    ]);
    assert!(
        out.status.success(),
        "files read --normalize failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::write(&stripped_path, &out.stdout).unwrap();

    let out = run(&[
        "--output",
        "ndjson",
        "files",
        "read",
        stripped_path.to_str().unwrap(),
        "--extract-secrets",
        stripped_extract_path.to_str().unwrap(),
    ]);
    assert_ok(&out, "files read --extract-secrets (stripped)");
    assert!(
        std::fs::read_to_string(&stripped_extract_path)
            .unwrap()
            .is_empty()
    );

    // Normalize with --preserve-secrets retains DSB
    let out = run(&[
        "--output",
        "pcapng",
        "files",
        "read",
        injected_path.to_str().unwrap(),
        "--normalize",
        "--preserve-secrets",
    ]);
    assert!(
        out.status.success(),
        "files read --normalize --preserve-secrets failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::write(&preserved_path, &out.stdout).unwrap();

    let out = run(&[
        "--output",
        "ndjson",
        "files",
        "read",
        preserved_path.to_str().unwrap(),
        "--extract-secrets",
        preserved_extract_path.to_str().unwrap(),
    ]);
    assert_ok(&out, "files read --extract-secrets (preserved)");
    assert_eq!(
        std::fs::read_to_string(&preserved_extract_path).unwrap(),
        KEYLOG_TEXT
    );
}

#[test]
fn analyze_http_http2_follow_and_tls_decrypt_with_keylog_and_dsb() {
    let dir = tempdir().unwrap();
    let keylog_path = dir.path().join("keys.log");
    std::fs::write(&keylog_path, KEYLOG_TEXT).unwrap();

    // 1. HTTPS HTTP/1.1 with --keylog and with embedded DSB
    let h1_plain = dir.path().join("h1_plain.pcapng");
    let h1_dsb = dir.path().join("h1_dsb.pcapng");
    let h1_segs = [(true, H1_C1), (false, H1_S1), (true, H1_C2), (false, H1_S2)];
    std::fs::write(&h1_plain, build_tcp_pcapng(&h1_segs, None)).unwrap();
    std::fs::write(
        &h1_dsb,
        build_tcp_pcapng(&h1_segs, Some(KEYLOG_TEXT.as_bytes())),
    )
    .unwrap();

    let out_keylog = assert_ok(
        &run(&[
            "analyze",
            "http",
            h1_plain.to_str().unwrap(),
            "--keylog",
            keylog_path.to_str().unwrap(),
            "--output",
            "json",
        ]),
        "analyze http --keylog",
    );
    let json_keylog: serde_json::Value = serde_json::from_str(&out_keylog).unwrap();
    assert_eq!(json_keylog["result"]["summary"]["messages"], 2);
    assert!(out_keylog.contains("/decrypted"));

    let out_dsb = assert_ok(
        &run(&[
            "analyze",
            "http",
            h1_dsb.to_str().unwrap(),
            "--output",
            "json",
        ]),
        "analyze http (embedded DSB)",
    );
    let json_dsb: serde_json::Value = serde_json::from_str(&out_dsb).unwrap();
    assert_eq!(json_dsb["result"]["summary"]["messages"], 2);
    assert!(out_dsb.contains("/decrypted"));

    // 2. analyze follow --keylog decrypts TLS stream
    let out_follow_client = run(&[
        "analyze",
        "follow",
        h1_plain.to_str().unwrap(),
        "--stream",
        "tcp:0",
        "--direction",
        "client",
        "--keylog",
        keylog_path.to_str().unwrap(),
        "--output",
        "raw",
    ]);
    assert_eq!(
        assert_ok(&out_follow_client, "analyze follow --direction client"),
        "GET /decrypted HTTP/1.1\r\nHost: example.test\r\n\r\n"
    );
    let out_follow_server = run(&[
        "analyze",
        "follow",
        h1_dsb.to_str().unwrap(),
        "--stream",
        "tcp:0",
        "--direction",
        "server",
        "--output",
        "raw",
    ]);
    assert_eq!(
        assert_ok(
            &out_follow_server,
            "analyze follow --direction server (DSB)"
        ),
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    );

    // 3. analyze http2 with embedded DSB and analyze tls --keylog ALPN
    let h2_dsb = dir.path().join("h2_dsb.pcapng");
    let h2_segs = [(true, H1_C1), (false, H2_S1), (true, H2_C2), (false, H2_S2)];
    std::fs::write(
        &h2_dsb,
        build_tcp_pcapng(&h2_segs, Some(KEYLOG_TEXT.as_bytes())),
    )
    .unwrap();

    let out_h2 = assert_ok(
        &run(&[
            "analyze",
            "http2",
            h2_dsb.to_str().unwrap(),
            "--output",
            "json",
        ]),
        "analyze http2 (embedded DSB)",
    );
    let json_h2: serde_json::Value = serde_json::from_str(&out_h2).unwrap();
    assert!(json_h2["result"]["summary"]["frames"].as_u64().unwrap_or(0) >= 2);

    // analyze http must keep decrypted HTTP/2 sessions out of the HTTP/1 parser
    let out_h2_as_h1 = assert_ok(
        &run(&[
            "analyze",
            "http",
            h2_dsb.to_str().unwrap(),
            "--output",
            "json",
        ]),
        "analyze http on HTTP/2 TLS capture",
    );
    let json_h2_as_h1: serde_json::Value = serde_json::from_str(&out_h2_as_h1).unwrap();
    assert_eq!(json_h2_as_h1["result"]["summary"]["messages"], 0);
    assert_eq!(json_h2_as_h1["result"]["summary"]["malformed_messages"], 0);

    let out_tls = assert_ok(
        &run(&[
            "analyze",
            "tls",
            h2_dsb.to_str().unwrap(),
            "--output",
            "json",
        ]),
        "analyze tls (embedded DSB ALPN)",
    );
    let json_tls: serde_json::Value = serde_json::from_str(&out_tls).unwrap();
    assert_eq!(json_tls["result"]["sessions"][0]["server"]["alpn"], "h2");
    assert_eq!(json_tls["result"]["sessions"][0]["status"], "complete");

    // 4. analyze tls decrypts post-ServerHello encrypted fatal alert
    let alert_dsb = dir.path().join("alert_dsb.pcapng");
    std::fs::write(
        &alert_dsb,
        build_tcp_pcapng(
            &[(true, H1_C1), (false, ALERT_S1)],
            Some(KEYLOG_TEXT.as_bytes()),
        ),
    )
    .unwrap();
    let out_alert = assert_ok(
        &run(&[
            "analyze",
            "tls",
            alert_dsb.to_str().unwrap(),
            "--output",
            "json",
        ]),
        "analyze tls (encrypted fatal alert)",
    );
    let json_alert: serde_json::Value = serde_json::from_str(&out_alert).unwrap();
    assert_eq!(json_alert["result"]["sessions"][0]["status"], "alert");
    assert_eq!(json_alert["result"]["sessions"][0]["alerts"][0]["level"], 2);
    assert_eq!(
        json_alert["result"]["sessions"][0]["alerts"][0]["description"],
        46
    );
}

#[test]
fn files_read_inject_secrets_enforces_dsb_overhead_boundary() {
    let dir = tempdir().unwrap();
    let plain_path = dir.path().join("plain.pcapng");
    let exact_keylog_path = dir.path().join("exact.log");
    let over_keylog_path = dir.path().join("over.log");

    let pcapng = build_tcp_pcapng(&[(true, H1_C1), (false, H1_S1)], None);
    std::fs::write(&plain_path, &pcapng).unwrap();

    // With --max-frame-bytes 1024, DSB overhead is 20 bytes so max payload is 1004 bytes.
    std::fs::write(&exact_keylog_path, vec![b'#'; 1004]).unwrap();
    std::fs::write(&over_keylog_path, vec![b'#'; 1005]).unwrap();

    let ok_out = run(&[
        "--output",
        "pcapng",
        "files",
        "read",
        plain_path.to_str().unwrap(),
        "--normalize",
        "--max-frame-bytes",
        "1024",
        "--inject-secrets",
        exact_keylog_path.to_str().unwrap(),
    ]);
    assert!(
        ok_out.status.success(),
        "exact boundary 1004-byte keylog should normalize into 1024-byte DSB: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    let err_out = run(&[
        "--output",
        "pcapng",
        "files",
        "read",
        plain_path.to_str().unwrap(),
        "--normalize",
        "--max-frame-bytes",
        "1024",
        "--inject-secrets",
        over_keylog_path.to_str().unwrap(),
    ]);
    assert!(
        !err_out.status.success(),
        "1005-byte keylog exceeds 1024-byte DSB limit and must be rejected"
    );
    let stderr = String::from_utf8_lossy(&err_out.stderr);
    assert!(
        stderr.contains("1004"),
        "expected policy error citing 1004-byte limit, got: {stderr}"
    );
}

#[test]
fn allow_truncated_recovers_tls_decryption_and_dsb_extraction() {
    let dir = tempdir().unwrap();
    let truncated_path = dir.path().join("truncated_dsb.pcapng");
    let extracted_path = dir.path().join("extracted.log");

    let h1_segs = [(true, H1_C1), (false, H1_S1), (true, H1_C2), (false, H1_S2)];
    let mut bytes = build_tcp_pcapng(&h1_segs, Some(KEYLOG_TEXT.as_bytes()));
    // Truncate the trailing FIN packet block mid-block so --allow-truncated must recover the prefix.
    bytes.truncate(bytes.len() - 12);
    std::fs::write(&truncated_path, &bytes).unwrap();

    let out_http = assert_ok(
        &run(&[
            "analyze",
            "http",
            truncated_path.to_str().unwrap(),
            "--allow-truncated",
            "--output",
            "json",
        ]),
        "analyze http --allow-truncated (embedded DSB)",
    );
    let json_http: serde_json::Value = serde_json::from_str(&out_http).unwrap();
    assert_eq!(json_http["result"]["summary"]["messages"], 2);
    assert!(out_http.contains("/decrypted"));

    let out_extract = assert_ok(
        &run(&[
            "--output",
            "ndjson",
            "files",
            "read",
            truncated_path.to_str().unwrap(),
            "--allow-truncated",
            "--extract-secrets",
            extracted_path.to_str().unwrap(),
        ]),
        "files read --allow-truncated --extract-secrets",
    );
    assert!(out_extract.contains("complete"));
    assert_eq!(
        std::fs::read_to_string(&extracted_path).unwrap(),
        KEYLOG_TEXT
    );
}
