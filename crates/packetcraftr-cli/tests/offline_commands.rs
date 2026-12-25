// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fmt::Debug;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn run(args: &[impl AsRef<OsStr> + Debug]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("failed to run packetcraftr {args:?}: {error}"))
}

fn capture_path(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/captures")
        .join(name);
    assert!(
        path.is_file(),
        "example capture missing: {}",
        path.display()
    );
    path
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn assert_success(output: &Output, args: &[impl Debug]) -> String {
    let text = stdout(output);
    assert!(
        output.status.success(),
        "packetcraftr {args:?} should exit 0, got {:?}\nstdout:\n{text}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !text.trim().is_empty(),
        "packetcraftr {args:?} should write non-empty stdout"
    );
    text
}

fn assert_error(output: &Output, expected_code: &str) {
    assert!(
        !output.status.success(),
        "expected {expected_code}, got success:\n{}",
        stdout(output)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "expected JSON error: {error}\nstdout:\n{}\nstderr:\n{}",
                stdout(output),
                String::from_utf8_lossy(&output.stderr)
            )
        });
    assert_eq!(report["error"]["code"], expected_code, "{report}");
}

fn capture_frames(path: &Path) -> Vec<Vec<u8>> {
    let source = std::fs::File::open(path).expect("open capture");
    packetcraftr_core::capture_file::Reader::with_limits(source, Default::default())
        .expect("read capture header")
        .map(|frame| frame.expect("read capture frame").bytes().to_vec())
        .collect()
}

#[test]
fn replay_plan_replaces_the_legacy_approval_digest() {
    let capture = capture_path("dns-response.pcap");
    let args = [
        "network".as_ref(),
        "replay".as_ref(),
        capture.as_os_str(),
        "--interface".as_ref(),
        "audit-test".as_ref(),
        "--plan-only".as_ref(),
    ];
    let plan = assert_success(&run(&args), &args);
    let digest = plan
        .split_whitespace()
        .find_map(|field| field.strip_prefix("plan_digest="))
        .unwrap();
    assert_eq!(digest.len(), 64);
    assert_ne!(
        digest,
        "7ede98a1fffb0eb5ac79d2faae20c17bb418ee408f9ef6893e6169e03961e1d8"
    );
    assert_eq!(plan, assert_success(&run(&args), &args));
}

#[test]
fn help_succeeds_with_tool_name() {
    let args = ["--help"];
    let output = run(&args);
    let text = assert_success(&output, &args);
    assert!(
        text.contains("packetcraftr"),
        "--help should name the tool, got:\n{text}"
    );
}

#[cfg(unix)]
#[test]
fn parsing_does_not_depend_on_the_main_thread_stack_limit() {
    let output = Command::new("sh")
        .arg("-c")
        .arg(r#"ulimit -s 256 && exec "$0" "$@""#)
        .arg(env!("CARGO_BIN_EXE_packetcraftr"))
        .args(["files", "read", "--help"])
        .output()
        .expect("failed to run packetcraftr under a small stack limit");
    assert_success(&output, &["files", "read", "--help"]);
}

#[test]
fn offline_help_explains_when_machine_output_requires_fields() {
    for (args, expected) in [
        (
            ["files", "read", "--help"],
            [
                "JSON requires at least one --field",
                "streams frame records without --field",
                "rows_written: 0",
            ],
        ),
        (
            ["packet", "dissect", "--help"],
            [
                "NDJSON requires at least one --field",
                "matched: false, dissection: null",
                "rows_written: 0",
            ],
        ),
        (
            ["reference", "topics", "formats"],
            [
                "files read: JSON requires at least one --field",
                "packet dissect: NDJSON requires at least one --field",
                "field projection with --field",
            ],
        ),
    ] {
        let help = assert_success(&run(&args), &args);
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        for detail in expected {
            assert!(help.contains(detail), "{args:?} should explain {detail}");
        }
    }
}

#[test]
fn reference_topics_rejects_machine_output_flags_with_text_output() {
    for (args, expected) in [
        (
            ["reference", "topics", "--resource-diagnostics"].as_slice(),
            "--resource-diagnostics requires --output json or ndjson",
        ),
        (
            ["reference", "topics", "--output-timeout-ms", "20"].as_slice(),
            "--output-timeout-ms requires --output ndjson",
        ),
    ] {
        let output = run(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}: {}", stdout(&output));
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
}

#[test]
fn pcapng_output_can_be_read_back() {
    let args = [
        "--output",
        "pcapng",
        "packet",
        "build",
        "--packet",
        "ipv4()/icmpv4(identifier=1)",
        "--link-type",
        "ipv4",
    ];
    let output = run(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reader = packetcraftr_core::capture_file::Reader::with_limits(
        output.stdout.as_slice(),
        Default::default(),
    )
    .expect("read generated capture header");
    assert_eq!(
        reader.format(),
        packetcraftr_core::capture_file::Format::PcapNg
    );
    let capture = tempfile::NamedTempFile::new().expect("create capture file");
    std::fs::write(capture.path(), &output.stdout).expect("write capture");
    let capture_path = capture.path().to_string_lossy();
    let args = ["--output", "ndjson", "files", "read", capture_path.as_ref()];
    let output = run(&args);
    let text = assert_success(&output, &args);
    let events = text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("valid NDJSON"))
        .collect::<Vec<_>>();
    assert_eq!(
        events
            .iter()
            .filter(|event| event["event"] == "frame")
            .count(),
        1
    );
}

#[test]
fn invalid_output_format_is_rejected() {
    let args = [
        "--output",
        "pcap-ng",
        "packet",
        "build",
        "--packet",
        "raw(text=hello)",
    ];
    let output = run(&args);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("pcap-ng") && error.contains("pcapng"),
        "{error}"
    );
}

#[test]
fn raw_build_outputs_packet_bytes() {
    let args = ["packet", "build", "--packet", "raw(text=hello)"];
    let output = run(&args);
    let text = assert_success(&output, &args);
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(
        compact.contains("68656c6c6f"),
        "built bytes should encode \"hello\" (68 65 6c 6c 6f), got:\n{text}"
    );
}

#[test]
fn raw_hex_accepts_separators_but_expression_hex_requires_digit_pairs() {
    for recipe in [r#"raw(hex="0x00:80-Af")"#, r#"raw(bytes=hex("0080aF"))"#] {
        let args = ["--output", "hex", "packet", "build", "--packet", recipe];
        assert_eq!(assert_success(&run(&args), &args).trim(), "0080af");
    }
    let args = [
        "--output",
        "json",
        "packet",
        "build",
        "--packet",
        r#"raw(bytes=hex("00:80"))"#,
    ];
    let rejected = run(&args);
    assert!(!rejected.status.success());
    let report: serde_json::Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert!(
        report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("hex literal requires pairs"),
        "{report}"
    );
}

#[test]
fn dns_capture_dissects_successfully() {
    let capture = capture_path("dns-response.pcap");
    let capture = capture.to_string_lossy().into_owned();
    let args = ["files", "read", capture.as_str(), "--dissect"];
    let output = run(&args);
    let text = assert_success(&output, &args);
    assert!(
        text.to_lowercase().contains("dns"),
        "dissected output should identify the DNS layer, got:\n{text}"
    );
}

#[test]
fn hunt_reports_each_indicator_matching_capture_addresses_and_names() {
    let indicators = tempfile::NamedTempFile::new().expect("create indicator file");
    std::fs::write(
        indicators.path(),
        r#"{"schema":"packetcraftr.indicators/v1","indicators":[
            {"id":"server","kind":"ip","value":"192.0.2.53"},
            {"id":"client-net","kind":"cidr","value":"198.51.100.0/24"},
            {"id":"zone","kind":"domain_suffix","value":"Test."},
            {"id":"absent-host","kind":"ip","value":"203.0.113.1"},
            {"id":"absent-name","kind":"domain","value":"other.test"}
        ]}"#,
    )
    .expect("write indicators");
    let capture = capture_path("dns-response.pcap");
    let args = [
        "--output",
        "json",
        "analyze",
        "hunt",
        capture.to_str().unwrap(),
        "--indicators",
        indicators.path().to_str().unwrap(),
    ];
    let output = run(&args);
    assert_success(&output, &args);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    let matches: std::collections::BTreeSet<_> = report["result"]["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| {
            assert_eq!(finding["rule_id"], "ioc.match");
            (
                finding["indicator_id"].as_str().unwrap().to_owned(),
                finding["subject"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let expected = [
        ("client-net", "198.51.100.8"),
        ("server", "192.0.2.53"),
        ("zone", "example.test."),
        ("zone", "ns.example.test."),
    ]
    .map(|(id, subject)| (id.to_owned(), subject.to_owned()));
    assert_eq!(matches, expected.into());
}

#[test]
fn frame_text_shows_bytes_only_when_verbose_or_as_a_field_tree() {
    let path = capture_path("dns-response.pcap");
    let capture = path.to_string_lossy().into_owned();
    let first_row_prefix = {
        let frame = capture_frames(&path);
        let bytes = frame.first().expect("one captured frame");
        let left = bytes[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let right = bytes[8..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        format!("  0000  {left}  {right}  |")
    };
    let read = |extra: &[&str]| {
        let args = [&["files", "read", capture.as_str()], extra].concat();
        assert_success(&run(&args), &args)
    };

    let undecoded = read(&["--no-dissect"]);
    assert!(!undecoded.contains(&first_row_prefix), "{undecoded}");
    assert!(!undecoded.contains("layers="), "{undecoded}");
    let undecoded_verbose = read(&["--no-dissect", "-v"]);
    assert!(
        undecoded_verbose.starts_with(&format!("{}\n{first_row_prefix}", undecoded.trim_end())),
        "{undecoded_verbose}"
    );
    assert!(
        undecoded_verbose.lines().all(|line| line.len() <= 80),
        "expected every line <= 80 cols:\n{undecoded_verbose}"
    );

    let decoded = read(&[]);
    assert!(decoded.contains("  dns answer: "), "{decoded}");
    assert!(!decoded.contains(&first_row_prefix), "{decoded}");
    assert!(!decoded.contains("Decoded fields:"), "{decoded}");

    let decoded_verbose = read(&["-v"]);
    assert!(
        decoded_verbose.contains(&first_row_prefix),
        "{decoded_verbose}"
    );
    assert!(
        decoded_verbose.contains("  dns answer: "),
        "{decoded_verbose}"
    );
    assert!(
        decoded_verbose.contains("Decoded fields:"),
        "{decoded_verbose}"
    );
    assert!(
        !decoded_verbose.contains("{\n"),
        "expected structured key-value text, not JSON:\n{decoded_verbose}"
    );

    let tree = read(&["--tree"]);
    assert!(tree.contains(&first_row_prefix), "{tree}");
    assert!(!tree.contains("  dns answer: "), "{tree}");
    assert!(!tree.contains("Decoded fields:"), "{tree}");
}

#[test]
fn files_read_text_defaults_to_dissected_summaries_and_supports_tree_and_no_dissect() {
    let path = capture_path("http-stream.pcap");
    let capture = path.to_string_lossy().into_owned();
    let read = |extra: &[&str]| {
        let args = [&["files", "read", capture.as_str()], extra].concat();
        assert_success(&run(&args), &args)
    };

    let default_text = read(&[]);
    for line in default_text.lines() {
        assert_eq!(line, line.trim_end(), "trailing whitespace on: {line:?}");
    }
    assert!(default_text.contains("1.000000000"), "{default_text}");
    assert!(default_text.contains("dlt=ipv4"), "{default_text}");
    assert!(
        default_text.contains("caplen=40 wirelen=40"),
        "{default_text}"
    );
    assert!(
        default_text.contains("192.0.2.1:40000 -> 198.51.100.2:80"),
        "{default_text}"
    );
    assert!(default_text.contains("TCP [SYN]"), "{default_text}");
    assert!(default_text.contains("HTTP HTTP/1.1 200"), "{default_text}");

    let explicit_dissect = read(&["--dissect"]);
    assert_eq!(explicit_dissect, default_text);

    let tree = read(&["--tree"]);
    assert!(tree.contains("1: 0: ipv4"), "{tree}");
    assert!(tree.contains("  source = 192.0.2.1"), "{tree}");

    let no_dissect = read(&["--no-dissect"]);
    assert!(
        no_dissect.contains("1.000000000 dlt=ipv4 caplen=40 wirelen=40"),
        "{no_dissect}"
    );
    assert!(!no_dissect.contains("layers="), "{no_dissect}");
    for line in no_dissect.lines() {
        assert_eq!(line, line.trim_end(), "trailing whitespace on: {line:?}");
    }

    let ndjson_args = ["--output", "ndjson", "files", "read", capture.as_str()];
    let ndjson = assert_success(&run(&ndjson_args), &ndjson_args);
    let first_frame: serde_json::Value =
        serde_json::from_str(ndjson.lines().next().expect("frame record")).expect("valid JSON");
    assert!(
        first_frame["result"].get("decoded").is_none(),
        "NDJSON without --dissect must not decode: {first_frame}"
    );
}

#[test]
fn packet_dissect_text_appends_concise_layer_summaries() {
    let build_args = [
        "--output",
        "hex",
        "packet",
        "build",
        "--packet",
        "ipv4(src=192.0.2.1,dst=198.51.100.2,ttl=64)/icmpv4(type=8,code=0,identifier=42,sequence=7)",
    ];
    let hex = assert_success(&run(&build_args), &build_args);
    let dissect_args = [
        "packet",
        "dissect",
        "--link-type",
        "ipv4",
        "--hex",
        hex.trim(),
    ];
    let text = assert_success(&run(&dissect_args), &dissect_args);
    assert!(
        text.contains("\n0: ipv4 192.0.2.1 -> 198.51.100.2 ttl=64 len=28\n"),
        "{text}"
    );
    assert!(
        text.contains("\n1: icmpv4 echo-request type=8 code=0 id=42 seq=7\n"),
        "{text}"
    );
}

#[test]
fn fragment_capture_output_holds_exactly_the_published_fragments() {
    let packet = format!(
        "ipv4(dst=192.0.2.1)/udp(sport=40000,dport=40001)/raw(text={})",
        "a".repeat(200)
    );
    let fragment = |format: &'static str| {
        let args = [
            "--output",
            format,
            "packet",
            "fragment",
            "--packet",
            packet.as_str(),
            "--mtu",
            "68",
        ];
        let output = run(&args);
        assert!(
            output.status.success(),
            "{format}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    let published: serde_json::Value =
        serde_json::from_slice(&fragment("json")).expect("valid JSON");
    let expected = published["result"]["fragments"]
        .as_array()
        .expect("published fragments")
        .iter()
        .map(|fragment| {
            fragment["frame"]["bytes_hex"]
                .as_str()
                .expect("frame bytes")
        })
        .collect::<Vec<_>>();
    assert!(expected.len() > 1, "{published}");

    for format in ["pcap", "pcapng"] {
        let capture = tempfile::NamedTempFile::new().expect("create capture file");
        std::fs::write(capture.path(), fragment(format)).expect("write capture");
        let written = capture_frames(capture.path())
            .iter()
            .map(|frame| frame.iter().map(|byte| format!("{byte:02x}")).collect())
            .collect::<Vec<String>>();
        assert_eq!(written, expected, "{format}");
    }
}

#[test]
fn text_diagnostics_repeat_the_published_severity_code_and_message() {
    let frame = "4500001c0000000040018eaac0000201c63364020800f7ff00000000";
    let dissect = |format: &'static str| {
        let args = [
            "--output",
            format,
            "packet",
            "dissect",
            "--link-type",
            "1",
            "--hex",
            frame,
        ];
        assert_success(&run(&args), &args)
    };
    let published: serde_json::Value = serde_json::from_str(&dissect("json")).expect("valid JSON");
    let diagnostics = published["diagnostics"].as_array().expect("diagnostics");
    assert!(!diagnostics.is_empty(), "{published}");
    let text = dissect("text");
    for diagnostic in diagnostics {
        let line = format!(
            "{} {}: {}",
            diagnostic["severity"].as_str().expect("severity"),
            diagnostic["code"].as_str().expect("code"),
            diagnostic["message"].as_str().expect("message")
        );
        assert!(text.lines().any(|printed| printed == line), "{text}");
    }
}

#[test]
fn forwarding_rule_warnings_are_printed_as_coded_warning_lines() {
    let path = capture_path("http-stream.pcap");
    let capture = path.to_string_lossy().into_owned();
    let verify = |format: &'static str| {
        let args = [
            "--output",
            format,
            "analyze",
            "verify-forwarding",
            capture.as_str(),
            capture.as_str(),
            "--identity",
            "ipv4.identification",
        ];
        assert_success(&run(&args), &args)
    };
    let published: serde_json::Value = serde_json::from_str(&verify("json")).expect("valid JSON");
    let warnings = published["result"]["rules"]["warnings"]
        .as_array()
        .expect("rule warnings");
    assert!(!warnings.is_empty(), "{published}");
    let text = verify("text");
    for warning in warnings {
        let line = format!(
            "warning {}: {}",
            warning["code"].as_str().expect("code"),
            warning["message"].as_str().expect("message")
        );
        assert!(text.lines().any(|printed| printed == line), "{text}");
    }
}

#[test]
fn forwarding_detail_limits_preserve_the_verdict_and_check_counts() {
    let capture = sourced_ipv4_capture(vec![sourced_tcp_packet(80, false, 101, 24, b"x")]);
    let args = [
        "--output",
        "json",
        "analyze",
        "verify-forwarding",
        capture.path().to_str().unwrap(),
        capture.path().to_str().unwrap(),
        "--identity",
        "tcp.sequence",
        "--preserve",
        "tcp.source_port",
        "--expect",
        "tcp.destination_port=81",
    ];
    let report = |extra: &[&str]| {
        let output = run(&[args.as_slice(), extra].concat());
        assert_eq!(output.status.code(), Some(1));
        let json: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
        json["result"].clone()
    };
    let full = report(&[]);
    assert_eq!(full["verdict"], "fail", "{full}");
    assert_eq!(
        full["matches"][0]["checks"][0]["outcome"], "satisfied",
        "{full}"
    );
    assert_eq!(full["violations"][0]["check"]["kind"], "expect", "{full}");
    for limit in ["--max-details", "--max-detail-bytes"] {
        let bounded = report(&[limit, "0"]);
        assert_eq!(bounded["verdict"], full["verdict"], "{bounded}");
        assert_eq!(bounded["summary"], full["summary"], "{bounded}");
        for list in ["matches", "violations"] {
            assert_eq!(bounded[list], serde_json::json!([]), "{bounded}");
            assert_eq!(
                bounded["omitted"][list],
                full[list].as_array().unwrap().len(),
                "{bounded}"
            );
        }
    }
}

#[test]
fn http_text_prints_the_published_start_line_and_headers() {
    let path = capture_path("http-stream.pcap");
    let capture = path.to_string_lossy().into_owned();
    let json = ["--output", "json", "analyze", "http", capture.as_str()];
    let published: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&json), &json)).expect("valid JSON");
    let request = &published["result"]["messages"][0];
    let verbose = ["-v", "analyze", "http", capture.as_str()];
    let text = assert_success(&run(&verbose), &verbose);
    let start = format!(
        " {} {} ",
        request["start"]["method"].as_str().expect("method"),
        request["start"]["target"].as_str().expect("target")
    );
    assert!(
        text.lines().next().expect("first line").contains(&start),
        "{text}"
    );
    let headers = request["headers"].as_array().expect("headers");
    assert!(!headers.is_empty(), "{published}");
    for header in headers {
        let line = format!(
            "  {}: {}",
            header["name"].as_str().expect("name"),
            header["value"].as_str().expect("value")
        );
        assert!(text.lines().any(|printed| printed == line), "{text}");
    }
}

#[test]
fn dns_capture_text_summary_counts_orphan_responses() {
    let capture = capture_path("dns-response.pcap");
    let capture = capture.to_string_lossy().into_owned();
    let args = ["analyze", "dns", capture.as_str()];
    let output = run(&args);
    let text = assert_success(&output, &args);
    let summary = text
        .lines()
        .find(|line| line.contains(" DNS messages;"))
        .unwrap_or_else(|| panic!("missing DNS analysis summary:\n{text}"));
    assert!(
        summary
            .split("; ")
            .any(|field| field == "orphan responses: 1"),
        "{summary}"
    );
}

#[test]
fn dns_analysis_preserves_mdns_cache_flush_record_values() {
    use packetcraftr_core::build::Builder;
    use packetcraftr_core::capture_file::{Format, Writer};
    use packetcraftr_core::frame::{Frame, LinkType};
    use packetcraftr_core::layer::Raw;
    use packetcraftr_core::packet::Packet;
    use packetcraftr_core::protocol::application::dns::Dns;
    use packetcraftr_core::protocol::{
        builtin,
        link::Ethernet,
        network::Ipv4,
        transport::{Tcp, Udp},
    };
    use std::time::UNIX_EPOCH;

    // RFC 6762 section 10.2, checked 2026-11-12, defines the mDNS cache-flush class bit.
    let wire = [
        0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 4, b'h', b'o', b's', b't', 5, b'l', b'o', b'c',
        b'a', b'l', 0, 0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 9,
    ];
    let directory = tempfile::tempdir().unwrap();
    for (source, destination, tcp, kind) in [
        (5353, 5353, false, "a"),
        (5353, 40000, false, "a"),
        (40000, 5353, false, "a"),
        (53, 40000, false, "unknown"),
        (5355, 40000, false, "unknown"),
        (53, 5353, false, "unknown"),
        (5353, 53, false, "unknown"),
        (5353, 5355, false, "unknown"),
        (5353, 8053, false, "unknown"),
        (8053, 5353, false, "a"),
        (5353, 40000, true, "unknown"),
    ] {
        let mut packet = Packet::default();
        packet.push(Ethernet::default());
        packet.push(Ipv4 {
            source: "192.0.2.1".parse().unwrap(),
            destination: "224.0.0.251".parse().unwrap(),
            ..Default::default()
        });
        if tcp {
            packet.push(Tcp {
                source_port: source,
                destination_port: destination,
                flags: Tcp::ACK,
                ..Default::default()
            });
            let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&wire);
            packet.push(Raw::new(framed));
        } else {
            packet.push(Udp {
                source_port: source,
                destination_port: destination,
                ..Default::default()
            });
            packet.push(Dns::try_from(wire.to_vec()).unwrap());
        }
        let built = Builder::new(builtin::registry())
            .build(packet, Default::default(), Default::default())
            .unwrap();
        let path = directory
            .path()
            .join(format!("dns-{source}-{destination}-{tcp}.pcap"));
        let mut writer = Writer::new(
            std::fs::File::create(&path).unwrap(),
            Format::Pcap,
            LinkType::ETHERNET,
        )
        .unwrap();
        writer
            .write_frame(&Frame::new(Some(UNIX_EPOCH), LinkType::ETHERNET, built.bytes).unwrap())
            .unwrap();
        writer.flush().unwrap();
        let path = path.to_str().unwrap();
        let args = [
            "--output",
            "json",
            "analyze",
            "dns",
            path,
            "--dns-port",
            "5353",
            "--dns-port",
            "5355",
            "--dns-port",
            "8053",
            "--decode-as",
            "udp.port=8053:dns",
        ];
        let report: serde_json::Value =
            serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
        let message = &report["result"]["messages"][0];
        assert_eq!(message["status"], "complete", "{report}");
        let record = &message["fields"]["answers"]["value"][0]["value"];
        assert_eq!(record["class"]["value"], 0x8001, "{report}");
        let value = &record["value"]["value"];
        assert_eq!(
            value["kind"]["value"], kind,
            "ports {source}/{destination}: {report}"
        );
        if kind == "a" {
            assert_eq!(value["address"]["value"], "192.0.2.9", "{report}");
        }
    }
}

#[test]
fn capture_field_projection_preserves_rows_across_output_formats() {
    let path = capture_path("protocol-mqtt.pcap");
    let frames = capture_frames(&path);
    let capture = path.to_string_lossy().into_owned();
    let mut args = [
        "--output",
        "json",
        "files",
        "read",
        capture.as_str(),
        "--field",
        "frame.number",
        "--field",
        "frame.len",
    ];
    let output = run(&args);
    let text = assert_success(&output, &args);
    let aggregate: serde_json::Value = serde_json::from_str(&text).unwrap();
    let expected_rows: Vec<_> = frames.iter().enumerate().map(|(index, bytes)| {
        serde_json::json!({"source_frame": index + 1, "values": [index + 1, bytes.len()]})
    }).collect();
    assert_eq!(
        aggregate["schema"],
        packetcraftr_cli::output::contract::OUTPUT_SCHEMA
    );
    assert_eq!(aggregate["status"], "success");
    assert_eq!(
        aggregate["result"]["rows"],
        serde_json::json!(expected_rows)
    );
    assert_eq!(
        aggregate["result"]["columns"],
        serde_json::json!(["frame.number", "frame.len"])
    );
    assert_eq!(aggregate["result"]["rows_written"], frames.len());
    assert_eq!(aggregate["result"]["frames_read"], frames.len());
    assert_eq!(
        aggregate["result"]["captured_bytes_read"],
        frames.iter().map(Vec::len).sum::<usize>()
    );

    args[1] = "ndjson";
    let output = run(&args);
    let text = assert_success(&output, &args);
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), expected_rows.len() + 1);
    for (record, row) in records.iter().zip(&expected_rows) {
        assert_eq!(record["event"], "fields");
        assert_eq!(record["result"]["columns"], aggregate["result"]["columns"]);
        assert_eq!(record["result"]["source_frame"], row["source_frame"]);
        assert_eq!(record["result"]["values"], row["values"]);
    }
    let terminal = records.last().unwrap();
    assert_eq!(terminal["event"], "complete");
    for key in [
        "columns",
        "rows_written",
        "frames_read",
        "captured_bytes_read",
    ] {
        assert_eq!(terminal["result"][key], aggregate["result"][key]);
    }

    args[1] = "text";
    let output = run(&args);
    let text = assert_success(&output, &args);
    let expected = std::iter::once("frame.number\tframe.len\n".to_owned())
        .chain(
            frames
                .iter()
                .enumerate()
                .map(|(index, bytes)| format!("{}\t{}\n", index + 1, bytes.len())),
        )
        .collect::<String>();
    assert_eq!(text, expected);

    args[1] = "csv";
    let output = run(&args);
    let csv = assert_success(&output, &args);
    let expected_csv = std::iter::once("frame.number,frame.len\r\n".to_owned())
        .chain(
            frames
                .iter()
                .enumerate()
                .map(|(index, bytes)| format!("{},{}\r\n", index + 1, bytes.len())),
        )
        .collect::<String>();
    assert_eq!(csv, expected_csv);
}

#[test]
fn csv_field_projection_handles_missing_fields_zero_matches_budgets_and_gating() {
    let capture = capture_path("dns-response.pcap");
    let capture_str = capture.to_str().unwrap();

    // Missing fields render as empty cells and bytes render as compact hex.
    let missing_args = [
        "--output",
        "csv",
        "files",
        "read",
        capture_str,
        "--frames",
        "1",
        "--field",
        "frame.number",
        "--field",
        "tcp.dstport",
        "--field",
        "udp.dstport",
    ];
    let missing_csv = assert_success(&run(&missing_args), &missing_args);
    let mut lines = missing_csv.split("\r\n");
    assert_eq!(lines.next(), Some("frame.number,tcp.dstport,udp.dstport"));
    let row = lines.next().expect("data row");
    assert!(
        row.starts_with("1,,"),
        "expected empty tcp.dstport cell: {row}"
    );
    assert_eq!(lines.next(), Some(""));
    assert_eq!(lines.next(), None);

    // Zero-match filters emit only the CSV header row on files read.
    let zero_read = [
        "--output",
        "csv",
        "files",
        "read",
        capture_str,
        "--filter",
        "frame.number == 0",
        "--field",
        "frame.number",
        "--field",
        "ip.src",
        "--max-projection-bytes",
        "1",
    ];
    assert_eq!(
        assert_success(&run(&zero_read), &zero_read),
        "frame.number,ip.src\r\n"
    );

    // Byte budget charges encoded CSV data rows (including CRLF) without the header.
    let exact_budget = [
        "--output",
        "csv",
        "files",
        "read",
        capture_str,
        "--frames",
        "1",
        "--field",
        "frame.number",
        "--max-projection-bytes",
        "3",
    ];
    assert_eq!(
        assert_success(&run(&exact_budget), &exact_budget),
        "frame.number\r\n1\r\n"
    );
    let tight_budget = [
        "--output",
        "csv",
        "files",
        "read",
        capture_str,
        "--frames",
        "1",
        "--field",
        "frame.number",
        "--max-projection-bytes",
        "2",
    ];
    let limited = run(&tight_budget);
    assert_eq!(limited.status.code(), Some(6));

    // packet dissect emits header + row on match and header only on filter miss.
    let dissect_match = [
        "--output",
        "csv",
        "packet",
        "dissect",
        "--link-type",
        "ipv4",
        "--hex",
        "4500001c0000000040018eaac0000201c63364020800f7ff00000000",
        "--field",
        "frame.number",
        "--field",
        "ip.src",
        "--field",
        "tcp.dstport",
    ];
    assert_eq!(
        assert_success(&run(&dissect_match), &dissect_match),
        "frame.number,ip.src,tcp.dstport\r\n1,192.0.2.1,\r\n"
    );
    let dissect_miss = [
        "--output",
        "csv",
        "packet",
        "dissect",
        "--link-type",
        "ipv4",
        "--hex",
        "4500001c0000000040018eaac0000201c63364020800f7ff00000000",
        "--filter",
        "tcp",
        "--field",
        "frame.number",
        "--field",
        "ip.src",
    ];
    assert_eq!(
        assert_success(&run(&dissect_miss), &dissect_miss),
        "frame.number,ip.src\r\n"
    );

    // All three commands reject --output csv without --field before reading any input.
    for args in [
        [
            "--output",
            "csv",
            "files",
            "read",
            "/nonexistent/capture.pcapng",
        ]
        .as_slice(),
        [
            "--output",
            "csv",
            "packet",
            "dissect",
            "--file",
            "/nonexistent/frame.bin",
        ]
        .as_slice(),
        [
            "--output",
            "csv",
            "network",
            "capture",
            "--interface",
            "nonexistent0",
        ]
        .as_slice(),
        [
            "--output",
            "csv",
            "network",
            "capture",
            "--interface",
            "nonexistent0",
            "--dissect",
        ]
        .as_slice(),
    ] {
        let output = run(args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty(), "{args:?}: {}", stdout(&output));
    }
}

#[test]
fn stream_projection_indexes_untimed_frames_before_selection() {
    let untimed = first_frame("protocol-coap.pcap");
    let timed = first_frame("protocol-snmp.pcap");
    assert_eq!(untimed.link_type, timed.link_type);
    let mut writer = little_endian_pcapng(&timed);
    writer.get_mut().extend(untimed_pcapng_block(&untimed));
    writer.write_frame(&timed).unwrap();
    let capture = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(capture.path(), writer.into_inner()).unwrap();
    let base = ["files", "read", capture.path().to_str().unwrap()];
    let args = [
        base.as_slice(),
        &[
            "--field",
            "frame.number",
            "--field",
            "udp.stream",
            "--field",
            "frame.time_epoch",
        ],
    ]
    .concat();
    let seconds = timed
        .timestamp
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(
        assert_success(&run(&args), &args),
        format!("frame.number\tudp.stream\tframe.time_epoch\n1\t0\tnull\n2\t1\t{seconds}\n")
    );

    for bounds in [&[][..], &["--start-epoch", "0"][..]] {
        let args = [
            base.as_slice(),
            &[
                "--field",
                "frame.number",
                "--filter",
                "udp.stream == 1",
                "--frames",
                "2",
            ],
            bounds,
        ]
        .concat();
        assert_eq!(assert_success(&run(&args), &args), "frame.number\n2\n");
    }
}

#[test]
fn text_projection_charges_data_rows_without_the_header() {
    let capture = capture_path("dns-response.pcap");
    let base = [
        "files",
        "read",
        capture.to_str().unwrap(),
        "--frames",
        "1",
        "--field",
        "frame.number",
        "--max-projection-bytes",
    ];
    let empty = [base.as_slice(), &["1", "--filter", "frame.number == 0"]].concat();
    assert_eq!(assert_success(&run(&empty), &empty), "frame.number\n");
    let exact = [base.as_slice(), &["2"]].concat();
    assert_eq!(assert_success(&run(&exact), &exact), "frame.number\n1\n");
    let too_small = [base.as_slice(), &["1"]].concat();
    assert_eq!(run(&too_small).status.code(), Some(6));
}

#[test]
fn read_and_dissect_resource_diagnostics_report_active_rendering_limits() {
    let path = capture_path("dns-response.pcap");
    let capture = path.to_string_lossy();
    let read = ["files", "read", capture.as_ref()];
    let dissect = [
        "packet",
        "dissect",
        "--link-type",
        "ipv4",
        "--hex",
        "4500001c0000000040018eaac0000201c63364020800f7ff00000000",
    ];
    let selections = [["--field", "frame.number"].as_slice(), &[]];
    for (format, command) in [("ndjson", read.as_slice()), ("json", dissect.as_slice())] {
        for fields in selections {
            let args = ["--output", format, "--resource-diagnostics"]
                .into_iter()
                .chain(command.iter().copied())
                .chain(fields.iter().copied())
                .collect::<Vec<_>>();
            let text = assert_success(&run(&args), &args);
            let result: serde_json::Value = if format == "ndjson" {
                serde_json::from_str(text.lines().last().unwrap()).unwrap()
            } else {
                serde_json::from_str(&text).unwrap()
            };
            assert_eq!(result["status"], "success", "{result}");
            let selected = !fields.is_empty();
            assert_eq!(
                result["result"].get("columns").is_some(),
                selected,
                "{result}"
            );
            let settings = result["resources"]["settings"].as_array().unwrap();
            for (name, enabled) in [
                ("--max-projection-bytes", selected),
                ("--max-tree-bytes", false),
            ] {
                let setting = settings
                    .iter()
                    .find(|setting| setting["name"] == name)
                    .unwrap_or_else(|| panic!("missing resource setting {name} in {result}"));
                assert_eq!(setting["enabled"], enabled, "{args:?}: {setting}");
            }
        }
    }
}

#[test]
fn capture_read_preserves_complete_ip_headers_at_snaplen() {
    use packetcraftr_core::capture_file::{Format, Writer};
    use packetcraftr_core::frame::{Frame, Lengths, LinkType};

    let ethernet = capture_frames(&capture_path("protocol-stun.pcap"));
    let ipv4 = &ethernet[0][14..34];
    let ipv4_length = u32::from(u16::from_be_bytes([ipv4[2], ipv4[3]]));
    let mut ipv6 = [0; 40];
    ipv6[..8].copy_from_slice(&[0x60, 0, 0, 0, 0, 8, 17, 64]);
    ipv6[8..24].copy_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    ipv6[24..].copy_from_slice(
        &"2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );

    for (link, header, original, filter) in [
        (LinkType::IPV4, ipv4, ipv4_length, "ipv4.src == 192.0.2.1"),
        (
            LinkType::IPV6,
            ipv6.as_slice(),
            48,
            "ipv6.src == 2001:db8::1",
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("snaplen.pcap");
        let mut writer =
            Writer::new(std::fs::File::create(&path).unwrap(), Format::Pcap, link).unwrap();
        let captured = u32::try_from(header.len()).unwrap();
        for original in [original, captured, captured + 1] {
            let frame = Frame::try_with_optional_timestamp(
                Some(std::time::UNIX_EPOCH),
                link,
                Lengths { captured, original },
                header.to_vec(),
            )
            .unwrap();
            writer.write_frame(&frame).unwrap();
        }
        drop(writer);
        let args = [
            "files",
            "read",
            path.to_str().unwrap(),
            "--filter",
            filter,
            "--field",
            "frame.number",
        ];
        assert_eq!(assert_success(&run(&args), &args), "frame.number\n1\n");
    }
}

#[test]
fn capture_read_does_not_extend_a_complete_8023_payload_past_snaplen() {
    use packetcraftr_core::capture_file::{Format, Writer};
    use packetcraftr_core::frame::{Frame, Lengths, LinkType};

    let ethernet = capture_frames(&capture_path("protocol-stun.pcap"));
    let ip = &ethernet[0][14..34];
    let snap = [0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0];
    let mut header = [0; 14];
    header[12..].copy_from_slice(&u16::try_from(snap.len() + ip.len()).unwrap().to_be_bytes());
    let payload = [header.as_slice(), &snap, ip].concat();
    let captured = u32::try_from(payload.len()).unwrap();
    let ip_length = u32::from(u16::from_be_bytes([ip[2], ip[3]]));
    let file = tempfile::NamedTempFile::new().unwrap();
    let frame = Frame::try_with_optional_timestamp(
        Some(std::time::UNIX_EPOCH),
        LinkType::ETHERNET,
        Lengths {
            captured,
            original: captured + ip_length - 20,
        },
        payload,
    )
    .unwrap();
    Writer::new(file.reopen().unwrap(), Format::Pcap, LinkType::ETHERNET)
        .unwrap()
        .write_frame(&frame)
        .unwrap();
    let args = [
        "files",
        "read",
        file.path().to_str().unwrap(),
        "--filter",
        "ipv4.src == 192.0.2.1",
        "--field",
        "frame.number",
    ];
    assert_eq!(assert_success(&run(&args), &args), "frame.number\n");
}

#[test]
fn projection_ndjson_budget_counts_row_payload_and_rejects_unpublished_rows() {
    let path = capture_path("protocol-mqtt.pcap");
    let capture = path.to_string_lossy().into_owned();
    let base = [
        "--output",
        "ndjson",
        "files",
        "read",
        capture.as_str(),
        "--field",
        "frame.number",
        "--filter",
        "frame.number == 1",
    ];
    let output = run(&base);
    let text = assert_success(&output, &base);
    let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(first["event"], "fields");
    let row_bytes = serde_json::to_vec(&first["result"]).unwrap().len();
    for (maximum, succeeds) in [(row_bytes, true), (row_bytes - 1, false)] {
        let maximum = maximum.to_string();
        let args = base
            .iter()
            .copied()
            .chain(["--max-projection-bytes", maximum.as_str()])
            .collect::<Vec<_>>();
        let output = run(&args);
        let text = stdout(&output);
        let records: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(output.status.success(), succeeds, "{text}");
        if succeeds {
            assert_eq!(records.len(), 2);
            assert_eq!(records[0]["result"], first["result"]);
            assert_eq!(records[1]["event"], "complete");
            continue;
        }
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["event"], "error");
        assert_eq!(records[0]["error"]["code"], "policy.projection_limit");
    }
}

#[test]
fn projection_json_budget_is_the_sum_of_every_retained_row() {
    let path = capture_path("http-stream.pcap");
    let capture = path.to_string_lossy().into_owned();
    let base = [
        "--output",
        "json",
        "files",
        "read",
        capture.as_str(),
        "--field",
        "frame.number",
        "--filter",
        "frame.number <= 2",
    ];
    let output = run(&base);
    let document: serde_json::Value =
        serde_json::from_str(&assert_success(&output, &base)).expect("valid JSON");
    let rows = document["result"]["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2);
    let row_bytes = rows
        .iter()
        .map(|row| serde_json::to_vec(row).unwrap().len())
        .sum::<usize>();
    for (maximum, succeeds) in [(row_bytes, true), (row_bytes - 1, false)] {
        let maximum = maximum.to_string();
        let args = base
            .iter()
            .copied()
            .chain(["--max-projection-bytes", maximum.as_str()])
            .collect::<Vec<_>>();
        let output = run(&args);
        let limited: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("valid JSON");
        assert_eq!(output.status.success(), succeeds, "{limited}");
        if succeeds {
            assert_eq!(limited["result"]["rows"], document["result"]["rows"]);
            continue;
        }
        assert_eq!(limited["error"]["code"], "policy.projection_limit");
    }
}

#[test]
fn files_read_floors_fractional_pcapng_timestamps_only_for_display() {
    use packetcraftr_core::capture_file::{Interface, TimestampResolution, Writer};
    use packetcraftr_core::frame::{Frame, LinkType};
    use std::time::{Duration, UNIX_EPOCH};

    let packet = capture_frames(&capture_path("dns-response.pcap")).remove(0);
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    for (resolution, offset, ticks, expected_nanos, exact) in [
        (TimestampResolution::Binary(10), 123, 1_u64, 976_562, false),
        (TimestampResolution::Binary(10), 123, 128, 125_000_000, true),
        (TimestampResolution::Binary(10), -1, 0, 0, true),
        (TimestampResolution::Binary(10), -1, 1, 976_562, false),
        (TimestampResolution::Decimal(10), 123, 19, 1, false),
        (TimestampResolution::Decimal(127), 123, u64::MAX, 0, false),
        (TimestampResolution::Decimal(127), 123, 0, 0, true),
    ] {
        let mut writer = Writer::pcapng_with_options(Vec::new(), Default::default()).unwrap();
        let interface = writer
            .add_interface_description_with_options(
                Interface {
                    link_type: LinkType::IPV4,
                    snap_len: 65_535,
                    timestamp_resolution: resolution,
                    timestamp_offset: offset,
                },
                &[],
            )
            .unwrap();
        let seconds = Duration::from_secs(offset.unsigned_abs());
        let time_at_zero_ticks = if offset < 0 {
            UNIX_EPOCH - seconds
        } else {
            UNIX_EPOCH + seconds
        };
        let mut frame =
            Frame::new(Some(time_at_zero_ticks), LinkType::IPV4, packet.clone()).unwrap();
        frame.interface = Some(interface);
        let enhanced = writer.get_ref().len();
        writer.write_frame(&frame).unwrap();
        let mut capture = writer.into_inner();
        let mut wire_ticks = ticks.to_le_bytes();
        wire_ticks.rotate_left(4);
        capture[enhanced + 12..enhanced + 20].copy_from_slice(&wire_ticks);
        std::fs::write(path, &capture).unwrap();

        let args = ["--output", "ndjson", "files", "read", path];
        let output = run(&args);
        let text = assert_success(&output, &args);
        let record: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(record["event"], "frame");
        let fraction = Duration::from_nanos(expected_nanos);
        let expected_nanos = if offset < 0 {
            let before_epoch = (UNIX_EPOCH - (seconds - fraction))
                .duration_since(UNIX_EPOCH)
                .unwrap_err()
                .duration();
            (1_000_000_000 - before_epoch.subsec_nanos()) % 1_000_000_000
        } else {
            (UNIX_EPOCH + (seconds + fraction))
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        };
        assert_eq!(
            record["result"]["frame"]["timestamp"]["unix_seconds"],
            offset,
        );
        assert_eq!(
            record["result"]["frame"]["timestamp"]["nanoseconds"],
            expected_nanos
        );
        assert_eq!(record["result"]["frame"]["captured_length"], packet.len());

        for flags in [&[][..], &["--normalize"][..]] {
            let args = ["--output", "pcapng", "files", "read", path]
                .into_iter()
                .chain(flags.iter().copied())
                .collect::<Vec<_>>();
            let output = run(&args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.success(), exact, "{args:?}: {stderr}");
            if exact && flags.is_empty() {
                assert_eq!(output.stdout, capture);
            } else if !exact {
                assert!(stderr.contains("sub-nanosecond timestamp"), "{stderr}");
            }
        }
    }
}

#[test]
fn files_read_missing_capture_exits_nonzero() {
    let missing = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/captures/missing-offline-corpus.pcap");
    assert!(
        !missing.exists(),
        "failure-case path must not exist: {}",
        missing.display()
    );
    let missing = missing.to_string_lossy().into_owned();
    let args = ["files", "read", missing.as_str(), "--dissect"];
    let output = run(&args);
    assert!(
        !output.status.success(),
        "packetcraftr {args:?} should exit non-zero for a missing input file, got {:?}\nstdout:\n{}",
        output.status.code(),
        stdout(&output)
    );
    assert!(
        !output.stderr.is_empty(),
        "packetcraftr {args:?} should explain the failure on stderr"
    );
}

#[test]
fn files_merge_honors_capture_limits() {
    let source = capture_path("dns-response.pcap");
    let source_frames = capture_frames(&source);
    assert!(!source_frames.is_empty());
    let source_size = std::fs::metadata(&source).unwrap().len().to_string();
    let source = source.to_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let merged = dir.path().join("merged.pcapng");
    let command = [
        "--output", "json", "files", "merge", source, source, "--order", "append",
    ];
    let args = [
        &command[..],
        &[
            "--write",
            merged.to_str().unwrap(),
            "--max-frame-bytes",
            "65536",
            "--max-bytes",
            "65536",
            "--max-encoded-bytes",
            &source_size,
            "--max-decoded-bytes",
            &source_size,
            "--max-interfaces",
            "1",
        ],
    ]
    .concat();
    assert_success(&run(&args), &args);
    let expected: Vec<_> = source_frames
        .iter()
        .chain(&source_frames)
        .cloned()
        .collect();
    assert_eq!(capture_frames(&merged), expected);

    let failures: [(&[&str], &str); 2] = [
        (
            &["--max-encoded-bytes", "0"],
            "packet.capture_compression_limit",
        ),
        (
            &["--max-frame-bytes", "2", "--max-bytes", "1"],
            "cli.capture_limit",
        ),
    ];
    for (index, (limits, code)) in failures.iter().enumerate() {
        let destination = dir.path().join(format!("rejected-merge-{index}.pcapng"));
        let args = [
            &command[..],
            &["--write", destination.to_str().unwrap()],
            limits,
        ]
        .concat();
        assert_error(&run(&args), code);
        assert!(!destination.exists());
    }
}

fn write_merge_source(
    path: &Path,
    source: usize,
    times: &[u64],
    format: packetcraftr_core::capture_file::Format,
) {
    use packetcraftr_core::capture_file::Writer;
    use packetcraftr_core::frame::{Frame, LinkType};
    use std::time::{Duration, UNIX_EPOCH};

    let mut writer = Writer::new(
        std::fs::File::create(path).unwrap(),
        format,
        LinkType::ETHERNET,
    )
    .unwrap();
    for (number, &time) in times.iter().enumerate() {
        let frame = Frame::new(
            Some(UNIX_EPOCH + Duration::from_micros(time)),
            LinkType::ETHERNET,
            vec![u8::try_from(source).unwrap(), u8::try_from(number).unwrap()],
        )
        .unwrap();
        writer.write_frame(&frame).unwrap();
    }
    writer.flush().unwrap();
}

#[test]
fn files_merge_preserves_order_and_provenance() {
    use packetcraftr_core::capture_file::{Format, MAX_MERGE_SOURCES, Reader};
    use std::time::{Duration, UNIX_EPOCH};

    let cases = [
        (
            "chronological",
            0,
            vec![
                vec![],
                vec![1, 2, 2, 7],
                vec![],
                vec![1, 2, 3],
                vec![2],
                vec![],
            ],
        ),
        ("chronological", 0, vec![vec![1, 1]; MAX_MERGE_SOURCES]),
        ("chronological", 0, vec![vec![], vec![]]),
        ("chronological", 2, vec![vec![2, 1, 2, 4, 3], vec![1, 3, 3]]),
        ("append", 0, vec![vec![], vec![3, 1, 1], vec![2, 1], vec![]]),
    ];
    for (order, window, sources) in cases {
        let dir = tempfile::tempdir().unwrap();
        let paths: Vec<_> = sources
            .iter()
            .enumerate()
            .map(|(source, times)| {
                let path = dir.path().join(format!("source-{source}"));
                let format = if source % 2 == 0 {
                    Format::Pcap
                } else {
                    Format::PcapNg
                };
                write_merge_source(&path, source, times, format);
                path
            })
            .collect();
        let destination = dir.path().join("merged.pcapng");
        let window = window.to_string();
        let args: Vec<_> = ["--output", "json", "files", "merge"]
            .into_iter()
            .chain(paths.iter().map(|path| path.to_str().unwrap()))
            .chain([
                "--write",
                destination.to_str().unwrap(),
                "--order",
                order,
                "--max-reorder-frames",
                &window,
            ])
            .collect();
        let report: serde_json::Value =
            serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
        let result = &report["result"];
        let mut expected: Vec<_> = sources
            .iter()
            .enumerate()
            .flat_map(|(source, times)| {
                times
                    .iter()
                    .enumerate()
                    .map(move |(number, &time)| (time, source, number))
            })
            .collect();
        if order == "chronological" {
            expected.sort_unstable();
        }
        let frames: Vec<_> = Reader::with_limits(
            std::fs::File::open(&destination).unwrap(),
            Default::default(),
        )
        .unwrap()
        .map(Result::unwrap)
        .collect();
        assert_eq!(frames.len(), expected.len());
        assert_eq!(result["frames"], frames.len());
        assert_eq!(
            result["captured_bytes"],
            frames
                .iter()
                .map(|frame| u64::from(frame.captured_length()))
                .sum::<u64>()
        );
        assert_eq!(
            result["source_frames"],
            serde_json::json!(sources.iter().map(Vec::len).collect::<Vec<_>>())
        );
        let interfaces = result["interfaces"].as_array().unwrap();
        assert_eq!(
            interfaces.len(),
            sources.iter().filter(|times| !times.is_empty()).count()
        );
        for (frame, (time, source, number)) in frames.iter().zip(expected) {
            assert_eq!(
                frame.timestamp,
                Some(UNIX_EPOCH + Duration::from_micros(time))
            );
            assert_eq!(
                frame.bytes().as_ref(),
                &[u8::try_from(source).unwrap(), u8::try_from(number).unwrap()]
            );
            let interface = interfaces
                .iter()
                .find(|interface| interface["output_interface"] == frame.interface.unwrap())
                .unwrap();
            assert_eq!(interface["source"], source);
            assert_eq!(interface["source_name"], paths[source].to_str().unwrap());
            assert_eq!(interface["global_interface"], 0);
        }
    }
}

#[test]
fn merge_rejects_clock_regression_before_publication() {
    use packetcraftr_core::capture_file::Format;

    for (times, window) in [(vec![2, 1], "0"), (vec![2, 3, 1], "2")] {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.pcap");
        let second = dir.path().join("second.pcapng");
        let destination = dir.path().join("rejected.pcapng");
        write_merge_source(&first, 0, &times, Format::Pcap);
        write_merge_source(&second, 1, &[1, 4], Format::PcapNg);
        let args = [
            "--output",
            "json",
            "files",
            "merge",
            first.to_str().unwrap(),
            second.to_str().unwrap(),
            "--write",
            destination.to_str().unwrap(),
            "--max-reorder-frames",
            window,
        ];
        assert_error(&run(&args), "packet.capture_merge_order");
        assert!(!destination.exists());
    }
}

#[test]
fn capture_rewrite_preserves_metadata_or_leaves_the_destination_unpublished() {
    use packetcraftr_core::build::Builder;
    use packetcraftr_core::capture_file::{
        CaptureHeader, Endianness, PcapNgOptions, Reader, RecordKind, Writer,
    };
    use packetcraftr_core::frame::{Frame, LinkType};
    use packetcraftr_core::packet::Packet;
    use packetcraftr_core::protocol::{builtin, link::Ethernet, network::Ipv4};
    use std::time::UNIX_EPOCH;

    let mut packet = Packet::default();
    packet.push(Ethernet::default());
    packet.push(Ipv4 {
        ttl: 64,
        ..Default::default()
    });
    let built = Builder::new(builtin::registry())
        .build(packet, Default::default(), Default::default())
        .unwrap();
    let frame = Frame::new(Some(UNIX_EPOCH), LinkType::ETHERNET, built.bytes).unwrap();
    let block = |kind: u32, body: &[u8]| {
        let length = u32::try_from(body.len() + 12).unwrap().to_be_bytes();
        [&kind.to_be_bytes()[..], &length, body, &length].concat()
    };
    let section_comment = [0, 1, 0, 4, b's', b'i', b't', b'e', 0, 0, 0, 0];
    let packet_comment = [0, 1, 0, 4, b'f', b'r', b'a', b'm'];
    let hash = [
        0,
        3,
        0,
        2,
        1,
        frame.bytes().iter().fold(0, |value, byte| value ^ byte),
        0,
        0,
    ];
    let terminator = [0; 4];
    let metadata = [
        block(4, &terminator),
        block(5, &[0; 12]),
        block(0x0bad, &[0; 4]),
    ];

    let mut little = little_endian_pcapng(&frame).into_inner();
    little.extend(untimed_pcapng_block(&frame));

    let mut writer = Writer::pcapng_with_options(
        Vec::new(),
        PcapNgOptions {
            endianness: Endianness::Big,
            ..Default::default()
        },
    )
    .unwrap();
    writer.add_interface(frame.link_type).unwrap();
    let first_packet = writer.get_ref().len();
    writer.write_frame(&frame).unwrap();
    let timed = writer.into_inner();
    let mut source_bytes = little;
    source_bytes.extend(block(
        0x0a0d_0d0a,
        &[&timed[8..24], &section_comment].concat(),
    ));
    source_bytes.extend_from_slice(&timed[28..first_packet]);
    source_bytes.extend(metadata.concat());
    let packet_body = &timed[first_packet + 8..timed.len() - 4];

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.pcapng");
    let destination = dir.path().join("rewritten.pcapng");
    let args = [
        "--output",
        "json",
        "files",
        "rewrite",
        source.to_str().unwrap(),
        "--write",
        destination.to_str().unwrap(),
        "--set",
        "ipv4.ttl=61",
        "--filter",
        "frame.number == 2",
    ];
    let mut capture = source_bytes.clone();
    capture.extend(block(
        6,
        &[packet_body, &packet_comment, &terminator].concat(),
    ));
    std::fs::write(&source, capture).unwrap();
    let output = run(&args);
    assert_success(&output, &args);

    let mut reader = Reader::with_limits(
        std::fs::File::open(&destination).unwrap(),
        Default::default(),
    )
    .unwrap();
    assert!(
        matches!(reader.header(), CaptureHeader::PcapNg(section) if section.endianness == Endianness::Little)
    );
    let records = std::iter::from_fn(|| reader.next_record().unwrap()).collect::<Vec<_>>();
    let packets = records
        .iter()
        .filter_map(|record| record.frame.as_ref())
        .collect::<Vec<_>>();
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].timestamp, None);
    assert_eq!(packets[0].bytes(), frame.bytes());
    assert_eq!(packets[1].timestamp, frame.timestamp);
    assert_eq!(packets[1].interface, Some(1));
    assert_eq!(packets[1].bytes()[22], 61);
    assert!(records.iter().any(|record| matches!(&record.kind,
        RecordKind::Metadata(packetcraftr_core::capture_file::MetadataBlockKind::Section(section))
        if section.endianness == Endianness::Big && section.options[0].value == b"site"[..]
    )));
    for block in &metadata {
        assert!(records.iter().any(|record| record.raw_bytes() == block));
    }
    assert!(
        records
            .iter()
            .any(|record| record.raw_bytes() == &timed[28..first_packet])
    );
    assert!(matches!(&records.last().unwrap().kind,
        RecordKind::Packet { options, .. } if options[0].value == b"fram"[..]
    ));

    let rejected = dir.path().join("rejected.pcapng");
    let mut args = args;
    args[6] = rejected.to_str().unwrap();
    source_bytes.extend(block(
        6,
        &[packet_body, &packet_comment, &hash, &terminator].concat(),
    ));
    std::fs::write(&source, source_bytes).unwrap();
    let output = run(&args);
    assert_error(&output, "packet.capture_transform_metadata");
    assert!(String::from_utf8_lossy(&output.stdout).contains("hash of an edited packet"));
    assert!(!rejected.exists());

    let no_copy = [0x4b, 0xad, 0, 4, 0, 0, 0, 0];
    let mut capture = std::fs::read(&destination).unwrap();
    capture.extend(block(5, &[&[0; 12][..], &no_copy, &terminator].concat()));
    std::fs::write(&source, capture).unwrap();
    let output = run(&args);
    assert_error(&output, "packet.capture_transform_metadata");
    assert!(String::from_utf8_lossy(&output.stdout).contains("non-copyable PCAPNG option"));
    assert!(!rejected.exists());
}

#[test]
fn capture_rewrite_keeps_timed_packets_on_their_source_interface_after_growth() {
    use packetcraftr_core::capture_file::{
        Interface, PcapNgOptions, Reader, TimestampResolution, Writer,
    };

    let mut frame = first_frame("protocol-mqtt.pcap");
    let mut writer = Writer::pcapng_with_options(Vec::new(), PcapNgOptions::default()).unwrap();
    frame.interface = Some(
        writer
            .add_interface_description_with_options(
                Interface {
                    link_type: frame.link_type,
                    snap_len: frame.captured_length(),
                    timestamp_resolution: TimestampResolution::Decimal(9),
                    timestamp_offset: 0,
                },
                &[],
            )
            .unwrap(),
    );
    writer.write_frame(&frame).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("timed.pcapng");
    let destination = dir.path().join("rewritten.pcapng");
    std::fs::write(&source, writer.into_inner()).unwrap();
    let args = [
        "files",
        "rewrite",
        source.to_str().unwrap(),
        "--write",
        destination.to_str().unwrap(),
        "--vlan",
        "7",
    ];
    assert_success(&run(&args), &args);

    let mut reader = Reader::with_limits(
        std::fs::File::open(destination).unwrap(),
        Default::default(),
    )
    .unwrap();
    let rewritten = reader.next_frame().unwrap().unwrap();
    assert_eq!(rewritten.timestamp, frame.timestamp);
    assert_eq!(rewritten.interface, frame.interface);
    assert_eq!(rewritten.captured_length(), frame.captured_length() + 4);
    assert!(reader.next_frame().unwrap().is_none());
    assert_eq!(reader.interfaces().len(), 1);
}

#[test]
fn capture_rewrite_preserves_truncated_simple_packets_when_vlan_edits_expand_other_frames() {
    use packetcraftr_core::capture_file::{
        Endianness, Interface, MetadataBlockKind, PcapNgOption, PcapNgOptions, Reader, RecordKind,
        TimestampResolution, Writer,
    };
    use packetcraftr_core::frame::Frame;

    let full = first_frame("protocol-mqtt.pcap");
    let mut timed = first_frame("protocol-snmp.pcap");
    assert!(timed.captured_length() > full.captured_length());
    assert_eq!(full.link_type, timed.link_type);
    let snap_len = full.captured_length();
    let truncated = timed.truncated(snap_len as usize);
    let first = Interface {
        link_type: full.link_type,
        snap_len,
        timestamp_resolution: TimestampResolution::Decimal(9),
        timestamp_offset: 0,
    };
    let second = Interface {
        snap_len: 0,
        ..first.clone()
    };
    let option = |name: &'static [u8]| PcapNgOption {
        code: 1,
        value: name.into(),
    };
    let comments = [option(b"first interface"), option(b"timed interface")];
    let mut writer = Writer::pcapng_with_options(
        Vec::new(),
        PcapNgOptions {
            endianness: Endianness::Little,
            ..Default::default()
        },
    )
    .unwrap();
    writer
        .add_interface_description_with_options(first, &comments[0..1])
        .unwrap();
    timed.interface = Some(
        writer
            .add_interface_description_with_options(second.clone(), &comments[1..2])
            .unwrap(),
    );
    writer.get_mut().extend(untimed_pcapng_block(&truncated));
    writer.get_mut().extend(untimed_pcapng_block(&full));
    writer.write_frame(&timed).unwrap();
    writer.get_mut().extend(untimed_pcapng_block(&truncated));
    writer.get_mut().extend(untimed_pcapng_block(&truncated));
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("simple.pcapng");
    std::fs::write(&source, writer.into_inner()).unwrap();

    for changed in [false, true] {
        let destination = temp.path().join(format!("rewritten-{changed}.pcapng"));
        let args = [
            "--output",
            "json",
            "files",
            "rewrite",
            source.to_str().unwrap(),
            "--write",
            destination.to_str().unwrap(),
            "--vlan",
            "7",
            "--filter",
            if changed {
                "frame.number == 2"
            } else {
                "frame.number == 0"
            },
        ];
        let report: serde_json::Value =
            serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
        assert_eq!(report["result"]["frames_changed"], u64::from(changed));
        let mut output = Reader::with_limits(
            std::fs::File::open(destination).unwrap(),
            Default::default(),
        )
        .unwrap();
        let records: Vec<_> = std::iter::from_fn(|| output.next_record().unwrap()).collect();
        let actual: Vec<_> = records
            .iter()
            .filter_map(|record| record.frame.as_ref())
            .collect();
        assert_eq!(actual.len(), 5);
        assert_eq!(actual[3].interface, actual[4].interface);
        for (index, (actual, expected)) in actual
            .into_iter()
            .zip([&truncated, &full, &timed, &truncated, &truncated])
            .enumerate()
        {
            let mut expected = expected.clone();
            if index != 2 {
                expected.timestamp = None;
            }
            expected.interface = actual.interface;
            if index == 1 && changed {
                let bytes = [
                    &expected.bytes()[..12],
                    &[0x81, 0, 0, 7],
                    &expected.bytes()[12..],
                ]
                .concat();
                expected = Frame::new(None, expected.link_type, bytes).unwrap();
                expected.interface = actual.interface;
            }
            assert_eq!(*actual, expected);
            let id = actual.interface.unwrap();
            assert!(records.iter().any(|record| matches!(&record.kind,
                RecordKind::Metadata(MetadataBlockKind::InterfaceDescription { global_id, options, .. })
                if *global_id == id && options.contains(&comments[usize::from(index == 2)])
            )));
        }
    }
}

#[test]
fn capture_scrub_keeps_simple_packets_and_their_original_lengths() {
    use packetcraftr_core::capture_file::Reader;

    let mut source_frame = first_frame("dns-response.pcap");
    let mut capture = little_endian_pcapng(&source_frame).into_inner();
    source_frame.timestamp = None;
    capture.extend(untimed_pcapng_block(&source_frame));
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("simple.pcapng");
    std::fs::write(&source, capture).unwrap();
    let scrub = |group: &str, name: &str, options: &[&str]| {
        let destination = temp.path().join(name);
        let args = [
            &[
                group,
                "scrub",
                source.to_str().unwrap(),
                "--write",
                destination.to_str().unwrap(),
            ][..],
            options,
        ]
        .concat();
        assert_success(&run(&args), &args);
        let mut output = Reader::with_limits(
            std::fs::File::open(destination).unwrap(),
            Default::default(),
        )
        .unwrap();
        let frame = output.next_frame().unwrap().unwrap();
        assert!(output.next_frame().unwrap().is_none());
        frame
    };
    let full = scrub("files", "full.pcapng", &[]);
    assert_eq!(full.timestamp, None);
    assert_eq!(full.original_length(), source_frame.original_length());
    assert_eq!(full.captured_length(), source_frame.captured_length());
    assert_ne!(full.bytes(), source_frame.bytes());
    let alias_full = scrub("analyze", "alias-full.pcapng", &[]);
    assert_eq!(alias_full, full);
    let truncated = scrub("files", "truncated.pcapng", &["--truncate", "32"]);
    let mut expected = full.truncated(32);
    expected.interface = truncated.interface;
    assert_eq!(truncated, expected);
}

#[test]
fn capture_selection_rejects_unreadable_metadata_runs_before_writing_stdout() {
    use packetcraftr_core::capture_file::ReaderLimits;

    let frame = first_frame("dns-response.pcap");
    let mut writer = little_endian_pcapng(&frame);
    let mut bytes = writer.get_ref().clone();
    let interface_end = bytes.len();
    writer.write_frame(&frame).unwrap();
    let packet_capture = writer.into_inner();
    let packet = &packet_capture[interface_end..];
    let metadata = [0x50, 0x0c, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0];
    bytes.extend(metadata.repeat(ReaderLimits::default().max_metadata_blocks_per_frame - 1));
    bytes.extend_from_slice(packet);
    bytes.extend_from_slice(&metadata);
    bytes.extend_from_slice(packet);

    let dir = tempfile::tempdir().unwrap();
    let capture = dir.path().join("metadata.pcapng");
    std::fs::write(&capture, bytes).unwrap();
    let source = capture.to_str().unwrap();
    let args = [
        "--output",
        "pcapng",
        "files",
        "read",
        source,
        "--compression",
        "gzip",
    ];
    assert!(run(&args).status.success());
    let args = [&args[..], &["--frames", "2"]].concat();
    let output = run(&args);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("metadata block"));
}

#[test]
fn merge_append_preserves_timestampless_frames_on_their_own_interface() {
    use packetcraftr_core::capture_file::Reader;
    use packetcraftr_core::frame::{Frame, LinkType};
    use std::time::UNIX_EPOCH;

    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("timed.pcapng");
    let second = dir.path().join("untimed.pcapng");
    let destination = dir.path().join("merged.pcapng");

    let expected_first =
        Frame::new(Some(UNIX_EPOCH), LinkType::ETHERNET, vec![1, 2, 3, 4]).unwrap();
    let mut timed = little_endian_pcapng(&expected_first);
    timed.write_frame(&expected_first).unwrap();
    std::fs::write(&first, timed.into_inner()).unwrap();

    let expected_second = Frame::new(None, LinkType::RAW, vec![5, 6, 7]).unwrap();
    let mut untimed = little_endian_pcapng(&expected_second).into_inner();
    untimed.extend(untimed_pcapng_block(&expected_second));
    std::fs::write(&second, untimed).unwrap();
    let args = [
        "--output",
        "json",
        "files",
        "merge",
        first.to_str().unwrap(),
        second.to_str().unwrap(),
        "--write",
        destination.to_str().unwrap(),
    ];
    assert!(!run(&args).status.success());
    assert!(!destination.exists());

    let args = [&args[..], &["--order", "append"]].concat();
    let report: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
    let mut reader = Reader::with_limits(
        std::fs::File::open(destination).unwrap(),
        Default::default(),
    )
    .unwrap();
    for (index, expected) in [expected_first, expected_second].into_iter().enumerate() {
        let actual = reader.next_frame().unwrap().unwrap();
        assert_eq!(actual.timestamp, expected.timestamp);
        assert_eq!(actual.link_type, expected.link_type);
        assert_eq!(actual.bytes(), expected.bytes());
        assert_eq!(actual.original_length(), expected.original_length());
        assert_eq!(
            u64::from(actual.interface.unwrap()),
            report["result"]["interfaces"][index]["output_interface"]
                .as_u64()
                .unwrap()
        );
    }
    assert!(reader.next_frame().unwrap().is_none());
}

#[test]
fn files_export_honors_capture_limits() {
    let source = capture_path("dns-response.pcap");
    let source_frames = capture_frames(&source);
    assert!(!source_frames.is_empty());
    let source_size = std::fs::metadata(&source).unwrap().len().to_string();
    let source = source.to_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let exported = dir.path().join("exported.pcap");
    let command = [
        "--output", "json", "files", "export", source, "--filter", "dns",
    ];
    let args = [
        &command[..],
        &[
            "--write",
            exported.to_str().unwrap(),
            "--max-frame-bytes",
            "65536",
            "--max-bytes",
            "65536",
            "--max-encoded-bytes",
            &source_size,
            "--max-decoded-bytes",
            &source_size,
            "--max-interfaces",
            "1",
        ],
    ]
    .concat();
    assert_success(&run(&args), &args);
    assert_eq!(capture_frames(&exported), source_frames);

    let failures: [(&[&str], &str); 2] = [
        (
            &["--max-decoded-bytes", "0"],
            "packet.capture_compression_limit",
        ),
        (&["--max-interfaces", "0"], "cli.capture_limit"),
    ];
    for (index, (limits, code)) in failures.iter().enumerate() {
        let destination = dir.path().join(format!("rejected-export-{index}.pcap"));
        let args = [
            &command[..],
            &["--write", destination.to_str().unwrap()],
            limits,
        ]
        .concat();
        assert_error(&run(&args), code);
        assert!(!destination.exists());
    }
}

#[test]
fn files_export_keeps_dependencies_of_earlier_fragment_matches() {
    use packetcraftr_core::build::Builder;
    use packetcraftr_core::capture_file::{Format, Writer};
    use packetcraftr_core::frame::{Frame, LinkType};
    use packetcraftr_core::layer::Raw;
    use packetcraftr_core::packet::Packet;
    use packetcraftr_core::protocol::{
        builtin,
        link::Ethernet,
        network::{Ipv4, Ipv6},
        transport::Udp,
    };
    use packetcraftr_core::transform::{FragmentOptions, fragment};
    use std::time::UNIX_EPOCH;

    for ipv6 in [false, true] {
        let mut packet = Packet::default();
        packet.push(Ethernet::default());
        if ipv6 {
            packet.push(Ipv6 {
                source: "2001:db8::1".parse().unwrap(),
                destination: "2001:db8::2".parse().unwrap(),
                ..Default::default()
            });
        } else {
            packet.push(Ipv4 {
                source: "192.0.2.1".parse().unwrap(),
                destination: "192.0.2.2".parse().unwrap(),
                ..Default::default()
            });
        }
        packet.push(Udp {
            source_port: 40000,
            destination_port: 40001,
            ..Default::default()
        });
        packet.push(Raw::new(vec![0xa5; 32]));
        let built = Builder::new(builtin::registry())
            .build(packet, Default::default(), Default::default())
            .unwrap();
        let original = Frame::new(Some(UNIX_EPOCH), LinkType::ETHERNET, built.bytes).unwrap();
        let fragments = fragment(
            &original,
            FragmentOptions {
                mtu: if ipv6 { 64 } else { 36 },
                identification: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(fragments.len() > 2);

        for format in [Format::Pcap, Format::PcapNg] {
            for reverse in [false, true] {
                for incomplete in [false, true] {
                    let directory = tempfile::tempdir().unwrap();
                    let source = directory.path().join("fragments.pcap");
                    let destination = directory.path().join("exported.pcap");
                    let mut selected = fragments.clone();
                    if incomplete {
                        selected.pop();
                    }
                    if reverse {
                        selected.reverse();
                    }
                    let expected: Vec<_> = selected
                        .iter()
                        .map(|frame| frame.bytes().to_vec())
                        .collect();
                    let numbers: Vec<_> = (0..selected.len())
                        .map(|index| if index == 0 { 1 } else { index + 2 })
                        .collect();
                    selected.insert(1, original.clone());
                    let mut writer = Writer::new(
                        std::fs::File::create(&source).unwrap(),
                        format,
                        LinkType::ETHERNET,
                    )
                    .unwrap();
                    for frame in selected {
                        writer.write_frame(&frame).unwrap();
                    }
                    writer.flush().unwrap();
                    let args = [
                        "--output",
                        "json",
                        "files",
                        "export",
                        source.to_str().unwrap(),
                        "--filter",
                        "frame.number == 1",
                        "--write",
                        destination.to_str().unwrap(),
                    ];
                    let report: serde_json::Value =
                        serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
                    assert_eq!(
                        report["result"]["source_frames"],
                        serde_json::json!(numbers),
                        "ipv6={ipv6}, format={format}, reverse={reverse}, incomplete={incomplete}"
                    );
                    assert_eq!(capture_frames(&destination), expected);
                    assert_eq!(
                        report["result"]["selected_complete_datagrams"],
                        u64::from(!incomplete)
                    );
                    assert_eq!(
                        report["result"]["selected_incomplete_datagrams"]
                            .as_array()
                            .unwrap()
                            .len(),
                        usize::from(incomplete)
                    );

                    let refused = directory.path().join("refused.pcap");
                    let limit = (expected.len() - 1).to_string();
                    let args = [
                        &args[..7],
                        &[
                            "--write",
                            refused.to_str().unwrap(),
                            "--max-selected-frames",
                            &limit,
                        ],
                    ]
                    .concat();
                    assert_error(&run(&args), "policy.export_limit");
                    assert!(!refused.exists());
                }
            }
        }
    }
}

#[test]
fn forwarding_limits_apply_to_both_inputs() {
    let ingress = capture_path("dns-response.pcap");
    let egress = capture_path("http-stream.pcap");
    let ingress_size = std::fs::metadata(&ingress).unwrap().len();
    assert!(std::fs::metadata(&egress).unwrap().len() > ingress_size);
    let limit = ingress_size.to_string();
    let ingress = ingress.to_str().unwrap();
    let egress = egress.to_str().unwrap();
    let args = [
        "--output",
        "json",
        "analyze",
        "verify-forwarding",
        ingress,
        ingress,
        "--identity",
        "ipv4.identification",
        "--max-encoded-bytes",
        &limit,
    ];
    assert_success(&run(&args), &args);
    let args = [
        "--output",
        "json",
        "analyze",
        "verify-forwarding",
        ingress,
        egress,
        "--identity",
        "ipv4.identification",
        "--max-encoded-bytes",
        &limit,
    ];
    assert_error(&run(&args), "packet.capture_compression_limit");
}

fn analyze_http2_json(capture_name: &str) -> serde_json::Value {
    let capture = capture_path(capture_name);
    let capture = capture.to_string_lossy().into_owned();
    let args = ["--output", "json", "analyze", "http2", capture.as_str()];
    let output = run(&args);
    let text = assert_success(&output, &args);
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("analyze http2 should emit valid JSON: {error}\n{text}"))
}

#[test]
fn http2_analysis_reports_streams_and_push() {
    let json = analyze_http2_json("http2-multiplexed.pcapng");
    let result = &json["result"];
    let connections = result["connections"].as_array().unwrap();
    assert_eq!(connections.len(), 1);
    assert_eq!(connections[0]["startup"], "prior_knowledge");
    assert_eq!(connections[0]["status"], "complete");
    let messages = result["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 7);
    let kinds: Vec<_> = messages
        .iter()
        .map(|message| message["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "request",
            "request",
            "push_promise",
            "response",
            "response",
            "response",
            "request"
        ]
    );
    assert!(
        messages
            .iter()
            .all(|message| message["status"] == "complete")
    );
    assert!(result["issues"].as_array().unwrap().is_empty());
    let summary = &result["summary"];
    assert_eq!(summary["connections"], 1);
    assert_eq!(summary["prior_knowledge_connections"], 1);
    assert_eq!(summary["upgraded_connections"], 0);
    assert_eq!(summary["unsupported_connections"], 0);
    assert_eq!(summary["frames"], 22);
    assert_eq!(summary["streams"], 4);
    assert_eq!(summary["messages"], 7);
    assert_eq!(summary["complete_messages"], 7);
    assert_eq!(summary["issues"], 0);
}

#[test]
fn http2_analysis_reports_h2c_startup() {
    let json = analyze_http2_json("http2-upgrade.pcapng");
    let result = &json["result"];
    let connections = result["connections"].as_array().unwrap();
    assert_eq!(connections.len(), 1);
    assert_eq!(connections[0]["startup"], "h2c");
    assert_eq!(connections[0]["status"], "complete");
    let messages = result["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["kind"], "request");
    assert_eq!(messages[0]["status"], "complete");
    assert_eq!(messages[0]["http2_stream_id"], 1);
    assert_eq!(messages[1]["kind"], "response");
    assert_eq!(messages[1]["status"], "complete");
    assert_eq!(messages[1]["http2_stream_id"], 1);
    assert_eq!(messages[1]["request"], 1);
    assert!(result["issues"].as_array().unwrap().is_empty());
    let summary = &result["summary"];
    assert_eq!(summary["connections"], 1);
    assert_eq!(summary["prior_knowledge_connections"], 0);
    assert_eq!(summary["upgraded_connections"], 1);
    assert_eq!(summary["unsupported_connections"], 0);
    assert_eq!(summary["frames"], 6);
    assert_eq!(summary["streams"], 1);
    assert_eq!(summary["messages"], 2);
    assert_eq!(summary["complete_messages"], 2);
    assert_eq!(summary["issues"], 0);
}

#[test]
fn scan_diff_reports_changes_and_provenance() {
    use serde_json::json;
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let before_path = dir.path().join("before.json");
    let after_path = dir.path().join("after.json");
    let before = json!({
        "schema": packetcraftr_cli::output::contract::OUTPUT_SCHEMA,
        "payload_schema": "packetcraftr.output.scan/v1",
        "command":"scan", "mode":"aggregate", "status":"success",
        "result":{"method":"tcp_connect", "endpoints":[
            {"address":"192.0.2.1", "port":443, "inference":{"state":"closed", "supporting":[1]}},
            {"address":"192.0.2.2", "port":443, "inference":{"state":"open", "supporting":[2]}}
        ]}
    });
    let after = json!({
        "schema": packetcraftr_cli::output::contract::OUTPUT_SCHEMA,
        "payload_schema": "packetcraftr.output.scan/v1",
        "command":"scan", "mode":"aggregate", "status":"success",
        "result":{"method":"tcp_connect", "endpoints":[
            {"address":"192.0.2.1", "port":443, "inference":{"state":"open", "supporting":[3]}}
        ]}
    });
    let before_bytes = serde_json::to_vec(&before).unwrap();
    let after_bytes = serde_json::to_vec(&after).unwrap();
    std::fs::write(&before_path, &before_bytes).unwrap();
    std::fs::write(&after_path, &after_bytes).unwrap();
    let before_path = before_path.to_str().unwrap();
    let after_path = after_path.to_str().unwrap();
    let args = [
        "--output",
        "json",
        "analyze",
        "scan-diff",
        before_path,
        after_path,
    ];
    let output = run(&args);
    let report: serde_json::Value = serde_json::from_str(&assert_success(&output, &args)).unwrap();
    let result = &report["result"];
    assert_eq!(report["command"], "scan-diff");
    assert_eq!(result["kind"], "scan-diff");
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    let changed = findings
        .iter()
        .find(|f| f["rule_id"] == "scan.state_changed")
        .unwrap();
    assert_eq!(changed["severity"], "medium");
    assert_eq!(
        changed["evidence"]["before"],
        before["result"]["endpoints"][0]
    );
    assert_eq!(
        changed["evidence"]["after"],
        after["result"]["endpoints"][0]
    );
    let coverage = findings
        .iter()
        .find(|f| f["rule_id"] == "scan.coverage_changed")
        .unwrap();
    assert_eq!(
        coverage["evidence"]["before"],
        before["result"]["endpoints"][1]
    );
    assert!(coverage["evidence"]["after"].is_null());
    assert_eq!(result["measurements"]["before_endpoints"], 2);
    assert_eq!(result["measurements"]["after_endpoints"], 1);
    let hash = |bytes: &[u8]| {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    assert_eq!(
        result["sources"],
        json!([
            {"path": before_path, "sha256": hash(&before_bytes)},
            {"path": after_path, "sha256": hash(&after_bytes)}
        ])
    );
}

#[test]
fn scan_diff_rejects_invalid_input() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("invalid.json");
    std::fs::write(
        &path,
        format!(
            r#"{{"schema":"{}","command":"scan","mode":"aggregate","status":"failure"}}"#,
            packetcraftr_cli::output::contract::OUTPUT_SCHEMA
        ),
    )
    .unwrap();
    let path = path.to_str().unwrap();
    let args = ["--output", "json", "analyze", "scan-diff", path, path];
    let output = run(&args);
    assert_eq!(output.status.code(), Some(2));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "error");
    assert_eq!(report["error"]["code"], "cli.security_input");
}

mod differential {
    use packetcraftr::differential as lib;
    use serde_json::{Value, json};
    use std::process::Output;

    pub(super) fn campaign() -> Vec<u8> {
        let attempt = |attempt_seq: u32| {
            json!({
                "variant": "baseline",
                "attempt_seq": attempt_seq,
                "answered": false,
                "packets_sent": 1,
                "payload_sha256": "11".repeat(32),
            })
        };
        serde_json::to_vec(&json!({
            "schema": packetcraftr_cli::output::contract::OUTPUT_SCHEMA,
            "payload_schema": "packetcraftr.output.differential/v1",
            "command": "differential",
            "mode": "aggregate",
            "status": "success",
            "result": {
                "provisional": true,
                "plan_digest": "fixture",
                "source_port": 40000,
                "spoof_source": "192.0.2.1",
                "attempts": [attempt(u32::MAX), attempt(7)],
            },
        }))
        .unwrap()
    }

    fn reception(attempt_seq: u32) -> Vec<u8> {
        serde_json::to_vec(&lib::ReceptionRecord {
            variant_index: 0,
            attempt_seq,
            source: "192.0.2.1:40000".parse().unwrap(),
            payload_sha256: packetcraftr_core::field::hex::compact_hex(&[0x11; 32]),
        })
        .unwrap()
    }

    fn join(campaign: &[u8], log: &[u8]) -> Output {
        let dir = tempfile::tempdir().unwrap();
        let campaign_path = dir.path().join("campaign.json");
        let log_path = dir.path().join("receptions.jsonl");
        std::fs::write(&campaign_path, campaign).unwrap();
        std::fs::write(&log_path, log).unwrap();
        super::run(&[
            "--output",
            "json",
            "network",
            "differential-join",
            campaign_path.to_str().unwrap(),
            "--responder-log",
            log_path.to_str().unwrap(),
        ])
    }

    fn result(output: &Output) -> Value {
        serde_json::from_str(&super::assert_success(
            output,
            &["network", "differential-join"],
        ))
        .unwrap()
    }

    #[test]
    fn differential_join_preserves_existing_answers() {
        let first = join(&campaign(), &reception(u32::MAX));
        let report = result(&first);
        assert_eq!(report["result"]["rows"][0]["verdict"], "flaky");
        assert_eq!(report["result"]["attempts"][0]["attempt_seq"], u32::MAX);
        assert_eq!(report["result"]["attempts"][0]["answered"], true);
        assert_eq!(report["result"]["attempts"][1]["answered"], false);
        let second = join(
            &first.stdout,
            &[b"\n\n", reception(7).as_slice(), b"\n"].concat(),
        );
        let report = result(&second);
        assert_eq!(report["result"]["valid"], true);
        assert_eq!(report["result"]["provisional"], false);
        assert_eq!(report["result"]["rows"][0]["verdict"], "accepted");
        assert_eq!(report["result"]["rows"][0]["answered"], 2);
        assert_eq!(
            result(&join(&second.stdout, b""))["result"],
            report["result"]
        );
    }

    #[test]
    fn nat_mapping_ignores_unplanned_reception_records() {
        let dir = tempfile::tempdir().unwrap();
        let campaign_path = dir.path().join("campaign.json");
        let log_path = dir.path().join("receptions.jsonl");
        std::fs::write(&campaign_path, campaign()).unwrap();
        let poison = |attempt_seq: u32, source: &str, digest: u8| {
            serde_json::to_vec(&lib::ReceptionRecord {
                variant_index: 0,
                attempt_seq,
                source: source.parse().unwrap(),
                payload_sha256: packetcraftr_core::field::hex::compact_hex(&[digest; 32]),
            })
            .unwrap()
        };
        let mut log = reception(u32::MAX);
        log.push(b'\n');
        log.extend(poison(999, "198.51.100.9:40000", 0x11));
        log.push(b'\n');
        log.extend(poison(7, "203.0.113.9:40000", 0x22));
        log.push(b'\n');
        log.extend(reception(7));
        log.push(b'\n');
        log.extend(reception(7));
        log.push(b'\n');
        std::fs::write(&log_path, &log).unwrap();
        let args = [
            "network",
            "nat-mapping",
            log_path.to_str().unwrap(),
            "--campaign",
            campaign_path.to_str().unwrap(),
            "--expected-source",
            "192.0.2.1:40000",
        ];
        let text = super::assert_success(&super::run(&args), &args);
        assert!(
            text.contains("records=2 sources=1 behavior=preserved"),
            "{text}"
        );
        assert!(!text.contains("198.51.100.9"), "{text}");
        assert!(!text.contains("203.0.113.9"), "{text}");

        log.extend(poison(7, "198.51.100.9:40000", 0x11));
        std::fs::write(&log_path, log).unwrap();
        let output = super::run(&args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("conflicting sources for variant 0 attempt 7")
        );
    }

    #[test]
    fn differential_join_rejects_reception_aliasing() {
        let mut value: Value = serde_json::from_slice(&campaign()).unwrap();
        value["result"]["attempts"][0]["attempt_seq"] = json!(u64::from(u32::MAX) + 1);
        let output = join(&serde_json::to_vec(&value).unwrap(), &reception(u32::MAX));
        super::assert_error(&output, "cli.error");
    }

    #[test]
    fn differential_join_validates_campaign_and_source() {
        let original: Value = serde_json::from_slice(&campaign()).unwrap();
        for (field, replacement) in [
            (
                "schema",
                json!(packetcraftr_cli::output::contract::AMBIGUOUS_OUTPUT_SCHEMA),
            ),
            ("schema", json!("unsupported-schema")),
            ("command", json!("scan")),
            ("mode", json!("stream")),
            ("status", json!("error")),
            ("payload_schema", json!("packetcraftr.output.scan/v1")),
        ] {
            let mut value = original.clone();
            value[field] = replacement;
            let output = join(&serde_json::to_vec(&value).unwrap(), b"");
            super::assert_error(&output, "cli.error");
            if value[field] == packetcraftr_cli::output::contract::AMBIGUOUS_OUTPUT_SCHEMA {
                assert!(super::stdout(&output).contains("regenerate"));
            }
        }
        for field in ["schema", "payload_schema", "command", "mode", "status"] {
            let mut value = original.clone();
            value.as_object_mut().unwrap().remove(field);
            super::assert_error(
                &join(&serde_json::to_vec(&value).unwrap(), b""),
                "cli.error",
            );
        }
        for field in ["source_port", "spoof_source", "attempts"] {
            let mut value = original.clone();
            value["result"].as_object_mut().unwrap().remove(field);
            super::assert_error(
                &join(&serde_json::to_vec(&value).unwrap(), b""),
                "cli.error",
            );
        }
        let mut unspoofed = original;
        unspoofed["result"]["spoof_source"] = Value::Null;
        assert_eq!(
            result(&join(&serde_json::to_vec(&unspoofed).unwrap(), b""))["result"]["spoof_source"],
            Value::Null
        );
    }

    #[test]
    fn differential_join_bounds_inputs_before_parsing() {
        let mut oversized = campaign();
        oversized.resize(16 * 1024 * 1024 + 1, b' ');
        for output in [join(&oversized, b""), join(&campaign(), &oversized)] {
            super::assert_error(&output, "cli.error");
            assert!(super::stdout(&output).contains("byte limit"));
        }
    }
}

#[cfg(unix)]
mod stalled_inputs {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, ChildStdin, Command, Output, Stdio};
    use std::time::{Duration, Instant};

    const DEADLINE_MS: &str = "1500";
    const EXIT_WITHIN: Duration = Duration::from_secs(10);

    fn spawn(args: &[&str], stdin: Stdio) -> Child {
        Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
            .args(args)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("failed to spawn packetcraftr {args:?}: {error}"))
    }

    fn spawn_with_open_stdin(args: &[&str]) -> (Child, ChildStdin) {
        let mut child = spawn(args, Stdio::piped());
        let stdin = child.stdin.take().expect("piped stdin");
        (child, stdin)
    }

    fn kill_after_timeout(mut child: Child, args: &[&str], waiting_for: &str) -> ! {
        let _ = child.kill();
        let output = child.wait_with_output().expect("reap killed child");
        panic!(
            "packetcraftr {args:?} was still running after {EXIT_WITHIN:?} waiting for {waiting_for}; killed it\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn wait_bounded(mut child: Child, args: &[&str]) -> Output {
        let started = Instant::now();
        while child.try_wait().expect("poll child status").is_none() {
            if started.elapsed() > EXIT_WITHIN {
                kill_after_timeout(child, args, "exit");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().expect("collect child output")
    }

    fn assert_interrupted(output: &Output, exit_code: i32, error_code: &str, message: &str) {
        assert_eq!(
            output.status.code(),
            Some(exit_code),
            "stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        super::assert_error(output, error_code);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            report["error"]["message"]
                .as_str()
                .is_some_and(|text| text.contains(message)),
            "{report}"
        );
    }

    fn assert_deadline(output: &Output) {
        assert_interrupted(output, 6, "policy.duration_limit", "budget");
    }

    #[test]
    fn empty_capture_stdin_reaches_deadline() {
        let args = [
            "--output",
            "json",
            "analyze",
            "stats",
            "-",
            "--max-duration-ms",
            DEADLINE_MS,
        ];
        let (child, stdin) = spawn_with_open_stdin(&args);
        let output = wait_bounded(child, &args);
        drop(stdin);
        assert_deadline(&output);
    }

    #[test]
    fn text_analysis_preset_and_deadline_apply_before_capture_open() {
        let capture = super::capture_path("dns-response.pcap");
        for command in ["first-hop", "defender-view", "capture-diff"] {
            let args = [
                "--resource-preset",
                "ci-v1",
                "analyze",
                command,
                "--max-duration-ms",
                "150",
                "-",
            ];
            let args: Vec<&str> = args
                .into_iter()
                .chain((command == "capture-diff").then(|| capture.to_str().unwrap()))
                .collect();
            let (child, stdin) = spawn_with_open_stdin(&args);
            let output = wait_bounded(child, &args);
            drop(stdin);
            assert_eq!(output.status.code(), Some(6), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("policy.duration_limit"),
                "{output:?}"
            );
        }
    }

    #[test]
    fn empty_document_stdin_reaches_deadline() {
        let capture = super::capture_path("dns-response.pcap");
        let capture = capture.to_str().unwrap();
        let args = [
            "--output",
            "json",
            "analyze",
            "hunt",
            capture,
            "--indicators",
            "-",
            "--max-duration-ms",
            DEADLINE_MS,
        ];
        let (child, stdin) = spawn_with_open_stdin(&args);
        let output = wait_bounded(child, &args);
        drop(stdin);
        assert_deadline(&output);
    }

    #[test]
    fn partial_capture_header_reaches_deadline() {
        let args = [
            "--output",
            "json",
            "analyze",
            "stats",
            "-",
            "--max-duration-ms",
            DEADLINE_MS,
        ];
        let (child, mut stdin) = spawn_with_open_stdin(&args);
        stdin
            .write_all(&[0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0, 0])
            .expect("write partial PCAP header");
        stdin.flush().expect("flush partial header");
        let output = wait_bounded(child, &args);
        drop(stdin);
        assert_deadline(&output);
    }

    #[test]
    fn stalled_capture_record_reaches_deadline() {
        let args = [
            "--output",
            "json",
            "analyze",
            "stats",
            "-",
            "--max-duration-ms",
            DEADLINE_MS,
        ];
        let (child, mut stdin) = spawn_with_open_stdin(&args);
        let header = [
            [0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00],
            [0; 8],
            [0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
        ]
        .concat();
        stdin
            .write_all(&[header.as_slice(), &[0; 4]].concat())
            .expect("write PCAP header and a partial record");
        stdin.flush().expect("flush capture prefix");
        let output = wait_bounded(child, &args);
        drop(stdin);
        assert_eq!(output.status.code(), Some(6));
        super::assert_error(&output, "policy.duration_limit");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report["error"]["causes"][0]
                .as_str()
                .and_then(|cause| cause.split(':').next()),
            Some("capture operation exceeded its duration budget"),
            "{report}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn fifo_without_writer_honors_the_deadline() {
        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("capture.fifo");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo failed: {status:?}");
        let fifo = fifo.to_str().unwrap();
        let args = [
            "--output",
            "json",
            "analyze",
            "stats",
            fifo,
            "--max-duration-ms",
            DEADLINE_MS,
        ];
        let output = wait_bounded(spawn(&args, Stdio::null()), &args);
        assert_deadline(&output);
    }

    fn sigint_handler_installed(pid: u32) -> bool {
        const SIGINT: u32 = 2;
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|status| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix("SigCgt:"))
                    .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
            })
            .is_some_and(|mask| mask & (1 << (SIGINT - 1)) != 0)
    }

    fn open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .expect("list /proc/self/fd")
            .count()
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn differential_join_cancels_stalled_inputs() {
        let directory = tempfile::tempdir().unwrap();
        let campaign = directory.path().join("campaign.json");
        let log = directory.path().join("receptions.jsonl");
        std::fs::write(&campaign, super::differential::campaign()).unwrap();
        std::fs::write(&log, b"").unwrap();
        let fifo = directory.path().join("input.fifo");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let _writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();
        for (campaign, log) in [(&fifo, &log), (&campaign, &fifo)] {
            let args = [
                "--output",
                "json",
                "network",
                "differential-join",
                campaign.to_str().unwrap(),
                "--responder-log",
                log.to_str().unwrap(),
            ];
            let mut child = spawn(&args, Stdio::null());
            let started = Instant::now();
            loop {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "command exited before reading input"
                );
                let reading = std::fs::read_dir(format!("/proc/{}/fd", child.id()))
                    .unwrap()
                    .filter_map(Result::ok)
                    .filter_map(|entry| std::fs::read_link(entry.path()).ok())
                    .any(|path| path == fifo);
                if reading && sigint_handler_installed(child.id()) {
                    break;
                }
                if started.elapsed() > EXIT_WITHIN {
                    kill_after_timeout(child, &args, "the stalled input");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(
                Command::new("kill")
                    .args(["-INT", &child.id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
            assert_interrupted(
                &wait_bounded(child, &args),
                130,
                "io.cancelled",
                "cancelled",
            );
        }
    }

    #[test]
    fn piped_capture_publishes_each_frame_before_its_input_ends() {
        let capture =
            std::fs::read(super::capture_path("dns-response.pcap")).expect("read capture");
        for (format, options) in [
            ("ndjson", [].as_slice()),
            ("text", [].as_slice()),
            ("text", ["--field", "frame.len"].as_slice()),
            ("csv", ["--field", "frame.len"].as_slice()),
        ] {
            let mut args = vec!["--output", format, "files", "read", "-"];
            args.extend_from_slice(options);
            let (mut child, mut stdin) = spawn_with_open_stdin(&args);
            let stdout = child.stdout.take().expect("piped stdout");
            let (lines, first) = std::sync::mpsc::channel();
            let projected = !options.is_empty();
            let expected_header = if format == "csv" {
                "frame.len\r\n"
            } else {
                "frame.len\n"
            };
            let reader = std::thread::spawn(move || {
                let mut stdout = BufReader::new(stdout);
                let mut line = String::new();
                if projected {
                    stdout.read_line(&mut line).expect("read projection header");
                    assert_eq!(line, expected_header);
                    line.clear();
                }
                stdout.read_line(&mut line).expect("read first record");
                lines.send(line).expect("receive first record");
                std::io::copy(&mut stdout, &mut std::io::sink()).expect("drain stdout");
            });
            stdin.write_all(&capture).expect("write capture");
            stdin.flush().expect("flush capture");
            let line = first
                .recv_timeout(EXIT_WITHIN)
                .expect("a frame record while stdin stays open");
            assert!(!line.is_empty(), "{format}");
            drop(stdin);
            let output = wait_bounded(child, &args);
            reader.join().expect("join stdout reader");
            assert!(output.status.success(), "{output:?}");
        }
    }

    /// Enough frames to overflow an output batch, and optionally a record cut short.
    fn synthetic_pcap(truncated: bool) -> Vec<u8> {
        let frame = [0x45_u8; 20];
        let header = [
            0xa1b2_c3d4_u32.to_le_bytes().as_slice(),
            &2_u16.to_le_bytes(),
            &4_u16.to_le_bytes(),
            &[0; 8],
            &65_535_u32.to_le_bytes(),
            &228_u32.to_le_bytes(),
        ]
        .concat();
        let record = [
            [0_u8; 8].as_slice(),
            &20_u32.to_le_bytes(),
            &20_u32.to_le_bytes(),
            &frame,
        ]
        .concat();
        let frames = record.repeat(3000);
        let tail: &[u8] = if truncated { &record[..30] } else { &[] };
        [header.as_slice(), &frames, tail].concat()
    }

    fn read_piped(args: &[&str], capture: Vec<u8>) -> Output {
        let (child, mut stdin) = spawn_with_open_stdin(args);
        let writer = std::thread::spawn(move || {
            stdin.write_all(&capture).expect("write capture");
        });
        let output = child.wait_with_output().expect("wait for child");
        writer.join().expect("join stdin writer");
        output
    }

    /// A datagram socket keeps write boundaries, so each received message is one write.
    #[cfg(target_os = "linux")]
    fn count_stdout_writes(args: &[&str]) -> usize {
        use std::os::unix::net::UnixDatagram;
        let (received, sent) = UnixDatagram::pair().expect("create socket pair");
        received.set_nonblocking(true).expect("set nonblocking");
        let mut child = Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(std::os::fd::OwnedFd::from(sent))
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn packetcraftr");
        let started = Instant::now();
        let mut message = vec![0_u8; 1 << 20];
        let mut writes = 0;
        loop {
            match received.recv(&mut message) {
                Ok(_) => writes += 1,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Some(status) = child.try_wait().expect("poll child status") {
                        assert!(status.success(), "{args:?}: {status:?}");
                        return writes;
                    }
                    assert!(started.elapsed() < EXIT_WITHIN, "{args:?} did not exit");
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("receive stdout: {error}"),
            }
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn regular_file_input_coalesces_stdout_writes() {
        let file = tempfile::NamedTempFile::new().expect("create capture");
        std::fs::write(file.path(), synthetic_pcap(false)).expect("write capture");
        let path = file.path().to_string_lossy();
        for (format, options) in [
            ("text", [].as_slice()),
            ("ndjson", [].as_slice()),
            (
                "text",
                ["--field", "frame.number", "--field", "frame.len"].as_slice(),
            ),
            (
                "csv",
                ["--field", "frame.number", "--field", "frame.len"].as_slice(),
            ),
        ] {
            let mut args = vec!["--output", format, "files", "read", path.as_ref()];
            args.extend_from_slice(options);
            let writes = count_stdout_writes(&args);
            assert!(
                (1..200).contains(&writes),
                "{options:?} {format} took {writes} writes"
            );
        }
    }

    #[test]
    fn capture_stdin_accepts_normalized_dash_paths() {
        let capture = std::fs::read(super::capture_path("dns-response.pcap")).unwrap();
        let exact = ["files", "read", "-"];
        let output = read_piped(&exact, capture.clone());
        let expected = super::assert_success(&output, &exact);

        let normalized = ["files", "read", "--", "-/."];
        let output = read_piped(&normalized, capture);
        assert_eq!(super::assert_success(&output, &normalized), expected);
    }

    #[test]
    fn regular_file_output_matches_piped_output_through_success_and_failure() {
        for truncated in [false, true] {
            let capture = synthetic_pcap(truncated);
            let file = tempfile::NamedTempFile::new().expect("create capture");
            std::fs::write(file.path(), &capture).expect("write capture");
            let path = file.path().to_string_lossy();
            for (format, options) in [
                ("text", [].as_slice()),
                ("ndjson", [].as_slice()),
                (
                    "text",
                    ["--field", "frame.number", "--field", "frame.len"].as_slice(),
                ),
                (
                    "csv",
                    ["--field", "frame.number", "--field", "frame.len"].as_slice(),
                ),
            ] {
                let mut args = vec!["--output", format, "files", "read", "-"];
                args.extend_from_slice(options);
                let piped = read_piped(&args, capture.clone());
                args[4] = path.as_ref();
                let regular = super::run(&args);
                assert_eq!(
                    String::from_utf8_lossy(&regular.stdout),
                    String::from_utf8_lossy(&piped.stdout),
                    "{format} truncated={truncated}"
                );
                assert_eq!(
                    regular.status, piped.status,
                    "{format} truncated={truncated}"
                );
                assert_eq!(regular.status.success(), !truncated, "{format}");
                assert!(piped.stdout.len() > 16 * 1024, "{format}");
            }
        }
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "needs /proc/<pid>/status SigCgt to know when the child's SIGINT handler is installed"
    )]
    fn first_sigint_cancels_a_stalled_stdin_capture_gracefully() {
        let args = ["--output", "ndjson", "files", "read", "-"];
        let fds_before = open_fds();
        for _ in 0..5 {
            let (mut child, stdin) = spawn_with_open_stdin(&args);
            let started = Instant::now();
            while !sigint_handler_installed(child.id()) {
                assert!(
                    child.try_wait().expect("poll child status").is_none(),
                    "packetcraftr {args:?} exited before installing its SIGINT handler"
                );
                if started.elapsed() > EXIT_WITHIN {
                    kill_after_timeout(child, &args, "its SIGINT handler");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let status = Command::new("kill")
                .args(["-INT", &child.id().to_string()])
                .status()
                .expect("run kill");
            assert!(status.success(), "kill -INT failed: {status:?}");
            let output = wait_bounded(child, &args);
            drop(stdin);
            assert_interrupted(&output, 130, "io.cancelled", "cancelled");
        }
        let settled = Instant::now();
        while open_fds() > fds_before {
            assert!(
                settled.elapsed() < EXIT_WITHIN,
                "test process holds {} descriptors, {fds_before} before the children ran",
                open_fds()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[test]
fn quic_decryption_exposes_metadata_by_default_and_payloads_only_when_requested() {
    let keys = capture_path("quic-demo.keys");
    for name in ["quic-demo-v1.pcap", "quic-demo-v2.pcapng"] {
        let capture = capture_path(name);
        let args = [
            "--output",
            "json",
            "analyze",
            "quic",
            capture.to_str().unwrap(),
            "--keylog",
            keys.to_str().unwrap(),
        ];
        let value: serde_json::Value =
            serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
        let connection = &value["result"]["connections"][0];
        assert_eq!(connection["sni"], "quic.example.test");
        assert_eq!(connection["negotiated_alpn"], "quic-test");
        assert_eq!(connection["metrics"]["key_updates"], 1);
        assert_eq!(connection["metrics"]["validated_paths"], 1);
        assert_eq!(connection["incomplete"], false);
        assert!(
            connection["streams"]
                .as_array()
                .unwrap()
                .iter()
                .all(|stream| stream["ranges"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|range| range.get("data_hex").is_none()))
        );
        let selected = [
            "--output",
            "json",
            "analyze",
            "quic",
            capture.to_str().unwrap(),
            "--keylog",
            keys.to_str().unwrap(),
            "--connection",
            "0",
            "--stream",
            "0",
            "--direction",
            "client",
            "--include-data",
        ];
        let selected: serde_json::Value =
            serde_json::from_str(&assert_success(&run(&selected), &selected)).unwrap();
        let streams = selected["result"]["connections"][0]["streams"]
            .as_array()
            .unwrap();
        assert_eq!(streams.len(), 1);
        assert_eq!(
            streams[0]["ranges"][0]["data_hex"],
            "68656c6c6f20776f726c64"
        );
        let ndjson = [
            "--output",
            "ndjson",
            "analyze",
            "quic",
            capture.to_str().unwrap(),
            "--keylog",
            keys.to_str().unwrap(),
            "--stream",
            "0",
            "--direction",
            "client",
            "--include-data",
        ];
        let events: Vec<serde_json::Value> = assert_success(&run(&ndjson), &ndjson)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let payload = events
            .iter()
            .find(|event| event["event"] == "stream_data")
            .unwrap();
        assert_eq!(
            payload["result"]["stream_data"]["data_hex"],
            streams[0]["ranges"][0]["data_hex"]
        );
        assert_eq!(events.last().unwrap()["event"], "complete");
    }
}

#[test]
fn quic_exports_exact_contiguous_ranges_and_refuses_to_overwrite_them() {
    let directory = tempfile::tempdir().unwrap();
    let capture = capture_path("quic-demo-v2.pcapng");
    let keys = capture_path("quic-demo.keys");
    let args = [
        "--output",
        "json",
        "analyze",
        "quic",
        capture.to_str().unwrap(),
        "--keylog",
        keys.to_str().unwrap(),
        "--write",
        directory.path().to_str().unwrap(),
    ];
    assert_success(&run(&args), &args);
    let manifest = directory.path().join("quic-manifest.json");
    let original = std::fs::read(&manifest).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&original).unwrap();
    let streams = value["connections"][0]["streams"].as_array().unwrap();
    for (id, direction, expected) in [
        (0, "client", &b"hello world"[..]),
        (0, "server", &b"received hello world\n"[..]),
        (4, "client", &b"updated keys\n"[..]),
    ] {
        let stream = streams
            .iter()
            .find(|stream| stream["id"] == id && stream["direction"] == direction)
            .unwrap();
        let ranges = stream["ranges"].as_array().unwrap();
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0]["offset"], 0);
        assert_eq!(stream["complete"], true);
        assert_eq!(
            std::fs::read(directory.path().join(ranges[0]["file"].as_str().unwrap())).unwrap(),
            expected
        );
    }
    assert!(!run(&args).status.success());
    assert_eq!(std::fs::read(&manifest).unwrap(), original);
    for stream in streams {
        let range = &stream["ranges"][0];
        assert_eq!(
            std::fs::metadata(directory.path().join(range["file"].as_str().unwrap()))
                .unwrap()
                .len(),
            range["length"].as_u64().unwrap()
        );
    }
}

#[test]
fn quic_export_budget_includes_the_complete_manifest() {
    let directory = tempfile::tempdir().unwrap();
    let capture = capture_path("quic-demo-v2.pcapng");
    let keys = capture_path("quic-demo.keys");
    let args = [
        "analyze",
        "quic",
        capture.to_str().unwrap(),
        "--keylog",
        keys.to_str().unwrap(),
        "--write",
        directory.path().to_str().unwrap(),
    ];
    assert_success(&run(&args), &args);
    let exported_bytes: u64 = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let bytes = entry.metadata().unwrap().len();
            std::fs::remove_file(entry.path()).unwrap();
            bytes
        })
        .sum();

    let too_small = (exported_bytes - 1).to_string();
    let limited = [&args[..], &["--max-application-output-bytes", &too_small]].concat();
    let output = run(&limited);
    assert!(!output.status.success(), "{}", stdout(&output));
    assert!(String::from_utf8_lossy(&output.stderr).contains("QUIC application output"));
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );

    let exact = exported_bytes.to_string();
    let limited = [&args[..], &["--max-application-output-bytes", &exact]].concat();
    assert_success(&run(&limited), &limited);
}

#[test]
fn quic_missing_secrets_and_payload_limits_are_explicit() {
    let capture = capture_path("quic-demo-v1.pcap");
    let args = [
        "--output",
        "json",
        "analyze",
        "quic",
        capture.to_str().unwrap(),
    ];
    let value: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
    let connection = &value["result"]["connections"][0];
    assert_eq!(connection["sni"], "quic.example.test");
    assert_eq!(connection["incomplete"], true);
    assert!(connection["pending_packets"].as_u64().unwrap() > 0);
    assert!(connection["streams"].as_array().unwrap().is_empty());
    let keys = capture_path("quic-demo.keys");
    let bounded = [
        "--output",
        "json",
        "analyze",
        "quic",
        capture.to_str().unwrap(),
        "--keylog",
        keys.to_str().unwrap(),
        "--include-data",
        "--max-application-output-bytes",
        "2",
    ];
    let output = run(&bounded);
    assert!(!output.status.success());
    assert!(stdout(&output).contains("QUIC application output"));
}

#[test]
fn quic_capture_incompleteness_reaches_retired_reports_and_exports() {
    let keys = capture_path("quic-demo.keys");
    for name in ["quic-demo-truncated.pcap", "quic-demo-incomplete-ip.pcap"] {
        for filtered in [false, true] {
            let capture = capture_path(name);
            let directory = tempfile::tempdir().unwrap();
            let mut args = vec![
                "--output",
                "json",
                "analyze",
                "quic",
                capture.to_str().unwrap(),
                "--keylog",
                keys.to_str().unwrap(),
                "--connection",
                "0",
                "--write",
                directory.path().to_str().unwrap(),
            ];
            if filtered {
                args.extend(["--filter", "udp"]);
            }
            let output = run(&args);
            assert_success(&output, &args);
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["result"]["summary"]["input_incomplete"], true);
            let connection = &report["result"]["connections"][0];
            assert_eq!(connection["incomplete"], true);
            assert_eq!(connection["closed"], true);
            assert!(
                connection["streams"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|stream| stream["complete"] == true)
            );
            let manifest: serde_json::Value = serde_json::from_slice(
                &std::fs::read(directory.path().join("quic-manifest.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(manifest["connections"][0]["incomplete"], true);
        }
    }
}

#[test]
fn quic_text_payloads_distinguish_rejected_early_data() {
    let capture = capture_path("quic-demo-early-data.pcap");
    let keys = capture_path("quic-demo-early-data.keys");
    let args = [
        "analyze",
        "quic",
        capture.to_str().unwrap(),
        "--keylog",
        keys.to_str().unwrap(),
        "--include-data",
    ];
    let output = run(&args);
    assert_success(&output, &args);
    let text = stdout(&output);
    assert!(text.lines().any(|line| line
        == "data connection=0 stream=0 direction=client offset=0 early_data=true hex=6561726c79"));
    assert!(text.lines().any(|line| line == "data connection=0 stream=0 direction=client offset=0 early_data=false hex=7265706c6163656d656e74"));
}

#[cfg(target_os = "linux")]
#[test]
fn quic_keylog_rejects_idle_nonregular_input() {
    let capture = capture_path("quic-demo-v1.pcap");
    let args = [
        "--output",
        "json",
        "analyze",
        "quic",
        capture.to_str().unwrap(),
        "--keylog",
        "/dev/stdin",
    ];
    let mut child = Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= until {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("nonregular key-log input must be rejected without waiting for a writer");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("regular file")
    );
}

#[test]
fn security_modes_observe_each_frame_and_finish_their_run() {
    let indicators = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/documents/indicators.json");
    let indicators = indicators.to_str().unwrap();
    let report = |mode: &str, capture: &str| {
        let capture = capture_path(capture);
        let capture = capture.to_str().unwrap();
        let args: Vec<&str> = match mode {
            "hunt" => vec![
                "--output",
                "json",
                "analyze",
                "hunt",
                capture,
                "--indicators",
                indicators,
            ],
            mode => vec!["--output", "json", "analyze", mode, capture],
        };
        let output = run(&args);
        assert_success(&output, &args);
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("JSON report");
        report["result"].clone()
    };
    let findings = |result: &serde_json::Value| -> Vec<(String, String)> {
        result["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .map(|finding| {
                (
                    finding["rule_id"].as_str().unwrap().to_owned(),
                    finding["evidence"]["context"]["protocol"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                )
            })
            .collect()
    };
    let reasons = |result: &serde_json::Value| result["completeness"]["reasons"].clone();

    let beacons = report("beacons", "beacon-periodic.pcap");
    assert_eq!(
        findings(&beacons),
        [("traffic.periodic_connections".to_owned(), String::new())]
    );

    for (capture, protocol) in [
        ("http-stream.pcap", "http_host"),
        ("tls-handshake.pcapng", "tls"),
    ] {
        let hunt = report("hunt", capture);
        assert!(
            findings(&hunt).contains(&("ioc.match".to_owned(), protocol.to_owned())),
            "{capture}: {hunt}"
        );
        assert_eq!(reasons(&hunt), serde_json::json!([]), "{capture}");
    }
    assert_eq!(
        reasons(&report("hunt", "clock-regression.pcap")),
        serde_json::json!([
            "capture clock regressions observed; beacon timing conclusions suppressed"
        ])
    );
    assert_eq!(
        reasons(&report("hunt", "quic-demo-truncated.pcap")),
        serde_json::json!(["capture contains truncated frames"])
    );

    let anomalies = report("dns-anomalies", "dns-response.pcap");
    assert_eq!(
        reasons(&anomalies),
        serde_json::json!(["DNS transactions include unanswered, orphan, or duplicate messages"])
    );
    let dns = packetcraftr_core::security::capture::DnsOptions::default();
    let beacon = packetcraftr_core::security::capture::BeaconOptions::default();
    for (key, expected) in [
        ("window_seconds", serde_json::json!(dns.window_seconds)),
        ("min_responses", serde_json::json!(dns.min_responses)),
        ("nxdomain_ratio", serde_json::json!(dns.nxdomain_ratio)),
        ("min_labels", serde_json::json!(dns.min_labels)),
        ("min_label_length", serde_json::json!(dns.min_label_length)),
        ("min_entropy", serde_json::json!(dns.min_entropy)),
    ] {
        assert_eq!(
            anomalies["measurements"]["thresholds"][key], expected,
            "{key}"
        );
    }
    for (key, expected) in [
        ("min_attempts", serde_json::json!(beacon.min_attempts)),
        (
            "min_interval_seconds",
            serde_json::json!(beacon.min_interval_seconds),
        ),
        ("max_cv", serde_json::json!(beacon.max_cv)),
    ] {
        assert_eq!(
            beacons["measurements"]["thresholds"][key], expected,
            "{key}"
        );
    }
}

#[test]
fn verbose_security_findings_show_details_on_separate_lines() {
    let capture = capture_path("beacon-periodic.pcap");
    let args = ["--verbose", "analyze", "beacons", capture.to_str().unwrap()];
    let text = assert_success(&run(&args), &args);
    let lines: Vec<_> = text.lines().collect();
    assert!(
        text.contains("  thresholds:\n    max_cv:"),
        "expected indented thresholds:\n{text}"
    );
    assert!(
        !text.contains('{') && !text.contains('}'),
        "expected no raw JSON braces in text output:\n{text}"
    );
    let frames_index = lines
        .iter()
        .position(|line| line.starts_with("  frames: ["))
        .unwrap_or_else(|| panic!("missing frames line:\n{text}"));
    assert_eq!(lines.get(frames_index + 1), Some(&"  evidence:"));
    assert!(
        lines
            .get(frames_index + 2)
            .is_some_and(|line| line.starts_with("    ")),
        "expected indented evidence fields:\n{text}"
    );
    assert!(
        lines[frames_index + 2..]
            .iter()
            .any(|line| line.starts_with("  remediation: ")),
        "missing remediation line:\n{text}"
    );
}

#[test]
fn text_output_uses_fixed_width_hex_dumps_structured_details_and_grouped_tls_summary() {
    let payload = "A".repeat(256);
    let packet = format!("ipv4(dst=192.0.2.1)/udp(sport=40000,dport=40001)/raw(text={payload})");
    let build_args = ["packet", "build", "--packet", packet.as_str()];
    let built_text = assert_success(&run(&build_args), &build_args);
    assert!(built_text.contains("0000  "), "{built_text}");
    assert!(built_text.contains("0110  "), "{built_text}");
    assert!(built_text.contains("|AAAAAAAAAAAAAAAA|"), "{built_text}");
    assert!(
        built_text.lines().all(|line| line.len() <= 80),
        "expected every packet build line <= 80 cols:\n{built_text}"
    );

    let hex_args = [
        "--output",
        "hex",
        "packet",
        "build",
        "--packet",
        packet.as_str(),
    ];
    let hex = assert_success(&run(&hex_args), &hex_args);
    let dissect_args = ["packet", "dissect", "--hex", hex.trim(), "-v"];
    let dissect_text = assert_success(&run(&dissect_args), &dissect_args);
    assert!(dissect_text.contains("Decoded fields:\n"), "{dissect_text}");
    assert!(
        dissect_text.contains("  schema: packetcraftr.packet/v1"),
        "{dissect_text}"
    );
    assert!(
        dissect_text.contains("41414141414141414141414141414141"),
        "{dissect_text}"
    );
    assert!(
        !dissect_text.contains("{\n"),
        "expected no pretty-printed JSON in packet dissect -v:\n{dissect_text}"
    );

    let tls_capture = capture_path("tls-handshake.pcapng");
    let tls_args = ["analyze", "tls", tls_capture.to_str().unwrap()];
    let tls_text = assert_success(&run(&tls_args), &tls_args);
    let summary_lines: Vec<_> = tls_text
        .lines()
        .skip_while(|line| !line.starts_with("tls:"))
        .collect();
    assert_eq!(
        summary_lines.len(),
        6,
        "expected 6 grouped summary lines:\n{tls_text}"
    );
    assert!(
        summary_lines.iter().all(|line| line.len() <= 80),
        "expected every TLS summary line <= 80 cols:\n{tls_text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn security_analysis_reports_capture_paths_with_invalid_utf8() {
    use std::os::unix::ffi::OsStrExt;

    let directory = tempfile::tempdir().expect("tempdir");
    let capture = directory.path().join(OsStr::from_bytes(b"dns-\xff.pcap"));
    std::fs::copy(capture_path("dns-response.pcap"), &capture).expect("copy capture");
    let args = [
        OsStr::new("--output"),
        OsStr::new("json"),
        OsStr::new("analyze"),
        OsStr::new("dns-anomalies"),
        capture.as_os_str(),
    ];
    let output = run(&args);
    let text = assert_success(&output, &args);
    let report: serde_json::Value = serde_json::from_str(&text).expect("JSON report");
    assert_eq!(
        report["result"]["measurements"]["capture"],
        capture.to_string_lossy().as_ref(),
    );
}

#[test]
fn report_counts_repeated_inputs_once_at_the_findings_limit() {
    let directory = tempfile::tempdir().expect("tempdir");
    let input = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/documents/output-beacons-success.json");
    let copy = directory.path().join("copy.json");
    std::fs::copy(&input, &copy).expect("copy input to a distinct path");

    let report = |inputs: &[&Path], name: &str, limit: &str| {
        let html = directory.path().join(name);
        let mut args = ["--output", "json", "analyze", "report"]
            .map(OsStr::new)
            .to_vec();
        args.extend(inputs.iter().map(|path| path.as_os_str()));
        args.extend([
            OsStr::new("--html"),
            html.as_os_str(),
            OsStr::new("--max-findings"),
            OsStr::new(limit),
        ]);
        let text = assert_success(&run(&args), &args);
        let json: serde_json::Value = serde_json::from_str(&text).expect("JSON report");
        let page = std::fs::read_to_string(html).expect("HTML report");
        assert!(page.contains(&format!("Showing {limit} of {limit} findings.")));
        json["result"].clone()
    };

    let single = report(&[&input], "single.html", "1");
    let repeated = report(&[&input, &input], "repeated.html", "1");
    assert_eq!(single["findings"].as_array().unwrap().len(), 1);
    assert_eq!(repeated["findings"], single["findings"]);
    assert_eq!(repeated["sources"], single["sources"]);

    let distinct = report(&[&input, &copy, &input], "distinct.html", "2");
    assert_eq!(distinct["findings"].as_array().unwrap().len(), 2);
    assert_eq!(distinct["findings"][0], single["findings"][0]);
    assert_eq!(
        distinct["findings"][1]["evidence"]["source_file"],
        copy.to_string_lossy().as_ref()
    );
    assert_eq!(distinct["sources"].as_array().unwrap().len(), 2);
}

#[test]
fn findings_diff_accepts_assessment_reports() {
    let report = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/documents/output-report-success.json");
    let report_arg = report.to_string_lossy().into_owned();
    let args = [
        "analyze",
        "findings-diff",
        report_arg.as_str(),
        report_arg.as_str(),
    ];
    let text = assert_success(&run(&args), &args);
    assert!(
        text.contains("before_kind=report after_kind=report"),
        "{text}"
    );
    assert!(text.contains("new=0"), "{text}");
    assert!(text.contains("fixed=0"), "{text}");
    assert!(text.contains("severity_changed=0"), "{text}");
}

#[test]
fn findings_and_bundle_gates_publish_the_report_and_exit_one() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/documents");
    let hunt = root.join("output-hunt-success.json");
    let source = hunt.to_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let bundle = dir.path().join("bundle.json");
    let html = dir.path().join("report.html");
    let report = [
        "analyze",
        "report",
        source,
        "--html",
        html.to_str().unwrap(),
        "--bundle",
        bundle.to_str().unwrap(),
    ];
    assert_success(&run(&report), &report);
    for command in [
        vec!["analyze", "findings-diff", source, source],
        vec!["analyze", "bundle-verify", bundle.to_str().unwrap(), source],
    ] {
        let baseline = run(&command);
        let summary = assert_success(&baseline, &command);
        assert!(!summary.trim().is_empty());
        let gated = [command.as_slice(), &["--fail-on", "high"]].concat();
        let output = run(&gated);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{gated:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(stdout(&output), summary);
    }
}

#[test]
fn report_caps_the_emitted_json_result_before_writing_html() {
    let directory = tempfile::tempdir().expect("tempdir");
    let input = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/documents/output-audit-http-success.json");
    let html = directory.path().join("évaluation.html");
    let args = [
        "--output",
        "json",
        "--resource-diagnostics",
        "analyze",
        "report",
        input.to_str().unwrap(),
        "--html",
        html.to_str().unwrap(),
    ];
    let baseline = assert_success(&run(&args), &args);
    std::fs::remove_file(&html).expect("remove baseline HTML");
    let (_, tail) = baseline.split_once("\"result\":").expect("result field");
    let mut values =
        serde_json::Deserializer::from_str(tail.trim_start()).into_iter::<serde_json::Value>();
    let result = values.next().unwrap().expect("JSON result");
    let result_bytes = values.byte_offset();
    assert!(std::fs::metadata(&input).unwrap().len() < result_bytes as u64);

    let exact = result_bytes.to_string();
    let exact_args = [&args[..], &["--max-result-bytes", &exact]].concat();
    let text = assert_success(&run(&exact_args), &exact_args);
    let accepted: serde_json::Value = serde_json::from_str(&text).expect("JSON report");
    assert_eq!(accepted["result"], result);
    std::fs::remove_file(&html).expect("remove accepted HTML");

    let short = (result_bytes - 1).to_string();
    let short_args = [&args[..], &["--max-result-bytes", &short]].concat();
    let output = run(&short_args);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    assert!(stdout(&output).contains("report exceeds --max-result-bytes"));
    assert!(!html.exists(), "the oversized report published HTML");
}

#[test]
fn report_writes_a_bundle_that_binds_its_inputs() {
    let directory = tempfile::tempdir().expect("tempdir");
    let html = directory.path().join("assessment.html");
    let bundle_path = directory.path().join("bundle.json");
    let scan = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/documents/output-scan-success.json");
    let html_arg = html.to_string_lossy().into_owned();
    let bundle_arg = bundle_path.to_string_lossy().into_owned();
    let scan_arg = scan.to_string_lossy().into_owned();
    let args = [
        "analyze",
        "report",
        scan_arg.as_str(),
        "--html",
        html_arg.as_str(),
        "--bundle",
        bundle_arg.as_str(),
    ];
    let output = run(&args);
    assert_success(&output, &args);
    let bundle: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&bundle_path).expect("bundle written"))
            .expect("bundle JSON");
    assert_eq!(bundle["schema"], "packetcraftr.bundle/v1");
    assert_eq!(
        bundle["report"]["findings"][0]["rule_id"],
        "engagement.scan.summary"
    );
    let parsed = packetcraftr_core::security::bundle::Bundle::parse(
        &std::fs::read(&bundle_path).expect("bundle bytes"),
    )
    .expect("bundle validates against its inputs digest");
    assert_eq!(parsed.sources.len(), 1);
    let page = std::fs::read_to_string(&html).expect("html written");
    assert!(page.contains("engagement.scan.summary"), "{page}");
}

#[cfg(target_os = "linux")]
#[test]
fn report_accepts_input_and_output_paths_with_invalid_utf8() {
    use std::os::unix::ffi::OsStrExt;

    let directory = tempfile::tempdir().expect("tempdir");
    let source = directory.path().join(OsStr::from_bytes(b"scan-\xff.json"));
    let html = directory
        .path()
        .join(OsStr::from_bytes(b"assessment-\xff.html"));
    let bundle = directory
        .path()
        .join(OsStr::from_bytes(b"bundle-\xff.json"));
    let scan = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/documents/output-scan-success.json");
    std::fs::copy(scan, &source).expect("copy scan result");
    let args = [
        OsStr::new("--output"),
        OsStr::new("json"),
        OsStr::new("analyze"),
        OsStr::new("report"),
        source.as_os_str(),
        OsStr::new("--html"),
        html.as_os_str(),
        OsStr::new("--bundle"),
        bundle.as_os_str(),
    ];
    let output = run(&args);
    let text = assert_success(&output, &args);
    let report: serde_json::Value = serde_json::from_str(&text).expect("JSON report");
    let result = &report["result"];
    assert_eq!(
        result["findings"][0]["evidence"]["source_file"],
        source.to_string_lossy().as_ref(),
    );
    assert_eq!(
        result["measurements"]["html"],
        html.to_string_lossy().as_ref()
    );
    assert_eq!(
        result["measurements"]["bundle"],
        bundle.to_string_lossy().as_ref(),
    );
    assert!(html.is_file(), "HTML report was not written");
    assert!(bundle.is_file(), "bundle was not written");
}

#[test]
fn scan_timing_conflicts_and_seeded_order_is_reproducible() {
    let conflict = run(&[
        "network",
        "scan",
        "127.0.0.1",
        "--list",
        "--timing",
        "normal",
        "--rate",
        "5",
    ]);
    assert_eq!(conflict.status.code(), Some(2));

    let listed = |seed: &str| {
        let args = [
            "network",
            "scan",
            "127.0.0.1",
            "--list",
            "--ports",
            "1-16",
            "--shuffle-seed",
            seed,
        ];
        let output = run(&args);
        let text = assert_success(&output, &args);
        text.lines()
            .filter(|line| line.starts_with("port tcp/"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(listed("42"), listed("42"));
    let seed_args = [
        "--output",
        "json",
        "network",
        "scan",
        "127.0.0.1",
        "--list",
        "--ports",
        "1-4",
        "--shuffle-seed",
        "42",
    ];
    let seed_output = run(&seed_args);
    let seed_text = assert_success(&seed_output, &seed_args);
    let seed_report: serde_json::Value = serde_json::from_str(&seed_text).expect("JSON list");
    assert_eq!(seed_report["result"]["shuffle_seed"], 42);
    assert_ne!(listed("42"), listed("7"));
    let mut sorted = listed("42");
    sorted.sort_by_key(|line| {
        line.trim_start_matches("port tcp/")
            .split(' ')
            .next()
            .unwrap()
            .parse::<u16>()
            .unwrap()
    });
    assert_eq!(sorted.len(), 16);
    assert!(sorted[0].starts_with("port tcp/1 "));
    assert!(sorted[15].starts_with("port tcp/16 "));
}

#[test]
fn report_rejects_identical_html_and_bundle_paths() {
    let directory = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(directory.path().join("sub")).expect("subdirectory");
    let same = directory.path().join("sub").join("..").join("same.out");
    let scan = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/documents/output-scan-success.json");
    let same_arg = same.to_string_lossy().into_owned();
    let scan_arg = scan.to_string_lossy().into_owned();
    let output = run(&[
        "analyze",
        "report",
        scan_arg.as_str(),
        "--html",
        same_arg.as_str(),
        "--bundle",
        same_arg.as_str(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        !directory.path().join("same.out").exists(),
        "no output may be published on rejection"
    );

    #[cfg(unix)]
    {
        let real = directory.path().join("real");
        std::fs::create_dir_all(real.join("sub")).expect("real subdirectory");
        std::os::unix::fs::symlink(real.join("sub"), directory.path().join("link"))
            .expect("symlink");
        let html = real.join("report.out");
        let bundle = directory.path().join("link").join("..").join("report.out");
        let html_arg = html.to_string_lossy().into_owned();
        let bundle_arg = bundle.to_string_lossy().into_owned();
        let output = run(&[
            "analyze",
            "report",
            scan_arg.as_str(),
            "--html",
            html_arg.as_str(),
            "--bundle",
            bundle_arg.as_str(),
        ]);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            !html.exists(),
            "symlink aliases must be rejected before staging"
        );
    }
}

#[test]
fn inventory_ties_macs_only_to_arp_senders() {
    let directory = tempfile::tempdir().expect("tempdir");
    let build = |name: &str, packet: &str| {
        let path = directory.path().join(name);
        let args = [
            "--output",
            "pcapng",
            "packet",
            "build",
            "--packet",
            packet,
            "--link-type",
            "ethernet",
        ];
        let output = run(&args);
        assert_success(&output, &args);
        std::fs::write(&path, &output.stdout).expect("write capture");
        path.to_string_lossy().into_owned()
    };
    let inventory = |capture: &str| {
        let args = ["analyze", "inventory", capture];
        let output = run(&args);
        assert_success(&output, &args)
    };
    let arp = build(
        "arp.pcapng",
        "ethernet(src=02:00:00:00:00:01,dst=ff:ff:ff:ff:ff:ff)/arp(operation=1,sender_hardware=02:00:00:00:00:01,sender_protocol=192.0.2.2,target_hardware=00:00:00:00:00:00,target_protocol=192.0.2.1)",
    );
    assert!(
        inventory(&arp).contains("host=192.0.2.2 mac=02:00:00:00:00:01"),
        "ARP sender mapping is established evidence"
    );
    let routed = build(
        "routed.pcapng",
        "ethernet(src=02:00:00:00:00:09,dst=02:00:00:00:00:01)/ipv4(src=198.51.100.7,dst=192.0.2.2)/udp(sport=40000,dport=9999)/raw(text=hi)",
    );
    let probe = build(
        "probe.pcapng",
        "ethernet(src=02:00:00:00:00:01,dst=ff:ff:ff:ff:ff:ff)/arp(operation=1,sender_hardware=02:00:00:00:00:01,sender_protocol=0.0.0.0,target_hardware=00:00:00:00:00:00,target_protocol=192.0.2.1)",
    );
    assert!(
        inventory(&probe).contains("hosts=0"),
        "an ARP probe claims no address yet"
    );
    let text = inventory(&routed);
    assert!(
        text.contains("host=198.51.100.7 mac=-"),
        "a routed frame must not attribute the router MAC, got:\n{text}"
    );
}

#[test]
fn scan_resource_diagnostics_report_the_timing_preset() {
    let args = [
        "--output",
        "json",
        "--resource-diagnostics",
        "network",
        "scan",
        "127.0.0.1",
        "--connect",
        "--ports",
        "1",
        "--timing",
        "fast",
    ];
    let output = run(&args);
    let text = assert_success(&output, &args);
    let report: serde_json::Value = serde_json::from_str(&text).expect("JSON report");
    let settings = report["resources"]["settings"]
        .as_array()
        .expect("settings");
    let value = |name: &str| {
        settings
            .iter()
            .find(|setting| setting["name"] == name)
            .map(|setting| setting["value"].clone())
    };
    assert_eq!(value("--max-in-flight"), Some(serde_json::json!(16)));
    assert_eq!(value("--timeout-ms"), Some(serde_json::json!(500)));
}

#[test]
fn passive_inventory_reports_only_observed_hosts_and_ports() {
    let capture = capture_path("dns-response.pcap");
    let capture = capture.to_string_lossy().into_owned();
    let args = ["--output", "json", "analyze", "inventory", capture.as_str()];
    let output = run(&args);
    let text = assert_success(&output, &args);
    let report: serde_json::Value = serde_json::from_str(&text).expect("JSON report");
    assert_eq!(report["command"], "inventory");
    let hosts = report["result"]["hosts"].as_array().expect("hosts");
    assert_eq!(hosts.len(), 2);
    let server = hosts
        .iter()
        .find(|host| host["address"] == "192.0.2.53")
        .expect("DNS server host");
    assert_eq!(server["frames_sent"], 1);
    assert_eq!(server["observed_ports"][0]["transport"], "udp");
    assert_eq!(server["observed_ports"][0]["port"], 53);
    assert!(
        server["protocols"]
            .as_array()
            .unwrap()
            .iter()
            .any(|protocol| protocol == "dns")
    );
}

fn first_frame(capture: &str) -> packetcraftr_core::frame::Frame {
    let source = std::fs::File::open(capture_path(capture)).unwrap();
    packetcraftr_core::capture_file::Reader::with_limits(source, Default::default())
        .unwrap()
        .next_frame()
        .unwrap()
        .unwrap()
}

fn little_endian_pcapng(
    frame: &packetcraftr_core::frame::Frame,
) -> packetcraftr_core::capture_file::Writer<Vec<u8>> {
    use packetcraftr_core::capture_file::{Endianness, PcapNgOptions, Writer};

    let mut writer = Writer::pcapng_with_options(
        Vec::new(),
        PcapNgOptions {
            endianness: Endianness::Little,
            ..Default::default()
        },
    )
    .unwrap();
    writer.add_interface(frame.link_type).unwrap();
    writer
}

fn untimed_pcapng_block(frame: &packetcraftr_core::frame::Frame) -> Vec<u8> {
    let padding = [0; 3];
    let pad = &padding[..frame.bytes().len().next_multiple_of(4) - frame.bytes().len()];
    let block_size = 16 + u32::try_from(frame.bytes().len() + pad.len()).unwrap();
    [
        &3_u32.to_le_bytes()[..],
        &block_size.to_le_bytes(),
        &frame.original_length().to_le_bytes(),
        frame.bytes(),
        pad,
        &block_size.to_le_bytes(),
    ]
    .concat()
}

fn inventory_result(path: &Path, selection: &[&str]) -> serde_json::Value {
    let args = [
        &[
            "--output",
            "json",
            "analyze",
            "inventory",
            path.to_str().unwrap(),
        ][..],
        selection,
    ]
    .concat();
    let text = assert_success(&run(&args), &args);
    serde_json::from_str::<serde_json::Value>(&text).unwrap()["result"].clone()
}

#[test]
fn passive_inventory_counts_untimed_pcapng_frames() {
    let frame = first_frame("dns-response.pcap");
    let mut writer = little_endian_pcapng(&frame);
    let packet_block_size = writer.encoded_frame_size(&frame).unwrap();
    writer.write_frame(&frame).unwrap();
    writer.write_frame(&frame).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let timed = dir.path().join("timed.pcapng");
    let mixed = dir.path().join("mixed.pcapng");
    let mut capture = writer.into_inner();
    std::fs::write(&timed, &capture).unwrap();

    capture.truncate(capture.len() - packet_block_size);
    capture.extend(untimed_pcapng_block(&frame));
    std::fs::write(&mixed, &capture).unwrap();

    let expected = inventory_result(&timed, &[]);
    assert_eq!(expected["frames_read"], 2);
    assert_eq!(inventory_result(&mixed, &[]), expected);
    assert_eq!(
        inventory_result(&mixed, &["--filter", "udp.stream == 0"]),
        expected
    );
    assert_eq!(
        inventory_result(&mixed, &["--filter", "frame.number == 2"]),
        inventory_result(&timed, &["--filter", "frame.number == 2"]),
    );
    assert_eq!(
        inventory_result(&mixed, &["--start-epoch", "0"]),
        inventory_result(&timed, &["--filter", "frame.number == 1"]),
    );

    let args = [
        "--output",
        "json",
        "analyze",
        "stats",
        mixed.to_str().unwrap(),
    ];
    assert_error(&run(&args), "packet.timestamp_unavailable");
}

#[test]
fn passive_inventory_stream_numbers_ignore_time_bounds() {
    let untimed = first_frame("protocol-coap.pcap");
    let timed = first_frame("protocol-snmp.pcap");
    assert_eq!(untimed.link_type, timed.link_type);
    let mut writer = little_endian_pcapng(&timed);
    let timed_block_size = writer.encoded_frame_size(&timed).unwrap();
    writer.write_frame(&timed).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let timed_only = dir.path().join("timed.pcapng");
    let untimed_first = dir.path().join("untimed-first.pcapng");
    let mut capture = writer.into_inner();
    std::fs::write(&timed_only, &capture).unwrap();

    let timed_block = capture.split_off(capture.len() - timed_block_size);
    capture.extend(untimed_pcapng_block(&untimed));
    capture.extend(timed_block);
    std::fs::write(&untimed_first, &capture).unwrap();

    let second_flow = inventory_result(&timed_only, &[])["hosts"].clone();
    assert_ne!(second_flow, serde_json::json!([]));
    for selection in [
        &["--filter", "udp.stream == 1"][..],
        &["--start-epoch", "0", "--filter", "udp.stream == 1"],
    ] {
        assert_eq!(
            inventory_result(&untimed_first, selection)["hosts"],
            second_flow,
            "{selection:?}"
        );
    }
}

#[test]
fn inventory_attributes_vxlan_frames_and_protocols_to_each_network() {
    let capture = capture_path("scoped-vxlan.pcap");
    let args = [
        "--output",
        "json",
        "analyze",
        "inventory",
        capture.to_str().unwrap(),
    ];
    let report: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
    let result = &report["result"];
    let hosts = result["hosts"].as_array().expect("hosts");
    let host = |address: &str| {
        hosts
            .iter()
            .find(|host| host["address"] == address)
            .unwrap()
    };
    let outer_sender = host("203.0.113.1");
    let shared_receiver = host("198.51.100.2");
    let inner_sender = host("192.0.2.1");

    assert_eq!(result["frames_read"], 2);
    assert_eq!(outer_sender["frames_sent"], 2, "outer sender frame count");
    assert_eq!(
        shared_receiver["frames_received"], 2,
        "a destination at both layers counts once per frame"
    );
    assert_eq!(
        outer_sender["observed_ports"],
        serde_json::json!([{"transport": "udp", "port": 40000}])
    );
    assert_eq!(
        outer_sender["protocols"],
        serde_json::json!(["ipv4", "udp", "vxlan"])
    );
    assert_eq!(inner_sender["frames_sent"], 2);
    assert_eq!(
        inner_sender["protocols"],
        serde_json::json!(["ethernet", "ipv4", "tcp"])
    );
    assert_eq!(
        shared_receiver["protocols"],
        serde_json::json!(["ethernet", "ipv4", "tcp", "udp", "vxlan"])
    );
    let protocols = result["protocols"].as_array().expect("protocol counts");
    for name in ["ethernet", "ipv4", "tcp", "udp", "vxlan"] {
        let protocol = protocols
            .iter()
            .find(|protocol| protocol["protocol"] == name)
            .unwrap();
        assert_eq!(protocol["frames"], 2, "{name} must count each frame once");
    }
}

#[test]
fn scope_denies_an_excluded_destination_before_route_lookup() {
    let scope =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/documents/scope.json");
    assert!(
        scope.is_file(),
        "example scope missing: {}",
        scope.display()
    );
    let scope = scope.to_string_lossy().into_owned();

    let args = ["network", "preflight", "--scope-file", scope.as_str()];
    let output = run(&args);
    let text = assert_success(&output, &args);
    assert!(
        text.contains("scope label=lab-segment digest="),
        "preflight should name the validated scope, got:\n{text}"
    );
    assert!(text.contains("permission=not_probed"), "{text}");

    let args = [
        "--output",
        "json",
        "network",
        "plan",
        "--packet",
        "ipv4(dst=192.0.2.1)/udp(dport=53)",
        "--scope-file",
        scope.as_str(),
    ];
    let output = run(&args);
    assert_eq!(output.status.code(), Some(6), "{}", stdout(&output));
    assert_error(&output, "policy.destination_not_allowed");

    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("no-such-scope.json");
    let args = [
        "--output",
        "json",
        "network",
        "plan",
        "--packet",
        "ipv4(dst=192.0.2.1)/udp(dport=53)",
        "--scope-file",
        missing.to_str().unwrap(),
    ];
    let output = run(&args);
    assert_eq!(output.status.code(), Some(5), "{}", stdout(&output));
    let envelope: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(envelope["error"]["kind"], "io");

    let args = [
        "--output",
        "json",
        "network",
        "plan",
        "--packet",
        "ipv4(dst=192.0.2.1)/udp(dport=53)",
        "--scope-file",
        directory.path().to_str().unwrap(),
    ];
    let output = run(&args);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    let envelope: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(envelope["error"]["kind"], "usage");

    let invalid = directory.path().join("invalid-scope.json");
    std::fs::write(&invalid, b"{not json").unwrap();
    let args = [
        "--output",
        "json",
        "network",
        "plan",
        "--packet",
        "ipv4(dst=192.0.2.1)/udp(dport=53)",
        "--scope-file",
        invalid.to_str().unwrap(),
    ];
    let output = run(&args);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    let envelope: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(envelope["error"]["kind"], "usage");

    let capped = directory.path().join("capped-scope.json");
    std::fs::write(
        &capped,
        br#"{"schema":"packetcraftr.scope/v1","label":"capped","allowed_destinations":["192.0.2.0/24"],"denied_destinations":["192.0.2.1/32"],"max_packets":7,"max_bytes":1024}"#,
    )
    .unwrap();
    let args = [
        "--output",
        "json",
        "--resource-diagnostics",
        "network",
        "send",
        "--packet",
        "ipv4(dst=192.0.2.1)/udp(dport=53)",
        "--max-packets",
        "100",
        "--max-bytes",
        "65536",
        "--scope-file",
        capped.to_str().unwrap(),
    ];
    let output = run(&args);
    assert_eq!(output.status.code(), Some(6), "{}", stdout(&output));
    let envelope: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    let settings = envelope["resources"]["settings"].as_array().unwrap();
    let max_packets = settings
        .iter()
        .find(|entry| entry["name"] == "--max-packets")
        .expect("max_packets setting");
    let max_bytes = settings
        .iter()
        .find(|entry| entry["name"] == "--max-bytes")
        .expect("max_bytes setting");
    assert_eq!(max_packets["value"], 7);
    assert_eq!(max_bytes["value"], 1024);
}

#[test]
fn http3_reconstructs_multiplexed_exchanges_and_hides_header_values_by_default() {
    let capture = capture_path("http3-demo.pcapng");
    let keys = capture_path("http3-demo.keys");
    let analyze = [
        "analyze",
        "http3",
        capture.to_str().unwrap(),
        "--keylog",
        keys.to_str().unwrap(),
    ];
    let args = [&["--output", "json"][..], &analyze].concat();
    let report: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
    let result = &report["result"];
    let exchanges = result["exchanges"].as_array().unwrap();
    assert_eq!(exchanges.len(), 2);
    assert_eq!(result["connections"][0]["client"]["encoder_inserts"], 1);
    assert_eq!(result["connections"][0]["transport_incomplete"], false);
    let first = &exchanges[0];
    assert_eq!(first["stream"], 0);
    let request = &first["request"]["header_sections"][0];
    assert_eq!(request["method"], "GET");
    assert_eq!(request["required_insert_count"], 1);
    assert!(
        request["fields"]
            .as_array()
            .unwrap()
            .iter()
            .all(|field| field.get("value").is_none() && field.get("value_hex").is_none())
    );
    let response = &first["response"];
    assert_eq!(response["data_frames"], 1);
    assert_eq!(response["data_bytes"], b"synthetic response body".len());
    let sections = response["header_sections"].as_array().unwrap();
    assert_eq!(sections[0]["status"], 103);
    assert_eq!(sections[1]["status"], 200);
    assert_eq!(sections[2]["kind"], "trailers");
    let redacted_trailer = &sections[2]["fields"][0];
    assert_eq!(redacted_trailer["name"], "x-test");
    assert!(redacted_trailer.get("value").is_none());
    assert!(redacted_trailer.get("value_hex").is_none());
    assert_eq!(
        exchanges[1]["response"]["header_sections"][0]["status"],
        204
    );

    let args = [
        &["--output", "ndjson"][..],
        &analyze,
        &["--stream", "0", "--include-header-values"],
    ]
    .concat();
    let stream = assert_success(&run(&args), &args);
    let events: Vec<serde_json::Value> = stream
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let [connection, exchange, terminal] = events.as_slice() else {
        panic!("expected connection, exchange and complete events")
    };
    assert_eq!(connection["event"], "http3_connection");
    assert_eq!(exchange["event"], "http3_exchange");
    let selected = &exchange["result"]["exchange"];
    let fields = selected["request"]["header_sections"][0]["fields"]
        .as_array()
        .unwrap();
    assert!(
        fields
            .iter()
            .any(|field| field["name"] == ":path" && field["value"] == "/private-demo")
    );
    let trailer = &selected["response"]["header_sections"][2]["fields"][0];
    assert_eq!(trailer["value_hex"], "ff");
    assert_eq!(terminal["event"], "complete");
    assert_eq!(terminal["result"]["summary"]["exchanges"], 1);
    assert!(!stream.contains("synthetic response body"));

    let text = assert_success(&run(&analyze), &analyze);
    assert!(text.contains("request GET offset=0"));
    assert!(text.contains("response 200"));
    assert!(!text.contains("/private-demo"));
    assert!(!text.contains("hex:ff"));
}

#[test]
fn http3_caps_rendered_application_evidence() {
    let capture = capture_path("http3-demo.pcapng");
    let keys = capture_path("http3-demo.keys");
    for format in ["json", "text"] {
        let args = [
            "--output",
            format,
            "analyze",
            "http3",
            capture.to_str().unwrap(),
            "--keylog",
            keys.to_str().unwrap(),
            "--include-header-values",
        ];
        let rendered = assert_success(&run(&args), &args);
        let evidence_bytes = if format == "json" {
            ["\"connections\"", "\"exchanges\""]
                .into_iter()
                .map(|key| {
                    let (_, tail) = rendered.split_once(key).unwrap();
                    let array = &tail[tail.find('[').unwrap()..];
                    let mut values = serde_json::Deserializer::from_str(array)
                        .into_iter::<serde::de::IgnoredAny>();
                    values.next().unwrap().unwrap();
                    array[1..values.byte_offset() - 1].trim_end().len()
                })
                .sum()
        } else {
            rendered.split_once("HTTP/3 connections=").unwrap().0.len()
        };

        let exact = evidence_bytes.to_string();
        let exact_args = [&args[..], &["--max-application-output-bytes", &exact]].concat();
        assert_eq!(assert_success(&run(&exact_args), &exact_args), rendered);

        let short = (evidence_bytes - 1).to_string();
        let short_args = [&args[..], &["--max-application-output-bytes", &short]].concat();
        let output = run(&short_args);
        let error = if format == "json" {
            assert_error(&output, "policy.denied");
            stdout(&output)
        } else {
            assert!(!output.status.success());
            assert!(stdout(&output).len() < evidence_bytes);
            String::from_utf8_lossy(&output.stderr).into_owned()
        };
        assert!(error.contains("application output exceeds --max-application-output-bytes"));
    }
}

#[test]
fn http3_honors_quic_stream_retention_override() {
    let capture = capture_path("http3-demo.pcapng");
    let keys = capture_path("http3-demo.keys");
    for (limit, data_bytes, complete) in [(32, 0, false), (64, 23, true)] {
        let limit = limit.to_string();
        let args = [
            "--output",
            "json",
            "analyze",
            "http3",
            capture.to_str().unwrap(),
            "--keylog",
            keys.to_str().unwrap(),
            "--stream",
            "0",
            "--max-quic-stream-bytes",
            &limit,
        ];
        let report: serde_json::Value =
            serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
        let response = &report["result"]["exchanges"][0]["response"];
        assert_eq!(response["data_bytes"], data_bytes);
        assert_eq!(response["complete"], complete);
        if !complete {
            assert!(
                response["issues"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|issue| issue["code"] == "stream_gap")
            );
        }
    }
}

#[test]
fn http3_streaming_summary_reports_capture_loss_separately_from_recovered_exchanges() {
    let mut capture = std::fs::read(capture_path("http3-demo.pcapng")).unwrap();
    let last_block = u32::from_le_bytes(capture[capture.len() - 4..].try_into().unwrap()) as usize;
    let original_length = capture.len() - last_block + 24;
    let field = &mut capture[original_length..original_length + 4];
    let wire_bytes = u32::from_le_bytes(field.try_into().unwrap());
    field.copy_from_slice(&(wire_bytes + 1).to_le_bytes());
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), capture).unwrap();
    let keys = capture_path("http3-demo.keys");
    let args = [
        "--output",
        "ndjson",
        "analyze",
        "http3",
        file.path().to_str().unwrap(),
        "--keylog",
        keys.to_str().unwrap(),
    ];
    let output = assert_success(&run(&args), &args);
    let records: Vec<serde_json::Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        records
            .iter()
            .any(|record| record["event"] == "http3_exchange"
                && record["result"]["exchange"]["response"]["complete"] == true)
    );
    let terminal = records.last().unwrap();
    assert_eq!(terminal["event"], "complete");
    assert_eq!(terminal["result"]["summary"]["input_incomplete"], true);
}

fn sourced_tcp_packet(
    server_port: u16,
    reverse: bool,
    sequence: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    use packetcraftr_core::protocol::checksum_parts;

    let (src, dst, sport, dport) = if reverse {
        ([192, 0, 2, 2], [192, 0, 2, 1], server_port, 40000u16)
    } else {
        ([192, 0, 2, 1], [192, 0, 2, 2], 40000u16, server_port)
    };
    let mut wire = vec![0u8; 40];
    wire[0] = 0x45;
    wire[2..4].copy_from_slice(&u16::try_from(40 + payload.len()).unwrap().to_be_bytes());
    wire[8] = 64;
    wire[9] = 6;
    wire[12..16].copy_from_slice(&src);
    wire[16..20].copy_from_slice(&dst);
    wire[20..22].copy_from_slice(&sport.to_be_bytes());
    wire[22..24].copy_from_slice(&dport.to_be_bytes());
    wire[24..28].copy_from_slice(&sequence.to_be_bytes());
    if flags & 0x10 != 0 {
        wire[28..32].copy_from_slice(&(if reverse { 101u32 } else { 501 }).to_be_bytes());
    }
    wire[32] = 0x50;
    wire[33] = flags;
    wire[34..36].copy_from_slice(&65535u16.to_be_bytes());
    wire.extend_from_slice(payload);
    let length = u16::try_from(wire.len() - 20).unwrap().to_be_bytes();
    let sum = checksum_parts(&[&src, &dst, &[0, 6], &length, &wire[20..]]);
    wire[36..38].copy_from_slice(&sum.to_be_bytes());
    let sum = checksum_parts(&[&wire[..20]]);
    wire[10..12].copy_from_slice(&sum.to_be_bytes());
    wire
}

fn sourced_ipv4_capture(frames: Vec<Vec<u8>>) -> tempfile::NamedTempFile {
    sourced_ipv4_capture_at(
        frames
            .into_iter()
            .enumerate()
            .map(|(index, bytes)| (index as u64, bytes)),
    )
}

fn sourced_ipv4_capture_at(
    frames: impl IntoIterator<Item = (u64, Vec<u8>)>,
) -> tempfile::NamedTempFile {
    use packetcraftr_core::capture_file::{Format, Writer};
    use packetcraftr_core::frame::{Frame, LinkType};
    use std::time::{Duration, UNIX_EPOCH};

    let capture = tempfile::NamedTempFile::new().unwrap();
    let mut writer = Writer::new(capture.reopen().unwrap(), Format::Pcap, LinkType::IPV4).unwrap();
    for (timestamp, bytes) in frames {
        let frame = Frame::new(
            Some(UNIX_EPOCH + Duration::from_secs(timestamp)),
            LinkType::IPV4,
            bytes,
        )
        .unwrap();
        writer.write_frame(&frame).unwrap();
    }
    writer.flush().unwrap();
    capture
}

fn ipv4_fragment_packet(
    endpoints: (u8, u8),
    protocol: u8,
    id: u16,
    fragment: u16,
    payload: &[u8],
) -> Vec<u8> {
    use packetcraftr_core::protocol::checksum_parts;

    let mut wire = vec![0u8; 20];
    wire[0] = 0x45;
    wire[2..4].copy_from_slice(&u16::try_from(20 + payload.len()).unwrap().to_be_bytes());
    wire[4..6].copy_from_slice(&id.to_be_bytes());
    wire[6..8].copy_from_slice(&fragment.to_be_bytes());
    wire[8] = 64;
    wire[9] = protocol;
    wire[12..16].copy_from_slice(&[192, 0, 2, endpoints.0]);
    wire[16..20].copy_from_slice(&[192, 0, 2, endpoints.1]);
    let sum = checksum_parts(&[&wire]);
    wire[10..12].copy_from_slice(&sum.to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

#[test]
fn analysis_counts_nested_fragments_without_inflating_physical_counts() {
    use packetcraftr_core::{analysis, capture_file::Reader, protocol::builtin};

    let inner = ipv4_fragment_packet((3, 4), 17, 1, 0x2000, &[0; 16]);
    let capture = sourced_ipv4_capture(vec![
        ipv4_fragment_packet((1, 2), 4, 2, 0x2000, &inner[..24]),
        ipv4_fragment_packet((1, 2), 4, 2, 3, &inner[24..]),
    ]);
    let mut reader = Reader::with_limits(capture.reopen().unwrap(), Default::default()).unwrap();
    let mut options = analysis::Options::default();
    options.limits.ip.max_retained_outcomes = 1;
    let summary = analysis::run(&mut reader, builtin::registry(), &options, |_| Ok(())).unwrap();
    let report = &summary.ip_reassembly;
    assert_eq!(report.counters.ipv4.physical_fragments, summary.frames_read);
    assert_eq!(
        report.counters.ipv4.admitted_fragments,
        summary.frames_read + 1
    );
    assert_eq!(report.counters.ipv4.completed_datagrams, 1);
    assert_eq!(report.counters.ipv4.incomplete_datagrams, 1);
    assert_eq!(report.outcomes_omitted, 1);
    assert!(summary.incomplete_sources.is_empty());
    assert!(summary.input_incomplete());
}

#[test]
fn http_waits_for_a_reordered_head_request_before_framing_responses() {
    let packet = |reverse, sequence, flags, payload: &[u8]| {
        sourced_tcp_packet(80, reverse, sequence, flags, payload)
    };
    let head = b"HEAD /metadata HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let get = b"GET /data HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let metadata = b"HTTP/1.1 200 OK\r\nContent-Length: 777\r\n\r\n";
    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let capture = sourced_ipv4_capture(vec![
        packet(false, 100, 2, &[]),
        packet(true, 500, 18, &[]),
        packet(false, 101, 16, &[]),
        packet(false, 101, 24, &head[..10]),
        packet(true, 501, 24, metadata),
        packet(false, 101 + head.len() as u32, 24, get),
        packet(true, 501 + metadata.len() as u32, 24, data),
        packet(false, 111, 24, &head[10..]),
    ]);
    let args = [
        "--output",
        "json",
        "analyze",
        "http",
        capture.path().to_str().unwrap(),
    ];
    let result: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
    let messages = result["result"]["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 4, "{result}");
    for (method, length) in [("HEAD", 0), ("GET", 2)] {
        let request = messages
            .iter()
            .find(|message| message["start"]["method"] == method)
            .unwrap();
        let response = messages
            .iter()
            .find(|message| message["request"] == request["index"])
            .unwrap();
        assert_eq!(response["status"], "complete", "{response}");
        assert_eq!(response["body_bytes"], length, "{response}");
        let frame = if method == "HEAD" { 5 } else { 7 };
        let sources = response["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 1, "{response}");
        assert_eq!(sources[0]["number"], frame, "{response}");
    }
    assert_eq!(
        result["result"]["summary"]["responses_without_request"], 0,
        "{result}"
    );
}

#[test]
fn http_uses_capture_timestamps_for_responses_seen_before_requests() {
    let packet = |reverse, sequence, flags, payload: &[u8]| {
        sourced_tcp_packet(80, reverse, sequence, flags, payload)
    };
    let head = b"HEAD /metadata HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let get = b"GET /data HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let metadata = b"HTTP/1.1 200 OK\r\nContent-Length: 777\r\n\r\n";
    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    for request_time in [3, 5] {
        let capture = sourced_ipv4_capture_at([
            (0, packet(false, 100, 2, &[])),
            (1, packet(true, 500, 18, &[])),
            (2, packet(false, 101, 16, &[])),
            (5, packet(true, 501, 24, metadata)),
            (6, packet(true, 501 + metadata.len() as u32, 24, data)),
            (request_time, packet(false, 101, 24, head)),
            (
                request_time + 1,
                packet(false, 101 + head.len() as u32, 24, get),
            ),
        ]);
        let args = [
            "--output",
            "json",
            "analyze",
            "http",
            capture.path().to_str().unwrap(),
        ];
        let report: serde_json::Value =
            serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
        let result = &report["result"];
        let messages = result["messages"].as_array().unwrap();
        if request_time == 3 {
            assert_eq!(result["summary"]["requests_without_final_response"], 0);
            assert_eq!(result["summary"]["responses_without_request"], 0);
            for (method, length) in [("HEAD", 0), ("GET", 2)] {
                let request = messages
                    .iter()
                    .find(|m| m["start"]["method"] == method)
                    .unwrap();
                let response = messages
                    .iter()
                    .find(|m| m["request"] == request["index"])
                    .unwrap();
                assert_eq!(response["status"], "complete", "{response}");
                assert_eq!(response["body_bytes"], length, "{response}");
            }
        } else {
            let response = messages
                .iter()
                .find(|m| m["start"]["type"] == "response")
                .unwrap();
            assert!(response["request"].is_null(), "{response}");
            assert_eq!(response["status"], "incomplete", "{response}");
            assert_eq!(
                response["error"],
                "request and response capture order is ambiguous"
            );
        }
    }
}

#[test]
fn http_unpaired_bodyless_response_does_not_block_a_later_exchange() {
    let packet = |reverse, sequence, flags, payload: &[u8]| {
        sourced_tcp_packet(80, reverse, sequence, flags, payload)
    };
    let older = b"HTTP/1.1 304 Not Modified\r\n\r\n";
    let request = b"GET /data HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let capture = sourced_ipv4_capture(vec![
        packet(false, 100, 2, &[]),
        packet(true, 500, 18, &[]),
        packet(false, 101, 16, &[]),
        packet(true, 501, 24, older),
        packet(false, 101, 24, &request[..10]),
        packet(true, 501 + older.len() as u32, 24, response),
        packet(false, 111, 24, &request[10..]),
    ]);
    let args = [
        "--output",
        "json",
        "analyze",
        "http",
        capture.path().to_str().unwrap(),
    ];
    let report: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
    let result = &report["result"];
    let messages = result["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 3, "{result}");
    let request = messages
        .iter()
        .find(|message| message["start"]["method"] == "GET")
        .unwrap();
    let older = messages
        .iter()
        .find(|message| message["start"]["status"] == 304)
        .unwrap();
    let response = messages
        .iter()
        .find(|message| message["start"]["status"] == 200)
        .unwrap();
    assert!(older["request"].is_null(), "{older}");
    assert_eq!(older["status"], "complete", "{older}");
    assert_eq!(older["sources"][0]["number"], 4, "{older}");
    assert_eq!(response["request"], request["index"], "{response}");
    assert_eq!(response["status"], "complete", "{response}");
    assert_eq!(response["body_bytes"], 2, "{response}");
    assert_eq!(response["sources"][0]["number"], 6, "{response}");
    assert_eq!(
        result["summary"]["responses_without_request"], 1,
        "{result}"
    );
    assert_eq!(
        result["summary"]["requests_without_final_response"], 0,
        "{result}"
    );
}

#[test]
fn http_frames_an_ambiguous_continue_without_losing_the_final_response() {
    let packet = |reverse, sequence, flags, payload: &[u8]| {
        sourced_tcp_packet(80, reverse, sequence, flags, payload)
    };
    let request =
        b"POST /data HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n";
    let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let capture = sourced_ipv4_capture_at([
        (0, packet(false, 100, 2, &[])),
        (1, packet(true, 500, 18, &[])),
        (2, packet(false, 101, 16, &[])),
        (3, packet(true, 501, 24, interim)),
        (3, packet(false, 101, 24, request)),
        (4, packet(false, 101 + request.len() as u32, 24, b"hi")),
        (5, packet(true, 501 + interim.len() as u32, 24, response)),
    ]);
    let args = [
        "--output",
        "json",
        "analyze",
        "http",
        capture.path().to_str().unwrap(),
    ];
    let report: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
    let result = &report["result"];
    let messages = result["messages"].as_array().unwrap();
    let request = messages
        .iter()
        .find(|message| message["start"]["method"] == "POST")
        .unwrap();
    let interim = messages
        .iter()
        .find(|message| message["start"]["status"] == 100)
        .unwrap();
    let response = messages
        .iter()
        .find(|message| message["start"]["status"] == 200)
        .unwrap_or_else(|| panic!("missing final response in {result}"));
    assert!(interim["request"].is_null(), "{interim}");
    assert_eq!(interim["status"], "complete", "{interim}");
    assert_eq!(response["request"], request["index"], "{response}");
    assert_eq!(response["status"], "complete", "{response}");
    assert_eq!(result["summary"]["requests_without_final_response"], 0);
}

#[test]
fn http_deferral_limits_preserve_an_incomplete_response() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 256\r\n\r\n";
    let body = [b'x'; 128];
    let capture = sourced_ipv4_capture(vec![
        sourced_tcp_packet(80, true, 501, 24, head),
        sourced_tcp_packet(80, true, 501 + head.len() as u32, 24, &body),
        sourced_tcp_packet(80, true, 501 + (head.len() + body.len()) as u32, 24, &body),
    ]);
    for (flag, limit) in [
        ("--max-application-buffer-bytes", "64"),
        ("--max-application-source-spans", "1"),
    ] {
        let args = [
            "--output",
            "json",
            "analyze",
            "http",
            capture.path().to_str().unwrap(),
            flag,
            limit,
        ];
        let report: serde_json::Value =
            serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
        let result = &report["result"];
        let messages = result["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 1, "{result}");
        let response = &messages[0];
        assert_eq!(response["start"]["status"], 200, "{response}");
        assert_eq!(response["status"], "incomplete", "{response}");
        assert!(response["framing"].is_null(), "{response}");
        assert_eq!(response["body_bytes"], 0, "{response}");
        assert_eq!(
            response["sources"].as_array().unwrap().len(),
            1,
            "{response}"
        );
        assert_eq!(
            result["summary"]["responses_without_request"], 1,
            "{result}"
        );
    }
}

#[test]
fn http_response_only_no_content_completes_at_end_of_capture() {
    let capture = sourced_ipv4_capture(vec![sourced_tcp_packet(
        80,
        true,
        501,
        24,
        b"HTTP/1.1 204 No Content\r\n\r\n",
    )]);
    let args = [
        "--output",
        "json",
        "analyze",
        "http",
        capture.path().to_str().unwrap(),
    ];
    let report: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
    let result = &report["result"];
    let messages = result["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1, "{result}");
    let response = &messages[0];
    assert_eq!(response["start"]["status"], 204, "{response}");
    assert_eq!(response["status"], "complete", "{response}");
    assert_eq!(response["framing"]["type"], "none", "{response}");
    assert_eq!(response["body_bytes"], 0, "{response}");
    assert!(response["request"].is_null(), "{response}");
    assert_eq!(
        result["summary"]["responses_without_request"], 1,
        "{result}"
    );
}

#[test]
fn http_deferred_connect_response_stops_parsing_tunnel_bytes() {
    let packet = |reverse, sequence, flags, payload: &[u8]| {
        sourced_tcp_packet(80, reverse, sequence, flags, payload)
    };
    let connect = b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let mut last = connect[10..].to_vec();
    last.extend_from_slice(b"GET /tunneled HTTP/1.1\r\n\r\n");
    for status in [200, 204] {
        let response =
            format!("HTTP/1.1 {status} Connected\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n");
        let capture = sourced_ipv4_capture(vec![
            packet(false, 100, 2, &[]),
            packet(true, 500, 18, &[]),
            packet(false, 101, 16, &[]),
            packet(false, 101, 24, &connect[..10]),
            packet(true, 501, 24, response.as_bytes()),
            packet(false, 111, 24, &last),
        ]);
        let args = [
            "--output",
            "json",
            "analyze",
            "http",
            capture.path().to_str().unwrap(),
        ];
        let result: serde_json::Value =
            serde_json::from_str(&assert_success(&run(&args), &args)).unwrap();
        let messages = result["result"]["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 2, "{result}");
        let request = messages
            .iter()
            .find(|message| message["start"]["method"] == "CONNECT")
            .unwrap();
        let response = messages
            .iter()
            .find(|message| message["request"] == request["index"])
            .unwrap();
        assert_eq!(response["start"]["status"], status, "{response}");
        assert_eq!(response["status"], "upgrade", "{response}");
        assert_eq!(response["framing"]["type"], "tunnel", "{response}");
        assert_eq!(
            result["result"]["summary"]["upgraded_connections"], 1,
            "{result}"
        );
    }
}

#[test]
fn dns_transactions_follow_first_captured_bytes_not_completion_order() {
    let segment = |reverse, sequence, flags, payload: &[u8]| {
        sourced_tcp_packet(53, reverse, sequence, flags, payload)
    };
    let query = b"\x00\x1d\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let mut response = query.to_vec();
    response[4..6].copy_from_slice(&0x8180u16.to_be_bytes());
    for (response_started_first, later_retry) in [(true, false), (false, false), (false, true)] {
        let mut frames = vec![
            segment(false, 100, 2, &[]),
            segment(true, 500, 18, &[]),
            segment(false, 101, 16, &[]),
        ];
        if response_started_first {
            frames.extend([
                segment(true, 501, 24, &response[..10]),
                segment(false, 101, 24, query),
                segment(true, 511, 24, &response[10..]),
            ]);
        } else if later_retry {
            frames.extend([
                segment(false, 101, 24, query),
                segment(true, 501, 24, &response[..10]),
                segment(false, 101 + query.len() as u32, 24, query),
                segment(true, 511, 24, &response[10..]),
            ]);
        } else {
            frames.extend([
                segment(false, 101, 24, &query[..10]),
                segment(true, 501, 24, &response),
                segment(false, 111, 24, &query[10..]),
            ]);
        }
        let capture = sourced_ipv4_capture(frames);
        let args = [
            "--output",
            "json",
            "analyze",
            "dns",
            capture.path().to_str().unwrap(),
        ];
        let output = run(&args);
        let result: serde_json::Value =
            serde_json::from_str(&assert_success(&output, &args)).unwrap();
        let transactions = result["result"]["transactions"].as_array().unwrap();
        let statuses: Vec<_> = transactions
            .iter()
            .map(|t| t["status"].as_str().unwrap())
            .collect();
        if response_started_first {
            assert_eq!(statuses.len(), 2, "{result}");
            assert!(
                statuses.contains(&"orphan_response") && statuses.contains(&"unanswered"),
                "{result}"
            );
        } else if later_retry {
            assert_eq!(statuses, ["matched", "unanswered"], "{result}");
            assert_eq!(
                transactions[0]["queries"],
                serde_json::json!([1]),
                "{result}"
            );
            assert_eq!(
                transactions[1]["queries"],
                serde_json::json!([2]),
                "{result}"
            );
        } else {
            assert_eq!(statuses, ["matched"], "{result}");
            assert_eq!(
                transactions[0]["first_query_latency"]["negative"], true,
                "{result}"
            );
        }
    }
}

#[test]
fn dns_does_not_classify_an_older_fragmented_response_as_a_duplicate() {
    fn datagram(reverse: bool) -> Vec<u8> {
        let (source, destination, flags) = if reverse {
            (53u16, 40000u16, 0x8180u16)
        } else {
            (40000u16, 53u16, 0x0100u16)
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&source.to_be_bytes());
        bytes.extend_from_slice(&destination.to_be_bytes());
        bytes.extend_from_slice(&37u16.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0x12, 0x34]);
        bytes.extend_from_slice(&flags.to_be_bytes());
        bytes.extend_from_slice(
            b"\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
        );
        bytes
    }
    let packet = |reverse: bool, id: u16, fragment: u16, payload: &[u8]| {
        ipv4_fragment_packet(
            if reverse { (2, 1) } else { (1, 2) },
            17,
            id,
            fragment,
            payload,
        )
    };
    let response = datagram(true);
    let capture = sourced_ipv4_capture(vec![
        packet(true, 1, 0x2000, &response[..16]),
        packet(false, 2, 0, &datagram(false)),
        packet(true, 3, 0, &response),
        packet(true, 1, 2, &response[16..]),
        packet(true, 4, 0, &response),
    ]);
    let args = [
        "--output",
        "ndjson",
        "analyze",
        "dns",
        capture.path().to_str().unwrap(),
    ];
    let output = assert_success(&run(&args), &args);
    let records: Vec<serde_json::Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let events: Vec<_> = records
        .iter()
        .filter_map(|record| match record["event"].as_str() {
            Some("dns_message" | "dns_transaction") => record["event"].as_str(),
            _ => None,
        })
        .collect();
    assert_eq!(
        events,
        [
            "dns_message",
            "dns_message",
            "dns_message",
            "dns_message",
            "dns_transaction",
            "dns_transaction",
            "dns_transaction"
        ],
        "{output}"
    );
    let transactions: Vec<_> = records
        .iter()
        .filter(|record| record["event"] == "dns_transaction")
        .map(|record| &record["result"])
        .collect();
    assert_eq!(transactions[0]["status"], "orphan_response", "{output}");
    assert_eq!(transactions[1]["status"], "matched", "{output}");
    assert_eq!(transactions[2]["status"], "duplicate_response", "{output}");
    assert_eq!(
        transactions[2]["original_response"], transactions[1]["response"],
        "{output}"
    );
}

#[test]
fn scenario_labels_match_generated_frames_and_timestamps() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let scenario =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/documents/scenario.json");
    let capture = dir.path().join("scenario.pcapng");
    let labels = dir.path().join("labels.json");
    let args = [
        "packet",
        "scenario-build",
        scenario.to_str().unwrap(),
        "--write",
        capture.to_str().unwrap(),
        "--labels",
        labels.to_str().unwrap(),
        "--link-type",
        "ethernet",
    ];
    assert_success(&run(&args), &args);
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&labels).unwrap()).unwrap();
    let labels = document["frames"].as_array().unwrap();
    let frames = packetcraftr_core::capture_file::Reader::with_limits(
        std::fs::File::open(&capture).unwrap(),
        Default::default(),
    )
    .unwrap()
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
    assert_eq!(frames.len(), labels.len());
    assert!(frames.len() > 1);
    for (index, (frame, label)) in frames.iter().zip(labels).enumerate() {
        assert_eq!(label["frame"], index + 1);
        assert_eq!(
            label["sha256"],
            packetcraftr_core::field::hex::compact_hex(&Sha256::digest(frame.bytes()))
        );
        assert_eq!(label["captured_bytes"], frame.bytes().len());
        assert_eq!(
            label["timestamp_offset_ms"].as_u64().unwrap() as u128,
            frame
                .timestamp
                .unwrap()
                .duration_since(frames[0].timestamp.unwrap())
                .unwrap()
                .as_millis()
        );
    }
}

#[test]
fn scenario_build_rejects_aliased_outputs_before_publishing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    let scenario =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/documents/scenario.json");
    let capture = dir.path().join("scenario.pcapng");
    let labels = dir.path().join("sub/../scenario.pcapng");
    let build = |capture: &Path, labels: &Path| {
        run(&[
            OsStr::new("packet"),
            OsStr::new("scenario-build"),
            scenario.as_os_str(),
            OsStr::new("--write"),
            capture.as_os_str(),
            OsStr::new("--labels"),
            labels.as_os_str(),
            OsStr::new("--link-type"),
            OsStr::new("ethernet"),
        ])
    };
    let output = build(&capture, &labels);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(!capture.exists());

    #[cfg(any(windows, target_os = "macos"))]
    for (left, right) in [
        ("Scenario.pcapng", "scenario.pcapng"),
        ("\u{e9}.pcapng", "e\u{301}.pcapng"),
        ("\u{df}.pcapng", "ss.pcapng"),
    ] {
        let left = dir.path().join(left);
        let right = dir.path().join(right);
        std::fs::write(&left, b"").unwrap();
        let aliases = right.try_exists().unwrap();
        std::fs::remove_file(&left).unwrap();
        let output = build(&left, &right);
        if aliases {
            assert_eq!(output.status.code(), Some(2), "{output:?}");
            assert!(!left.exists() && !right.exists());
        } else {
            assert!(output.status.success(), "{output:?}");
            assert!(left.exists() && right.exists());
        }
    }
}

#[test]
fn defender_view_rejects_metadata_over_the_retention_budget() {
    let capture = capture_path("tls-handshake.pcapng");
    let path = capture.to_str().unwrap();
    let args = ["analyze", "defender-view", path];
    let report = assert_success(&run(&args), &args);
    assert!(report.lines().any(|line| line.starts_with("alpn ")));
    assert!(
        report
            .lines()
            .any(|line| line.starts_with("selected_version "))
    );
    assert!(report.lines().any(|line| line.starts_with("cipher_suite ")));
    for budget in ["1", "610"] {
        let limited = run(&[
            "analyze",
            "defender-view",
            path,
            "--max-metadata-bytes",
            budget,
        ]);
        assert!(!limited.status.success());
        assert!(String::from_utf8_lossy(&limited.stderr).contains("--max-metadata-bytes"));
        assert!(limited.stdout.is_empty());
    }
}

#[test]
fn tcp_vantage_counts_only_planned_tuples_and_attempts() {
    let dir = tempfile::tempdir().unwrap();
    let capture = dir.path().join("scenario.pcapng");
    let labels = dir.path().join("labels.json");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let scenario = root.join("examples/documents/scenario.json");
    let build_args: Vec<std::ffi::OsString> = vec![
        "packet".into(),
        "scenario-build".into(),
        scenario.into_os_string(),
        "--write".into(),
        capture.clone().into_os_string(),
        "--labels".into(),
        labels.into_os_string(),
        "--link-type".into(),
        "ethernet".into(),
    ];
    assert_success(&run(&build_args), &build_args);

    let planned: Vec<std::ffi::OsString> = vec![
        "analyze".into(),
        "tcp-vantage".into(),
        capture.clone().into_os_string(),
        "--base-sequence".into(),
        "1000".into(),
        "--source".into(),
        "192.0.2.10:40000".into(),
        "--endpoint".into(),
        "198.51.100.20:443".into(),
        "--variants".into(),
        "1".into(),
        "--repeats".into(),
        "3".into(),
    ];
    let text = assert_success(&run(&planned), &planned);
    assert!(text.contains("syn_observations=3"), "{text}");
    assert!(text.contains("distinct_attempts=1"), "{text}");

    let mut max_variants = planned.clone();
    let count = max_variants
        .iter()
        .position(|arg| arg == "--variants")
        .unwrap()
        + 1;
    max_variants[count] = "1048576".into();
    let text = assert_success(&run(&max_variants), &max_variants);
    assert!(text.contains("syn_observations=3"), "{text}");
    max_variants[count] = "1048577".into();
    let over_limit = run(&max_variants);
    assert_eq!(over_limit.status.code(), Some(2), "{over_limit:?}");
    assert!(String::from_utf8_lossy(&over_limit.stderr).contains("--variants"));

    let unplanned: Vec<std::ffi::OsString> = planned
        .iter()
        .map(|arg| {
            if arg == "198.51.100.20:443" {
                "198.51.100.20:444".into()
            } else {
                arg.clone()
            }
        })
        .collect();
    let text = assert_success(&run(&unplanned), &unplanned);
    assert!(text.contains("syn_observations=0"), "{text}");

    let wrong_source_port: Vec<std::ffi::OsString> = planned
        .iter()
        .map(|arg| {
            if arg == "192.0.2.10:40000" {
                "192.0.2.10:40001".into()
            } else {
                arg.clone()
            }
        })
        .collect();
    let text = assert_success(&run(&wrong_source_port), &wrong_source_port);
    assert!(text.contains("syn_observations=0"), "{text}");
}

#[test]
fn bundled_example_verifies_its_published_sources() {
    let documents = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/documents");
    let bundle = documents.join("bundle.json");
    let scan = documents.join("output-scan-success.json");
    let differential = documents.join("output-differential-success.json");
    let args = [
        OsStr::new("analyze"),
        OsStr::new("bundle-verify"),
        bundle.as_os_str(),
        scan.as_os_str(),
        differential.as_os_str(),
    ];
    let text = assert_success(&run(&args), &args);
    assert!(text.contains("matched=2 unverified_sources=0"), "{text}");
}

#[test]
fn gated_retest_uses_report_evidence_and_lists_other_finished_results() {
    let documents = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/documents");
    let hunt = documents.join("output-hunt-success.json");
    let stats = documents.join("output-stats-success.json");
    let dir = tempfile::tempdir().unwrap();
    let journal = dir.path().join("journal.json");
    let html = dir.path().join("report.html");
    let bundle = dir.path().join("bundle.json");
    let run_text = |command: &str, arguments: &[&OsStr]| {
        let args = [&[OsStr::new("analyze"), OsStr::new(command)][..], arguments].concat();
        assert_success(&run(&args), &args)
    };
    let text = run_text(
        "journal-build",
        &[
            OsStr::new("--journal"),
            journal.as_os_str(),
            OsStr::new("--label"),
            OsStr::new("mixed-evidence"),
            hunt.as_os_str(),
            stats.as_os_str(),
        ],
    );
    assert!(text.contains("records=2"), "{text}");
    run_text(
        "report",
        &[
            hunt.as_os_str(),
            OsStr::new("--journal"),
            journal.as_os_str(),
            OsStr::new("--html"),
            html.as_os_str(),
            OsStr::new("--bundle"),
            bundle.as_os_str(),
        ],
    );
    let text = run_text(
        "retest-plan",
        &[
            OsStr::new("--journal"),
            journal.as_os_str(),
            OsStr::new("--bundle"),
            bundle.as_os_str(),
            OsStr::new("--fail-on"),
            OsStr::new("critical"),
        ],
    );
    assert!(text.contains("step=1 rerun_command=hunt"), "{text}");
    assert!(text.contains("step=2 rerun_command=stats"), "{text}");
    let unsupported = run(&[
        OsStr::new("analyze"),
        OsStr::new("journal-verify"),
        journal.as_os_str(),
        hunt.as_os_str(),
        OsStr::new("--fail-on"),
        OsStr::new("info"),
    ]);
    assert_eq!(unsupported.status.code(), Some(2), "{unsupported:?}");
    assert!(String::from_utf8_lossy(&unsupported.stderr).contains("--fail-on"));
}

#[test]
fn retest_plan_verifies_an_anchored_bundle_and_orders_steps() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let journal = root.join("examples/documents/journal.json");
    let scan = root.join("examples/documents/output-scan-success.json");
    let hunt = root.join("examples/documents/output-hunt-success.json");
    let scope = root.join("examples/documents/scope-v2.json");
    let dir = tempfile::tempdir().unwrap();
    let html = dir.path().join("report.html");
    let bundle = dir.path().join("bundle.json");
    let report_args: Vec<std::ffi::OsString> = vec![
        "analyze".into(),
        "report".into(),
        scan.clone().into_os_string(),
        hunt.clone().into_os_string(),
        "--html".into(),
        html.into_os_string(),
        "--bundle".into(),
        bundle.clone().into_os_string(),
        "--journal".into(),
        journal.clone().into_os_string(),
        "--scope-file".into(),
        scope.into_os_string(),
    ];
    assert_success(&run(&report_args), &report_args);

    let args: Vec<std::ffi::OsString> = vec![
        "analyze".into(),
        "retest-plan".into(),
        "--journal".into(),
        journal.clone().into_os_string(),
        "--bundle".into(),
        bundle.clone().into_os_string(),
    ];
    let text = assert_success(&run(&args), &args);
    assert!(text.contains("bundle_anchored=true"), "{text}");
    assert!(text.contains("step=1 rerun_command=scan"), "{text}");
    assert!(text.contains("step=2 rerun_command=hunt"), "{text}");

    let mut gated = args.clone();
    gated.push("--fail-on".into());
    gated.push("high".into());
    let output = run(&gated);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(stdout(&output).contains("bundle_anchored=true"));

    let mut tampered: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&bundle).unwrap()).unwrap();
    tampered["report"]["findings"] = serde_json::json!([]);
    let tampered_bundle = dir.path().join("tampered-bundle.json");
    std::fs::write(
        &tampered_bundle,
        serde_json::to_vec_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let tampered_args: Vec<std::ffi::OsString> = vec![
        "analyze".into(),
        "retest-plan".into(),
        "--journal".into(),
        journal.clone().into_os_string(),
        "--bundle".into(),
        tampered_bundle.into_os_string(),
        "--fail-on".into(),
        "high".into(),
    ];
    let output = run(&tampered_args);
    assert_eq!(
        output.status.code(),
        Some(1),
        "tampered bundle should not pass the gate:\n{}",
        stdout(&output)
    );

    let original =
        packetcraftr_core::security::bundle::Bundle::parse(&std::fs::read(&bundle).unwrap())
            .unwrap();
    let source_list = original.report.sources.clone();
    let write_sources = |sources| {
        let mut report = original.report.clone();
        report.sources = sources;
        let replacement =
            packetcraftr_core::security::bundle::Bundle::new(report, original.scope.clone());
        std::fs::write(&bundle, serde_json::to_vec(&replacement).unwrap()).unwrap();
    };
    let scan_source = source_list
        .iter()
        .find(|entry| Path::new(&entry.path) == scan)
        .unwrap();
    let hunt_source = source_list
        .iter()
        .find(|entry| Path::new(&entry.path) == hunt)
        .unwrap();

    write_sources(vec![scan_source.clone()]);
    let output = run(&gated);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("lacks a file source for 1 journaled result")
    );
    assert!(output.stdout.is_empty());

    let changed = dir.path().join("changed.json");
    let mut contents = std::fs::read(&hunt).unwrap();
    contents.push(b' ');
    std::fs::write(&changed, contents).unwrap();
    let mut changed_source = hunt_source.clone();
    changed_source.path = changed.to_string_lossy().into_owned();
    write_sources(vec![scan_source.clone(), changed_source.clone()]);
    let output = run(&gated);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("does not match its journaled sha256")
    );
    assert!(output.stdout.is_empty());

    let mut missing_source = hunt_source.clone();
    missing_source.path = dir
        .path()
        .join("missing.json")
        .to_string_lossy()
        .into_owned();
    let empty = dir.path().join("empty.json");
    std::fs::write(&empty, b"").unwrap();
    let mut empty_source = hunt_source.clone();
    empty_source.path = empty.to_string_lossy().into_owned();
    let mut stale_scan_source = scan_source.clone();
    stale_scan_source.path = changed_source.path.clone();
    write_sources(vec![
        scan_source.clone(),
        stale_scan_source,
        missing_source,
        empty_source,
        changed_source,
        hunt_source.clone(),
    ]);
    let output = run(&gated);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(stdout(&output).contains("bundle_anchored=true"));

    write_sources(vec![
        scan_source.clone(),
        hunt_source.clone(),
        hunt_source.clone(),
    ]);
    let total_bytes =
        std::fs::metadata(&scan).unwrap().len() + std::fs::metadata(&hunt).unwrap().len();
    let mut bounded = args.clone();
    bounded.extend([
        "--fail-on".into(),
        "critical".into(),
        "--max-result-bytes".into(),
        total_bytes.to_string().into(),
    ]);
    assert_success(&run(&bounded), &bounded);
    *bounded.last_mut().unwrap() = (total_bytes - 1).to_string().into();
    let output = run(&bounded);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());

    let mut limited = args;
    limited.push("--max-result-bytes".into());
    limited.push("1".into());
    let output = run(&limited);
    assert!(!output.status.success(), "{}", stdout(&output));
    assert!(!stdout(&output).contains("retest_plan"));
}

use serde_json::Value;
use tempfile::TempDir;

fn repo_path(relative: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative);
    assert!(path.is_file(), "repo fixture missing: {}", path.display());
    path
}

#[test]
fn published_v24_json_envelopes_cover_all_fourteen_commands() {
    let dir = TempDir::new().unwrap();
    let scenario_cap = dir.path().join("scenario.pcapng");
    let scenario_labels = dir.path().join("scenario-labels.json");
    let journal_out = dir.path().join("journal.json");
    let scrubbed_out = dir.path().join("scrubbed.pcapng");
    let empty_log = dir.path().join("receptions.ndjson");
    std::fs::write(&empty_log, b"").unwrap();

    let scope = repo_path("examples/documents/scope.json");
    let scope_v2 = repo_path("examples/documents/scope-v2.json");
    let scenario = repo_path("examples/documents/scenario.json");
    let journal = repo_path("examples/documents/journal.json");
    let bundle = repo_path("examples/documents/bundle.json");
    let scan = repo_path("examples/documents/output-scan-success.json");
    let hunt = repo_path("examples/documents/output-hunt-success.json");
    let diff = repo_path("examples/documents/output-differential-success.json");
    let dns_pcap = repo_path("examples/captures/dns-response.pcap");
    let http_pcap = repo_path("examples/captures/http-stream.pcap");
    let tls_pcap = repo_path("examples/captures/tls-handshake.pcapng");

    let cases: Vec<(&str, Vec<String>)> = vec![
        (
            "preflight",
            vec![
                "network".into(),
                "preflight".into(),
                "--scope-file".into(),
                scope.display().to_string(),
            ],
        ),
        (
            "scenario-build",
            vec![
                "packet".into(),
                "scenario-build".into(),
                scenario.display().to_string(),
                "--write".into(),
                scenario_cap.display().to_string(),
                "--labels".into(),
                scenario_labels.display().to_string(),
                "--link-type".into(),
                "ethernet".into(),
            ],
        ),
        (
            "journal-build",
            vec![
                "analyze".into(),
                "journal-build".into(),
                "--label".into(),
                "v24-test".into(),
                "--journal".into(),
                journal_out.display().to_string(),
                "--scope-file".into(),
                scope_v2.display().to_string(),
                scan.display().to_string(),
                hunt.display().to_string(),
            ],
        ),
        (
            "journal-verify",
            vec![
                "analyze".into(),
                "journal-verify".into(),
                journal.display().to_string(),
                scan.display().to_string(),
                hunt.display().to_string(),
            ],
        ),
        (
            "capture-fidelity",
            vec![
                "analyze".into(),
                "capture-fidelity".into(),
                dns_pcap.display().to_string(),
                dns_pcap.display().to_string(),
            ],
        ),
        (
            "bundle-verify",
            vec![
                "analyze".into(),
                "bundle-verify".into(),
                bundle.display().to_string(),
                scan.display().to_string(),
                diff.display().to_string(),
            ],
        ),
        (
            "scrub",
            vec![
                "analyze".into(),
                "scrub".into(),
                dns_pcap.display().to_string(),
                "--write".into(),
                scrubbed_out.display().to_string(),
                "--truncate".into(),
                "128".into(),
            ],
        ),
        (
            "nat-mapping",
            vec![
                "network".into(),
                "nat-mapping".into(),
                empty_log.display().to_string(),
                "--campaign".into(),
                diff.display().to_string(),
                "--expected-source".into(),
                "192.0.2.1:40000".into(),
            ],
        ),
        (
            "tcp-vantage",
            vec![
                "analyze".into(),
                "tcp-vantage".into(),
                http_pcap.display().to_string(),
                "--base-sequence".into(),
                "100000".into(),
                "--source".into(),
                "192.0.2.10:40000".into(),
                "--endpoint".into(),
                "198.51.100.20:443".into(),
                "--variants".into(),
                "4".into(),
                "--repeats".into(),
                "3".into(),
            ],
        ),
        (
            "retest-plan",
            vec![
                "analyze".into(),
                "retest-plan".into(),
                "--journal".into(),
                journal.display().to_string(),
            ],
        ),
        (
            "findings-diff",
            vec![
                "analyze".into(),
                "findings-diff".into(),
                hunt.display().to_string(),
                hunt.display().to_string(),
            ],
        ),
        (
            "capture-diff",
            vec![
                "analyze".into(),
                "capture-diff".into(),
                dns_pcap.display().to_string(),
                http_pcap.display().to_string(),
            ],
        ),
        (
            "first-hop",
            vec![
                "analyze".into(),
                "first-hop".into(),
                dns_pcap.display().to_string(),
            ],
        ),
        (
            "defender-view",
            vec![
                "analyze".into(),
                "defender-view".into(),
                tls_pcap.display().to_string(),
            ],
        ),
    ];

    for (expected_command, tail) in cases {
        let mut args: Vec<String> = vec!["--output".into(), "json".into()];
        args.extend(tail);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = assert_success(&run(&arg_refs), &arg_refs);
        let doc: Value = serde_json::from_str(&out)
            .unwrap_or_else(|e| panic!("{expected_command} invalid json: {e}\n{out}"));
        assert_eq!(
            doc["schema"], "packetcraftr.output/v24",
            "{expected_command}"
        );
        assert_eq!(doc["command"], expected_command);
        assert_eq!(
            doc["payload_schema"],
            format!("packetcraftr.output.{expected_command}/v1")
        );
        assert_eq!(doc["mode"], "aggregate");
        assert_eq!(doc["status"], "success");
        assert!(doc["result"].is_object(), "{expected_command}");
    }
}

#[test]
fn published_v24_ndjson_streams_are_contiguous_and_complete() {
    let dir = TempDir::new().unwrap();
    let empty_log = dir.path().join("receptions.ndjson");
    std::fs::write(&empty_log, b"").unwrap();

    let journal = repo_path("examples/documents/journal.json");
    let hunt = repo_path("examples/documents/output-hunt-success.json");
    let diff = repo_path("examples/documents/output-differential-success.json");
    let dns_pcap = repo_path("examples/captures/dns-response.pcap");
    let http_pcap = repo_path("examples/captures/http-stream.pcap");
    let tls_pcap = repo_path("examples/captures/tls-handshake.pcapng");

    let cases: Vec<(&str, Vec<String>)> = vec![
        (
            "nat-mapping",
            vec![
                "network".into(),
                "nat-mapping".into(),
                empty_log.display().to_string(),
                "--campaign".into(),
                diff.display().to_string(),
                "--expected-source".into(),
                "192.0.2.1:40000".into(),
            ],
        ),
        (
            "tcp-vantage",
            vec![
                "analyze".into(),
                "tcp-vantage".into(),
                http_pcap.display().to_string(),
                "--base-sequence".into(),
                "100000".into(),
                "--source".into(),
                "192.0.2.10:40000".into(),
                "--endpoint".into(),
                "198.51.100.20:443".into(),
                "--variants".into(),
                "4".into(),
                "--repeats".into(),
                "3".into(),
            ],
        ),
        (
            "retest-plan",
            vec![
                "analyze".into(),
                "retest-plan".into(),
                "--journal".into(),
                journal.display().to_string(),
            ],
        ),
        (
            "findings-diff",
            vec![
                "analyze".into(),
                "findings-diff".into(),
                hunt.display().to_string(),
                hunt.display().to_string(),
            ],
        ),
        (
            "capture-diff",
            vec![
                "analyze".into(),
                "capture-diff".into(),
                dns_pcap.display().to_string(),
                http_pcap.display().to_string(),
            ],
        ),
        (
            "first-hop",
            vec![
                "analyze".into(),
                "first-hop".into(),
                dns_pcap.display().to_string(),
            ],
        ),
        (
            "defender-view",
            vec![
                "analyze".into(),
                "defender-view".into(),
                tls_pcap.display().to_string(),
            ],
        ),
    ];

    for (expected_command, tail) in cases {
        let mut args: Vec<String> = vec!["--output".into(), "ndjson".into()];
        args.extend(tail);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = assert_success(&run(&arg_refs), &arg_refs);
        let records: Vec<Value> = out
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(!records.is_empty(), "{expected_command}");
        for (idx, record) in records.iter().enumerate() {
            assert_eq!(record["schema"], "packetcraftr.output/v24");
            assert_eq!(record["command"], expected_command);
            assert_eq!(
                record["payload_schema"],
                format!("packetcraftr.output.{expected_command}/v1")
            );
            assert_eq!(record["mode"], "stream");
            assert_eq!(record["status"], "success");
            assert_eq!(record["seq"], idx as u64, "{expected_command} seq {idx}");
        }
        assert_eq!(
            records.last().unwrap()["event"],
            "complete",
            "{expected_command} must terminate with complete"
        );
    }
}

#[test]
fn published_v24_commands_emit_json_error_envelopes_on_invalid_arguments() {
    let cases: &[(&str, &[&str])] = &[
        ("preflight", &["network", "preflight", "--no-such-flag"]),
        (
            "scenario-build",
            &["packet", "scenario-build", "--no-such-flag"],
        ),
        (
            "journal-build",
            &["analyze", "journal-build", "--no-such-flag"],
        ),
        (
            "journal-verify",
            &["analyze", "journal-verify", "--no-such-flag"],
        ),
        (
            "capture-fidelity",
            &["analyze", "capture-fidelity", "--no-such-flag"],
        ),
        (
            "bundle-verify",
            &["analyze", "bundle-verify", "--no-such-flag"],
        ),
        ("scrub", &["analyze", "scrub", "--no-such-flag"]),
        ("nat-mapping", &["network", "nat-mapping", "--no-such-flag"]),
        ("tcp-vantage", &["analyze", "tcp-vantage", "--no-such-flag"]),
        ("retest-plan", &["analyze", "retest-plan", "--no-such-flag"]),
        (
            "findings-diff",
            &["analyze", "findings-diff", "--no-such-flag"],
        ),
        (
            "capture-diff",
            &["analyze", "capture-diff", "--no-such-flag"],
        ),
        ("first-hop", &["analyze", "first-hop", "--no-such-flag"]),
        (
            "defender-view",
            &["analyze", "defender-view", "--no-such-flag"],
        ),
    ];

    for (expected_command, tail) in cases {
        let mut args = vec!["--output", "json"];
        args.extend_from_slice(tail);
        let output = run(&args);
        assert!(!output.status.success(), "{expected_command} should fail");
        let text = stdout(&output);
        let doc: Value = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("{expected_command} error not json: {e}\n{text}"));
        assert_eq!(doc["schema"], "packetcraftr.output/v24");
        assert_eq!(doc["command"], *expected_command);
        assert_eq!(doc["mode"], "aggregate");
        assert_eq!(doc["status"], "error");
        assert!(doc["error"]["code"].is_string());
    }
}

#[test]
fn journal_build_accepts_newly_published_operational_command_json() {
    let dir = TempDir::new().unwrap();
    let dns_pcap = repo_path("examples/captures/dns-response.pcap");
    let http_pcap = repo_path("examples/captures/http-stream.pcap");

    let preflight_json = dir.path().join("preflight.json");
    let fidelity_json = dir.path().join("fidelity.json");
    let diff_json = dir.path().join("capture-diff.json");
    let journal_path = dir.path().join("ops-journal.json");

    let preflight_out = assert_success(
        &run(&["--output", "json", "network", "preflight"]),
        &["--output", "json", "network", "preflight"],
    );
    std::fs::write(&preflight_json, preflight_out.as_bytes()).unwrap();

    let fidelity_args = [
        "--output",
        "json",
        "analyze",
        "capture-fidelity",
        dns_pcap.to_str().unwrap(),
        dns_pcap.to_str().unwrap(),
    ];
    let fidelity_out = assert_success(&run(&fidelity_args), &fidelity_args);
    std::fs::write(&fidelity_json, fidelity_out.as_bytes()).unwrap();

    let diff_args = [
        "--output",
        "json",
        "analyze",
        "capture-diff",
        dns_pcap.to_str().unwrap(),
        http_pcap.to_str().unwrap(),
    ];
    let diff_out = assert_success(&run(&diff_args), &diff_args);
    std::fs::write(&diff_json, diff_out.as_bytes()).unwrap();

    let build_args = [
        "--output",
        "json",
        "analyze",
        "journal-build",
        "--label",
        "ops-v24",
        "--journal",
        journal_path.to_str().unwrap(),
        preflight_json.to_str().unwrap(),
        fidelity_json.to_str().unwrap(),
        diff_json.to_str().unwrap(),
    ];
    let build_out = assert_success(&run(&build_args), &build_args);
    let build_doc: Value = serde_json::from_str(&build_out).unwrap();
    assert_eq!(build_doc["schema"], "packetcraftr.output/v24");
    assert_eq!(build_doc["result"]["records"], 3);

    let verify_args = [
        "--output",
        "json",
        "analyze",
        "journal-verify",
        journal_path.to_str().unwrap(),
        preflight_json.to_str().unwrap(),
        fidelity_json.to_str().unwrap(),
        diff_json.to_str().unwrap(),
    ];
    let verify_out = assert_success(&run(&verify_args), &verify_args);
    let verify_doc: Value = serde_json::from_str(&verify_out).unwrap();
    assert_eq!(verify_doc["schema"], "packetcraftr.output/v24");
    assert_eq!(verify_doc["result"]["matched"], 3);
    assert_eq!(verify_doc["result"]["unverified_records"], 0);
    assert_eq!(verify_doc["result"]["valid"], true);
}

#[test]
fn migrated_commands_forward_resource_presets_and_report_diagnostics() {
    use packetcraftr_core::capture_file::{PcapNgOptions, Writer};
    use packetcraftr_core::frame::{Frame, LinkType};

    struct CaptureCase {
        name: &'static str,
        default_tail: Vec<String>,
        preset_tail: Vec<String>,
        override_tail: Vec<String>,
    }

    let dir = TempDir::new().unwrap();
    let many_interfaces = dir.path().join("many-interfaces.pcapng");
    {
        let mut writer = Writer::pcapng_with_options(
            std::fs::File::create(&many_interfaces).unwrap(),
            PcapNgOptions::default(),
        )
        .unwrap();
        for _ in 0..65 {
            writer.add_interface(LinkType::ETHERNET).unwrap();
        }
        let sample = capture_frames(&capture_path("dns-response.pcap"));
        let mut frame = Frame::new(
            Some(std::time::UNIX_EPOCH),
            LinkType::ETHERNET,
            sample[0].clone(),
        )
        .unwrap();
        frame.interface = Some(0);
        writer.write_frame(&frame).unwrap();
    }
    let capture = many_interfaces.display().to_string();

    let scrub_default = dir
        .path()
        .join("scrub-default.pcapng")
        .display()
        .to_string();
    let scrub_preset = dir.path().join("scrub-preset.pcapng").display().to_string();
    let scrub_override = dir
        .path()
        .join("scrub-override.pcapng")
        .display()
        .to_string();

    let fidelity_tail = vec![
        "analyze".into(),
        "capture-fidelity".into(),
        capture.clone(),
        capture.clone(),
    ];
    let vantage_tail = vec![
        "analyze".into(),
        "tcp-vantage".into(),
        capture.clone(),
        "--base-sequence".into(),
        "100000".into(),
        "--source".into(),
        "192.0.2.10:40000".into(),
        "--endpoint".into(),
        "198.51.100.20:443".into(),
        "--variants".into(),
        "4".into(),
        "--repeats".into(),
        "3".into(),
    ];
    let capture_cases = [
        CaptureCase {
            name: "capture-fidelity",
            default_tail: fidelity_tail.clone(),
            preset_tail: fidelity_tail.clone(),
            override_tail: fidelity_tail,
        },
        CaptureCase {
            name: "scrub",
            default_tail: vec![
                "analyze".into(),
                "scrub".into(),
                capture.clone(),
                "--write".into(),
                scrub_default,
            ],
            preset_tail: vec![
                "analyze".into(),
                "scrub".into(),
                capture.clone(),
                "--write".into(),
                scrub_preset,
            ],
            override_tail: vec![
                "analyze".into(),
                "scrub".into(),
                capture.clone(),
                "--write".into(),
                scrub_override,
            ],
        },
        CaptureCase {
            name: "tcp-vantage",
            default_tail: vantage_tail.clone(),
            preset_tail: vantage_tail.clone(),
            override_tail: vantage_tail,
        },
    ];

    let find_setting = |doc: &Value, name: &str| -> Value {
        doc["resources"]["settings"]
            .as_array()
            .unwrap_or_else(|| panic!("missing resources.settings in {doc}"))
            .iter()
            .find(|setting| setting["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("missing resource setting {name} in {doc}"))
    };

    for CaptureCase {
        name,
        default_tail,
        preset_tail,
        override_tail,
    } in capture_cases
    {
        let mut default_args = vec!["--output".to_owned(), "json".to_owned()];
        default_args.extend(default_tail);
        assert_success(&run(&default_args), &default_args);

        let mut preset_args = vec![
            "--resource-preset".to_owned(),
            "ci-v1".to_owned(),
            "--output".to_owned(),
            "json".to_owned(),
        ];
        preset_args.extend(preset_tail);
        let rejected = run(&preset_args);
        assert!(
            !rejected.status.success(),
            "{name} should reject 65 interfaces under ci-v1 preset"
        );
        let err_doc: Value = serde_json::from_slice(&rejected.stdout)
            .unwrap_or_else(|e| panic!("{name} invalid error json: {e}"));
        assert_eq!(err_doc["status"], "error", "{name}: {err_doc}");

        let mut override_args = vec![
            "--resource-preset".to_owned(),
            "ci-v1".to_owned(),
            "--output".to_owned(),
            "json".to_owned(),
            "--resource-diagnostics".to_owned(),
        ];
        override_args.extend(override_tail);
        override_args.extend(["--max-interfaces".to_owned(), "128".to_owned()]);
        let out = assert_success(&run(&override_args), &override_args);
        let doc: Value = serde_json::from_str(&out).unwrap();
        for (setting_name, expected_value, expected_source) in [
            ("--max-frames", 10_000_u64, "preset:ci-v1"),
            ("--max-bytes", 16_777_216_u64, "preset:ci-v1"),
            ("--max-encoded-bytes", 33_554_432_u64, "preset:ci-v1"),
            ("--max-decoded-bytes", 33_554_432_u64, "preset:ci-v1"),
            ("--max-frame-bytes", 1_048_576_u64, "preset:ci-v1"),
            ("--max-interfaces", 128_u64, "override"),
        ] {
            let setting = find_setting(&doc, setting_name);
            assert_eq!(setting["value"], expected_value, "{name} {setting}");
            assert_eq!(setting["source"], expected_source, "{name} {setting}");
            assert_eq!(setting["enabled"], true, "{name} {setting}");
        }
    }

    let small_result = repo_path("examples/documents/output-scan-success.json");
    let mut padded = std::fs::read(&small_result).unwrap();
    padded.resize(2_200_000, b' ');
    let large_result = dir.path().join("large-result.json");
    std::fs::write(&large_result, &padded).unwrap();

    let preset_journal = dir.path().join("preset-journal.json");
    let large_journal = dir.path().join("large-journal.json");

    let rejected_journal = dir.path().join("rejected-journal.json");
    let build_preset_reject = [
        "--resource-preset",
        "ci-v1",
        "--output",
        "json",
        "analyze",
        "journal-build",
        "--label",
        "ci-test",
        "--journal",
        rejected_journal.to_str().unwrap(),
        large_result.to_str().unwrap(),
    ];
    let rejected = run(&build_preset_reject);
    assert!(
        !rejected.status.success(),
        "journal-build should enforce ci-v1 2 MiB max-result-bytes"
    );

    let build_override = [
        "--resource-preset",
        "ci-v1",
        "--output",
        "json",
        "--resource-diagnostics",
        "analyze",
        "journal-build",
        "--label",
        "ci-test",
        "--journal",
        large_journal.to_str().unwrap(),
        "--max-result-bytes",
        "4194304",
        large_result.to_str().unwrap(),
    ];
    let build_override_doc: Value =
        serde_json::from_str(&assert_success(&run(&build_override), &build_override)).unwrap();
    let setting = find_setting(&build_override_doc, "--max-result-bytes");
    assert_eq!(setting["value"], 4_194_304_u64);
    assert_eq!(setting["source"], "override");
    assert_eq!(setting["enabled"], true);

    let build_preset = [
        "--resource-preset",
        "ci-v1",
        "--output",
        "json",
        "--resource-diagnostics",
        "analyze",
        "journal-build",
        "--label",
        "ci-small",
        "--journal",
        preset_journal.to_str().unwrap(),
        small_result.to_str().unwrap(),
    ];
    let build_preset_doc: Value =
        serde_json::from_str(&assert_success(&run(&build_preset), &build_preset)).unwrap();
    let setting = find_setting(&build_preset_doc, "--max-result-bytes");
    assert_eq!(setting["value"], 2_097_152_u64);
    assert_eq!(setting["source"], "preset:ci-v1");
    assert_eq!(setting["enabled"], true);

    let verify_preset_reject = [
        "--resource-preset",
        "ci-v1",
        "--output",
        "json",
        "analyze",
        "journal-verify",
        large_journal.to_str().unwrap(),
        large_result.to_str().unwrap(),
    ];
    let rejected = run(&verify_preset_reject);
    assert!(
        !rejected.status.success(),
        "journal-verify should enforce ci-v1 2 MiB max-result-bytes"
    );

    let verify_preset = [
        "--resource-preset",
        "ci-v1",
        "--output",
        "json",
        "--resource-diagnostics",
        "analyze",
        "journal-verify",
        preset_journal.to_str().unwrap(),
        small_result.to_str().unwrap(),
    ];
    let verify_preset_doc: Value =
        serde_json::from_str(&assert_success(&run(&verify_preset), &verify_preset)).unwrap();
    let setting = find_setting(&verify_preset_doc, "--max-result-bytes");
    assert_eq!(setting["value"], 2_097_152_u64);
    assert_eq!(setting["source"], "preset:ci-v1");
    assert_eq!(setting["enabled"], true);
}

fn run_with_stdin(args: &[impl AsRef<OsStr> + Debug], input: &[u8]) -> Output {
    use std::io::Write as _;
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("failed to spawn packetcraftr {args:?}: {error}"));
    child.stdin.take().unwrap().write_all(input).unwrap();
    child
        .wait_with_output()
        .unwrap_or_else(|error| panic!("failed to wait on packetcraftr {args:?}: {error}"))
}

#[test]
fn packet_build_infers_capture_link_type_and_honors_overrides() {
    use packetcraftr_core::capture_file::Reader;
    use packetcraftr_core::frame::LinkType;

    let inferred = run(&[
        "--output",
        "pcapng",
        "packet",
        "build",
        "--packet",
        "ipv4()/icmpv4(identifier=1)",
    ]);
    assert!(
        inferred.status.success(),
        "expected inferred pcapng build to succeed: {}",
        String::from_utf8_lossy(&inferred.stderr)
    );
    let frames = Reader::with_limits(inferred.stdout.as_slice(), Default::default())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].link_type, LinkType::IPV4);

    let inferred_pcap = run(&[
        "--output",
        "pcap",
        "packet",
        "build",
        "--packet",
        "ipv6()/icmpv6()",
    ]);
    assert!(
        inferred_pcap.status.success(),
        "expected inferred pcap build to succeed: {}",
        String::from_utf8_lossy(&inferred_pcap.stderr)
    );
    let frames = Reader::with_limits(inferred_pcap.stdout.as_slice(), Default::default())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].link_type, LinkType::IPV6);

    let overridden = run(&[
        "--output",
        "pcapng",
        "packet",
        "build",
        "--packet",
        "ipv4()/icmpv4(identifier=1)",
        "--link-type",
        "raw",
    ]);
    assert!(
        overridden.status.success(),
        "expected explicit --link-type override to succeed: {}",
        String::from_utf8_lossy(&overridden.stderr)
    );
    let frames = Reader::with_limits(overridden.stdout.as_slice(), Default::default())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].link_type, LinkType::RAW);

    let rejected = run(&["--output", "pcapng", "packet", "build", "--packet", "tcp()"]);
    assert_eq!(rejected.status.code(), Some(2), "{rejected:?}");
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(stderr.contains("tcp"), "{stderr}");
    assert!(stderr.contains("--link-type"), "{stderr}");
}

#[test]
fn packet_dissect_guards_ambiguous_hex_and_raw_ip_stdin_pipes() {
    let hex_build = run(&[
        "--output",
        "hex",
        "packet",
        "build",
        "--packet",
        "ipv4()/icmpv4(identifier=1)",
    ]);
    assert!(hex_build.status.success());

    let hex_without_flag = run_with_stdin(&["packet", "dissect"], &hex_build.stdout);
    assert_eq!(
        hex_without_flag.status.code(),
        Some(2),
        "{hex_without_flag:?}"
    );
    let stderr = String::from_utf8_lossy(&hex_without_flag.stderr);
    assert!(stderr.contains("--hex -"), "{stderr}");

    let hex_as_raw = run_with_stdin(
        &[
            "--output",
            "json",
            "packet",
            "dissect",
            "--link-type",
            "ipv4",
        ],
        &hex_build.stdout,
    );
    let report: serde_json::Value = serde_json::from_slice(&hex_as_raw.stdout)
        .unwrap_or_else(|error| panic!("{error}: {hex_as_raw:?}"));
    assert_eq!(
        report["result"]["dissection"]["length"].as_u64(),
        Some(hex_build.stdout.len() as u64),
        "explicit --link-type should decode stdin bytes literally: {report}"
    );

    let hex_with_flag = run_with_stdin(
        &["packet", "dissect", "--link-type", "ipv4", "--hex", "-"],
        &hex_build.stdout,
    );
    assert!(
        hex_with_flag.status.success(),
        "expected --hex - to succeed: {}",
        String::from_utf8_lossy(&hex_with_flag.stderr)
    );

    let raw_ipv4 = run(&[
        "--output",
        "raw",
        "packet",
        "build",
        "--packet",
        "ipv4(src=192.0.2.1,dst=198.51.100.2)/icmpv4(identifier=1)",
    ]);
    assert!(raw_ipv4.status.success());

    let raw_without_link_type = run_with_stdin(&["packet", "dissect"], &raw_ipv4.stdout);
    assert_eq!(
        raw_without_link_type.status.code(),
        Some(2),
        "{raw_without_link_type:?}"
    );
    let stderr = String::from_utf8_lossy(&raw_without_link_type.stderr);
    assert!(stderr.contains("--link-type ipv4"), "{stderr}");
    assert!(stderr.contains("files read -"), "{stderr}");

    let raw_explicit_eth = run_with_stdin(
        &["packet", "dissect", "--link-type", "ethernet"],
        &raw_ipv4.stdout,
    );
    assert!(
        raw_explicit_eth.status.success(),
        "explicit --link-type ethernet should override raw-IP guard: {}",
        String::from_utf8_lossy(&raw_explicit_eth.stderr)
    );

    let dir = tempfile::tempdir().unwrap();
    let raw_file = dir.path().join("ipv4.bin");
    std::fs::write(&raw_file, &raw_ipv4.stdout).unwrap();
    let file_default_eth = run(&["packet", "dissect", "--file", raw_file.to_str().unwrap()]);
    assert!(
        file_default_eth.status.success(),
        "--file without --link-type should preserve Ethernet default: {}",
        String::from_utf8_lossy(&file_default_eth.stderr)
    );

    let raw_ipv6 = run(&[
        "--output",
        "raw",
        "packet",
        "build",
        "--packet",
        "ipv6()/icmpv6()",
    ]);
    assert!(raw_ipv6.status.success());
    let raw_ipv6_without_link_type = run_with_stdin(&["packet", "dissect"], &raw_ipv6.stdout);
    assert_eq!(
        raw_ipv6_without_link_type.status.code(),
        Some(2),
        "{raw_ipv6_without_link_type:?}"
    );
    let stderr = String::from_utf8_lossy(&raw_ipv6_without_link_type.stderr);
    assert!(stderr.contains("--link-type ipv6"), "{stderr}");
}

#[test]
fn files_read_pcap_to_pcapng_rejection_mentions_normalize() {
    let dir = tempfile::tempdir().unwrap();
    let pcap = dir.path().join("input.pcap");
    let built = run(&[
        "--output",
        "pcap",
        "packet",
        "build",
        "--packet",
        "ipv4()/icmpv4(identifier=1)",
    ]);
    assert!(built.status.success());
    std::fs::write(&pcap, &built.stdout).unwrap();

    let output = run(&[
        "--output",
        "pcapng",
        "files",
        "read",
        pcap.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--normalize"), "{stderr}");
}

fn help_line(stderr: &str) -> &str {
    stderr
        .lines()
        .find_map(|line| line.strip_prefix("help: "))
        .unwrap_or_else(|| panic!("expected a help line:\n{stderr}"))
}

fn run_hint_commands(hint: &str, substitutions: &[(&str, &str)]) -> Vec<String> {
    let commands: Vec<&str> = hint
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|quoted| quoted.starts_with("packetcraftr "))
        .collect();
    assert!(!commands.is_empty(), "hint names no command: {hint}");
    commands
        .into_iter()
        .map(|command| {
            let args: Vec<&str> = command
                .split_whitespace()
                .skip(1)
                .map(|word| {
                    substitutions
                        .iter()
                        .find_map(|&(placeholder, value)| (word == placeholder).then_some(value))
                        .unwrap_or(word)
                })
                .collect();
            assert_success(&run(&args), &args)
        })
        .collect()
}

fn assert_hint_commands_run(hint: &str, protocol: &str) {
    run_hint_commands(hint, &[("<PROTOCOL>", protocol)]);
}

#[test]
fn packet_build_expression_field_error_points_to_runnable_reference_commands() {
    let args = ["packet", "build", "--packet", "ether()/ipv4()/tcp(port=80)"];
    let output = run(&args);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cli.expression_field"), "{stderr}");
    let hint = help_line(&stderr);
    assert!(hint.contains("reference protocols"), "{hint}");
    assert!(hint.contains("reference topics expressions"), "{hint}");
    assert_hint_commands_run(hint, "tcp");

    let json_output = run(&[
        "--output",
        "json",
        "packet",
        "build",
        "--packet",
        "ether()/ipv4()/tcp(port=80)",
    ]);
    assert_eq!(json_output.status.code(), Some(2));
    assert_error(&json_output, "cli.expression_field");
    let report: serde_json::Value =
        serde_json::from_slice(&json_output.stdout).expect("valid JSON error envelope");
    assert_eq!(
        report["error"]["remediation"].as_str(),
        Some(hint),
        "{report}"
    );
}

#[test]
fn display_filter_syntax_errors_point_to_runnable_filter_reference() {
    let capture = capture_path("dns-response.pcap");
    let capture_str = capture.to_string_lossy();
    let cases: [Vec<&str>; 3] = [
        vec![
            "analyze",
            "stats",
            capture_str.as_ref(),
            "--filter",
            "tcp port 80",
        ],
        vec![
            "packet",
            "dissect",
            "--hex",
            "00",
            "--filter",
            "tcp port 80",
        ],
        vec!["files", "read", capture_str.as_ref(), "--filter", ""],
    ];

    for args in cases {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {}", stdout(&output));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("error[cli.filter]"), "{args:?}:\n{stderr}");
        let hint = help_line(&stderr);
        assert!(
            hint.contains("reference topics filters"),
            "{args:?}: {hint}"
        );
        assert_hint_commands_run(hint, "tcp");
    }
}

#[test]
fn frame_only_stream_filter_mentions_files_read() {
    let capture = capture_path("dns-response.pcap");
    let capture_str = capture.to_string_lossy();
    let args = [
        "--output",
        "json",
        "packet",
        "dissect",
        "--hex",
        "00",
        "--filter",
        "tcp.stream == 0",
    ];
    let output = run(&args);
    assert_eq!(output.status.code(), Some(2));
    assert_error(&output, "cli.filter_unsupported_field");
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON error envelope");
    let remediation = report["error"]["remediation"]
        .as_str()
        .expect("remediation string");
    assert!(remediation.contains("files read"), "{report}");

    let without_field = run(&[
        "files",
        "read",
        capture_str.as_ref(),
        "--filter",
        "udp.stream == 0",
    ]);
    assert_success(&without_field, &["files read --filter udp.stream == 0"]);

    let with_field = run(&[
        "files",
        "read",
        capture_str.as_ref(),
        "--field",
        "frame.number",
        "--filter",
        "udp.stream == 0",
    ]);
    assert_eq!(stdout(&with_field), "frame.number\n1\n");
}

fn write_empty_pcap() -> tempfile::NamedTempFile {
    let file = tempfile::Builder::new().suffix(".pcap").tempfile().unwrap();
    let mut header = Vec::with_capacity(24);
    header.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    header.extend_from_slice(&2u16.to_le_bytes());
    header.extend_from_slice(&4u16.to_le_bytes());
    header.extend_from_slice(&0i32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&65535u32.to_le_bytes());
    header.extend_from_slice(&1u32.to_le_bytes());
    std::fs::write(file.path(), header).unwrap();
    file
}

#[test]
fn files_read_text_reports_empty_capture_and_zero_matches_on_stderr() {
    let empty = write_empty_pcap();
    let empty_path = empty.path().to_str().unwrap();

    let output = run(&["files", "read", empty_path]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty(), "{}", stdout(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("0 frames"), "{stderr}");

    let output = run(&["files", "read", empty_path, "--field", "frame.number"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), "frame.number\n");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("0 frames"), "{stderr}");

    let output = run(&["--output", "ndjson", "files", "read", empty_path]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());

    let dns = capture_path("dns-response.pcap");
    let dns_path = dns.to_str().unwrap();

    for filter in ["tcp", "tcp.stream == 0"] {
        let output = run(&["files", "read", dns_path, "--filter", filter]);
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stdout.is_empty(), "{}", stdout(&output));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("0 of 1 frame") && stderr.contains("--filter"),
            "{filter}: {stderr}"
        );
    }

    for field in ["frame.number", "tcp.stream"] {
        let output = run(&[
            "files", "read", dns_path, "--field", field, "--filter", "tcp",
        ]);
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(stdout(&output), format!("{field}\n"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("0 of 1 frame") && stderr.contains("--filter"),
            "{field}: {stderr}"
        );
    }
}

#[test]
fn quic_text_hints_keylog_only_when_missing_secrets_without_keylog() {
    let capture = capture_path("quic-demo-v1.pcap");
    let capture_str = capture.to_str().unwrap();

    let args = ["analyze", "quic", capture_str];
    let text = assert_success(&run(&args), &args);
    assert!(text.contains("missing_secrets"), "{text}");
    assert_eq!(
        text.lines()
            .filter(|line| line.contains("--keylog"))
            .count(),
        1,
        "{text}"
    );

    let keys = capture_path("quic-demo.keys");
    let with_keys = [
        "analyze",
        "quic",
        capture_str,
        "--keylog",
        keys.to_str().unwrap(),
    ];
    let decrypted = assert_success(&run(&with_keys), &with_keys);
    assert!(!decrypted.contains("--keylog"), "{decrypted}");

    let empty_keys = tempfile::NamedTempFile::new().unwrap();
    let with_empty_keys = [
        "analyze",
        "quic",
        capture_str,
        "--keylog",
        empty_keys.path().to_str().unwrap(),
    ];
    let still_missing = assert_success(&run(&with_empty_keys), &with_empty_keys);
    assert!(still_missing.contains("missing_secrets"), "{still_missing}");
    assert!(!still_missing.contains("--keylog"), "{still_missing}");
}

#[test]
fn absent_stream_and_quic_selectors_include_remediation() {
    let dns = capture_path("dns-response.pcap");
    let dns_path = dns.to_str().unwrap();

    for subcommand in ["follow", "tls", "http"] {
        let text_output = run(&["analyze", subcommand, dns_path, "--stream", "tcp:0"]);
        assert_eq!(text_output.status.code(), Some(2));
        assert!(text_output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&text_output.stderr);
        assert!(
            stderr.contains("cli.stream_not_present"),
            "{subcommand}: {stderr}"
        );
        let hint = help_line(&stderr);
        assert!(hint.contains("analyze stats"), "{subcommand}: {hint}");
        let outputs = run_hint_commands(hint, &[("<PATH>", dns_path)]);
        assert!(
            outputs.iter().any(|output| output.contains("udp stream 0")),
            "{subcommand}: {outputs:?}"
        );

        let json_output = run(&[
            "--output", "json", "analyze", subcommand, dns_path, "--stream", "tcp:0",
        ]);
        assert_eq!(json_output.status.code(), Some(2));
        assert!(json_output.stderr.is_empty());
        assert_error(&json_output, "cli.stream_not_present");
        let report: serde_json::Value = serde_json::from_slice(&json_output.stdout).unwrap();
        assert_eq!(
            report["error"]["remediation"].as_str(),
            Some(hint),
            "{subcommand}: {report}"
        );
    }

    let quic = capture_path("quic-demo-v1.pcap");
    let quic_path = quic.to_str().unwrap();

    let text_output = run(&["analyze", "quic", quic_path, "--connection", "999"]);
    assert_eq!(text_output.status.code(), Some(2));
    assert!(text_output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&text_output.stderr);
    assert!(
        stderr.contains("cli.stream_not_present")
            && stderr.contains("help:")
            && stderr.contains("--connection")
            && stderr.contains("--stream"),
        "{stderr}"
    );

    let json_output = run(&[
        "--output",
        "json",
        "analyze",
        "quic",
        quic_path,
        "--connection",
        "999",
    ]);
    assert_eq!(json_output.status.code(), Some(2));
    assert!(json_output.stderr.is_empty());
    assert_error(&json_output, "cli.stream_not_present");
    let report: serde_json::Value = serde_json::from_slice(&json_output.stdout).unwrap();
    let remediation = report["error"]["remediation"]
        .as_str()
        .expect("remediation string");
    assert!(
        remediation.contains("--connection") && remediation.contains("--stream"),
        "{remediation}"
    );
}

#[test]
fn files_read_supports_stream_filters_across_all_output_modes() {
    use packetcraftr_core::capture_file::{Format, Reader, Writer};
    use packetcraftr_core::frame::{Frame, LinkType};
    use std::io::{Cursor, Write};
    use std::process::Stdio;
    use std::time::{Duration, UNIX_EPOCH};

    let http_capture = capture_path("http-stream.pcap");
    let text = assert_success(
        &run(&[
            "files".as_ref(),
            "read".as_ref(),
            http_capture.as_os_str(),
            "--filter".as_ref(),
            "tcp.stream == 0".as_ref(),
        ]),
        &["files read text"],
    );
    assert_eq!(text.lines().count(), 7);
    assert!(text.lines().next().unwrap().starts_with("1: "));

    let dissect = assert_success(
        &run(&[
            "files".as_ref(),
            "read".as_ref(),
            http_capture.as_os_str(),
            "--filter".as_ref(),
            "tcp.stream == 0".as_ref(),
            "--dissect".as_ref(),
        ]),
        &["files read --dissect"],
    );
    assert!(dissect.contains("layers=ipv4/tcp"));

    let tree = assert_success(
        &run(&[
            "files".as_ref(),
            "read".as_ref(),
            http_capture.as_os_str(),
            "--filter".as_ref(),
            "tcp.stream == 0".as_ref(),
            "--dissect".as_ref(),
            "--tree".as_ref(),
        ]),
        &["files read --dissect --tree"],
    );
    assert!(tree.contains("1: 0: ipv4"));

    let ndjson = assert_success(
        &run(&[
            "--output".as_ref(),
            "ndjson".as_ref(),
            "files".as_ref(),
            "read".as_ref(),
            http_capture.as_os_str(),
            "--filter".as_ref(),
            "tcp.stream == 0".as_ref(),
        ]),
        &["files read ndjson"],
    );
    let ndjson_records: Vec<serde_json::Value> = ndjson
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(ndjson_records.len(), 8);
    assert_eq!(ndjson_records[0]["result"]["source_frame"], 1);
    assert_eq!(ndjson_records[7]["event"], "complete");
    assert_eq!(ndjson_records[7]["result"]["frames_read"], 7);
    assert_eq!(ndjson_records[7]["result"]["frames_matched"], 7);

    let normalized_pcapng = run(&[
        "--output".as_ref(),
        "pcapng".as_ref(),
        "files".as_ref(),
        "read".as_ref(),
        http_capture.as_os_str(),
        "--filter".as_ref(),
        "tcp.stream == 0".as_ref(),
        "--normalize".as_ref(),
    ]);
    assert!(normalized_pcapng.status.success());
    let reader = Reader::with_limits(Cursor::new(&normalized_pcapng.stdout), Default::default())
        .expect("normalized pcapng");
    assert_eq!(reader.format(), Format::PcapNg);
    assert_eq!(reader.count(), 7);

    let dir = tempfile::tempdir().unwrap();
    let multi_stream_path = dir.path().join("multi-stream.pcapng");
    let mut writer = Writer::new(
        std::fs::File::create(&multi_stream_path).unwrap(),
        Format::PcapNg,
        LinkType::IPV4,
    )
    .unwrap();
    let http_frames = capture_frames(&http_capture);
    for (index, raw) in http_frames.iter().enumerate() {
        let mut altered = raw.clone();
        // Flip stream 1 client IP from 192.0.2.1 to 192.0.2.9 and fix IPv4 header checksum.
        let frame_0 = Frame::new(
            Some(UNIX_EPOCH + Duration::from_secs((index * 2 + 1) as u64)),
            LinkType::IPV4,
            raw.clone(),
        )
        .unwrap();
        writer.write_frame(&frame_0).unwrap();

        if altered[12..16] == [192, 0, 2, 1] {
            altered[15] = 9;
        } else if altered[16..20] == [192, 0, 2, 1] {
            altered[19] = 9;
        }
        altered[10] = 0;
        altered[11] = 0;
        let mut sum: u32 = altered[..20]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u32::from(u16::from_be_bytes(*pair)))
            .sum();
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let checksum = !(sum as u16);
        altered[10..12].copy_from_slice(&checksum.to_be_bytes());
        let frame_1 = Frame::new(
            Some(UNIX_EPOCH + Duration::from_secs((index * 2 + 2) as u64)),
            LinkType::IPV4,
            altered,
        )
        .unwrap();
        writer.write_frame(&frame_1).unwrap();
    }
    drop(writer);

    let stream_1_ndjson = assert_success(
        &run(&[
            "--output".as_ref(),
            "ndjson".as_ref(),
            "files".as_ref(),
            "read".as_ref(),
            multi_stream_path.as_os_str(),
            "--filter".as_ref(),
            "tcp.stream == 1".as_ref(),
            "--dissect".as_ref(),
        ]),
        &["files read multi-stream ndjson"],
    );
    let stream_1_records: Vec<serde_json::Value> = stream_1_ndjson
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let frame_numbers: Vec<u64> = stream_1_records
        .iter()
        .filter(|entry| entry["event"] == "frame")
        .map(|entry| entry["result"]["source_frame"].as_u64().unwrap())
        .collect();
    assert_eq!(frame_numbers, vec![2, 4, 6, 8, 10, 12, 14]);
    assert_eq!(
        stream_1_records.last().unwrap()["result"]["frames_read"],
        14
    );
    assert_eq!(
        stream_1_records.last().unwrap()["result"]["frames_matched"],
        7
    );

    let verbatim_pcapng = run(&[
        "--output".as_ref(),
        "pcapng".as_ref(),
        "files".as_ref(),
        "read".as_ref(),
        multi_stream_path.as_os_str(),
        "--filter".as_ref(),
        "tcp.stream == 1".as_ref(),
    ]);
    assert!(verbatim_pcapng.status.success());
    let reader = Reader::with_limits(Cursor::new(&verbatim_pcapng.stdout), Default::default())
        .expect("verbatim pcapng");
    assert_eq!(reader.format(), Format::PcapNg);
    let stream_1_frames: Vec<Vec<u8>> = reader
        .map(|frame| frame.unwrap().bytes().to_vec())
        .collect();
    let expected_stream_1: Vec<Vec<u8>> = capture_frames(&multi_stream_path)
        .into_iter()
        .skip(1)
        .step_by(2)
        .collect();
    assert_eq!(stream_1_frames, expected_stream_1);

    let raw_bytes = std::fs::read(&multi_stream_path).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
        .args([
            "--output",
            "pcapng",
            "files",
            "read",
            "-",
            "--filter",
            "tcp.stream == 1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&raw_bytes).unwrap();
    let stdin_output = child.wait_with_output().unwrap();
    assert!(
        stdin_output.status.success(),
        "stdin pcapng failed: {}",
        String::from_utf8_lossy(&stdin_output.stderr)
    );
    let stdin_reader = Reader::with_limits(Cursor::new(&stdin_output.stdout), Default::default())
        .expect("stdin pcapng");
    assert_eq!(stdin_reader.format(), Format::PcapNg);
    assert_eq!(stdin_reader.count(), 7);
}

#[test]
fn analyze_protocol_commands_support_filter_and_compose_with_stream() {
    let http = capture_path("http-stream.pcap");
    let dns = capture_path("dns-response.pcap");
    let http2 = capture_path("http2-multiplexed.pcapng");
    let tls = capture_path("tls-handshake.pcapng");
    let mqtt = capture_path("protocol-mqtt-stream.pcap");

    let http_match: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&[
            "--output".as_ref(),
            "json".as_ref(),
            "analyze".as_ref(),
            "http".as_ref(),
            http.as_os_str(),
            "--stream".as_ref(),
            "tcp:0".as_ref(),
            "--filter".as_ref(),
            "ip.addr == 192.0.2.1".as_ref(),
        ]),
        &["analyze http --stream --filter match"],
    ))
    .unwrap();
    assert_eq!(
        http_match["result"]["messages"].as_array().unwrap().len(),
        2
    );
    assert_eq!(http_match["result"]["messages"][0]["stream"], 0);

    let http_miss: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&[
            "--output".as_ref(),
            "json".as_ref(),
            "analyze".as_ref(),
            "http".as_ref(),
            http.as_os_str(),
            "--filter".as_ref(),
            "ip.addr == 203.0.113.99".as_ref(),
        ]),
        &["analyze http --filter miss"],
    ))
    .unwrap();
    assert_eq!(http_miss["result"]["messages"].as_array().unwrap().len(), 0);

    let http_and_mismatch = run(&[
        "--output".as_ref(),
        "json".as_ref(),
        "analyze".as_ref(),
        "http".as_ref(),
        http.as_os_str(),
        "--stream".as_ref(),
        "tcp:0".as_ref(),
        "--filter".as_ref(),
        "ip.addr == 203.0.113.99".as_ref(),
    ]);
    assert!(!http_and_mismatch.status.success());

    let dns_match: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&[
            "--output".as_ref(),
            "json".as_ref(),
            "analyze".as_ref(),
            "dns".as_ref(),
            dns.as_os_str(),
            "--stream".as_ref(),
            "udp:0".as_ref(),
            "--filter".as_ref(),
            "udp.port == 53".as_ref(),
        ]),
        &["analyze dns --stream --filter match"],
    ))
    .unwrap();
    assert_eq!(dns_match["result"]["messages"].as_array().unwrap().len(), 1);

    let dns_miss: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&[
            "--output".as_ref(),
            "json".as_ref(),
            "analyze".as_ref(),
            "dns".as_ref(),
            dns.as_os_str(),
            "--filter".as_ref(),
            "ip.addr == 192.0.2.1".as_ref(),
        ]),
        &["analyze dns --filter miss"],
    ))
    .unwrap();
    assert_eq!(dns_miss["result"]["messages"].as_array().unwrap().len(), 0);

    let http2_match: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&[
            "--output".as_ref(),
            "json".as_ref(),
            "analyze".as_ref(),
            "http2".as_ref(),
            http2.as_os_str(),
            "--stream".as_ref(),
            "tcp:0".as_ref(),
            "--filter".as_ref(),
            "ip.addr == 192.0.2.1".as_ref(),
        ]),
        &["analyze http2 --stream --filter match"],
    ))
    .unwrap();
    assert!(
        !http2_match["result"]["messages"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let http2_miss: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&[
            "--output".as_ref(),
            "json".as_ref(),
            "analyze".as_ref(),
            "http2".as_ref(),
            http2.as_os_str(),
            "--filter".as_ref(),
            "ip.addr == 203.0.113.99".as_ref(),
        ]),
        &["analyze http2 --filter miss"],
    ))
    .unwrap();
    assert!(
        http2_miss["result"]["messages"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let tls_match: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&[
            "--output".as_ref(),
            "json".as_ref(),
            "analyze".as_ref(),
            "tls".as_ref(),
            tls.as_os_str(),
            "--stream".as_ref(),
            "tcp:0".as_ref(),
            "--filter".as_ref(),
            "ip.addr == 192.0.2.1".as_ref(),
        ]),
        &["analyze tls --stream --filter match"],
    ))
    .unwrap();
    assert_eq!(tls_match["result"]["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(tls_match["result"]["sessions"][0]["tcp_stream"], 0);

    let tls_miss: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&[
            "--output".as_ref(),
            "json".as_ref(),
            "analyze".as_ref(),
            "tls".as_ref(),
            tls.as_os_str(),
            "--filter".as_ref(),
            "ip.addr == 203.0.113.99".as_ref(),
        ]),
        &["analyze tls --filter miss"],
    ))
    .unwrap();
    assert_eq!(tls_miss["result"]["sessions"].as_array().unwrap().len(), 0);

    let follow_match: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&[
            "--output".as_ref(),
            "json".as_ref(),
            "analyze".as_ref(),
            "follow".as_ref(),
            http.as_os_str(),
            "--stream".as_ref(),
            "tcp:0".as_ref(),
            "--filter".as_ref(),
            "ip.addr == 192.0.2.1".as_ref(),
        ]),
        &["analyze follow --stream --filter match"],
    ))
    .unwrap();
    assert_eq!(follow_match["result"]["stream"], 0);
    assert!(
        !follow_match["result"]["chunks"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let follow_miss = run(&[
        "--output".as_ref(),
        "json".as_ref(),
        "analyze".as_ref(),
        "follow".as_ref(),
        http.as_os_str(),
        "--stream".as_ref(),
        "tcp:0".as_ref(),
        "--filter".as_ref(),
        "ip.addr == 203.0.113.99".as_ref(),
    ]);
    assert!(!follow_miss.status.success());

    let messages_match: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&[
            "--output".as_ref(),
            "json".as_ref(),
            "analyze".as_ref(),
            "messages".as_ref(),
            mqtt.as_os_str(),
            "--stream".as_ref(),
            "tcp:0".as_ref(),
            "--filter".as_ref(),
            "ip.addr == 192.0.2.1".as_ref(),
        ]),
        &["analyze messages --stream --filter match"],
    ))
    .unwrap();
    assert_eq!(
        messages_match["result"]["messages"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let messages_miss: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&[
            "--output".as_ref(),
            "json".as_ref(),
            "analyze".as_ref(),
            "messages".as_ref(),
            mqtt.as_os_str(),
            "--filter".as_ref(),
            "ip.addr == 203.0.113.99".as_ref(),
        ]),
        &["analyze messages --filter miss"],
    ))
    .unwrap();
    assert_eq!(
        messages_miss["result"]["messages"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

fn run_with_closed_stdout(args: &[impl AsRef<OsStr> + Debug]) -> Output {
    let (reader, writer) = std::io::pipe().expect("create stdout pipe");
    drop(reader);
    Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
        .args(args)
        .stdout(std::process::Stdio::from(writer))
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("failed to spawn packetcraftr {args:?}: {error}"))
        .wait_with_output()
        .unwrap_or_else(|error| panic!("failed to wait on packetcraftr {args:?}: {error}"))
}

#[test]
fn broken_pipe_exits_cleanly_for_text_and_fails_for_structured_output() {
    let http2_capture = capture_path("http2-multiplexed.pcapng");
    let http2_path = http2_capture.to_string_lossy().into_owned();

    for args in [
        vec!["reference", "protocols"],
        vec!["analyze", "http2", http2_path.as_str()],
        vec!["reference", "topics"],
        vec!["--help"],
    ] {
        let output = run_with_closed_stdout(&args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "packetcraftr {args:?} should exit 0 on broken pipe, got {:?}\nstderr:\n{stderr}",
            output.status.code()
        );
        assert!(
            stderr.is_empty(),
            "packetcraftr {args:?} should write nothing to stderr on broken pipe, got:\n{stderr}"
        );
    }

    for args in [
        vec!["--output", "json", "reference", "protocols"],
        vec![
            "--output",
            "ndjson",
            "analyze",
            "http2",
            http2_path.as_str(),
        ],
    ] {
        let output = run_with_closed_stdout(&args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(5),
            "packetcraftr {args:?} should exit 5 on broken pipe\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("io.stdout"),
            "packetcraftr {args:?} should report io.stdout on stderr, got:\n{stderr}"
        );
    }
}

#[test]
fn allow_truncated_recovers_intact_prefix_with_structured_warnings() {
    use packetcraftr_core::capture_file::{Format as CaptureFormat, Reader, ReaderLimits, Writer};
    use packetcraftr_core::frame::Frame;
    use std::io::Cursor;
    use std::time::{Duration, UNIX_EPOCH};

    let dir = tempfile::tempdir().unwrap();
    let sample_pcap = std::fs::read(capture_path("dns-response.pcap")).unwrap();
    let mut sample_reader =
        Reader::with_limits(Cursor::new(sample_pcap), ReaderLimits::default()).unwrap();
    let dns_frame = sample_reader
        .next_frame()
        .unwrap()
        .expect("sample dns frame");
    let link_type = dns_frame.link_type;
    let extra_frame = Frame::new(
        Some(UNIX_EPOCH + Duration::new(1_700_000_002, 0)),
        link_type,
        vec![0xab; 64],
    )
    .unwrap();

    for (label, format, out_flag) in [
        ("pcap", CaptureFormat::Pcap, "pcap"),
        ("pcapng", CaptureFormat::PcapNg, "pcapng"),
    ] {
        let write_capture = |frames: &[Frame]| {
            let mut writer = Writer::new(Vec::new(), format, link_type).unwrap();
            for frame in frames {
                writer.write_frame(frame).unwrap();
            }
            writer.into_inner()
        };
        let one = write_capture(std::slice::from_ref(&dns_frame));
        let two = write_capture(&[dns_frame.clone(), extra_frame.clone()]);

        for (cut_name, cut_len) in [
            ("mid_header", one.len() + 3),
            ("mid_payload", two.len() - 7),
        ] {
            let path = dir
                .path()
                .join(format!("truncated-{label}-{cut_name}.{label}"));
            std::fs::write(&path, &two[..cut_len]).unwrap();
            let path_str = path.to_string_lossy().into_owned();

            // 1. Default strict mode fails closed and hints --allow-truncated.
            let strict = run(&["--output", "ndjson", "files", "read", &path_str]);
            assert!(
                !strict.status.success(),
                "{label}/{cut_name} strict must fail"
            );
            let strict_lines: Vec<serde_json::Value> = stdout(&strict)
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let err_event = strict_lines.last().expect("error event");
            assert_eq!(err_event["event"], "error");
            assert_eq!(err_event["error"]["code"], "packet.capture_file");
            assert!(
                err_event["error"]["remediation"]
                    .as_str()
                    .is_some_and(|hint| hint.contains("--allow-truncated")),
                "expected --allow-truncated hint in {err_event}"
            );

            // 2. files read --allow-truncated --output ndjson emits intact prefix + warning diagnostic.
            let ndjson = run(&[
                "--output",
                "ndjson",
                "files",
                "read",
                "--allow-truncated",
                &path_str,
            ]);
            assert_success(&ndjson, &["files", "read", "--allow-truncated", "ndjson"]);
            let events: Vec<serde_json::Value> = stdout(&ndjson)
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(events.len(), 2, "expected 1 frame + 1 complete event");
            assert_eq!(events[0]["event"], "frame");
            assert_eq!(events[1]["event"], "complete");
            assert_eq!(events[1]["result"]["frames_read"], 1);
            let diagnostics = events[1]["diagnostics"].as_array().unwrap();
            assert_eq!(diagnostics.len(), 1);
            assert_eq!(diagnostics[0]["code"], "capture.truncated");
            assert_eq!(diagnostics[0]["severity"], "warning");

            // 3. files read --allow-truncated --output json --field frame.number
            let json_proj = run(&[
                "--output",
                "json",
                "files",
                "read",
                "--allow-truncated",
                "--field",
                "frame.number",
                &path_str,
            ]);
            assert_success(&json_proj, &["files", "read", "--allow-truncated", "json"]);
            let doc: serde_json::Value = serde_json::from_str(&stdout(&json_proj)).unwrap();
            assert_eq!(doc["result"]["rows_written"], 1);
            assert_eq!(doc["diagnostics"][0]["code"], "capture.truncated");
            assert_eq!(doc["diagnostics"][0]["severity"], "warning");

            // 4. files read --allow-truncated --output text prints warning to stderr.
            let text = run(&["files", "read", "--allow-truncated", &path_str]);
            assert_success(&text, &["files", "read", "--allow-truncated", "text"]);
            assert!(!stdout(&text).is_empty());
            let stderr_text = String::from_utf8_lossy(&text.stderr);
            assert!(
                stderr_text.contains("capture.truncated"),
                "expected stderr warning, got: {stderr_text}"
            );

            // 5. files read --allow-truncated --output pcap/pcapng writes valid intact prefix + stderr warning.
            let exported = run(&[
                "--output",
                out_flag,
                "files",
                "read",
                "--allow-truncated",
                &path_str,
            ]);
            assert_success(&exported, &["files", "read", "--allow-truncated", out_flag]);
            let export_stderr = String::from_utf8_lossy(&exported.stderr);
            assert!(
                export_stderr.contains("capture.truncated"),
                "expected stderr warning on capture export, got: {export_stderr}"
            );
            let mut reread =
                Reader::with_limits(Cursor::new(exported.stdout), ReaderLimits::default())
                    .expect("exported capture must be valid under strict reader");
            let recovered = reread.next_frame().unwrap().expect("one intact frame");
            assert_eq!(recovered.bytes(), dns_frame.bytes());
            assert_eq!(reread.next_frame().unwrap(), None);

            // 6. analyze dns --allow-truncated --output json analyzes intact prefix + warning diagnostic.
            let dns_strict = run(&["--output", "json", "analyze", "dns", &path_str]);
            assert!(!dns_strict.status.success());
            let dns_recovered = run(&[
                "--output",
                "json",
                "analyze",
                "dns",
                "--allow-truncated",
                &path_str,
            ]);
            assert_success(&dns_recovered, &["analyze", "dns", "--allow-truncated"]);
            let dns_doc: serde_json::Value = serde_json::from_str(&stdout(&dns_recovered)).unwrap();
            assert_eq!(dns_doc["result"]["frames_read"], 1);
            assert_eq!(dns_doc["diagnostics"][0]["code"], "capture.truncated");
            assert_eq!(dns_doc["diagnostics"][0]["severity"], "warning");

            // 7. analyze stats --allow-truncated --output json analyzes intact prefix + warning diagnostic.
            let stats_recovered = run(&[
                "--output",
                "json",
                "analyze",
                "stats",
                "--allow-truncated",
                &path_str,
            ]);
            assert_success(&stats_recovered, &["analyze", "stats", "--allow-truncated"]);
            let stats_doc: serde_json::Value =
                serde_json::from_str(&stdout(&stats_recovered)).unwrap();
            assert_eq!(stats_doc["result"]["frames_read"], 1);
            assert_eq!(stats_doc["diagnostics"][0]["code"], "capture.truncated");
            assert_eq!(stats_doc["diagnostics"][0]["severity"], "warning");

            // 8. analyze capture-fidelity --allow-truncated (uses read_frames) recovers intact frames + warns on stderr.
            let fidelity_strict = run(&["analyze", "capture-fidelity", &path_str, &path_str]);
            assert!(!fidelity_strict.status.success());
            let fidelity_recovered = run(&[
                "analyze",
                "capture-fidelity",
                "--allow-truncated",
                &path_str,
                &path_str,
            ]);
            assert_success(
                &fidelity_recovered,
                &["analyze", "capture-fidelity", "--allow-truncated"],
            );
            assert!(stdout(&fidelity_recovered).contains("operator_frames=1 sensor_frames=1"));
            let fidelity_stderr = String::from_utf8_lossy(&fidelity_recovered.stderr);
            assert!(
                fidelity_stderr.contains("capture.truncated")
                    && fidelity_stderr.contains("operator: ")
                    && fidelity_stderr.contains("sensor: "),
                "expected operator and sensor truncation warnings, got: {fidelity_stderr}"
            );
        }
    }
}

#[test]
fn allow_truncated_warns_on_replay_plan_and_rewrites_finite_pcapng_sections() {
    use packetcraftr_core::capture_file::{Format as CaptureFormat, Reader, ReaderLimits, Writer};
    use packetcraftr_core::frame::Frame;
    use std::io::Cursor;
    use std::time::{Duration, UNIX_EPOCH};

    let dir = tempfile::tempdir().unwrap();
    let sample_pcap = std::fs::read(capture_path("dns-response.pcap")).unwrap();
    let mut sample_reader =
        Reader::with_limits(Cursor::new(sample_pcap), ReaderLimits::default()).unwrap();
    let dns_frame = sample_reader
        .next_frame()
        .unwrap()
        .expect("sample dns frame");
    let extra_frame = Frame::new(
        Some(UNIX_EPOCH + Duration::new(1_700_000_002, 0)),
        dns_frame.link_type,
        vec![0xab; 64],
    )
    .unwrap();

    let mut writer = Writer::new(Vec::new(), CaptureFormat::PcapNg, dns_frame.link_type).unwrap();
    writer.write_frame(&dns_frame).unwrap();
    writer.write_frame(&extra_frame).unwrap();
    let mut finite_pcapng = writer.into_inner();
    let section_body_len = i64::try_from(finite_pcapng.len() - 28).unwrap();
    finite_pcapng[16..24].copy_from_slice(&section_body_len.to_le_bytes());
    finite_pcapng.truncate(finite_pcapng.len() - 7);

    let path = dir.path().join("finite-section-truncated.pcapng");
    std::fs::write(&path, &finite_pcapng).unwrap();
    let path_str = path.to_string_lossy().into_owned();

    let read_out = run(&[
        "--output",
        "pcapng",
        "files",
        "read",
        "--allow-truncated",
        &path_str,
    ]);
    assert_success(&read_out, &["files", "read", "--allow-truncated", "pcapng"]);
    assert!(
        String::from_utf8_lossy(&read_out.stderr).contains("capture.truncated"),
        "expected stderr warning, got: {}",
        String::from_utf8_lossy(&read_out.stderr)
    );
    let mut reread = Reader::with_limits(Cursor::new(read_out.stdout), ReaderLimits::default())
        .expect("recovered pcapng must parse under strict reader");
    assert_eq!(
        reread.next_frame().unwrap().unwrap().bytes(),
        dns_frame.bytes()
    );
    assert_eq!(reread.next_frame().unwrap(), None);

    let strict_plan = run(&[
        "network",
        "replay",
        &path_str,
        "--interface",
        "audit-test",
        "--plan-only",
    ]);
    assert!(!strict_plan.status.success());

    let plan = run(&[
        "network",
        "replay",
        &path_str,
        "--interface",
        "audit-test",
        "--plan-only",
        "--allow-truncated",
    ]);
    let plan_stdout = assert_success(
        &plan,
        &["network", "replay", "--plan-only", "--allow-truncated"],
    );
    assert!(plan_stdout.contains("command=replay"), "{plan_stdout}");
    assert!(plan_stdout.contains("packets=1"), "{plan_stdout}");
    assert!(
        String::from_utf8_lossy(&plan.stderr).contains("capture.truncated"),
        "expected stderr warning on replay --plan-only, got: {}",
        String::from_utf8_lossy(&plan.stderr)
    );

    let exported_path = dir.path().join("exported.pcapng");
    let exported_str = exported_path.to_string_lossy().into_owned();
    let export_out = run(&[
        "--output",
        "json",
        "files",
        "export",
        "--allow-truncated",
        "--stream",
        "udp:0",
        "--write",
        &exported_str,
        &path_str,
    ]);
    let export_json = assert_success(&export_out, &["files", "export", "--allow-truncated"]);
    let export_doc: serde_json::Value = serde_json::from_str(&export_json).unwrap();
    assert_eq!(export_doc["diagnostics"][0]["code"], "capture.truncated");
    assert_eq!(export_doc["diagnostics"][0]["severity"], "warning");
    let exported_bytes = std::fs::read(&exported_path).unwrap();
    let mut exported_reader =
        Reader::with_limits(Cursor::new(exported_bytes), ReaderLimits::default()).unwrap();
    assert_eq!(
        exported_reader.next_frame().unwrap().unwrap().bytes(),
        dns_frame.bytes()
    );
    assert_eq!(exported_reader.next_frame().unwrap(), None);
}

#[test]
fn allow_truncated_marks_quic_and_http3_input_incomplete() {
    let dir = tempfile::tempdir().unwrap();

    let quic_source = capture_path("quic-demo-v1.pcap");
    let quic_keys = capture_path("quic-demo.keys");
    let quic_intact_args = [
        "--output",
        "json",
        "analyze",
        "quic",
        quic_source.to_str().unwrap(),
        "--keylog",
        quic_keys.to_str().unwrap(),
        "--connection",
        "0",
    ];
    let quic_intact_out = run(&quic_intact_args);
    assert_success(&quic_intact_out, &quic_intact_args);
    let quic_intact: serde_json::Value = serde_json::from_slice(&quic_intact_out.stdout).unwrap();
    assert_eq!(quic_intact["result"]["summary"]["input_incomplete"], false);
    assert_eq!(quic_intact["result"]["connections"][0]["incomplete"], false);

    let mut quic_truncated = std::fs::read(&quic_source).unwrap();
    quic_truncated.extend_from_slice(&[0xaa; 10]);
    let quic_path = dir.path().join("quic-tail-truncated.pcap");
    std::fs::write(&quic_path, &quic_truncated).unwrap();
    let export_dir = dir.path().join("quic-export");
    std::fs::create_dir(&export_dir).unwrap();
    let quic_args = [
        "--output",
        "json",
        "analyze",
        "quic",
        quic_path.to_str().unwrap(),
        "--keylog",
        quic_keys.to_str().unwrap(),
        "--allow-truncated",
        "--connection",
        "0",
        "--write",
        export_dir.to_str().unwrap(),
    ];
    let quic_out = run(&quic_args);
    assert_success(&quic_out, &quic_args);
    let quic_report: serde_json::Value = serde_json::from_slice(&quic_out.stdout).unwrap();
    assert_eq!(quic_report["diagnostics"][0]["code"], "capture.truncated");
    assert_eq!(quic_report["result"]["summary"]["input_incomplete"], true);
    assert_eq!(quic_report["result"]["connections"][0]["incomplete"], true);
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(export_dir.join("quic-manifest.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["connections"][0]["incomplete"], true);

    let http3_source = capture_path("http3-demo.pcapng");
    let http3_keys = capture_path("http3-demo.keys");
    let http3_intact_args = [
        "--output",
        "json",
        "analyze",
        "http3",
        http3_source.to_str().unwrap(),
        "--keylog",
        http3_keys.to_str().unwrap(),
    ];
    let http3_intact_out = run(&http3_intact_args);
    assert_success(&http3_intact_out, &http3_intact_args);
    let http3_intact: serde_json::Value = serde_json::from_slice(&http3_intact_out.stdout).unwrap();
    assert_eq!(http3_intact["result"]["summary"]["input_incomplete"], false);

    let mut http3_truncated = std::fs::read(&http3_source).unwrap();
    http3_truncated.extend_from_slice(&[0x06, 0x00, 0x00, 0x00, 0x40, 0x00]);
    let http3_path = dir.path().join("http3-tail-truncated.pcapng");
    std::fs::write(&http3_path, &http3_truncated).unwrap();
    let http3_args = [
        "--output",
        "json",
        "analyze",
        "http3",
        http3_path.to_str().unwrap(),
        "--keylog",
        http3_keys.to_str().unwrap(),
        "--allow-truncated",
    ];
    let http3_out = run(&http3_args);
    assert_success(&http3_out, &http3_args);
    let http3_report: serde_json::Value = serde_json::from_slice(&http3_out.stdout).unwrap();
    assert_eq!(http3_report["diagnostics"][0]["code"], "capture.truncated");
    assert_eq!(http3_report["result"]["summary"]["input_incomplete"], true);
    assert!(
        !http3_report["result"]["connections"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn allow_truncated_emits_diagnostic_in_security_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let mut truncated = std::fs::read(capture_path("dns-response.pcap")).unwrap();
    truncated.extend_from_slice(&[0xaa; 10]);
    let path = dir.path().join("dns-tail-truncated.pcap");
    std::fs::write(&path, &truncated).unwrap();
    let path_str = path.to_str().unwrap();

    let json_args = [
        "--output",
        "json",
        "analyze",
        "dns-anomalies",
        path_str,
        "--allow-truncated",
    ];
    let json_out = run(&json_args);
    assert_success(&json_out, &json_args);
    let json_doc: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(json_doc["diagnostics"][0]["code"], "capture.truncated");
    assert_eq!(json_doc["diagnostics"][0]["severity"], "warning");

    let ndjson_args = [
        "--output",
        "ndjson",
        "analyze",
        "dns-anomalies",
        path_str,
        "--allow-truncated",
    ];
    let ndjson_out = run(&ndjson_args);
    assert_success(&ndjson_out, &ndjson_args);
    let events: Vec<serde_json::Value> = stdout(&ndjson_out)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let complete = events.last().expect("complete event");
    assert_eq!(complete["event"], "complete");
    assert_eq!(complete["diagnostics"][0]["code"], "capture.truncated");
    assert_eq!(complete["diagnostics"][0]["severity"], "warning");

    let text_args = ["analyze", "dns-anomalies", path_str, "--allow-truncated"];
    let text_out = run(&text_args);
    assert_success(&text_out, &text_args);
    assert!(
        String::from_utf8_lossy(&text_out.stderr).contains("capture.truncated"),
        "expected stderr warning, got: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
}

#[test]
fn allow_truncated_marks_verify_forwarding_inconclusive_without_erasing_failures() {
    let dir = tempfile::tempdir().unwrap();
    let intact = capture_path("dns-response.pcap");
    let intact_str = intact.to_str().unwrap();
    let mut truncated_bytes = std::fs::read(&intact).unwrap();
    truncated_bytes.extend_from_slice(&[0xaa; 10]);
    let truncated = dir.path().join("dns-tail-truncated.pcap");
    std::fs::write(&truncated, &truncated_bytes).unwrap();
    let truncated_str = truncated.to_str().unwrap();

    let clean_args = [
        "--output",
        "json",
        "analyze",
        "verify-forwarding",
        intact_str,
        intact_str,
        "--identity",
        "udp.destination_port",
        "--preserve",
        "udp.source_port",
    ];
    let clean_out = run(&clean_args);
    assert_success(&clean_out, &clean_args);
    let clean_doc: serde_json::Value = serde_json::from_slice(&clean_out.stdout).unwrap();
    assert_eq!(clean_doc["result"]["verdict"], "pass");

    for (expected_side, ingress, egress) in [
        ("ingress", truncated_str, intact_str),
        ("egress", intact_str, truncated_str),
    ] {
        let recovered_args = [
            "--output",
            "json",
            "analyze",
            "verify-forwarding",
            ingress,
            egress,
            "--allow-truncated",
            "--identity",
            "udp.destination_port",
            "--preserve",
            "udp.source_port",
        ];
        let recovered_out = run(&recovered_args);
        assert_eq!(
            recovered_out.status.code(),
            Some(1),
            "expected inconclusive exit 1 for {ingress} -> {egress}, stderr: {}",
            String::from_utf8_lossy(&recovered_out.stderr)
        );
        let recovered_doc: serde_json::Value =
            serde_json::from_slice(&recovered_out.stdout).unwrap();
        assert_eq!(recovered_doc["result"]["verdict"], "inconclusive");
        assert_eq!(recovered_doc["diagnostics"][0]["code"], "capture.truncated");
        assert_eq!(recovered_doc["diagnostics"][0]["severity"], "warning");
        let message = recovered_doc["diagnostics"][0]["message"]
            .as_str()
            .expect("truncation message");
        assert!(
            message.starts_with(&format!("{expected_side}: ")),
            "expected {expected_side} prefix in diagnostic, got: {message}"
        );
    }

    let text_out = run(&[
        "analyze",
        "verify-forwarding",
        truncated_str,
        intact_str,
        "--allow-truncated",
        "--identity",
        "udp.destination_port",
        "--preserve",
        "udp.source_port",
    ]);
    assert_eq!(text_out.status.code(), Some(1));
    assert!(
        stdout(&text_out).contains("verdict: inconclusive"),
        "expected inconclusive verdict, got: {}",
        stdout(&text_out)
    );
    let text_stderr = String::from_utf8_lossy(&text_out.stderr);
    assert!(
        text_stderr.contains("capture.truncated") && text_stderr.contains("ingress: "),
        "expected ingress stderr warning, got: {text_stderr}"
    );

    let fail_out = run(&[
        "--output",
        "json",
        "analyze",
        "verify-forwarding",
        truncated_str,
        intact_str,
        "--allow-truncated",
        "--identity",
        "udp.destination_port",
        "--expect",
        "udp.destination_port=1",
    ]);
    assert_eq!(fail_out.status.code(), Some(1));
    let fail_doc: serde_json::Value = serde_json::from_slice(&fail_out.stdout).unwrap();
    assert_eq!(fail_doc["result"]["verdict"], "fail");
    assert_eq!(fail_doc["diagnostics"][0]["code"], "capture.truncated");
}

#[test]
fn allow_truncated_preserves_truncation_context_when_selected_stream_is_absent() {
    let dir = tempfile::tempdir().unwrap();
    let mut truncated_dns = std::fs::read(capture_path("dns-response.pcap")).unwrap();
    truncated_dns.extend_from_slice(&[0xaa; 10]);
    let dns_path = dir.path().join("dns-tail-truncated.pcap");
    std::fs::write(&dns_path, &truncated_dns).unwrap();
    let dns_str = dns_path.to_str().unwrap();

    for subcommand in ["http", "http2", "dns", "messages", "tls", "follow"] {
        let json_args = [
            "--output",
            "json",
            "analyze",
            subcommand,
            dns_str,
            "--stream",
            "tcp:0",
            "--allow-truncated",
        ];
        let json_out = run(&json_args);
        assert_success(&json_out, &json_args);
        let doc: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
        assert_eq!(
            doc["diagnostics"][0]["code"], "capture.truncated",
            "{subcommand}: {doc}"
        );
        assert_eq!(
            doc["diagnostics"][0]["severity"], "warning",
            "{subcommand}: {doc}"
        );
    }

    let http_ndjson_args = [
        "--output",
        "ndjson",
        "analyze",
        "http",
        dns_str,
        "--stream",
        "tcp:0",
        "--allow-truncated",
    ];
    let http_ndjson_out = run(&http_ndjson_args);
    assert_success(&http_ndjson_out, &http_ndjson_args);
    let events: Vec<serde_json::Value> = stdout(&http_ndjson_out)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let complete = events.last().expect("complete event");
    assert_eq!(complete["event"], "complete");
    assert_eq!(complete["diagnostics"][0]["code"], "capture.truncated");

    let http_text_args = [
        "analyze",
        "http",
        dns_str,
        "--stream",
        "tcp:0",
        "--allow-truncated",
    ];
    let http_text_out = run(&http_text_args);
    assert_success(&http_text_out, &http_text_args);
    assert!(
        String::from_utf8_lossy(&http_text_out.stderr).contains("capture.truncated"),
        "expected stderr warning, got: {}",
        String::from_utf8_lossy(&http_text_out.stderr)
    );

    let mut truncated_quic = std::fs::read(capture_path("quic-demo-v1.pcap")).unwrap();
    truncated_quic.extend_from_slice(&[0xaa; 10]);
    let quic_path = dir.path().join("quic-tail-truncated.pcap");
    std::fs::write(&quic_path, &truncated_quic).unwrap();
    let quic_args = [
        "--output",
        "json",
        "analyze",
        "quic",
        quic_path.to_str().unwrap(),
        "--connection",
        "999",
        "--allow-truncated",
    ];
    let quic_out = run(&quic_args);
    assert_success(&quic_out, &quic_args);
    let quic_doc: serde_json::Value = serde_json::from_slice(&quic_out.stdout).unwrap();
    assert_eq!(quic_doc["diagnostics"][0]["code"], "capture.truncated");
    assert_eq!(quic_doc["result"]["summary"]["input_incomplete"], true);
    assert_eq!(quic_doc["result"]["summary"]["connections_selected"], 0);

    let read_stream_ndjson_args = [
        "--output",
        "ndjson",
        "files",
        "read",
        dns_str,
        "--filter",
        "udp.stream == 0",
        "--allow-truncated",
    ];
    let read_stream_ndjson_out = run(&read_stream_ndjson_args);
    assert_success(&read_stream_ndjson_out, &read_stream_ndjson_args);
    let read_events: Vec<serde_json::Value> = stdout(&read_stream_ndjson_out)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        read_events.last().unwrap()["diagnostics"][0]["code"],
        "capture.truncated"
    );

    let read_stream_text_args = [
        "files",
        "read",
        dns_str,
        "--filter",
        "udp.stream == 0",
        "--allow-truncated",
    ];
    let read_stream_text_out = run(&read_stream_text_args);
    assert_success(&read_stream_text_out, &read_stream_text_args);
    assert!(
        String::from_utf8_lossy(&read_stream_text_out.stderr).contains("capture.truncated"),
        "expected stderr warning, got: {}",
        String::from_utf8_lossy(&read_stream_text_out.stderr)
    );

    let read_csv_args = [
        "--output",
        "csv",
        "files",
        "read",
        dns_str,
        "--field",
        "frame.number",
        "--allow-truncated",
    ];
    let read_csv_out = run(&read_csv_args);
    assert_success(&read_csv_out, &read_csv_args);
    assert_eq!(stdout(&read_csv_out), "frame.number\r\n1\r\n");
    assert!(
        String::from_utf8_lossy(&read_csv_out.stderr).contains("capture.truncated"),
        "expected stderr warning, got: {}",
        String::from_utf8_lossy(&read_csv_out.stderr)
    );
}

fn build_pcapng_option(code: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
    out.extend_from_slice(value);
    let pad = (4 - (value.len() % 4)) % 4;
    out.extend(std::iter::repeat_n(0_u8, pad));
    out
}

fn build_pcapng_block(block_type: u32, body: &[u8]) -> Vec<u8> {
    let total_len = u32::try_from(12 + body.len()).unwrap();
    let mut block = Vec::with_capacity(total_len as usize);
    block.extend_from_slice(&block_type.to_le_bytes());
    block.extend_from_slice(&total_len.to_le_bytes());
    block.extend_from_slice(body);
    block.extend_from_slice(&total_len.to_le_bytes());
    block
}

fn build_rich_pcapng() -> Vec<u8> {
    let mut shb_body = Vec::new();
    shb_body.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
    shb_body.extend_from_slice(&1_u16.to_le_bytes());
    shb_body.extend_from_slice(&0_u16.to_le_bytes());
    shb_body.extend_from_slice(&(-1_i64).to_le_bytes());
    shb_body.extend_from_slice(&build_pcapng_option(1, b"section note, with \"quotes\""));
    shb_body.extend_from_slice(&build_pcapng_option(1, b"non-utf8 \xff comment"));
    shb_body.extend_from_slice(&build_pcapng_option(2, b"test-hw"));
    shb_body.extend_from_slice(&build_pcapng_option(3, b"test-os"));
    shb_body.extend_from_slice(&build_pcapng_option(4, b"packetcraftr-test"));
    shb_body.extend_from_slice(&build_pcapng_option(0, &[]));

    let mut idb_body = Vec::new();
    idb_body.extend_from_slice(&1_u16.to_le_bytes()); // Ethernet
    idb_body.extend_from_slice(&0_u16.to_le_bytes());
    idb_body.extend_from_slice(&65535_u32.to_le_bytes());
    idb_body.extend_from_slice(&build_pcapng_option(2, b"eth0"));
    idb_body.extend_from_slice(&build_pcapng_option(3, b"primary link"));
    idb_body.extend_from_slice(&build_pcapng_option(13, &[32])); // if_fcslen = 32 bits
    idb_body.extend_from_slice(&build_pcapng_option(1, b"iface comment"));
    idb_body.extend_from_slice(&build_pcapng_option(0, &[]));

    let make_epb = |ts_us: u64, payload: &[u8], orig_len: u32| {
        let mut body = Vec::new();
        body.extend_from_slice(&0_u32.to_le_bytes()); // interface 0
        body.extend_from_slice(&((ts_us >> 32) as u32).to_le_bytes());
        body.extend_from_slice(&(ts_us as u32).to_le_bytes());
        body.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        body.extend_from_slice(&orig_len.to_le_bytes());
        body.extend_from_slice(payload);
        let pad = (4 - (payload.len() % 4)) % 4;
        body.extend(std::iter::repeat_n(0_u8, pad));
        build_pcapng_block(0x0000_0006, &body)
    };

    let mut capture = Vec::new();
    capture.extend_from_slice(&build_pcapng_block(0x0a0d_0d0a, &shb_body));
    capture.extend_from_slice(&build_pcapng_block(0x0000_0001, &idb_body));
    // Intentionally out-of-order second timestamp (2s then 1s) to test strict_time_order=false.
    capture.extend_from_slice(&make_epb(2_000_000, &[0x11; 20], 64));
    capture.extend_from_slice(&make_epb(1_000_000, &[0x22; 40], 80));
    capture
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn files_info_reports_pcap_pcapng_gzip_zstd_options_and_no_hash() {
    use packetcraftr_core::capture_file::compression::{Format as CompressionFormat, Output};
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let pcap_src = capture_path("dns-response.pcap");
    let pcap_bytes = std::fs::read(&pcap_src).unwrap();

    let rich_bytes = build_rich_pcapng();
    let rich_path = dir.path().join("rich.pcapng");
    std::fs::write(&rich_path, &rich_bytes).unwrap();

    let gz_path = dir.path().join("rich.pcapng.gz");
    {
        let mut gz = Output::new(Vec::new(), CompressionFormat::Gzip).unwrap();
        gz.write_all(&rich_bytes).unwrap();
        let compressed = gz.finish().unwrap();
        std::fs::write(&gz_path, &compressed).unwrap();
    }
    let gz_bytes = std::fs::read(&gz_path).unwrap();

    let zst_path = dir.path().join("rich.pcapng.zst");
    {
        let mut zst = Output::new(Vec::new(), CompressionFormat::Zstd).unwrap();
        zst.write_all(&rich_bytes).unwrap();
        let compressed = zst.finish().unwrap();
        std::fs::write(&zst_path, &compressed).unwrap();
    }
    let zst_bytes = std::fs::read(&zst_path).unwrap();

    let args = [
        "--output",
        "json",
        "files",
        "info",
        pcap_src.to_str().unwrap(),
        rich_path.to_str().unwrap(),
        gz_path.to_str().unwrap(),
        zst_path.to_str().unwrap(),
    ];
    let text = assert_success(&run(&args), &args);
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["command"], "info");
    assert_eq!(doc["payload_schema"], "packetcraftr.output.info/v1");
    assert_eq!(doc["result"]["mode"], "full");
    assert_eq!(doc["result"]["summary"]["files_total"], 4);
    assert_eq!(doc["result"]["summary"]["files_succeeded"], 4);
    assert_eq!(doc["result"]["summary"]["files_failed"], 0);

    let files = doc["result"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 4);

    assert_eq!(files[0]["format"], "pcap");
    assert_eq!(files[0]["endianness"], "little");
    assert_eq!(files[0]["compression"], "none");
    assert_eq!(files[0]["file_size"], pcap_bytes.len() as u64);
    assert_eq!(files[0]["sha256"], sha256_hex(&pcap_bytes));
    assert_eq!(files[0]["packets"], 1);
    assert_eq!(files[0]["strict_time_order"], true);

    assert_eq!(files[1]["format"], "pcapng");
    assert_eq!(files[1]["compression"], "none");
    assert_eq!(files[1]["file_size"], rich_bytes.len() as u64);
    assert_eq!(files[1]["sha256"], sha256_hex(&rich_bytes));
    assert_eq!(files[1]["packets"], 2);
    assert_eq!(files[1]["captured_bytes"], 60);
    assert_eq!(files[1]["original_bytes"], 144);
    assert_eq!(files[1]["duration"]["secs"], 1);
    assert_eq!(files[1]["strict_time_order"], false);
    assert_eq!(files[1]["declares_fcs"], true);
    assert_eq!(files[1]["sections"][0]["hardware"], "test-hw");
    assert_eq!(files[1]["sections"][0]["os"], "test-os");
    assert_eq!(
        files[1]["sections"][0]["user_application"],
        "packetcraftr-test"
    );
    assert_eq!(
        files[1]["sections"][0]["comments"][0],
        "section note, with \"quotes\""
    );
    assert!(
        files[1]["sections"][0]["comments"][1]
            .as_str()
            .unwrap()
            .contains('\u{FFFD}')
    );
    assert_eq!(files[1]["interfaces"][0]["name"], "eth0");
    assert_eq!(files[1]["interfaces"][0]["description"], "primary link");
    assert_eq!(files[1]["interfaces"][0]["fcs_length_bits"], 32);

    assert_eq!(files[2]["compression"], "gzip");
    assert_eq!(files[2]["file_size"], gz_bytes.len() as u64);
    assert_eq!(files[2]["sha256"], sha256_hex(&gz_bytes));
    assert_eq!(files[2]["packets"], 2);

    assert_eq!(files[3]["compression"], "zstd");
    assert_eq!(files[3]["file_size"], zst_bytes.len() as u64);
    assert_eq!(files[3]["sha256"], sha256_hex(&zst_bytes));
    assert_eq!(files[3]["packets"], 2);

    // --no-hash skips SHA-256 while preserving full-scan metrics.
    let no_hash_args = [
        "--output",
        "json",
        "files",
        "info",
        "--no-hash",
        rich_path.to_str().unwrap(),
    ];
    let no_hash_doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&no_hash_args), &no_hash_args)).unwrap();
    assert!(no_hash_doc["result"]["files"][0].get("sha256").is_none());
    assert_eq!(
        no_hash_doc["result"]["files"][0]["file_size"],
        rich_bytes.len() as u64
    );
    assert_eq!(no_hash_doc["result"]["files"][0]["packets"], 2);

    // Text output surfaces comments, options, and metadata cleanly.
    let text_args = ["files", "info", rich_path.to_str().unwrap()];
    let human = assert_success(&run(&text_args), &text_args);
    assert!(human.contains("Format:              pcapng"));
    assert!(human.contains("Declared FCS:        yes"));
    assert!(human.contains("Strict time order:   no"));
    assert!(human.contains("test-hw"));
    assert!(human.contains("eth0"));
}

#[test]
fn files_info_header_only_skips_packet_blocks_and_omits_scan_fields() {
    let dir = tempfile::tempdir().unwrap();
    let rich = build_rich_pcapng();
    // Truncate inside the first packet block so a full scan must fail, while --header-only succeeds.
    let truncated_path = dir.path().join("truncated-packet.pcapng");
    std::fs::write(&truncated_path, &rich[..rich.len() - 40]).unwrap();

    let full_output = run(&[
        "--output",
        "json",
        "files",
        "info",
        truncated_path.to_str().unwrap(),
    ]);
    assert!(!full_output.status.success());

    let json_args = [
        "--output",
        "json",
        "files",
        "info",
        "--header-only",
        truncated_path.to_str().unwrap(),
    ];
    let doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&json_args), &json_args)).unwrap();
    assert_eq!(doc["result"]["mode"], "header_only");
    let entry = &doc["result"]["files"][0];
    assert_eq!(entry["format"], "pcapng");
    assert_eq!(entry["file_size"], (rich.len() - 40) as u64);
    assert_eq!(entry["declares_fcs"], true);
    assert_eq!(entry["interfaces"][0]["name"], "eth0");
    for scan_field in [
        "sha256",
        "packets",
        "captured_bytes",
        "original_bytes",
        "first_timestamp",
        "last_timestamp",
        "duration",
        "average_packet_size",
        "packets_per_second",
        "bytes_per_second",
        "strict_time_order",
        "packet_comments",
    ] {
        assert!(
            entry.get(scan_field).is_none(),
            "--header-only JSON should omit {scan_field}"
        );
    }

    let csv_args = [
        "--output",
        "csv",
        "files",
        "info",
        "--header-only",
        truncated_path.to_str().unwrap(),
    ];
    let csv = assert_success(&run(&csv_args), &csv_args);
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[0],
        "path,status,format,endianness,compression,file_size,declares_fcs,sections,interfaces,comments,error"
    );
    assert!(!lines[0].contains("sha256"));
    assert!(!lines[0].contains("packets"));

    let ndjson_args = [
        "--output",
        "ndjson",
        "files",
        "info",
        "--header-only",
        truncated_path.to_str().unwrap(),
    ];
    let ndjson = assert_success(&run(&ndjson_args), &ndjson_args);
    let records: Vec<serde_json::Value> = ndjson
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["event"], "file");
    assert!(records[0]["result"].get("packets").is_none());
    assert_eq!(records[1]["event"], "complete");
    assert_eq!(records[1]["result"]["mode"], "header_only");

    let build_epb_pcapng = |timestamps_us: &[u64], epb_flags: Option<u32>| {
        let mut shb_body = Vec::new();
        shb_body.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
        shb_body.extend_from_slice(&1_u16.to_le_bytes());
        shb_body.extend_from_slice(&0_u16.to_le_bytes());
        shb_body.extend_from_slice(&(-1_i64).to_le_bytes());

        let mut idb_body = Vec::new();
        idb_body.extend_from_slice(&1_u16.to_le_bytes());
        idb_body.extend_from_slice(&0_u16.to_le_bytes());
        idb_body.extend_from_slice(&65535_u32.to_le_bytes());

        let mut capture = Vec::new();
        capture.extend_from_slice(&build_pcapng_block(0x0a0d_0d0a, &shb_body));
        capture.extend_from_slice(&build_pcapng_block(0x0000_0001, &idb_body));
        for &ts_us in timestamps_us {
            let payload = [0xaa_u8; 20];
            let mut body = Vec::new();
            body.extend_from_slice(&0_u32.to_le_bytes());
            body.extend_from_slice(&((ts_us >> 32) as u32).to_le_bytes());
            body.extend_from_slice(&(ts_us as u32).to_le_bytes());
            body.extend_from_slice(&20_u32.to_le_bytes());
            body.extend_from_slice(&20_u32.to_le_bytes());
            body.extend_from_slice(&payload);
            if let Some(flags) = epb_flags {
                body.extend_from_slice(&build_pcapng_option(2, &flags.to_le_bytes()));
                body.extend_from_slice(&build_pcapng_option(0, &[]));
            }
            capture.extend_from_slice(&build_pcapng_block(0x0000_0006, &body));
        }
        capture
    };

    let epb_fcs_path = dir.path().join("epb-fcs.pcapng");
    std::fs::write(&epb_fcs_path, build_epb_pcapng(&[1_000_000], Some(2 << 5))).unwrap();

    let epb_header_json_args = [
        "--output",
        "json",
        "files",
        "info",
        "--header-only",
        epb_fcs_path.to_str().unwrap(),
    ];
    let epb_header_doc: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&epb_header_json_args),
        &epb_header_json_args,
    ))
    .unwrap();
    assert!(
        epb_header_doc["result"]["files"][0]
            .get("declares_fcs")
            .is_none()
    );

    let epb_header_text_args = [
        "files",
        "info",
        "--header-only",
        epb_fcs_path.to_str().unwrap(),
    ];
    let epb_header_text = assert_success(&run(&epb_header_text_args), &epb_header_text_args);
    assert!(!epb_header_text.contains("Declared FCS:"));

    let epb_header_csv_args = [
        "--output",
        "csv",
        "files",
        "info",
        "--header-only",
        epb_fcs_path.to_str().unwrap(),
    ];
    let epb_header_csv = assert_success(&run(&epb_header_csv_args), &epb_header_csv_args);
    let epb_csv_fields: Vec<&str> = epb_header_csv.lines().nth(1).unwrap().split(',').collect();
    assert_eq!(epb_csv_fields[6], "");

    let epb_full_args = [
        "--output",
        "json",
        "files",
        "info",
        epb_fcs_path.to_str().unwrap(),
    ];
    let epb_full_doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&epb_full_args), &epb_full_args)).unwrap();
    assert_eq!(epb_full_doc["result"]["files"][0]["declares_fcs"], true);

    let pcap_src = capture_path("dns-response.pcap");
    let pcap_header_args = [
        "--output",
        "json",
        "files",
        "info",
        "--header-only",
        pcap_src.to_str().unwrap(),
    ];
    let pcap_header_doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&pcap_header_args), &pcap_header_args)).unwrap();
    assert_eq!(pcap_header_doc["result"]["files"][0]["declares_fcs"], false);

    let equal_ts_path = dir.path().join("equal-timestamps.pcapng");
    std::fs::write(
        &equal_ts_path,
        build_epb_pcapng(&[1_000_000, 1_000_000], None),
    )
    .unwrap();
    let equal_ts_args = [
        "--output",
        "json",
        "files",
        "info",
        equal_ts_path.to_str().unwrap(),
    ];
    let equal_ts_doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&equal_ts_args), &equal_ts_args)).unwrap();
    assert_eq!(
        equal_ts_doc["result"]["files"][0]["strict_time_order"],
        false
    );

    let increasing_ts_path = dir.path().join("increasing-timestamps.pcapng");
    std::fs::write(
        &increasing_ts_path,
        build_epb_pcapng(&[1_000_000, 2_000_000], None),
    )
    .unwrap();
    let increasing_ts_args = [
        "--output",
        "json",
        "files",
        "info",
        increasing_ts_path.to_str().unwrap(),
    ];
    let increasing_ts_doc: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&increasing_ts_args),
        &increasing_ts_args,
    ))
    .unwrap();
    assert_eq!(
        increasing_ts_doc["result"]["files"][0]["strict_time_order"],
        true
    );
}

#[test]
fn files_info_multi_file_errors_stdin_limits_and_docs() {
    use std::io::Write as _;
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let valid = capture_path("dns-response.pcap");
    let missing = dir.path().join("does-not-exist.pcap");

    // Multi-file JSON reports structured error entry without aborting valid file and exits non-zero.
    let json_out = run(&[
        "--output",
        "json",
        "files",
        "info",
        valid.to_str().unwrap(),
        missing.to_str().unwrap(),
    ]);
    assert!(!json_out.status.success());
    let doc: serde_json::Value = serde_json::from_str(&stdout(&json_out)).unwrap();
    assert_eq!(doc["result"]["summary"]["files_total"], 2);
    assert_eq!(doc["result"]["summary"]["files_succeeded"], 1);
    assert_eq!(doc["result"]["summary"]["files_failed"], 1);
    assert_eq!(doc["result"]["files"][0]["status"], "ok");
    assert_eq!(doc["result"]["files"][1]["status"], "error");
    assert!(doc["result"]["files"][1]["error"]["code"].is_string());

    // Multi-file NDJSON streams both file events + complete and exits non-zero.
    let ndjson_out = run(&[
        "--output",
        "ndjson",
        "files",
        "info",
        valid.to_str().unwrap(),
        missing.to_str().unwrap(),
    ]);
    assert!(!ndjson_out.status.success());
    let records: Vec<serde_json::Value> = stdout(&ndjson_out)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0]["result"]["status"], "ok");
    assert_eq!(records[1]["result"]["status"], "error");
    assert_eq!(records[2]["event"], "complete");
    assert_eq!(records[2]["result"]["files_failed"], 1);

    // Multi-file CSV emits header + 2 rows and exits non-zero.
    let csv_out = run(&[
        "--output",
        "csv",
        "files",
        "info",
        valid.to_str().unwrap(),
        missing.to_str().unwrap(),
    ]);
    assert!(!csv_out.status.success());
    let csv_text = stdout(&csv_out);
    let csv_lines: Vec<&str> = csv_text.lines().collect();
    assert_eq!(csv_lines.len(), 3);
    assert!(csv_lines[1].contains(",ok,pcap,"));
    assert!(csv_lines[2].contains(",error,"));

    // Duplicate stdin is rejected with usage error.
    let dup_stdin = run(&["files", "info", "-", "-"]);
    assert_eq!(dup_stdin.status.code(), Some(2));

    // Single stdin works.
    let pcap_bytes = std::fs::read(&valid).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
        .args(["--output", "json", "files", "info", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&pcap_bytes).unwrap();
    let stdin_out = child.wait_with_output().unwrap();
    assert!(stdin_out.status.success(), "{stdin_out:?}");
    let stdin_doc: serde_json::Value = serde_json::from_str(&stdout(&stdin_out)).unwrap();
    assert_eq!(stdin_doc["result"]["files"][0]["path"], "-");
    assert_eq!(stdin_doc["result"]["files"][0]["packets"], 1);
    assert_eq!(
        stdin_doc["result"]["files"][0]["file_size"],
        pcap_bytes.len() as u64
    );
    assert_eq!(
        stdin_doc["result"]["files"][0]["sha256"],
        sha256_hex(&pcap_bytes)
    );

    let mut no_hash_stdin = Command::new(env!("CARGO_BIN_EXE_packetcraftr"))
        .args(["--output", "json", "files", "info", "--no-hash", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    no_hash_stdin
        .stdin
        .take()
        .unwrap()
        .write_all(&pcap_bytes)
        .unwrap();
    let no_hash_out = no_hash_stdin.wait_with_output().unwrap();
    assert!(no_hash_out.status.success(), "{no_hash_out:?}");
    let no_hash_doc: serde_json::Value = serde_json::from_str(&stdout(&no_hash_out)).unwrap();
    assert_eq!(
        no_hash_doc["result"]["files"][0]["file_size"],
        pcap_bytes.len() as u64
    );
    assert!(no_hash_doc["result"]["files"][0].get("sha256").is_none());

    // OfflineCaptureLimitsArgs is enforced.
    let tls = capture_path("tls-handshake.pcapng");
    let limited = run(&[
        "--output",
        "json",
        "files",
        "info",
        "--max-frames",
        "1",
        tls.to_str().unwrap(),
    ]);
    assert!(!limited.status.success());

    // Generated documentation (completions + man pages) includes files info.
    let docs_dir = dir.path().join("cli-docs");
    let doc_args = [
        "reference",
        "documentation",
        "--directory",
        docs_dir.to_str().unwrap(),
    ];
    let doc_out = run(&doc_args);
    assert!(doc_out.status.success(), "{doc_out:?}");
    assert!(docs_dir.join("man/packetcraftr-files-info.1").is_file());
    let bash_completion =
        std::fs::read_to_string(docs_dir.join("completions/packetcraftr.bash")).unwrap();
    assert!(bash_completion.contains("info"));
}

#[test]
fn files_info_full_csv_emits_packet_comments_and_text_renders_pcapng_options() {
    let dir = tempfile::tempdir().unwrap();

    let mut shb_body = Vec::new();
    shb_body.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
    shb_body.extend_from_slice(&1_u16.to_le_bytes());
    shb_body.extend_from_slice(&0_u16.to_le_bytes());
    shb_body.extend_from_slice(&(-1_i64).to_le_bytes());
    shb_body.extend_from_slice(&build_pcapng_option(2, b"test-hw"));
    shb_body.extend_from_slice(&build_pcapng_option(2988, b"custom-section-tag"));
    shb_body.extend_from_slice(&build_pcapng_option(0, &[]));

    let mut idb_body = Vec::new();
    idb_body.extend_from_slice(&1_u16.to_le_bytes());
    idb_body.extend_from_slice(&0_u16.to_le_bytes());
    idb_body.extend_from_slice(&65535_u32.to_le_bytes());
    idb_body.extend_from_slice(&build_pcapng_option(
        6,
        &[0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    ));
    idb_body.extend_from_slice(&build_pcapng_option(11, b"\x00tcp port 443"));
    idb_body.extend_from_slice(&build_pcapng_option(11, &[1, 0x06, 0x00, 0x00, 0x00]));
    idb_body.extend_from_slice(&build_pcapng_option(2989, &[0xde, 0xad, 0xbe, 0xef]));
    idb_body.extend_from_slice(&build_pcapng_option(0, &[]));

    let mut epb_body = Vec::new();
    epb_body.extend_from_slice(&0_u32.to_le_bytes());
    epb_body.extend_from_slice(&0_u32.to_le_bytes());
    epb_body.extend_from_slice(&1_000_000_u32.to_le_bytes());
    epb_body.extend_from_slice(&20_u32.to_le_bytes());
    epb_body.extend_from_slice(&20_u32.to_le_bytes());
    epb_body.extend_from_slice(&[0xaa_u8; 20]);
    epb_body.extend_from_slice(&build_pcapng_option(1, b"first packet note"));
    epb_body.extend_from_slice(&build_pcapng_option(1, b"second packet note"));
    epb_body.extend_from_slice(&build_pcapng_option(0, &[]));

    let mut capture = Vec::new();
    capture.extend_from_slice(&build_pcapng_block(0x0a0d_0d0a, &shb_body));
    capture.extend_from_slice(&build_pcapng_block(0x0000_0001, &idb_body));
    capture.extend_from_slice(&build_pcapng_block(0x0000_0006, &epb_body));

    let capture_file = dir.path().join("options-and-packet-comments.pcapng");
    std::fs::write(&capture_file, &capture).unwrap();
    let missing_file = dir.path().join("missing.pcapng");

    let csv_out = run(&[
        "--output",
        "csv",
        "files",
        "info",
        capture_file.to_str().unwrap(),
        missing_file.to_str().unwrap(),
    ]);
    assert!(!csv_out.status.success());
    let csv_text = stdout(&csv_out);
    let csv_lines: Vec<&str> = csv_text.lines().collect();
    assert_eq!(csv_lines.len(), 3);
    let headers: Vec<&str> = csv_lines[0].split(',').collect();
    let packet_comments_col = headers
        .iter()
        .position(|col| *col == "packet_comments")
        .expect("full CSV header should include packet_comments column");
    let ok_fields: Vec<&str> = csv_lines[1].split(',').collect();
    let err_fields: Vec<&str> = csv_lines[2].split(',').collect();
    assert_eq!(ok_fields.len(), headers.len());
    assert_eq!(err_fields.len(), headers.len());
    assert_eq!(ok_fields[packet_comments_col], "2");
    assert_eq!(err_fields[packet_comments_col], "");

    let text_args = ["files", "info", capture_file.to_str().unwrap()];
    let text = assert_success(&run(&text_args), &text_args);
    assert!(text.contains("Packet comments:     2"), "{text}");
    assert!(
        text.contains("  Option:            shb_hardware (2) = test-hw"),
        "{text}"
    );
    assert!(
        text.contains("  Option:            code 2988 = custom-section-tag"),
        "{text}"
    );
    assert!(
        text.contains("  Option:            if_macaddr (6) = 0x001122334455"),
        "{text}"
    );
    assert!(
        text.contains("  Option:            if_filter (11) = tcp port 443"),
        "{text}"
    );
    assert!(
        text.contains("  Option:            if_filter (11) = 0x0106000000"),
        "{text}"
    );
    assert!(
        text.contains("  Option:            code 2989 = 0xdeadbeef"),
        "{text}"
    );

    let json_args = [
        "--output",
        "json",
        "files",
        "info",
        capture_file.to_str().unwrap(),
    ];
    let json_doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&json_args), &json_args)).unwrap();
    let iface_options = json_doc["result"]["files"][0]["interfaces"][0]["options"]
        .as_array()
        .unwrap();
    assert_eq!(
        iface_options[1],
        serde_json::json!({
            "code": 11,
            "name": "if_filter",
            "value": "tcp port 443"
        })
    );
    assert_eq!(
        iface_options[2],
        serde_json::json!({
            "code": 11,
            "name": "if_filter",
            "value_hex": "0106000000"
        })
    );

    let header_text_args = [
        "files",
        "info",
        "--header-only",
        capture_file.to_str().unwrap(),
    ];
    let header_text = assert_success(&run(&header_text_args), &header_text_args);
    assert!(
        header_text.contains("  Option:            code 2988 = custom-section-tag"),
        "{header_text}"
    );
    assert!(
        header_text.contains("  Option:            if_macaddr (6) = 0x001122334455"),
        "{header_text}"
    );
}

#[test]
fn files_info_full_scan_floors_subnanosecond_pcapng_timestamps() {
    let dir = tempfile::tempdir().unwrap();

    let mut shb_body = Vec::new();
    shb_body.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
    shb_body.extend_from_slice(&1_u16.to_le_bytes());
    shb_body.extend_from_slice(&0_u16.to_le_bytes());
    shb_body.extend_from_slice(&(-1_i64).to_le_bytes());

    let mut idb_body = Vec::new();
    idb_body.extend_from_slice(&1_u16.to_le_bytes());
    idb_body.extend_from_slice(&0_u16.to_le_bytes());
    idb_body.extend_from_slice(&65535_u32.to_le_bytes());
    idb_body.extend_from_slice(&build_pcapng_option(9, &[10]));
    idb_body.extend_from_slice(&build_pcapng_option(14, &123_i64.to_le_bytes()));
    idb_body.extend_from_slice(&build_pcapng_option(0, &[]));

    let make_epb = |ticks: u64, comment: Option<&[u8]>| {
        let payload = [0xaa_u8; 20];
        let mut body = Vec::new();
        body.extend_from_slice(&0_u32.to_le_bytes());
        body.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
        body.extend_from_slice(&(ticks as u32).to_le_bytes());
        body.extend_from_slice(&20_u32.to_le_bytes());
        body.extend_from_slice(&20_u32.to_le_bytes());
        body.extend_from_slice(&payload);
        if let Some(comment) = comment {
            body.extend_from_slice(&build_pcapng_option(1, comment));
            body.extend_from_slice(&build_pcapng_option(0, &[]));
        }
        build_pcapng_block(0x0000_0006, &body)
    };

    let mut capture = Vec::new();
    capture.extend_from_slice(&build_pcapng_block(0x0a0d_0d0a, &shb_body));
    capture.extend_from_slice(&build_pcapng_block(0x0000_0001, &idb_body));
    capture.extend_from_slice(&make_epb(2_001, Some(b"sub-ns packet")));
    capture.extend_from_slice(&make_epb(2_009, None));
    capture.extend_from_slice(&make_epb(10_000_003_005, None));

    let capture_file = dir.path().join("subnanosecond.pcapng");
    std::fs::write(&capture_file, &capture).unwrap();

    let header_args = [
        "--output",
        "json",
        "files",
        "info",
        "--header-only",
        capture_file.to_str().unwrap(),
    ];
    let header_doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&header_args), &header_args)).unwrap();
    assert_eq!(header_doc["result"]["files"][0]["status"], "ok");
    assert_eq!(
        header_doc["result"]["files"][0]["interfaces"][0]["timestamp_resolution"],
        serde_json::json!({"kind": "decimal", "exponent": 10})
    );

    let full_args = [
        "--output",
        "json",
        "files",
        "info",
        capture_file.to_str().unwrap(),
    ];
    let full_doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&full_args), &full_args)).unwrap();
    let entry = &full_doc["result"]["files"][0];
    assert_eq!(entry["status"], "ok");
    assert_eq!(entry["packets"], 3);
    assert_eq!(entry["packet_comments"], 1);
    assert_eq!(entry["first_timestamp"]["unix_seconds"], 123);
    assert_eq!(entry["first_timestamp"]["nanoseconds"], 200);
    assert_eq!(entry["last_timestamp"]["unix_seconds"], 124);
    assert_eq!(entry["last_timestamp"]["nanoseconds"], 300);
    assert_eq!(entry["strict_time_order"], true);

    let mut reversed_subns = Vec::new();
    reversed_subns.extend_from_slice(&build_pcapng_block(0x0a0d_0d0a, &shb_body));
    reversed_subns.extend_from_slice(&build_pcapng_block(0x0000_0001, &idb_body));
    reversed_subns.extend_from_slice(&make_epb(2_009, None));
    reversed_subns.extend_from_slice(&make_epb(2_001, None));
    let reversed_file = dir.path().join("subnanosecond-reversed.pcapng");
    std::fs::write(&reversed_file, &reversed_subns).unwrap();
    let reversed_args = [
        "--output",
        "json",
        "files",
        "info",
        reversed_file.to_str().unwrap(),
    ];
    let reversed_doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&reversed_args), &reversed_args)).unwrap();
    assert_eq!(
        reversed_doc["result"]["files"][0]["strict_time_order"],
        false
    );
}

#[test]
fn files_info_allow_truncated_recovers_and_emits_diagnostics() {
    use packetcraftr_core::capture_file::{Format as CaptureFormat, Writer};
    use packetcraftr_core::frame::{Frame, LinkType};
    use std::time::{Duration, UNIX_EPOCH};

    let dir = tempfile::tempdir().unwrap();
    let intact_path = dir.path().join("intact.pcapng");
    let truncated_path = dir.path().join("truncated.pcapng");
    let header_truncated_path = dir.path().join("header-truncated.pcapng");

    let mut writer = Writer::new(Vec::new(), CaptureFormat::PcapNg, LinkType::ETHERNET).unwrap();
    for index in 0..2_u64 {
        let frame = Frame::new(
            Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000 + index)),
            LinkType::ETHERNET,
            vec![u8::try_from(index + 1).unwrap(); 64],
        )
        .unwrap();
        writer.write_frame(&frame).unwrap();
    }
    let full_bytes = writer.into_inner();
    std::fs::write(&intact_path, &full_bytes).unwrap();
    std::fs::write(&truncated_path, &full_bytes[..full_bytes.len() - 10]).unwrap();

    let mut finite_shb_body = Vec::new();
    finite_shb_body.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
    finite_shb_body.extend_from_slice(&1_u16.to_le_bytes());
    finite_shb_body.extend_from_slice(&0_u16.to_le_bytes());
    finite_shb_body.extend_from_slice(&40_i64.to_le_bytes());
    let mut idb_body = Vec::new();
    idb_body.extend_from_slice(&1_u16.to_le_bytes());
    idb_body.extend_from_slice(&0_u16.to_le_bytes());
    idb_body.extend_from_slice(&65_535_u32.to_le_bytes());
    let mut header_truncated_bytes = Vec::new();
    header_truncated_bytes.extend_from_slice(&build_pcapng_block(0x0a0d_0d0a, &finite_shb_body));
    header_truncated_bytes.extend_from_slice(&build_pcapng_block(0x0000_0001, &idb_body));
    std::fs::write(&header_truncated_path, &header_truncated_bytes).unwrap();

    let fail_args = ["files", "info", truncated_path.to_str().unwrap()];
    let fail_out = run(&fail_args);
    assert_eq!(fail_out.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&fail_out.stderr).contains("--allow-truncated"),
        "expected --allow-truncated hint on stderr, got: {}",
        String::from_utf8_lossy(&fail_out.stderr)
    );

    let json_args = [
        "--output",
        "json",
        "files",
        "info",
        "--allow-truncated",
        truncated_path.to_str().unwrap(),
    ];
    let json_doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&json_args), &json_args)).unwrap();
    assert_eq!(json_doc["result"]["files"][0]["status"], "ok");
    assert_eq!(json_doc["result"]["files"][0]["packets"], 1);
    assert_eq!(json_doc["diagnostics"][0]["code"], "capture.truncated");

    let text_args = [
        "files",
        "info",
        "--allow-truncated",
        truncated_path.to_str().unwrap(),
    ];
    let text_out = run(&text_args);
    assert_success(&text_out, &text_args);
    assert!(
        String::from_utf8_lossy(&text_out.stderr).contains("capture.truncated"),
        "expected stderr warning, got: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );

    let csv_args = [
        "--output",
        "csv",
        "files",
        "info",
        "--allow-truncated",
        truncated_path.to_str().unwrap(),
    ];
    let csv_out = run(&csv_args);
    assert_success(&csv_out, &csv_args);
    assert!(
        String::from_utf8_lossy(&csv_out.stderr).contains("capture.truncated"),
        "expected stderr warning, got: {}",
        String::from_utf8_lossy(&csv_out.stderr)
    );

    let multi_json_args = [
        "--output",
        "json",
        "files",
        "info",
        "--allow-truncated",
        intact_path.to_str().unwrap(),
        truncated_path.to_str().unwrap(),
    ];
    let multi_json_doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&multi_json_args), &multi_json_args)).unwrap();
    assert_eq!(multi_json_doc["result"]["summary"]["files_succeeded"], 2);
    assert_eq!(multi_json_doc["diagnostics"].as_array().unwrap().len(), 1);
    assert_eq!(
        multi_json_doc["diagnostics"][0]["code"],
        "capture.truncated"
    );
    assert!(
        multi_json_doc["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains(&truncated_path.display().to_string())
    );

    let multi_ndjson_args = [
        "--output",
        "ndjson",
        "files",
        "info",
        "--allow-truncated",
        intact_path.to_str().unwrap(),
        truncated_path.to_str().unwrap(),
    ];
    let ndjson_text = assert_success(&run(&multi_ndjson_args), &multi_ndjson_args);
    let events: Vec<serde_json::Value> = ndjson_text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 3);
    assert!(events[0]["diagnostics"].as_array().unwrap().is_empty());
    assert_eq!(events[1]["diagnostics"][0]["code"], "capture.truncated");
    assert!(
        events[1]["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains(&truncated_path.display().to_string())
    );

    let header_fail_args = [
        "files",
        "info",
        "--header-only",
        header_truncated_path.to_str().unwrap(),
    ];
    assert_eq!(run(&header_fail_args).status.code(), Some(3));

    let header_ok_args = [
        "--output",
        "json",
        "files",
        "info",
        "--header-only",
        "--allow-truncated",
        header_truncated_path.to_str().unwrap(),
    ];
    let header_ok_doc: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&header_ok_args), &header_ok_args)).unwrap();
    assert_eq!(header_ok_doc["result"]["files"][0]["status"], "ok");
    assert_eq!(
        header_ok_doc["result"]["files"][0]["interfaces"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(header_ok_doc["diagnostics"][0]["code"], "capture.truncated");
}

#[test]
fn files_info_omits_strict_time_order_when_timestamps_are_absent_or_incomplete() {
    let dir = tempfile::tempdir().unwrap();

    let mut shb_body = Vec::new();
    shb_body.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
    shb_body.extend_from_slice(&1_u16.to_le_bytes());
    shb_body.extend_from_slice(&0_u16.to_le_bytes());
    shb_body.extend_from_slice(&(-1_i64).to_le_bytes());
    let shb = build_pcapng_block(0x0a0d_0d0a, &shb_body);

    let mut idb_body = Vec::new();
    idb_body.extend_from_slice(&1_u16.to_le_bytes());
    idb_body.extend_from_slice(&0_u16.to_le_bytes());
    idb_body.extend_from_slice(&65_535_u32.to_le_bytes());
    let idb = build_pcapng_block(0x0000_0001, &idb_body);

    let make_spb = |payload: &[u8]| {
        let mut body = Vec::new();
        body.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        body.extend_from_slice(payload);
        let pad = (4 - (payload.len() % 4)) % 4;
        body.extend(std::iter::repeat_n(0_u8, pad));
        build_pcapng_block(0x0000_0003, &body)
    };
    let make_epb = |ts_micros: u64| {
        let mut body = Vec::new();
        body.extend_from_slice(&0_u32.to_le_bytes());
        body.extend_from_slice(&((ts_micros >> 32) as u32).to_le_bytes());
        body.extend_from_slice(&(ts_micros as u32).to_le_bytes());
        body.extend_from_slice(&4_u32.to_le_bytes());
        body.extend_from_slice(&4_u32.to_le_bytes());
        body.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        build_pcapng_block(0x0000_0006, &body)
    };

    let spb_only_path = dir.path().join("spb-only.pcapng");
    let mut spb_only = Vec::new();
    spb_only.extend_from_slice(&shb);
    spb_only.extend_from_slice(&idb);
    spb_only.extend_from_slice(&make_spb(&[1, 2, 3, 4]));
    spb_only.extend_from_slice(&make_spb(&[5, 6, 7, 8]));
    std::fs::write(&spb_only_path, &spb_only).unwrap();

    let spb_json_args = [
        "--output",
        "json",
        "files",
        "info",
        spb_only_path.to_str().unwrap(),
    ];
    let spb_json: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&spb_json_args), &spb_json_args)).unwrap();
    assert_eq!(spb_json["result"]["files"][0]["packets"], 2);
    assert!(
        spb_json["result"]["files"][0]
            .get("strict_time_order")
            .is_none()
    );

    let spb_text_args = ["files", "info", spb_only_path.to_str().unwrap()];
    let spb_text = assert_success(&run(&spb_text_args), &spb_text_args);
    assert!(!spb_text.contains("Strict time order:"));

    let spb_csv_args = [
        "--output",
        "csv",
        "files",
        "info",
        spb_only_path.to_str().unwrap(),
    ];
    let spb_csv = assert_success(&run(&spb_csv_args), &spb_csv_args);
    let mut spb_lines = spb_csv.lines();
    let header_cols: Vec<&str> = spb_lines.next().unwrap().split(',').collect();
    let row_cols: Vec<&str> = spb_lines.next().unwrap().split(',').collect();
    let strict_col = header_cols
        .iter()
        .position(|col| *col == "strict_time_order")
        .unwrap();
    assert_eq!(row_cols[strict_col], "");

    let empty_path = dir.path().join("empty.pcapng");
    let mut empty = Vec::new();
    empty.extend_from_slice(&shb);
    empty.extend_from_slice(&idb);
    std::fs::write(&empty_path, &empty).unwrap();
    let empty_args = [
        "--output",
        "json",
        "files",
        "info",
        empty_path.to_str().unwrap(),
    ];
    let empty_json: serde_json::Value =
        serde_json::from_str(&assert_success(&run(&empty_args), &empty_args)).unwrap();
    assert_eq!(empty_json["result"]["files"][0]["packets"], 0);
    assert!(
        empty_json["result"]["files"][0]
            .get("strict_time_order")
            .is_none()
    );

    let mixed_ordered_path = dir.path().join("mixed-ordered.pcapng");
    let mut mixed_ordered = Vec::new();
    mixed_ordered.extend_from_slice(&shb);
    mixed_ordered.extend_from_slice(&idb);
    mixed_ordered.extend_from_slice(&make_epb(1_000_000));
    mixed_ordered.extend_from_slice(&make_spb(&[1, 2, 3, 4]));
    mixed_ordered.extend_from_slice(&make_epb(2_000_000));
    std::fs::write(&mixed_ordered_path, &mixed_ordered).unwrap();
    let mixed_ordered_args = [
        "--output",
        "json",
        "files",
        "info",
        mixed_ordered_path.to_str().unwrap(),
    ];
    let mixed_ordered_json: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&mixed_ordered_args),
        &mixed_ordered_args,
    ))
    .unwrap();
    assert!(
        mixed_ordered_json["result"]["files"][0]
            .get("strict_time_order")
            .is_none()
    );

    let mixed_unordered_path = dir.path().join("mixed-unordered.pcapng");
    let mut mixed_unordered = Vec::new();
    mixed_unordered.extend_from_slice(&shb);
    mixed_unordered.extend_from_slice(&idb);
    mixed_unordered.extend_from_slice(&make_epb(2_000_000));
    mixed_unordered.extend_from_slice(&make_spb(&[1, 2, 3, 4]));
    mixed_unordered.extend_from_slice(&make_epb(1_000_000));
    std::fs::write(&mixed_unordered_path, &mixed_unordered).unwrap();
    let mixed_unordered_args = [
        "--output",
        "json",
        "files",
        "info",
        mixed_unordered_path.to_str().unwrap(),
    ];
    let mixed_unordered_json: serde_json::Value = serde_json::from_str(&assert_success(
        &run(&mixed_unordered_args),
        &mixed_unordered_args,
    ))
    .unwrap();
    assert_eq!(
        mixed_unordered_json["result"]["files"][0]["strict_time_order"],
        false
    );
}

#[test]
fn reference_topics_formats_lists_all_62_commands_including_generate_commands() {
    let args = ["reference", "topics", "formats"];
    let text = assert_success(&run(&args), &args);
    let table: Vec<&str> = text
        .split_once("Formats by command:\n")
        .expect("formats topic includes command table")
        .1
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(
        table.len(),
        62,
        "expected all 62 subcommands, got {}",
        table.len()
    );
    for command in ["reference topics", "reference documentation"] {
        let row = table
            .iter()
            .find(|line| line.trim_start().starts_with(command))
            .unwrap_or_else(|| panic!("missing {command} from reference topics formats"));
        assert!(
            row.ends_with("  text"),
            "expected text-only row for {command}, got: {row}"
        );
    }
    for command in [
        "network preflight",
        "packet scenario-build",
        "analyze journal-build",
        "analyze journal-verify",
        "analyze capture-fidelity",
        "analyze bundle-verify",
        "files scrub",
    ] {
        let row = table
            .iter()
            .find(|line| line.trim_start().starts_with(command))
            .unwrap_or_else(|| panic!("missing {command} from reference topics formats"));
        assert!(
            row.ends_with("  text, json"),
            "expected text, json row for {command}, got: {row}"
        );
    }
    for command in [
        "files split",
        "files dedup",
        "network nat-mapping",
        "analyze tcp-vantage",
        "analyze retest-plan",
        "analyze findings-diff",
        "analyze capture-diff",
        "analyze first-hop",
        "analyze defender-view",
    ] {
        let row = table
            .iter()
            .find(|line| line.trim_start().starts_with(command))
            .unwrap_or_else(|| panic!("missing {command} from reference topics formats"));
        assert!(
            row.ends_with("  text, json, ndjson"),
            "expected text, json, ndjson row for {command}, got: {row}"
        );
    }
    let files_info_row = table
        .iter()
        .find(|line| line.trim_start().starts_with("files info"))
        .expect("missing files info from reference topics formats");
    assert!(
        files_info_row.ends_with("  text, json, ndjson, csv"),
        "expected text, json, ndjson, csv row for files info, got: {files_info_row}"
    );
}

#[test]
fn generate_commands_emit_structured_output_format_errors() {
    let cases: &[(&[&str], &str)] = &[
        (&["reference", "topics"], "reference topics"),
        (
            &["reference", "documentation", "--directory", "unused"],
            "reference documentation",
        ),
    ];
    assert_eq!(cases.len(), 2);

    for (subcommand, path) in cases {
        let mut json_args = vec!["--output", "json"];
        json_args.extend_from_slice(subcommand);
        let output = run(&json_args);
        assert_eq!(output.status.code(), Some(2), "{json_args:?}");
        assert!(
            output.stderr.is_empty(),
            "{json_args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let envelope: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                panic!("{json_args:?} invalid JSON: {error}\n{}", stdout(&output))
            });
        assert_eq!(envelope["schema"], "packetcraftr.output/v24");
        assert!(envelope["command"].is_null());
        assert_eq!(envelope["mode"], "aggregate");
        assert_eq!(envelope["status"], "error");
        assert_eq!(envelope["error"]["code"], "cli.output_format");
        assert_eq!(envelope["error"]["kind"], "usage");
        assert!(
            envelope["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains(path)),
            "{envelope}"
        );
        assert!(
            envelope["error"]["remediation"]
                .as_str()
                .is_some_and(|hint| hint.contains("text")),
            "{envelope}"
        );

        let mut ndjson_args = vec!["--output", "ndjson"];
        ndjson_args.extend_from_slice(subcommand);
        let output = run(&ndjson_args);
        assert_eq!(output.status.code(), Some(2), "{ndjson_args:?}");
        assert!(
            output.stderr.is_empty(),
            "{ndjson_args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = stdout(&output);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "{ndjson_args:?}: {text}");
        let record: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(record["schema"], "packetcraftr.output/v24");
        assert!(record["command"].is_null());
        assert_eq!(record["mode"], "stream");
        assert_eq!(record["event"], "error");
        assert_eq!(record["seq"], 0);
        assert_eq!(record["status"], "error");
        assert_eq!(record["error"]["code"], "cli.output_format");
        assert_eq!(record["error"]["kind"], "usage");
        assert!(
            record["error"]["remediation"]
                .as_str()
                .is_some_and(|hint| hint.contains("text")),
            "{record}"
        );

        let mut csv_args = vec!["--output", "csv"];
        csv_args.extend_from_slice(subcommand);
        let output = run(&csv_args);
        assert_eq!(output.status.code(), Some(2), "{csv_args:?}");
        assert!(
            output.stdout.is_empty(),
            "{csv_args:?}: {}",
            stdout(&output)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("error[cli.output_format]"), "{stderr}");
        assert!(stderr.contains("help:"), "{stderr}");
        assert!(stderr.contains("text"), "{stderr}");
    }

    let post_args = ["reference", "topics", "--output", "json"];
    let output = run(&post_args);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error"]["code"], "cli.output_format");
    assert!(
        envelope["error"]["remediation"]
            .as_str()
            .unwrap()
            .contains("text")
    );

    let alias_args = [
        "--output",
        "ndjson",
        "analyze",
        "scrub",
        "a.pcap",
        "--write",
        "out.pcapng",
    ];
    let output = run(&alias_args);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let record: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert_eq!(record["error"]["code"], "cli.output_format");
    assert!(
        record["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("scrub")),
        "{record}"
    );

    let timed_ndjson_args = [
        "--output",
        "ndjson",
        "--output-timeout-ms",
        "50",
        "reference",
        "topics",
    ];
    let output = run(&timed_ndjson_args);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let record: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert_eq!(record["event"], "error");
    assert_eq!(record["error"]["code"], "cli.output_format");
}

#[test]
fn leaf_help_lists_only_supported_output_formats() {
    let topics_args = ["reference", "topics", "--help"];
    let topics_help = assert_success(&run(&topics_args), &topics_args);
    let topics_block = topics_help
        .split_once("--output <FORMAT>")
        .expect("help documents --output")
        .1
        .split_once("\n\n")
        .map_or("", |(block, _)| block);
    assert!(
        topics_block.contains("[possible values: text]"),
        "expected text-only possible values, got:\n{topics_block}"
    );
    assert!(
        !topics_block.contains("json"),
        "text-only command should not advertise json:\n{topics_block}"
    );

    let preflight_args = ["network", "preflight", "--help"];
    let preflight_help = assert_success(&run(&preflight_args), &preflight_args);
    let preflight_block = preflight_help
        .split_once("--output <FORMAT>")
        .expect("help documents --output")
        .1
        .split_once("\n\n")
        .map_or("", |(block, _)| block);
    assert!(
        preflight_block.contains("[possible values: text, json]"),
        "expected text, json possible values, got:\n{preflight_block}"
    );
    assert!(
        !preflight_block.contains("ndjson"),
        "json-only command should not advertise ndjson:\n{preflight_block}"
    );
}

#[cfg(unix)]
#[test]
fn capture_fidelity_json_preserves_skew_above_u64_max() {
    fn pcapng_block(block_type: u32, body: &[u8]) -> Vec<u8> {
        let total_len = (12 + body.len()) as u32;
        let mut block = Vec::with_capacity(total_len as usize);
        block.extend_from_slice(&block_type.to_le_bytes());
        block.extend_from_slice(&total_len.to_le_bytes());
        block.extend_from_slice(body);
        block.extend_from_slice(&total_len.to_le_bytes());
        block
    }

    fn one_second_tick_pcapng(ticks: u64, payload: &[u8]) -> Vec<u8> {
        let mut shb = Vec::new();
        shb.extend_from_slice(&0x1A2B_3C4D_u32.to_le_bytes());
        shb.extend_from_slice(&1_u16.to_le_bytes());
        shb.extend_from_slice(&0_u16.to_le_bytes());
        shb.extend_from_slice(&(-1_i64).to_le_bytes());

        let mut idb = Vec::new();
        idb.extend_from_slice(&1_u16.to_le_bytes());
        idb.extend_from_slice(&0_u16.to_le_bytes());
        idb.extend_from_slice(&65_535_u32.to_le_bytes());
        idb.extend_from_slice(&9_u16.to_le_bytes());
        idb.extend_from_slice(&1_u16.to_le_bytes());
        idb.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        idb.extend_from_slice(&0_u16.to_le_bytes());
        idb.extend_from_slice(&0_u16.to_le_bytes());

        let mut epb = Vec::new();
        epb.extend_from_slice(&0_u32.to_le_bytes());
        epb.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&(ticks as u32).to_le_bytes());
        epb.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        epb.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        epb.extend_from_slice(payload);
        while epb.len() % 4 != 0 {
            epb.push(0);
        }

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&pcapng_block(0x0A0D_0D0A, &shb));
        bytes.extend_from_slice(&pcapng_block(0x0000_0001, &idb));
        bytes.extend_from_slice(&pcapng_block(0x0000_0006, &epb));
        bytes
    }

    let dir = TempDir::new().unwrap();
    let operator = dir.path().join("operator.pcapng");
    let sensor = dir.path().join("sensor.pcapng");
    let frame = [0xAA_u8; 24];
    let delta_seconds: u64 = 20_000_000_000_000_000;
    let expected_skew_ms: u128 = u128::from(delta_seconds) * 1_000;
    assert!(expected_skew_ms > u128::from(u64::MAX));
    std::fs::write(&operator, one_second_tick_pcapng(0, &frame)).unwrap();
    std::fs::write(&sensor, one_second_tick_pcapng(delta_seconds, &frame)).unwrap();

    let text_args = [
        "analyze",
        "capture-fidelity",
        operator.to_str().unwrap(),
        sensor.to_str().unwrap(),
    ];
    let text = assert_success(&run(&text_args), &text_args);
    assert!(
        text.contains(&format!("max_abs_skew_ms={expected_skew_ms}")),
        "{text}"
    );
    assert!(
        text.contains(&format!("median_abs_skew_ms={expected_skew_ms}")),
        "{text}"
    );

    let json_args = [
        "--output",
        "json",
        "analyze",
        "capture-fidelity",
        operator.to_str().unwrap(),
        sensor.to_str().unwrap(),
    ];
    let json_text = assert_success(&run(&json_args), &json_args);
    assert!(
        json_text.contains(&format!("\"max_abs_skew_ms\": {expected_skew_ms}")),
        "{json_text}"
    );
    assert!(
        json_text.contains(&format!("\"median_abs_skew_ms\": {expected_skew_ms}")),
        "{json_text}"
    );
}

#[test]
fn retest_plan_ndjson_counts_full_stream_against_max_result_bytes() {
    let journal = repo_path("examples/documents/journal.json");
    let journal_arg = journal.to_str().unwrap();
    for base_args in [
        vec![
            "--output",
            "ndjson",
            "analyze",
            "retest-plan",
            "--journal",
            journal_arg,
        ],
        vec![
            "--output",
            "ndjson",
            "--resource-diagnostics",
            "analyze",
            "retest-plan",
            "--journal",
            journal_arg,
        ],
    ] {
        let probe_args = [&base_args[..], &["--max-result-bytes", "99999"]].concat();
        let probe = assert_success(&run(&probe_args), &probe_args);
        let baseline_limit = probe.len().to_string();
        let baseline_args = [&base_args[..], &["--max-result-bytes", &baseline_limit]].concat();
        let baseline = assert_success(&run(&baseline_args), &baseline_args);
        let lines: Vec<&str> = baseline.lines().collect();
        assert_eq!(lines.len(), 3, "{baseline}");
        let full_bytes = baseline.len();
        let complete: Value = serde_json::from_str(lines[2]).unwrap();
        let report_compact_bytes = serde_json::to_vec(&complete["result"]).unwrap().len();
        assert!(
            full_bytes > report_compact_bytes + 100,
            "stream ({full_bytes}) should significantly exceed single report ({report_compact_bytes})"
        );

        let exact = full_bytes.to_string();
        let exact_args = [&base_args[..], &["--max-result-bytes", &exact]].concat();
        let accepted = assert_success(&run(&exact_args), &exact_args);
        assert_eq!(accepted.len(), full_bytes);

        let short = (full_bytes - 1).to_string();
        let short_args = [&base_args[..], &["--max-result-bytes", &short]].concat();
        let rejected = run(&short_args);
        assert_eq!(rejected.status.code(), Some(6), "{}", stdout(&rejected));
        let out = stdout(&rejected);
        let err_lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            err_lines.len(),
            1,
            "must not emit step records before failing: {out}"
        );
        let err: Value = serde_json::from_str(err_lines[0]).unwrap();
        assert_eq!(err["event"], "error");
        assert_eq!(err["seq"], 0);
        assert_eq!(err["status"], "error");
        assert_eq!(err["error"]["code"], "policy.security_limit");
        assert!(
            err["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("max_result_bytes")),
            "{err}"
        );
    }
}

#[test]
fn findings_diff_enforces_max_result_bytes_for_json_and_ndjson() {
    let dir = TempDir::new().unwrap();
    let make_hunt = |prefix: &str, count: usize| {
        let findings: Vec<Value> = (0..count)
            .map(|index| {
                serde_json::json!({
                    "rule_id": format!("{prefix}.rule.{index:02}"),
                    "severity": "medium",
                    "subject": format!("{prefix}-subject-{index:02}.example.test"),
                    "summary": "finding",
                    "frames": [],
                    "evidence": {},
                    "remediation": "check",
                    "complete": true
                })
            })
            .collect();
        serde_json::json!({
            "schema": "packetcraftr.output/v24",
            "payload_schema": "packetcraftr.output.hunt/v1",
            "command": "hunt",
            "mode": "aggregate",
            "status": "success",
            "result": {
                "kind": "hunt",
                "findings": findings,
                "completeness": {
                    "complete": true,
                    "reasons": []
                },
                "measurements": {},
                "sources": []
            },
            "diagnostics": []
        })
    };
    let before = dir.path().join("before.json");
    let after = dir.path().join("after.json");
    let before_bytes = serde_json::to_vec(&make_hunt("before", 6)).unwrap();
    let after_bytes = serde_json::to_vec(&make_hunt("after", 6)).unwrap();
    std::fs::write(&before, &before_bytes).unwrap();
    std::fs::write(&after, &after_bytes).unwrap();
    let max_input = before_bytes.len().max(after_bytes.len());

    let json_args = [
        "--output",
        "json",
        "analyze",
        "findings-diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
    ];
    let baseline_json = assert_success(&run(&json_args), &json_args);
    let (_, tail) = baseline_json.split_once("\"result\":").unwrap();
    let mut values =
        serde_json::Deserializer::from_str(tail.trim_start()).into_iter::<serde_json::Value>();
    let _ = values.next().unwrap().unwrap();
    let json_result_bytes = values.byte_offset();
    assert!(
        json_result_bytes > max_input,
        "combined diff result ({json_result_bytes}) must exceed each input ({max_input})"
    );

    let exact_json = json_result_bytes.to_string();
    let exact_json_args = [&json_args[..], &["--max-result-bytes", &exact_json]].concat();
    assert_success(&run(&exact_json_args), &exact_json_args);

    let short_json = (json_result_bytes - 1).to_string();
    let short_json_args = [&json_args[..], &["--max-result-bytes", &short_json]].concat();
    let rejected_json = run(&short_json_args);
    assert_eq!(
        rejected_json.status.code(),
        Some(6),
        "{}",
        stdout(&rejected_json)
    );
    let err_doc: Value = serde_json::from_slice(&rejected_json.stdout).unwrap();
    assert_eq!(err_doc["status"], "error");
    assert_eq!(err_doc["error"]["code"], "policy.security_limit");
    assert!(
        err_doc["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("max_result_bytes")),
        "{err_doc}"
    );

    let ndjson_args = [
        "--output",
        "ndjson",
        "analyze",
        "findings-diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
    ];
    let baseline_ndjson = assert_success(&run(&ndjson_args), &ndjson_args);
    let ndjson_bytes = baseline_ndjson.len();
    assert!(ndjson_bytes > max_input);

    let exact_ndjson = ndjson_bytes.to_string();
    let exact_ndjson_args = [&ndjson_args[..], &["--max-result-bytes", &exact_ndjson]].concat();
    assert_success(&run(&exact_ndjson_args), &exact_ndjson_args);

    let short_ndjson = (ndjson_bytes - 1).to_string();
    let short_ndjson_args = [&ndjson_args[..], &["--max-result-bytes", &short_ndjson]].concat();
    let rejected_ndjson = run(&short_ndjson_args);
    assert_eq!(
        rejected_ndjson.status.code(),
        Some(6),
        "{}",
        stdout(&rejected_ndjson)
    );
    let out = stdout(&rejected_ndjson);
    let err_lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        err_lines.len(),
        1,
        "must not emit change records before failing: {out}"
    );
    let err: Value = serde_json::from_str(err_lines[0]).unwrap();
    assert_eq!(err["event"], "error");
    assert_eq!(err["seq"], 0);
    assert_eq!(err["status"], "error");
    assert_eq!(err["error"]["code"], "policy.security_limit");
    assert!(
        err["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("max_result_bytes")),
        "{err}"
    );
}

#[test]
fn missing_field_errors_include_remediation_with_alternative_format() {
    let read_args = [
        "--output",
        "json",
        "files",
        "read",
        "examples/captures/dns-response.pcap",
    ];
    let read_output = run(&read_args);
    assert_eq!(read_output.status.code(), Some(2));
    let read_envelope: serde_json::Value = serde_json::from_slice(&read_output.stdout).unwrap();
    assert_eq!(read_envelope["error"]["kind"], "usage");
    let read_hint = read_envelope["error"]["remediation"]
        .as_str()
        .expect("files read missing --field includes remediation");
    assert!(read_hint.contains("--field"), "{read_hint}");
    assert!(read_hint.contains("--output ndjson"), "{read_hint}");

    let dissect_args = [
        "--output",
        "ndjson",
        "packet",
        "dissect",
        "--link-type",
        "228",
        "--hex",
        "4500001c0000000040018eaac0000201c63364020800f7ff00000000",
    ];
    let dissect_output = run(&dissect_args);
    assert_eq!(dissect_output.status.code(), Some(2));
    let dissect_text = stdout(&dissect_output);
    let dissect_record: serde_json::Value =
        serde_json::from_str(dissect_text.lines().next().unwrap()).unwrap();
    assert_eq!(dissect_record["error"]["kind"], "usage");
    let dissect_hint = dissect_record["error"]["remediation"]
        .as_str()
        .expect("packet dissect missing --field includes remediation");
    assert!(dissect_hint.contains("--field"), "{dissect_hint}");
    assert!(dissect_hint.contains("--output json"), "{dissect_hint}");
}
