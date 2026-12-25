// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::Ipv6Addr;

use bytes::Bytes;

use super::{
    Context, Error, Filter, FrameDecoder, Limits, MAX_REGEX_NESTING, MAX_REGEX_SIZE, Projection,
};
use crate::{
    codec::Addresses,
    decode::DecodedPacket,
    error::{Classified, Code},
    field,
    frame::{Frame, LinkType},
    layer::Raw,
    packet::Packet,
    protocol::{
        application::{
            dns::{Dns, Name as DnsName, Question as DnsQuestion},
            resp::{Resp, RespValue},
        },
        builtin,
        link::Ethernet,
        network::{Ipv4, Ipv6},
        transport::{Tcp, Udp},
    },
    registry::Registry,
};

fn decoded(registry: &std::sync::Arc<Registry>) -> DecodedPacket {
    decoded_with(
        registry,
        RespValue::Array(Some(vec![
            RespValue::Simple(Bytes::from_static(b"OK")),
            RespValue::Simple(Bytes::from_static(b"LAST")),
        ])),
    )
}

fn decoded_with(registry: &std::sync::Arc<Registry>, value: RespValue) -> DecodedPacket {
    let mut packet = Packet::default();
    packet.push(Ethernet {
        source: [0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc],
        ..Default::default()
    });
    packet.push(Ipv4::default());
    packet.push(Tcp {
        destination_port: 6379,
        ..Default::default()
    });
    packet.push(Resp { value });
    let built = crate::build::Builder::new(registry.clone())
        .build(packet, Addresses::default(), Default::default())
        .unwrap();
    crate::decode::Dissector::new(registry.clone())
        .decode(
            Frame::new(None, LinkType::ETHERNET, built.bytes).unwrap(),
            Default::default(),
        )
        .unwrap()
}

#[test]
fn original_frame_evaluation_preserves_filter_and_projection_results() {
    let registry = builtin::registry();
    let decoded = decoded(&registry);
    let context = Context::frame(&decoded, 7);
    let decoder = FrameDecoder::new(registry.clone(), None, decoded.frame.bytes().len()).unwrap();
    let original = decoder.evaluate(7, &decoded.frame);

    for expression in [
        "frame.number == 7 and frame.len > 0",
        "tcp and tcp.destination_port == 6379",
        "frame.layer_count > 0",
        "frame.time_epoch > 0",
    ] {
        let filter = Filter::compile(expression, &registry, Default::default()).unwrap();
        assert_eq!(
            original.matches(&filter).map_err(|error| error.to_string()),
            filter.matches(&context).map_err(|error| error.to_string()),
            "{expression}"
        );
    }

    let projection = Projection::compile(["frame.len", "frame.protocols"], &registry).unwrap();
    assert_eq!(
        original.values(&projection, usize::MAX).unwrap(),
        projection.values(&context, usize::MAX).unwrap()
    );
    let decoder = FrameDecoder::new(registry, None, decoded.frame.bytes().len() - 1).unwrap();
    assert!(matches!(
        decoder.keep(7, &decoded.frame),
        Err(Error::Decode(_))
    ));
}

#[test]
fn expanded_ipv6_words_match_addresses_and_still_match_bytes_on_byte_fields() {
    let registry = builtin::registry();
    let mut packet = Packet::default();
    packet.push(Ipv6 {
        source: Ipv6Addr::LOCALHOST,
        destination: Ipv6Addr::LOCALHOST,
        ..Default::default()
    });
    packet.push(Udp {
        destination_port: 54_321,
        ..Default::default()
    });
    packet.push(Raw::new(Bytes::from_static(&[0, 0, 0, 0, 0, 0, 0, 1])));
    let built = crate::build::Builder::new(registry.clone())
        .build(packet, Addresses::default(), Default::default())
        .unwrap();
    let decoded = crate::decode::Dissector::new(registry.clone())
        .decode(
            Frame::new(None, LinkType::IPV6, built.bytes).unwrap(),
            Default::default(),
        )
        .unwrap();
    let context = Context::frame(&decoded, 1);

    for (source, expected) in [
        ("raw.bytes == 00:00:00:00:00:00:00:01", true),
        ("ipv6.source == ::1", true),
        ("ipv6.source == 00:00:00:00:00:00:00:01", true),
        ("ipv6.src in { 00:00:00:00:00:00:00:01, ::3 }", true),
        (
            "ipv6.source in 00:00:00:00:00:00:00:00..00:00:00:00:00:00:00:02",
            true,
        ),
        (
            "ipv6.source in 00:00:00:00:00:00:00:02..00:00:00:00:00:00:00:03",
            false,
        ),
    ] {
        let filter = Filter::compile(source, &registry, Default::default())
            .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(filter.matches(&context).unwrap(), expected, "{source}");
    }
}

#[test]
fn slices_selectors_occurrences_and_measures_read_the_intended_values() {
    let registry = builtin::registry();
    let decoded = decoded(&registry);
    let context = Context::frame(&decoded, 1);
    for (source, expected) in [
        ("ethernet.source[0:3] == 00:1b:21", true),
        ("ethernet.source[0:3] == 00:1b:22", false),
        ("ethernet.source[3] == b\"\\xaa\"", true),
        ("ethernet.source[:2] == 00:1b", true),
        ("ethernet.source[4:] == bb:cc", true),
        ("resp.value.data[*].data == b\"LAST\"", true),
        ("resp.value.data[*].data == b\"NONE\"", false),
        ("resp.value.data[-1].data == b\"OK\"", false),
        ("resp.value.data[-1].data == b\"LAST\"", true),
        ("resp.value.data[0].data == b\"OK\"", true),
        ("resp.value.data[-1].data[0:2] == b\"LA\"", true),
        ("resp.value.data[*].data[1:2] == b\"K\"", true),
        ("count(resp.value.data) == 2", true),
        ("len(resp.value.data[0].data) == 2", true),
        ("len(ethernet.source[1:4]) == 3", true),
        ("ipv4#last && ipv4#1 && !ipv4#2", true),
        ("ipv4#-1.ttl == 64", true),
        ("ipv4#2.ttl == 64", false),
        ("ipv4#last.ttl == 63", false),
        ("ipv4.identification && ipv4.identification == 0", true),
        ("ipv4.dont_fragment", false),
        ("!ipv4.dont_fragment", true),
        ("count(tcp.options) == 0", true),
    ] {
        let filter = Filter::compile(source, &registry, Default::default())
            .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(filter.matches(&context).unwrap(), expected, "{source}");
    }
}

#[test]
fn unsliceable_and_unmeasurable_paths_are_refused_in_check_order() {
    let registry = builtin::registry();
    for (source, unsliceable) in [
        ("frame.len[0:1] == 00", true),
        ("tcp.stream[0] == 00", true),
        ("tcp.destination_port[0] == 00", true),
        ("frame.len[2:1] == 00", false),
        ("frame.len[x] == 00", false),
        ("count(ethernet.source[0:2]) == 1", false),
        ("count(tcp.options[0]) == 1", false),
    ] {
        let error = Filter::compile(source, &registry, Default::default()).unwrap_err();
        assert_eq!(
            matches!(error, Error::UnsliceableField { .. }),
            unsliceable,
            "{source}: {error:?}"
        );
        assert!(
            unsliceable || matches!(error, Error::Syntax { .. }),
            "{source}: {error:?}"
        );
    }
}

#[test]
fn projections_gather_all_selected_elements_and_pick_one_for_the_last() {
    let registry = builtin::registry();
    let decoded = decoded(&registry);
    let context = Context::frame(&decoded, 1);
    let projection = Projection::compile(
        [
            "resp.value.data[*].data",
            "resp.value.data[-1].data",
            "ethernet.source[0:2]",
            "resp.value.data[-1].data[1:3]",
        ],
        &registry,
    )
    .unwrap();
    assert_eq!(
        projection.values(&context, 4096).unwrap(),
        vec![
            Some(field::Value::List(vec![
                Bytes::from_static(b"OK").into(),
                Bytes::from_static(b"LAST").into(),
            ])),
            Some(Bytes::from_static(b"LAST").into()),
            Some(Bytes::from_static(&[0x00, 0x1b]).into()),
            Some(Bytes::from_static(b"AS").into()),
        ]
    );
}

#[test]
fn an_empty_selected_list_projects_as_an_empty_list_and_a_missing_one_as_absent() {
    let registry = builtin::registry();
    let empty = decoded_with(&registry, RespValue::Array(Some(Vec::new())));
    let scalar = decoded_with(&registry, RespValue::Integer(7));
    let projection = Projection::compile(["resp.value.data[*].data"], &registry).unwrap();
    assert_eq!(
        projection.values(&Context::frame(&empty, 1), 4096).unwrap(),
        vec![Some(field::Value::List(Vec::new()))]
    );
    assert_eq!(
        projection
            .values(&Context::frame(&scalar, 1), 4096)
            .unwrap(),
        vec![None]
    );
}

#[test]
fn csv_cell_metering_counts_absent_and_unquoted_scalars_without_json_overhead() {
    let registry = builtin::registry();
    let decoded = decoded(&registry);
    let context = Context::frame(&decoded, 1);
    let decoder = FrameDecoder::new(registry.clone(), None, decoded.frame.bytes().len()).unwrap();
    let original = decoder.evaluate(1, &decoded.frame);

    let missing = Projection::compile(["udp.destination_port"], &registry).unwrap();
    assert_eq!(
        missing
            .values_metered(&context, 0, super::CellMeter::Csv)
            .unwrap(),
        vec![None]
    );
    assert_eq!(
        original
            .values_metered(&missing, 0, super::CellMeter::Csv)
            .unwrap(),
        vec![None]
    );
    assert!(matches!(
        missing.values_metered(&context, 3, super::CellMeter::Json),
        Err(Error::ProjectionLimit { .. })
    ));

    let scalars = Projection::compile(
        ["ethernet.source", "ipv4.source", "ethernet.source[0:2]"],
        &registry,
    )
    .unwrap();
    let exact_csv = "00:1b:21:aa:bb:cc".len() + "0.0.0.0".len() + "001b".len();
    assert_eq!(
        scalars
            .values_metered(&context, exact_csv, super::CellMeter::Csv)
            .unwrap()
            .len(),
        3
    );
    assert!(matches!(
        scalars.values_metered(&context, exact_csv - 1, super::CellMeter::Csv),
        Err(Error::ProjectionLimit { .. })
    ));
    assert!(matches!(
        scalars.values_metered(&context, exact_csv, super::CellMeter::Json),
        Err(Error::ProjectionLimit { .. })
    ));
}

#[test]
fn unknown_protocol_field_errors_suggest_close_matches_and_protocol_reference() {
    let registry = builtin::registry();

    for (source, expected_protocol, expected_first) in [
        ("tcp.srcprot == 80", "tcp", "tcp.srcport"),
        ("ipv4.sorce == 10.0.0.1", "ipv4", "ipv4.source"),
        ("tcp.strem == 0", "tcp", "tcp.stream"),
        ("udp.strem == 0", "udp", "udp.stream"),
        ("dns.answers[*].tyep == 1", "dns", "dns.answers[*].type"),
        ("tcp.FLAGS == 2", "tcp", "tcp.flags"),
    ] {
        let error = Filter::compile(source, &registry, Default::default()).unwrap_err();
        let Error::UnknownField {
            suggestions,
            protocol,
            ..
        } = &error
        else {
            panic!("expected UnknownField for {source}, got {error:?}");
        };
        assert_eq!(
            protocol.map(crate::layer::Id::as_str),
            Some(expected_protocol),
            "{source}"
        );
        assert_eq!(
            suggestions.first().map(String::as_str),
            Some(expected_first),
            "{source}: {suggestions:?}"
        );
        let rendered = error.to_string();
        assert!(rendered.contains("did you mean"), "{source}: {rendered}");
        assert!(
            rendered.contains(&format!(
                "packetcraftr reference protocols {expected_protocol}"
            )),
            "{source}: {rendered}"
        );
        let classification = error.classification();
        assert_eq!(classification.code, Code::CliFilter);
        assert!(
            !classification
                .remediation
                .is_some_and(|text| text.contains("<PROTOCOL>")),
            "static remediation must not contain <PROTOCOL>: {:?}",
            classification.remediation
        );
    }
}

#[test]
fn unknown_frame_and_bare_protocol_errors_suggest_without_protocol_suffix() {
    let registry = builtin::registry();

    for (source, expected) in [
        ("frame.lne > 64", "frame.len"),
        ("frame.tim_epoch > 0", "frame.time_epoch"),
        ("tpc", "tcp"),
        ("fram", "frame"),
        ("tpc.srcport == 80", "tcp.srcport"),
    ] {
        let error = Filter::compile(source, &registry, Default::default()).unwrap_err();
        let Error::UnknownField {
            suggestions,
            protocol,
            ..
        } = &error
        else {
            panic!("expected UnknownField for {source}, got {error:?}");
        };
        assert!(protocol.is_none(), "{source}: {protocol:?}");
        assert!(
            suggestions.iter().any(|candidate| candidate == expected),
            "{source}: expected {expected} in {suggestions:?}"
        );
        let rendered = error.to_string();
        assert!(rendered.contains("did you mean"), "{source}: {rendered}");
        assert!(
            !rendered.contains("reference protocols"),
            "{source}: {rendered}"
        );
    }
}

#[test]
fn unrelated_and_overlong_unknown_fields_omit_suggestions_and_cap_at_three() {
    let registry = builtin::registry();

    let long_field = format!("tcp.{} == 1", "a".repeat(70));
    for (source, expected_protocol) in [
        ("zzzzzzzz == 1", None),
        ("frame.zzzzzzzz == 1", None),
        ("tcp.zzzzzzzz == 1", Some("tcp")),
        (long_field.as_str(), Some("tcp")),
    ] {
        let error = Filter::compile(source, &registry, Default::default()).unwrap_err();
        let Error::UnknownField {
            suggestions,
            protocol,
            ..
        } = &error
        else {
            panic!("expected UnknownField for {source}, got {error:?}");
        };
        assert!(suggestions.is_empty(), "{source}: {suggestions:?}");
        assert_eq!(protocol.map(crate::layer::Id::as_str), expected_protocol);
        let rendered = error.to_string();
        assert!(!rendered.contains("did you mean"), "{source}: {rendered}");
        assert_eq!(
            rendered.contains("packetcraftr reference protocols"),
            expected_protocol.is_some(),
            "{source}: {rendered}"
        );
    }

    let capped = Filter::compile("tcp.flags.xxx", &registry, Default::default()).unwrap_err();
    let Error::UnknownField { suggestions, .. } = &capped else {
        panic!("expected UnknownField, got {capped:?}");
    };
    assert_eq!(
        suggestions,
        &["tcp.flags.ack", "tcp.flags.ae", "tcp.flags.cwr"]
    );
    assert!(
        capped
            .to_string()
            .contains("did you mean `tcp.flags.ack`, `tcp.flags.ae`, or `tcp.flags.cwr`?"),
        "{capped}"
    );
}

fn decoded_dns(registry: &std::sync::Arc<Registry>, names: &[&'static str]) -> DecodedPacket {
    let mut packet = Packet::default();
    packet.push(Ethernet {
        source: [0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc],
        ..Default::default()
    });
    packet.push(Ipv4::default());
    packet.push(Udp {
        source_port: 53000,
        destination_port: 53,
        ..Default::default()
    });
    let mut dns = Dns::default();
    dns.id = 0x1234;
    dns.questions = names
        .iter()
        .map(|name| DnsQuestion {
            name: DnsName::from_labels(name.split('.')).unwrap(),
            query_type: 1,
            class: 1,
        })
        .collect();
    packet.push(dns);
    let built = crate::build::Builder::new(registry.clone())
        .build(packet, Addresses::default(), Default::default())
        .unwrap();
    crate::decode::Dissector::new(registry.clone())
        .decode(
            Frame::new(None, LinkType::ETHERNET, built.bytes).unwrap(),
            Default::default(),
        )
        .unwrap()
}

fn decoded_raw(registry: &std::sync::Arc<Registry>, payload: &'static [u8]) -> DecodedPacket {
    let mut packet = Packet::default();
    packet.push(Ethernet {
        source: [0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc],
        ..Default::default()
    });
    packet.push(Ipv4::default());
    packet.push(Udp {
        source_port: 40000,
        destination_port: 54_321,
        ..Default::default()
    });
    packet.push(Raw::new(Bytes::from_static(payload)));
    let built = crate::build::Builder::new(registry.clone())
        .build(packet, Addresses::default(), Default::default())
        .unwrap();
    crate::decode::Dissector::new(registry.clone())
        .decode(
            Frame::new(None, LinkType::ETHERNET, built.bytes).unwrap(),
            Default::default(),
        )
        .unwrap()
}

#[test]
fn regex_matches_and_tilde_support_text_lists_mac_and_binary_payloads() {
    let registry = builtin::registry();
    let dns = decoded_dns(
        &registry,
        &["short.test", "AbCdEf0123456789xyz.Example.COM"],
    );
    let dns_ctx = Context::frame(&dns, 1);

    for (source, expected) in [
        (
            r#"dns.qname matches "^[a-z0-9]{16,}\\.example\\.com\\.?$""#,
            true,
        ),
        (
            r#"dns.qname MATCHES "^[a-z0-9]{16,}\\.example\\.com\\.?$""#,
            true,
        ),
        (r#"dns.qname ~ "^[a-z0-9]{16,}\\.example\\.com\\.?$""#, true),
        (r#"dns.qname~"^short\\.test\\.?$""#, true),
        (
            r#"dns.qname ~ "(?-i)^[a-z0-9]{16,}\\.example\\.com\\.?$""#,
            false,
        ),
        (
            r#"dns.qname ~ "(?-i)^AbCdEf0123456789xyz\\.Example\\.COM\\.?$""#,
            true,
        ),
        (
            r#"dns.qname matches "^missing\\.example\\.com\\.?$""#,
            false,
        ),
        (r#"frame.protocols matches "^DNS$""#, true),
        (r#"frame.protocols ~ "(?-i)^DNS$""#, false),
        (r#"frame.protocols ~ "(?-i)^dns$""#, true),
        (r#"ethernet.source matches "(?-u)^\\x00\\x1b\\x21""#, true),
        (r#"ethernet.source ~ "(?-u)^\\x00\\x1b\\x22""#, false),
        (r#"ethernet.source[0:3] matches "(?-u)\\x1b\\x21$""#, true),
    ] {
        let filter = Filter::compile(source, &registry, Limits::default())
            .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(filter.matches(&dns_ctx).unwrap(), expected, "{source}");
    }

    let http = decoded_raw(&registry, b"GET /api_v1/items HTTP/1.1\r\n");
    let http_ctx = Context::frame(&http, 2);
    for (source, expected) in [
        (r#"raw.bytes ~ "(?-i)^GET /[a-z0-9_]+""#, true),
        (r#"raw.bytes ~ "(?-i)^get /[a-z0-9_]+""#, false),
        (r#"raw.bytes matches "^get /[a-z0-9_]+""#, true),
        (r#"!raw.bytes ~ "(?-i)^POST ""#, true),
    ] {
        let filter = Filter::compile(source, &registry, Limits::default())
            .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(filter.matches(&http_ctx).unwrap(), expected, "{source}");
    }

    let binary = decoded_raw(&registry, &[0x16, 0x03, 0x01, 0xff, 0xfe, b'A', b'b']);
    let binary_ctx = Context::frame(&binary, 3);
    for (source, expected) in [
        (r#"raw.bytes ~ "(?-u)^\\x16\\x03[\\x01-\\x03]\\xff""#, true),
        (r#"raw.bytes ~ "(?-u)^\\x16\\x03\\x04""#, false),
        (r#"raw.bytes matches "ab""#, true),
        (r#"raw.bytes matches "(?-i)ab""#, false),
        (r#"raw.bytes matches "(?-i)Ab""#, true),
    ] {
        let filter = Filter::compile(source, &registry, Limits::default())
            .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(filter.matches(&binary_ctx).unwrap(), expected, "{source}");
    }
}

#[test]
fn regex_rejects_non_searchable_fields_and_non_text_operands() {
    let registry = builtin::registry();
    for source in [
        r#"tcp.destination_port matches "80""#,
        r#"tcp.destination_port ~ "80""#,
        r#"ip.src matches "^192\\.""#,
        r#"ipv6.source ~ "^::1$""#,
        r#"frame.truncated matches "true""#,
        r#"dns.answers matches "example""#,
        r#"raw.bytes matches b"GET""#,
        "dns.qname ~ 42",
    ] {
        let error = Filter::compile(source, &registry, Limits::default()).unwrap_err();
        assert!(
            matches!(error, Error::IncompatibleLiteral { .. }),
            "{source}: {error:?}"
        );
        assert_eq!(error.classification().code, Code::CliFilter, "{source}");
    }

    for source in [r#"tcp matches "foo""#, r#"tcp ~ "foo""#] {
        let error = Filter::compile(source, &registry, Limits::default()).unwrap_err();
        assert!(matches!(error, Error::Syntax { .. }), "{source}: {error:?}");
        assert_eq!(error.classification().code, Code::CliFilter, "{source}");
    }
}

#[test]
fn regex_reports_invalid_syntax_and_unsupported_pcre_constructs_with_offset() {
    let registry = builtin::registry();
    for (source, expected_offset) in [
        (r#"raw.bytes matches "(unclosed""#, 18),
        (r#"raw.bytes ~ "(?=GET)""#, 12),
        (r#"raw.bytes matches "(a)\\1""#, 18),
    ] {
        let error = Filter::compile(source, &registry, Limits::default()).unwrap_err();
        assert_eq!(error.classification().code, Code::CliFilter, "{source}");
        let Error::InvalidRegex { offset, message } = error else {
            panic!("{source}: {error:?}");
        };
        assert_eq!(offset, expected_offset, "{source}");
        assert!(!message.contains('\n'), "{source}: {message}");
    }
}

#[test]
fn regex_enforces_compile_time_size_and_nesting_limits() {
    let registry = builtin::registry();

    let small_size = Limits {
        max_regex_size: 256,
        ..Limits::default()
    };
    let error =
        Filter::compile(r#"raw.bytes matches "[a-z]{500}""#, &registry, small_size).unwrap_err();
    assert!(
        matches!(
            error,
            Error::RegexSizeLimit {
                offset: 18,
                limit: 256
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.classification().code, Code::CliFilter);

    let default_oversized = Filter::compile(
        r#"raw.bytes ~ "[a-z]{100000}""#,
        &registry,
        Limits::default(),
    )
    .unwrap_err();
    assert!(
        matches!(
            default_oversized,
            Error::RegexSizeLimit {
                offset: 12,
                limit: MAX_REGEX_SIZE
            }
        ),
        "{default_oversized:?}"
    );

    let small_nest = Limits {
        max_regex_nesting: 4,
        ..Limits::default()
    };
    let nest_error =
        Filter::compile(r#"raw.bytes matches "(((((a)))))""#, &registry, small_nest).unwrap_err();
    assert!(
        matches!(
            nest_error,
            Error::RegexNestingLimit {
                offset: 18,
                limit: 4
            }
        ),
        "{nest_error:?}"
    );
    assert_eq!(nest_error.classification().code, Code::CliFilter);

    let deep = format!(
        r#"raw.bytes ~ "{}a{}""#,
        "(".repeat(MAX_REGEX_NESTING as usize + 1),
        ")".repeat(MAX_REGEX_NESTING as usize + 1)
    );
    let default_nested = Filter::compile(&deep, &registry, Limits::default()).unwrap_err();
    assert!(
        matches!(
            default_nested,
            Error::RegexNestingLimit {
                offset: 12,
                limit: MAX_REGEX_NESTING
            }
        ),
        "{default_nested:?}"
    );

    assert!(Limits::default().validate().is_ok());

    let bad_size = Limits {
        max_regex_size: MAX_REGEX_SIZE + 1,
        ..Limits::default()
    };
    assert!(matches!(
        bad_size.validate().unwrap_err(),
        Error::InvalidRegexSizeLimit { .. }
    ));

    let bad_nest = Limits {
        max_regex_nesting: MAX_REGEX_NESTING + 1,
        ..Limits::default()
    };
    assert!(matches!(
        bad_nest.validate().unwrap_err(),
        Error::InvalidRegexNestingLimit { .. }
    ));
}

#[test]
fn regex_terms_share_one_compiled_size_budget() {
    let registry = builtin::registry();
    let term = r#"raw.bytes ~ "[a-z]{500}""#;
    Filter::compile(term, &registry, Limits::default()).unwrap();

    let source = vec![term; 64].join(" || ");
    let error = Filter::compile(&source, &registry, Limits::default()).unwrap_err();
    let Error::RegexSizeLimit { offset, limit } = error else {
        panic!("{error:?}");
    };
    assert_eq!(limit, MAX_REGEX_SIZE);
    let first_pattern = term.find('"').unwrap();
    assert!(offset > first_pattern, "{offset}");
    assert_eq!(&source[offset..offset + 13], r#""[a-z]{500}" "#);
}

#[test]
fn regex_evaluates_adversarial_backtracking_pattern_in_linear_time() {
    let registry = builtin::registry();
    let mut payload = vec![b'a'; 4096];
    payload.push(b'c');

    let mut packet = Packet::default();
    packet.push(Ethernet::default());
    packet.push(Ipv4::default());
    packet.push(Udp {
        source_port: 40000,
        destination_port: 54_321,
        ..Default::default()
    });
    packet.push(Raw::new(Bytes::from(payload)));
    let built = crate::build::Builder::new(registry.clone())
        .build(packet, Addresses::default(), Default::default())
        .unwrap();
    let decoded = crate::decode::Dissector::new(registry.clone())
        .decode(
            Frame::new(None, LinkType::ETHERNET, built.bytes).unwrap(),
            Default::default(),
        )
        .unwrap();
    let context = Context::frame(&decoded, 1);

    let filter = Filter::compile(
        r#"raw.bytes matches "(a+)+b""#,
        &registry,
        Limits::default(),
    )
    .unwrap();
    assert!(!filter.matches(&context).unwrap());
}
