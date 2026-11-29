// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use packetcraftr_core::error::Kind;

use super::{effective_method, validate_list_options, validate_stdin_consumers};
use crate::commands::network::scan::arguments::Discovery;

#[derive(clap::Parser)]
struct Scan {
    #[command(flatten)]
    options: super::Args,
}

fn assert_usage_error(error: crate::errors::CliError) {
    assert_eq!(error.exit_code(), 2);
    assert_eq!(error.classification.kind, Kind::Usage);
    assert_eq!(error.classification.code.as_str(), "cli.error");
}

#[test]
fn rejects_multiple_stdin_consumers() {
    let error = validate_stdin_consumers(&[PathBuf::from("-")], &[PathBuf::from("-")], None, None)
        .unwrap_err();
    assert_usage_error(error);
}

#[test]
fn automatic_effective_method_tracks_raw_capability() {
    use packetcraftr::scan::method::{Method, Requested};

    let tcp_endpoints = [packetcraftr::probe::Endpoint::Tcp { port: 443 }];
    let udp_endpoints = [packetcraftr::probe::Endpoint::Udp { port: 53 }];
    let tcp_scan = packetcraftr::scan::TcpScan::Syn;
    let sctp_scan = packetcraftr::scan::SctpScan::default();
    let unavailable = || {
        Err(packetcraftr_netio::Unsupported::new(
            packetcraftr_netio::NativeCapability::Capture,
            "test build has no raw packet I/O",
        ))
    };
    assert_eq!(
        effective_method(
            Requested::Automatic,
            Ok(()),
            false,
            &tcp_endpoints,
            &tcp_scan,
            sctp_scan,
            None,
        ),
        Method::Raw
    );
    assert_eq!(
        effective_method(
            Requested::Automatic,
            unavailable(),
            false,
            &tcp_endpoints,
            &tcp_scan,
            sctp_scan,
            None,
        ),
        Method::Connect
    );
    assert_eq!(
        effective_method(
            Requested::Automatic,
            unavailable(),
            true,
            &tcp_endpoints,
            &tcp_scan,
            sctp_scan,
            None,
        ),
        Method::Raw
    );
    assert_eq!(
        effective_method(
            Requested::Automatic,
            unavailable(),
            false,
            &udp_endpoints,
            &tcp_scan,
            sctp_scan,
            None,
        ),
        Method::Raw
    );
}

#[test]
fn list_rejects_live_discovery_options() {
    for error in [
        validate_list_options(true, Some(Discovery::Before), &None, false).unwrap_err(),
        validate_list_options(true, None, &Some("192.0.2.53".to_owned()), false).unwrap_err(),
        validate_list_options(true, None, &None, true).unwrap_err(),
    ] {
        assert_usage_error(error);
    }
}

#[test]
fn approval_depends_on_selected_curated_document_bytes() {
    use clap::Parser as _;
    let invocation = invocation();
    let plan = |document: &[u8], curated: bool| {
        let mut args = vec![
            "scan",
            "127.0.0.1",
            "--ports",
            "53",
            "--transport",
            "udp",
            "--plan-only",
        ];
        if curated {
            args.push("--curated-udp-payloads");
        }
        let options = Scan::try_parse_from(args).unwrap().options;
        match super::prepare(&invocation, options, document).unwrap() {
            super::Planned::PlanOnly(summary) => summary.digest,
            _ => panic!("expected an offline plan"),
        }
    };
    let original = packetcraftr::scan::profile::curated::DOCUMENT;
    let changed = [original, b" "].concat();
    assert_ne!(plan(original, true), plan(&changed, true));
    assert_eq!(plan(original, false), plan(&changed, false));
}

#[test]
fn plan_only_applies_scan_request_validation() {
    use clap::Parser as _;

    let profiles = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(profiles.path(), b"invalid profile document").unwrap();
    for (flags, expected) in [
        (vec![], "require at least one destination port"),
        (vec!["--ports", "443", "--attempts", "0"], "attempts"),
        (
            vec!["--connect", "--ports", "80,443", "--max-probes", "1"],
            "exceeds max_probes=1",
        ),
        (
            vec![
                "--transport",
                "udp",
                "--ports",
                "53",
                "--udp-profiles",
                profiles.path().to_str().unwrap(),
            ],
            "profile",
        ),
    ] {
        let args = ["scan", "192.0.2.1", "--plan-only"]
            .into_iter()
            .chain(flags);
        let options = Scan::try_parse_from(args).unwrap().options;
        let Err(error) = super::prepare(
            &invocation(),
            options,
            packetcraftr::scan::profile::curated::DOCUMENT,
        ) else {
            panic!("expected a rejected scan plan");
        };
        assert!(error.message.contains(expected), "{error:?}");
    }
}

#[test]
fn plan_only_counts_neighbor_attempts() {
    use clap::Parser as _;

    let options = Scan::try_parse_from([
        "scan",
        "192.0.2.1",
        "192.0.2.2",
        "--plan-only",
        "--discovery",
        "only",
        "--discovery-probes",
        "neighbor",
        "--attempts",
        "2",
    ])
    .unwrap()
    .options;
    let super::Planned::PlanOnly(summary) = super::prepare(
        &invocation(),
        options,
        packetcraftr::scan::profile::curated::DOCUMENT,
    )
    .unwrap() else {
        panic!("expected an offline plan");
    };
    assert_eq!(summary.packets, 4);
}

fn invocation() -> crate::invocation::Invocation {
    crate::invocation::Invocation::new(
        crate::output::contract::Format::Text,
        crate::invocation::StreamEncoder::unattributed(std::io::sink()),
        None,
        Default::default(),
        None,
    )
}

#[test]
fn approval_binds_resolved_discovery_endpoints_for_the_same_preset() {
    use super::super::selection::PreparedDiscovery;
    use packetcraftr::probe::Endpoint;
    use packetcraftr::scan::discovery::{Mode, Options};

    let invocation = invocation();
    let digest = |probes, neighbor| {
        let prepared = PreparedDiscovery {
            options: Options {
                mode: Mode::Only,
                probes,
                neighbor,
                ..Default::default()
            },
            excluded: 0,
            port_transports: Vec::new(),
        };
        let inputs = super::ScanPlanInputs {
            policy: &Default::default(),
            targets: &packetcraftr::target::Target::Address(std::net::IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            ))
            .into(),
            transports: &[super::Transport::Tcp],
            ports: &[],
            exclude_ports: &[],
            ip_protocols: &[],
            exclude_ip_protocols: &[],
            max_ports: 10,
            connect: false,
            method: Default::default(),
            requested: packetcraftr::scan::method::Requested::Raw,
            raw_capability: Ok(()),
            packet_route: false,
            tcp_scan: &packetcraftr::scan::TcpScan::Syn,
            sctp_scan: Default::default(),
            family: Default::default(),
            attempts: 1,
            rate: None,
            timeout: &crate::command_options::TimeoutArgs::from_millis(100),
            max_in_flight: 1,
            shuffle_seed: None,
            discovery: Some(Discovery::Only),
            reverse_dns: &None,
            reverse_dns_port: 53,
            traceroute: false,
            udp_payload_hex: &None,
            udp_payload_file: &None,
            udp_profiles: &None,
            curated_document: None,
            schedule_lines: "discovery_ports=top:1",
            udp_required: false,
            prepared_discovery: Some(&prepared),
            max_targets: 1,
        };
        super::scan_plan_summary(&invocation, inputs)
            .unwrap()
            .summary
            .digest
    };
    let original = digest(vec![Endpoint::Tcp { port: 80 }], false);
    assert_ne!(original, digest(vec![Endpoint::Tcp { port: 443 }], false));
    assert_ne!(original, digest(vec![Endpoint::TcpAck { port: 80 }], false));
    assert_ne!(original, digest(vec![Endpoint::Tcp { port: 80 }], true));
}
