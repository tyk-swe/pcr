// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

pub(in crate::commands) mod output;
use crate::output::contract::Format;
use packetcraftr_core::clock::{Clock, SystemClock};

use packetcraftr_core::error::Kind;

pub(in crate::commands) mod arguments;

use std::sync::Arc;

use packetcraftr_core as core;
use packetcraftr_core::decode::DecodedPacket;
use packetcraftr_core::frame::Frame;

use self::arguments::Args;
use crate::errors::CliError;
use crate::filtering::{self, Capabilities};
use crate::input::{
    InputKind, hex_text_limit, missing_input_error, read_bounded_file, read_stdin_bounded,
};
use crate::packet_text::{FieldTree, render_fields, summarize_layer};
use crate::publication::{emit_published, write_hex_line, write_raw};
use crate::terminal::{
    emit_stderr_message, render_diagnostics_text, write_stdout_line, write_summary_line,
};

use crate::output::contract::PublishedType;

impl crate::commands::Spec for Args {
    const PUBLISHED: &'static [PublishedType] = &[
        PublishedType {
            definition: "dissectSuccess",
            command: "dissect",
            rust_types: &["crate::commands::packet::dissect::output::Report"],
            events: &[],
            example: "examples/documents/output-dissect-diagnostic-success.json",
        },
        PublishedType {
            definition: "projectionAggregateSuccess",
            command: "dissect",
            rust_types: &["crate::output::projection::Report"],
            events: &[],
            example: "examples/documents/output-dissect-fields-success.json",
        },
        PublishedType {
            definition: "projectionStreamSuccess",
            command: "dissect",
            rust_types: &[
                "crate::output::projection::Complete",
                "crate::output::projection::RowEvent",
            ],
            events: &["complete", "fields"],
            example: "examples/documents/output-dissect-complete.json",
        },
    ];
    const CANCELLATION: bool = false;

    fn resources(&self, settings: &mut crate::resources::Settings<'_>) {
        crate::resources::declare!(settings, self, [
            max_projection_bytes: Bytes @ ResultRetention if !self.fields.is_empty(),
        ]);
        self.budget.resources(settings);
        self.tree.resources(settings);
    }

    fn run(
        self,
        invocation: &crate::invocation::Invocation,
    ) -> Result<crate::commands::CommandExit, CliError> {
        run(invocation, self).map(|()| crate::commands::CommandExit::SUCCESS)
    }
}

pub(super) fn run(
    invocation: &crate::invocation::Invocation,
    arguments: Args,
) -> Result<(), CliError> {
    let format = invocation.format;
    let stream = &invocation.output;
    arguments.tree.validate_format(format)?;
    let registry = arguments.decode.registry()?;
    if arguments.fields.is_empty() && matches!(format, Format::Ndjson | Format::Csv) {
        return Err(crate::field_projection::missing_fields_error(format));
    }
    let projector = crate::field_projection::Projector::prepare(
        &arguments.fields,
        arguments.max_projection_bytes,
        &registry,
        crate::output::contract::Command::Dissect,
        format,
    )?;
    if projector
        .as_ref()
        .is_some_and(|projector| projector.requirements().stream_index)
    {
        return Err(CliError::new(
            Kind::Usage,
            "dissect cannot assign stream indexes; use packetcraftr files read with --field",
        ));
    }
    let max_packet_size = arguments.budget.max_packet_size;
    // A bad filter fails before any input is read.
    let filter = arguments
        .filter
        .as_deref()
        .map(|source| filtering::compile(source, &registry, Capabilities::frames_only()))
        .transpose()?;
    let hex_limit = hex_text_limit(max_packet_size);
    let raw_stdin =
        arguments.hex.is_none() && arguments.hex_file.is_none() && arguments.file.is_none();
    let explicit_link_type = arguments.link_type.is_some();
    let link_type = arguments
        .link_type
        .unwrap_or(core::frame::LinkType::ETHERNET);
    let bytes = match (arguments.hex, arguments.hex_file, arguments.file) {
        (Some(value), None, None) if value == "-" => hex_frame_bytes(
            &read_stdin_bounded(&invocation.control, hex_limit, InputKind::FrameHex)?,
            max_packet_size,
        )?,
        (Some(value), None, None) => hex_frame_bytes(value.as_bytes(), max_packet_size)?,
        (None, Some(path), None) => hex_frame_bytes(
            &read_bounded_file(&invocation.control, &path, hex_limit, InputKind::FrameHex)?,
            max_packet_size,
        )?,
        (None, None, Some(path)) => read_bounded_file(
            &invocation.control,
            &path,
            max_packet_size,
            InputKind::Frame,
        )?,
        (None, None, None) => {
            let bytes = read_stdin_bounded(&invocation.control, max_packet_size, InputKind::Frame)?;
            if !explicit_link_type && looks_like_hex_text(&bytes) {
                return Err(CliError::new(
                    Kind::Usage,
                    "stdin contains hexadecimal text; pass --hex - to dissect hex from stdin",
                ));
            }
            bytes
        }
        _ => unreachable!("clap enforces conflicts"),
    };
    let mut tree = arguments
        .tree
        .tree
        .then(|| FieldTree::new(arguments.tree.max_tree_bytes));
    let decoded = core::decode::Dissector::new(Arc::clone(&registry))
        .decode(
            Frame::new(Some(SystemClock.wall_now()), link_type, bytes)
                .map_err(CliError::classified)?,
            arguments.budget.decode_options(),
        )
        .map_err(CliError::classified)?;
    if raw_stdin && !explicit_link_type {
        guard_default_ethernet_stdin(&registry, &decoded)?;
    }
    let context = core::filter::Context::frame(&decoded, 1);
    // The filter selects emission, not validity.
    let kept = match &filter {
        Some(filter) => filter.matches(&context).map_err(CliError::classified)?,
        None => true,
    };
    if let Some(mut projector) = projector {
        if kept {
            projector.emit(1, &context, invocation)?;
        }
        return projector.finish(invocation, 1, u64::from(decoded.frame.captured_length()));
    }
    // An unmatched frame keeps byte-oriented stdout empty on success.
    if !kept && !matches!(format, Format::Json) {
        return emit_stderr_message("frame did not match the filter");
    }
    match format {
        Format::Text => render_text(invocation, &decoded, tree.as_mut(), stream.presentation()),
        Format::Hex => write_hex_line(decoded.frame.bytes()),
        Format::Raw => write_raw(decoded.frame.bytes()),
        Format::Json => emit_published(
            invocation,
            crate::output::contract::Command::Dissect,
            crate::output::envelope::Published::<output::AggregateResult>::from((kept, decoded)),
        ),
        Format::Ndjson | Format::Csv => Err(CliError::new(
            Kind::Internal,
            "--field output returned before dissection rendering",
        )),
        other => other.unreachable(),
    }
}

fn render_text(
    invocation: &crate::invocation::Invocation,
    decoded: &DecodedPacket,
    tree: Option<&mut FieldTree>,
    presentation: crate::invocation::Presentation,
) -> Result<(), CliError> {
    write_summary_line(
        invocation,
        format_args!(
            "decoded {} bytes into {} layer(s)",
            decoded.frame.bytes().len(),
            decoded.packet.len()
        ),
    )?;
    match tree {
        Some(tree) => {
            tree.render_layers(invocation, &decoded.packet, |index, protocol| {
                format!("{index}: {protocol}")
            })?;
        }
        None => {
            for (index, layer) in decoded.packet.iter().enumerate() {
                match summarize_layer(layer) {
                    Some(summary) => write_stdout_line(
                        invocation,
                        format_args!("{index}: {} {summary}", layer.protocol_id()),
                    )?,
                    None => {
                        write_stdout_line(
                            invocation,
                            format_args!("{index}: {}", layer.protocol_id()),
                        )?;
                    }
                }
            }
            render_fields(invocation, &decoded.packet, presentation)?;
        }
    }
    render_diagnostics_text(invocation, &decoded.diagnostics)
}

fn looks_like_hex_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes)
        .ok()
        .is_some_and(|text| parse_hex_text(text).is_ok())
}

fn guard_default_ethernet_stdin(
    registry: &core::registry::Registry,
    decoded: &DecodedPacket,
) -> Result<(), CliError> {
    if decoded.diagnostics.is_empty() {
        return Ok(());
    }
    if let Some(link_type) = detect_raw_ip_link_type(registry, decoded.frame.bytes()) {
        return Err(CliError::new(
            Kind::Usage,
            format!(
                "stdin looks like raw {link_type} bytes, not an Ethernet frame; pass --link-type {link_type}, or build with --output pcapng and pipe it to `packetcraftr files read -`"
            ),
        ));
    }
    Ok(())
}

fn detect_raw_ip_link_type(
    registry: &core::registry::Registry,
    bytes: &bytes::Bytes,
) -> Option<&'static str> {
    let protocol = match *bytes.first()? >> 4 {
        4 => core::protocol::BuiltinProtocol::Ipv4,
        6 => core::protocol::BuiltinProtocol::Ipv6,
        _ => return None,
    };
    let codec = registry.codec(protocol.as_str())?;
    let decoded = codec
        .decode(
            bytes.clone(),
            &core::codec::DecodeContext {
                parent: None,
                registry,
                network: None,
                hop_limit: None,
                discriminator: None,
            },
        )
        .ok()?;
    if decoded.consumed.checked_add(decoded.payload_len) != Some(bytes.len()) {
        return None;
    }
    Some(protocol.as_str())
}

fn parse_hex_text(text: &str) -> Result<bytes::Bytes, CliError> {
    let bytes = core::layer::parse_hex(text.trim_start())
        .map_err(|source| CliError::caused(Kind::Usage, &source))?;
    if bytes.is_empty() {
        return Err(missing_input_error(InputKind::FrameHex));
    }
    Ok(bytes)
}

/// Decodes bounded hexadecimal text, keeping the decoded size inside the packet budget.
fn hex_frame_bytes(text: &[u8], max_packet_size: usize) -> Result<Vec<u8>, CliError> {
    if text.len() > hex_text_limit(max_packet_size) {
        return Err(CliError::from_classification(
            core::error::Classified::classification(&core::decode::Error::PacketSizeLimit {
                actual: text.len(),
                limit: max_packet_size,
            }),
            format!(
                "frame hex text input exceeds {} byte limit",
                hex_text_limit(max_packet_size)
            ),
            Vec::new(),
        ));
    }
    let text =
        std::str::from_utf8(text).map_err(|source| CliError::caused(Kind::Usage, &source))?;
    // Count the same bytes the parser retains before it allocates its compact
    // string and decoded buffer. Round up so an extra nibble also respects the budget.
    let actual = core::layer::hex_digit_bytes(text.trim_start()).div_ceil(2);
    if actual > max_packet_size {
        return Err(CliError::classified(core::decode::Error::PacketSizeLimit {
            actual,
            limit: max_packet_size,
        }));
    }
    let bytes = parse_hex_text(text)?;
    if bytes.len() > max_packet_size {
        return Err(CliError::classified(core::decode::Error::PacketSizeLimit {
            actual: bytes.len(),
            limit: max_packet_size,
        }));
    }
    Ok(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_hex_classifies_syntax_and_size_errors() {
        assert_eq!(
            hex_frame_bytes(b" \t0X00:ab-CD\n", 3).unwrap(),
            [0, 0xab, 0xcd]
        );
        let error = hex_frame_bytes(b"00:ab:cd:ef", 3).unwrap_err();
        let expected = CliError::classified(core::decode::Error::PacketSizeLimit {
            actual: 4,
            limit: 3,
        });
        assert_eq!(error.classification, expected.classification);
        assert_eq!(error.message, expected.message);
        for value in [b"00f".as_slice(), b"zz", &[0xff]] {
            assert_eq!(
                hex_frame_bytes(value, 8).unwrap_err().classification.kind,
                Kind::Usage
            );
        }
        assert!(
            hex_frame_bytes(b" \t", 3)
                .unwrap_err()
                .message
                .contains("required")
        );
    }

    #[test]
    fn bounded_hex_rejects_oversized_input() {
        assert!(hex_frame_bytes(&vec![b' '; hex_text_limit(1) + 1], 1).is_err());
        let error = hex_frame_bytes(b"aabbc", 2).unwrap_err();
        assert_eq!(error.classification.kind, Kind::Policy);
    }

    #[test]
    fn hex_text_detection_distinguishes_ascii_hex_from_raw_bytes() {
        assert!(looks_like_hex_text(
            b"4500001c0000000040018eaac0000201c63364020800f7ff00000000\n"
        ));
        assert!(looks_like_hex_text(b"0x45:00-00:1c\r\n"));
        assert!(!looks_like_hex_text(b""));
        assert!(!looks_like_hex_text(b"   \n"));
        assert!(!looks_like_hex_text(&[0x45, 0x00, 0x00, 0x1c]));
    }

    #[test]
    fn ethernet_stdin_guard_flags_raw_ip_frames_and_allows_ethernet() {
        let registry = core::protocol::builtin::registry();
        let builder = core::build::Builder::new(Arc::clone(&registry));
        let dissector = core::decode::Dissector::new(Arc::clone(&registry));

        let build_raw = |packet| {
            builder
                .build(packet, Default::default(), Default::default())
                .unwrap()
                .bytes
        };
        let decode_eth = |bytes| {
            dissector
                .decode(
                    Frame::new(None, core::frame::LinkType::ETHERNET, bytes).unwrap(),
                    Default::default(),
                )
                .unwrap()
        };

        let mut ipv4_default = core::packet::Packet::default();
        ipv4_default.push(core::protocol::network::Ipv4::default());
        ipv4_default.push(core::protocol::network::Icmpv4::default());
        let error = guard_default_ethernet_stdin(&registry, &decode_eth(build_raw(ipv4_default)))
            .unwrap_err();
        assert_eq!(error.classification.kind, Kind::Usage);
        assert!(error.message.contains("--link-type ipv4"));

        for source in [[1, 2, 3, 4], [8, 0, 0, 1], [129, 0, 0, 1], [192, 0, 2, 1]] {
            let mut ipv4 = core::packet::Packet::default();
            ipv4.push(core::protocol::network::Ipv4 {
                source: source.into(),
                ..Default::default()
            });
            ipv4.push(core::protocol::network::Icmpv4::default());
            let error =
                guard_default_ethernet_stdin(&registry, &decode_eth(build_raw(ipv4))).unwrap_err();
            assert_eq!(error.classification.kind, Kind::Usage, "{source:?}");
            assert!(error.message.contains("--link-type ipv4"), "{source:?}");
        }

        let mut ipv6_default = core::packet::Packet::default();
        ipv6_default.push(core::protocol::network::Ipv6::default());
        ipv6_default.push(core::protocol::network::Icmpv6::default());
        let error = guard_default_ethernet_stdin(&registry, &decode_eth(build_raw(ipv6_default)))
            .unwrap_err();
        assert_eq!(error.classification.kind, Kind::Usage);
        assert!(error.message.contains("--link-type ipv6"));

        let mut ethernet = core::packet::Packet::default();
        ethernet.push(core::protocol::link::Ethernet::default());
        ethernet.push(core::protocol::network::Ipv4::default());
        ethernet.push(core::protocol::network::Icmpv4::default());
        guard_default_ethernet_stdin(&registry, &decode_eth(build_raw(ethernet))).unwrap();
    }
}
