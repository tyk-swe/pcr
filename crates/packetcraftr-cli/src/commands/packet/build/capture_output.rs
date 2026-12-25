// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::time::SystemTime;

use clap::Args;
use packetcraftr_core::capture_file;
use packetcraftr_core::error::Kind;
use packetcraftr_core::frame::LinkType;
use packetcraftr_core::packet::Packet;
use packetcraftr_core::protocol::{BuiltinProtocol, builtin};
use packetcraftr_core::registry::Registry;

use crate::command_options::{CompressionArgs, link_type, parse_timestamp};
use crate::errors::CliError;

/// Capture-file options shared by commands that emit generated frames.
#[derive(Debug, Args)]
pub(crate) struct CaptureOutputArgs {
    #[arg(
        long,
        value_name = "NAME|NUMBER",
        value_parser = link_type::parse,
        help = format!(
            "Capture link-layer type for generated frames, {}. For PCAP and PCAPNG \
             output, inferred from the recipe's first layer when it is a built-in \
             capture root; otherwise required.",
            link_type::names_help()
        ),
    )]
    pub(crate) link_type: Option<LinkType>,
    /// Fixed timestamp applied to every generated frame, as Unix seconds with
    /// optional fractional precision to nanoseconds. Defaults to the epoch so
    /// generated captures stay byte-deterministic.
    #[arg(long, value_name = "SECONDS")]
    pub(crate) timestamp: Option<String>,
    #[command(flatten)]
    pub(crate) compression: CompressionArgs,
}

pub(crate) struct PreparedCaptureOutput {
    link_type: Option<LinkType>,
    timestamp: SystemTime,
    format: capture_file::Format,
    compression: crate::command_options::Compression,
}

pub(crate) struct CaptureOutput {
    pub(crate) link_type: LinkType,
    pub(crate) timestamp: SystemTime,
    format: capture_file::Format,
    compression: crate::command_options::Compression,
}

impl CaptureOutputArgs {
    pub(crate) fn prepare(
        self,
        format: crate::output::contract::Format,
    ) -> Result<Option<PreparedCaptureOutput>, CliError> {
        let compression = self.compression.for_output(format)?;
        let captures = match format {
            crate::output::contract::Format::Pcap => Some(capture_file::Format::Pcap),
            crate::output::contract::Format::PcapNg => Some(capture_file::Format::PcapNg),
            _ => None,
        };
        let Some(capture_format) = captures else {
            if self.link_type.is_some() {
                return Err(CliError::new(
                    Kind::Usage,
                    "--link-type requires PCAP or PCAPNG output",
                ));
            }
            if self.timestamp.is_some() {
                return Err(CliError::new(
                    Kind::Usage,
                    "--timestamp requires PCAP or PCAPNG output",
                ));
            }
            return Ok(None);
        };
        let timestamp = self
            .timestamp
            .map(|source| parse_timestamp(&source))
            .transpose()?
            .unwrap_or(SystemTime::UNIX_EPOCH);
        Ok(Some(PreparedCaptureOutput {
            link_type: self.link_type,
            timestamp,
            format: capture_format,
            compression,
        }))
    }
}

impl PreparedCaptureOutput {
    pub(crate) fn resolve(self, packet: &Packet) -> Result<CaptureOutput, CliError> {
        let link_type = match self.link_type {
            Some(link_type) => link_type,
            None => infer_link_type(packet)?,
        };
        let capture = CaptureOutput {
            link_type,
            timestamp: self.timestamp,
            format: self.format,
            compression: self.compression,
        };
        capture.validate_root(packet)?;
        Ok(capture)
    }
}

impl CaptureOutput {
    pub(crate) fn validate_root(&self, packet: &Packet) -> Result<(), CliError> {
        let registry = builtin::registry();
        validate_link_type(&registry, packet, self.link_type)
    }

    /// Permissive builds can produce a malformed root even though
    /// the recipe's protocol name matched the selected link type.
    pub(crate) fn validate_wire(
        &self,
        built: &packetcraftr_core::build::BuiltPacket,
    ) -> Result<(), CliError> {
        let registry = builtin::registry();
        let root = registry
            .root_for_link_type(self.link_type)
            .expect("validate_root checked the registered capture root");
        let decoded = registry
            .codec(root.as_str())
            .expect("registered capture root has a codec")
            .decode(
                built.bytes.clone(),
                &packetcraftr_core::codec::DecodeContext {
                    parent: None,
                    registry: &registry,
                    network: None,
                    hop_limit: None,
                    discriminator: None,
                },
            )
            .map_err(|source| {
                CliError::new(
                    Kind::Usage,
                    format!(
                        "emitted bytes do not decode under link type {}: {source}",
                        self.link_type.0,
                    ),
                )
            })?;
        if built
            .packet
            .layer(0)
            .is_none_or(|first| first.protocol_id() != decoded.layer.protocol_id())
        {
            return Err(CliError::new(
                Kind::Usage,
                "emitted bytes decode to a different capture root than the recipe",
            ));
        }
        Ok(())
    }

    pub(crate) fn writer(
        &self,
        limits: capture_file::Limits,
    ) -> Result<capture_file::Writer<capture_file::compression::Output<std::io::Stdout>>, CliError>
    {
        let destination = self.compression.writer(std::io::stdout())?;
        self.writer_over(destination, limits)
    }

    /// A writer that discards its bytes, so a generated set can be checked
    /// against the format's limits before the real output opens.
    pub(crate) fn dry_run_writer(
        &self,
        limits: capture_file::Limits,
    ) -> Result<capture_file::Writer<std::io::Sink>, CliError> {
        self.writer_over(std::io::sink(), limits)
    }

    fn writer_over<W: std::io::Write>(
        &self,
        destination: W,
        stream_limits: capture_file::Limits,
    ) -> Result<capture_file::Writer<W>, CliError> {
        let writer = match self.format {
            capture_file::Format::Pcap => capture_file::Writer::pcap_with_options(
                destination,
                self.link_type,
                capture_file::PcapOptions {
                    stream_limits,
                    ..capture_file::PcapOptions::default()
                },
            ),
            capture_file::Format::PcapNg => capture_file::Writer::pcapng_with_options(
                destination,
                capture_file::PcapNgOptions {
                    stream_limits,
                    ..capture_file::PcapNgOptions::default()
                },
            )
            .and_then(|mut writer| {
                writer.add_interface(self.link_type)?;
                Ok(writer)
            }),
        };
        writer.map_err(|source| {
            crate::capture_output::stream_capture_error("initialize capture output failed", source)
        })
    }
}

fn infer_link_type(packet: &Packet) -> Result<LinkType, CliError> {
    let first = packet
        .layer(0)
        .ok_or_else(|| CliError::new(Kind::Usage, "the recipe has no layers"))?;
    BuiltinProtocol::of(first)
        .and_then(LinkType::for_root_protocol)
        .ok_or_else(|| {
            CliError::new(
                Kind::Usage,
                format!(
                    "recipe first layer {} has no built-in capture root; pass --link-type to select one",
                    first.protocol_id().as_str(),
                ),
            )
        })
}

fn validate_link_type(
    registry: &Registry,
    packet: &Packet,
    link_type: LinkType,
) -> Result<(), CliError> {
    let Some(root) = registry.root_for_link_type(link_type) else {
        return Err(CliError::new(
            Kind::Usage,
            format!("link type {} has no built-in decode root", link_type.0),
        ));
    };
    let first = packet
        .layer(0)
        .map(|layer| *layer.protocol_id())
        .ok_or_else(|| CliError::new(Kind::Usage, "the recipe has no layers"))?;
    let accepted = first == root
        || registry
            .codec(root.as_str())
            .is_some_and(|codec| codec.accepts_decoded_protocol(&first));
    if !accepted {
        return Err(CliError::new(
            Kind::Usage,
            format!(
                "link type {} decodes as {} but the recipe begins with {}",
                link_type.0,
                root.as_str(),
                first.as_str(),
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command_options::Compression;
    use packetcraftr_core::protocol::link::Ethernet;
    use packetcraftr_core::protocol::network::{Ipv4, Ipv6};
    use packetcraftr_core::protocol::transport::Tcp;

    fn prepared(
        link_type: Option<LinkType>,
        format: capture_file::Format,
    ) -> PreparedCaptureOutput {
        PreparedCaptureOutput {
            link_type,
            timestamp: SystemTime::UNIX_EPOCH,
            format,
            compression: Compression::None,
        }
    }

    #[test]
    fn infers_link_type_from_builtin_capture_root() {
        let mut ipv4 = Packet::default();
        ipv4.push(Ipv4::default());
        let resolved = prepared(None, capture_file::Format::PcapNg)
            .resolve(&ipv4)
            .unwrap();
        assert_eq!(resolved.link_type, LinkType::IPV4);

        let mut ipv6 = Packet::default();
        ipv6.push(Ipv6::default());
        let resolved = prepared(None, capture_file::Format::Pcap)
            .resolve(&ipv6)
            .unwrap();
        assert_eq!(resolved.link_type, LinkType::IPV6);

        let mut ethernet = Packet::default();
        ethernet.push(Ethernet::default());
        let resolved = prepared(None, capture_file::Format::PcapNg)
            .resolve(&ethernet)
            .unwrap();
        assert_eq!(resolved.link_type, LinkType::ETHERNET);
    }

    #[test]
    fn explicit_link_type_overrides_inference() {
        let mut ipv4 = Packet::default();
        ipv4.push(Ipv4::default());
        let resolved = prepared(Some(LinkType::RAW), capture_file::Format::PcapNg)
            .resolve(&ipv4)
            .unwrap();
        assert_eq!(resolved.link_type, LinkType::RAW);
    }

    #[test]
    fn rejects_recipe_without_builtin_capture_root() {
        let mut tcp = Packet::default();
        tcp.push(Tcp::default());
        let error = prepared(None, capture_file::Format::PcapNg)
            .resolve(&tcp)
            .err()
            .unwrap();
        assert_eq!(error.classification.kind, Kind::Usage);
        assert!(error.message.contains("tcp"));
        assert!(error.message.contains("--link-type"));

        let empty = Packet::default();
        let error = prepared(None, capture_file::Format::PcapNg)
            .resolve(&empty)
            .err()
            .unwrap();
        assert_eq!(error.classification.kind, Kind::Usage);
    }
}
