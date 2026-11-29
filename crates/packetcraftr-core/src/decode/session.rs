// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::codec::{Codec, DecodeContext, Decoded};
use crate::protocol::{BuiltinProtocol, identity, tunnel::Erspan};
use std::ops::Range;

use bytes::Bytes;

use crate::diagnostic::{Diagnostic, Severity};
use crate::frame::Frame;
use crate::packet::Packet;

use crate::layout::{ByteRange, LayerLayout, PacketLayout};
use crate::registry::Discriminator;

use super::error::Error;
use super::fallback::{append_malformed, append_padding, append_raw, slice_original};
use super::options::DecodedPacket;
use super::traversal::TraversalScope;

struct DecodeCursor {
    protocol: crate::layer::Id,
    discriminator: Option<Discriminator>,
    bytes: Range<usize>,
    missing_tail: usize,
}

struct ChildSelection {
    protocol: Option<crate::layer::Id>,
    discriminator: Option<Discriminator>,
}

struct TrailingBytes {
    offset: usize,
    bytes: Bytes,
    outside_layer: usize,
}

struct ValidatedLayer {
    decoded: Decoded,
    protocol: crate::layer::Id,
    layer_end: usize,
    payload_end: usize,
}

impl ValidatedLayer {
    fn child_missing_tail(&self, cursor: &DecodeCursor, child: &ChildSelection) -> usize {
        if self.payload_end < cursor.bytes.end
            || self.decoded.network.is_some()
            || self.protocol == BuiltinProtocol::Pppoe.id()
        {
            return 0;
        }
        if self
            .decoded
            .layer
            .downcast_ref::<Erspan>()
            .is_some_and(|layer| layer.truncated)
        {
            // ERSPAN gives no original mirror length. The supported inner lengths need at most a 16-bit deficit.
            return usize::from(u16::MAX);
        }
        if child.discriminator
            == Some(Discriminator(
                crate::protocol::link::LLC_FRAME_DISCRIMINATOR,
            ))
        {
            return identity::ether_type(self.decoded.layer.as_ref())
                .and_then(|value| value.exact().copied())
                .map_or(0, |length| {
                    usize::from(length)
                        .saturating_sub(self.decoded.payload_len)
                        .min(cursor.missing_tail)
                });
        }
        cursor.missing_tail
    }
}

pub(super) struct DecodeSession<'registry> {
    registry: &'registry crate::registry::Registry,
    root: crate::layer::Id,
    frame: Frame,
    options: super::options::Options,
    packet: Packet,
    layouts: Vec<LayerLayout>,
    diagnostics: Vec<Diagnostic>,
    trailing: Vec<TrailingBytes>,
    traversal: TraversalScope,
    /// TTL or hop limit of the most recently committed IP header.
    last_hop_limit: Option<u8>,
}

impl<'registry> DecodeSession<'registry> {
    pub(super) fn new(
        registry: &'registry crate::registry::Registry,
        frame: Frame,
        root: crate::layer::Id,
        options: super::options::Options,
    ) -> Self {
        let traversal = TraversalScope::new(registry, &root);
        Self {
            registry,
            root,
            frame,
            options,
            packet: Packet::default(),
            layouts: Vec::new(),
            diagnostics: Vec::new(),
            trailing: Vec::new(),
            traversal,
            last_hop_limit: None,
        }
    }

    pub(super) fn run(mut self) -> Result<DecodedPacket, Error> {
        let mut cursor = DecodeCursor {
            protocol: self.root,
            discriminator: None,
            bytes: 0..self.frame.bytes().len(),
            missing_tail: (self.frame.original_length() - self.frame.captured_length()) as usize,
        };
        loop {
            self.ensure_layer_capacity()?;
            let Some(codec) = self.registry.codec(cursor.protocol.as_str()) else {
                self.preserve_missing_codec(&cursor)?;
                break;
            };
            let allow_link_padding = self.traversal.allows_current_link_padding();
            let decoded = match self.decode_layer(codec.as_ref(), &cursor) {
                Ok(decoded) => decoded,
                Err(source) => {
                    self.preserve_malformed_layer(&cursor, crate::error::render(&source));
                    break;
                }
            };
            let layer = Self::validate_layer(codec.as_ref(), &cursor, decoded)?;
            let child = self.select_child(&layer);
            if child.protocol == Some(layer.protocol)
                && crate::protocol::BuiltinProtocol::from_id(layer.protocol)
                    .is_some_and(crate::protocol::BuiltinProtocol::stream_decode)
                && self
                    .packet
                    .len()
                    .saturating_add(self.trailing.len())
                    .saturating_add(2)
                    > self.options.limits.max_layers
            {
                // Coalesced application messages are not additional encapsulation.
                // Keep the remainder available to stream collectors within the layer budget.
                self.preserve_raw(
                    cursor.bytes.start,
                    cursor.bytes.len(),
                    Diagnostic::new(
                        Severity::Info,
                        "decode.message_limit",
                        "remaining coalesced messages preserved as Raw",
                    ),
                );
                break;
            }
            self.preserve_trailing_bytes(&cursor, &layer, allow_link_padding);
            let next = self.commit_layer(cursor, layer, child)?;
            let Some(next) = next else {
                break;
            };
            cursor = next;
        }
        self.finish()
    }

    fn ensure_layer_capacity(&self) -> Result<(), Error> {
        if self.packet.len() >= self.options.limits.max_layers {
            return Err(Error::LayerLimit {
                limit: self.options.limits.max_layers,
            });
        }
        Ok(())
    }

    fn decode_layer(
        &self,
        codec: &dyn Codec,
        cursor: &DecodeCursor,
    ) -> Result<Decoded, crate::codec::Error> {
        // validate_layer checks cursor ranges; slicing shares the buffer instead of copying
        let input = self.frame.bytes().slice(cursor.bytes.clone());
        let context = DecodeContext {
            parent: self
                .packet
                .iter()
                .next_back()
                .map(|layer| *layer.protocol_id()),
            registry: self.registry,
            network: self.traversal.network(),
            hop_limit: self.enclosing_hop_limit(),
            discriminator: cursor.discriminator,
        };
        if cursor.missing_tail != 0 {
            codec.decode_capture_prefix(input, &context, cursor.missing_tail)
        } else {
            codec.decode(input, &context)
        }
    }

    /// The TTL or hop limit of the IP header whose envelope is in scope.
    fn enclosing_hop_limit(&self) -> Option<u8> {
        self.traversal.network()?;
        self.last_hop_limit
    }

    fn preserve_missing_codec(&mut self, cursor: &DecodeCursor) -> Result<(), Error> {
        if self.packet.is_empty() {
            return Err(Error::MissingRootCodec {
                protocol: cursor.protocol,
            });
        }
        let diagnostic = Diagnostic::new(
            Severity::Warning,
            "decode.missing_codec",
            format!("no codec registered for {}", cursor.protocol),
        )
        .at_layer(self.packet.len());
        self.preserve_raw(cursor.bytes.start, cursor.bytes.len(), diagnostic);
        Ok(())
    }

    fn preserve_malformed_layer(&mut self, cursor: &DecodeCursor, message: String) {
        let index = self.packet.len();
        append_malformed(
            &mut self.packet,
            &mut self.layouts,
            cursor.protocol,
            slice_original(self.frame.bytes(), cursor.bytes.start, cursor.bytes.len()),
            message.clone(),
            cursor.bytes.start,
        );
        self.diagnostics.push(
            Diagnostic::new(Severity::Error, "decode.malformed_layer", message).at_layer(index),
        );
    }

    fn validate_layer(
        codec: &dyn Codec,
        cursor: &DecodeCursor,
        mut decoded: Decoded,
    ) -> Result<ValidatedLayer, Error> {
        let actual_protocol = *decoded.layer.protocol_id();
        if !codec.accepts_decoded_protocol(&actual_protocol) {
            return Err(Error::CodecLayerMismatch {
                protocol: cursor.protocol,
                actual: actual_protocol,
            });
        }
        decoded
            .layer
            .validate_required_fields()
            .map_err(|source| Error::InvalidLayer {
                protocol: actual_protocol,
                source,
            })?;

        let input_len = cursor.bytes.len();
        if decoded.consumed > input_len || (!decoded.stop && decoded.consumed == 0) {
            return Err(Error::InvalidCodecCursor {
                protocol: cursor.protocol,
            });
        }
        let payload_end = decoded
            .consumed
            .checked_add(decoded.payload_len)
            .filter(|end| *end <= input_len)
            .and_then(|end| cursor.bytes.start.checked_add(end))
            .ok_or(Error::InvalidCodecCursor {
                protocol: cursor.protocol,
            })?;
        let layer_end =
            cursor
                .bytes
                .start
                .checked_add(decoded.consumed)
                .ok_or(Error::InvalidCodecCursor {
                    protocol: cursor.protocol,
                })?;

        if decoded
            .fields
            .iter()
            .any(|field| field.range.start > field.range.end || field.range.end > decoded.consumed)
        {
            return Err(Error::InvalidCodecLayout {
                protocol: cursor.protocol,
            });
        }
        for field in &mut decoded.fields {
            if !field.range.checked_shift(cursor.bytes.start) {
                return Err(Error::InvalidCodecLayout {
                    protocol: cursor.protocol,
                });
            }
        }
        Ok(ValidatedLayer {
            decoded,
            protocol: actual_protocol,
            layer_end,
            payload_end,
        })
    }

    fn preserve_trailing_bytes(
        &mut self,
        cursor: &DecodeCursor,
        layer: &ValidatedLayer,
        allow_link_padding: bool,
    ) {
        if layer.payload_end == cursor.bytes.end {
            return;
        }
        let byte_count = cursor.bytes.end.saturating_sub(layer.payload_end);
        self.trailing.push(TrailingBytes {
            offset: layer.payload_end,
            bytes: slice_original(self.frame.bytes(), layer.payload_end, byte_count),
            outside_layer: self.packet.len(),
        });
        let message = format!(
            "preserved {byte_count} byte(s) outside the declared length of {}",
            cursor.protocol
        );
        let diagnostic = if allow_link_padding {
            Diagnostic::new(Severity::Info, "decode.trailing_padding", message)
        } else {
            Diagnostic::new(Severity::Warning, "decode.trailing_malformed", message)
        };
        self.diagnostics
            .push(diagnostic.at_layer(self.packet.len()));
    }

    fn select_child(&self, layer: &ValidatedLayer) -> ChildSelection {
        let selected = self
            .registry
            .first_child_for(layer.protocol.as_str(), &layer.decoded.next);
        ChildSelection {
            discriminator: selected.as_ref().map(|(value, _)| *value),
            protocol: selected.map(|(_, protocol)| protocol),
        }
    }

    fn commit_layer(
        &mut self,
        cursor: DecodeCursor,
        layer: ValidatedLayer,
        child: ChildSelection,
    ) -> Result<Option<DecodeCursor>, Error> {
        let index = self.packet.len();
        let missing_tail = layer.child_missing_tail(&cursor, &child);
        let ValidatedLayer {
            decoded,
            protocol: decoded_protocol,
            layer_end,
            payload_end,
        } = layer;
        self.layouts.push(LayerLayout {
            index,
            protocol: decoded_protocol,
            schema: decoded.layer.schema(),
            range: ByteRange::new(cursor.bytes.start, layer_end),
            fields: decoded.fields,
        });
        if let Some(hop_limit) = identity::hop_limit(decoded.layer.as_ref()) {
            self.last_hop_limit = Some(hop_limit);
        }
        self.traversal.accept_network(decoded.network);
        self.traversal
            .enter_child(self.registry, &decoded_protocol, child.protocol.as_ref());
        self.packet.push_boxed(decoded.layer);
        self.diagnostics
            .extend(decoded.diagnostics.into_iter().map(|mut diagnostic| {
                if diagnostic.layer.is_none() {
                    diagnostic.layer = Some(index);
                }
                diagnostic
            }));

        if decoded.payload_len == 0 {
            self.preserve_missing_required_child(
                index,
                &decoded_protocol,
                child.protocol,
                layer_end,
            )?;
            return Ok(None);
        }
        if decoded.stop {
            self.preserve_terminal_payload(
                index,
                &cursor.protocol,
                layer_end,
                decoded.payload_len,
            )?;
            return Ok(None);
        }
        let Some(next_protocol) = child.protocol else {
            self.preserve_unknown_child(index, &decoded_protocol, layer_end, decoded.payload_len)?;
            return Ok(None);
        };
        Ok(Some(DecodeCursor {
            protocol: next_protocol,
            discriminator: child.discriminator,
            bytes: layer_end..payload_end,
            missing_tail,
        }))
    }

    fn preserve_missing_required_child(
        &mut self,
        parent_index: usize,
        parent: &crate::layer::Id,
        child: Option<crate::layer::Id>,
        offset: usize,
    ) -> Result<(), Error> {
        let Some(required) = child.filter(|protocol| {
            !crate::protocol::BuiltinProtocol::from_id(*protocol)
                .is_some_and(crate::protocol::BuiltinProtocol::preserves_opaque_bytes)
        }) else {
            return Ok(());
        };
        self.ensure_layer_capacity()?;
        let message = format!("{parent} discriminator requires {required}, but no bytes remain");
        append_malformed(
            &mut self.packet,
            &mut self.layouts,
            required,
            Bytes::new(),
            "required child header is absent".to_owned(),
            offset,
        );
        self.diagnostics.push(
            Diagnostic::new(Severity::Error, "decode.missing_required_child", message)
                .at_layer(parent_index),
        );
        Ok(())
    }

    fn preserve_terminal_payload(
        &mut self,
        parent_index: usize,
        protocol: &crate::layer::Id,
        offset: usize,
        payload_len: usize,
    ) -> Result<(), Error> {
        self.ensure_layer_capacity()?;
        let diagnostic = Diagnostic::new(Severity::Warning,
            "decode.terminal_payload",
            format!(
                "codec for {protocol} stopped with {payload_len} unconsumed payload byte(s); preserved as Raw"
            ))
        .at_layer(parent_index);
        self.preserve_raw(offset, payload_len, diagnostic);
        Ok(())
    }

    fn preserve_unknown_child(
        &mut self,
        parent_index: usize,
        parent: &crate::layer::Id,
        offset: usize,
        payload_len: usize,
    ) -> Result<(), Error> {
        self.ensure_layer_capacity()?;
        let diagnostic = Diagnostic::new(
            Severity::Warning,
            "decode.unknown_binding",
            format!("unknown child discriminator after {parent}"),
        )
        .at_layer(parent_index);
        self.preserve_raw(offset, payload_len, diagnostic);
        Ok(())
    }

    fn preserve_raw(&mut self, offset: usize, len: usize, diagnostic: Diagnostic) {
        append_raw(
            &mut self.packet,
            &mut self.layouts,
            slice_original(self.frame.bytes(), offset, len),
            offset,
        );
        self.diagnostics.push(diagnostic);
    }

    fn finish(mut self) -> Result<DecodedPacket, Error> {
        self.trailing.sort_by_key(|trailing| trailing.offset);
        let trailing = std::mem::take(&mut self.trailing);
        for trailing in trailing {
            self.ensure_layer_capacity()?;
            // Keep explicit coverage so a strict rebuild preserves the declared protocol length.
            append_padding(
                &mut self.packet,
                &mut self.layouts,
                trailing.bytes,
                trailing.offset,
                trailing.outside_layer,
            );
        }
        let encoded_payload_lengths = self
            .layouts
            .iter()
            .map(|layout| self.frame.bytes().len().checked_sub(layout.range.end))
            .collect();
        self.packet
            .set_encoded_payload_lengths(encoded_payload_lengths);
        Ok(DecodedPacket {
            packet: self.packet,
            frame: self.frame,
            layout: PacketLayout::new(self.layouts),
            diagnostics: self.diagnostics,
        })
    }
}
