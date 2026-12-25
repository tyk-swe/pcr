// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use thiserror::Error;

use crate::error::{Classification, Classified, Kind};
use crate::field;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error("captured packet size {actual} exceeds configured limit {limit}")]
    PacketSizeLimit { actual: usize, limit: usize },
    #[error("decoded layer count reached configured limit {limit}")]
    LayerLimit { limit: usize },
    #[error("no codec is registered for root protocol {protocol}")]
    MissingRootCodec { protocol: crate::layer::Id },
    #[error("codec for {protocol} returned an invalid cursor range")]
    InvalidCodecCursor { protocol: crate::layer::Id },
    #[error("codec for {protocol} returned an invalid field layout")]
    InvalidCodecLayout { protocol: crate::layer::Id },
    #[error("codec for {protocol} returned layer {actual}")]
    CodecLayerMismatch {
        protocol: crate::layer::Id,
        actual: crate::layer::Id,
    },
    #[error("codec for {protocol} returned a layer that failed protocol field validation")]
    InvalidLayer {
        protocol: crate::layer::Id,
        #[source]
        source: field::Error,
    },
    #[error("invalid frame")]
    InvalidFrame(#[from] crate::frame::Error),
}

impl Classified for Error {
    fn classification(&self) -> Classification {
        match self {
            Self::PacketSizeLimit { .. } | Self::LayerLimit { .. } => Classification::new(
                crate::error::Code::PolicyDecodeResourceLimit,
                Kind::Policy,
                Some(
                    "narrow the input or deliberately raise the finite per-frame byte and layer budget",
                ),
            ),
            Self::MissingRootCodec { .. } => Classification::new(
                crate::error::Code::PacketMissingCodec,
                Kind::Packet,
                Some("decode with a registry that binds the frame's capture link type"),
            ),
            Self::InvalidCodecCursor { .. }
            | Self::InvalidCodecLayout { .. }
            | Self::CodecLayerMismatch { .. }
            | Self::InvalidLayer { .. } => Classification::new(
                crate::error::Code::InternalCodecContract,
                Kind::Internal,
                Some(
                    "report the codec that returned a cursor, layout, or layer its own contract forbids",
                ),
            ),
            Self::InvalidFrame(source) => source.classification(),
        }
    }
}
