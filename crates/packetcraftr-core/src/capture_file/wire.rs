// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

mod primitives;
mod timestamp;

pub(in crate::capture_file) use primitives::*;
pub use timestamp::SourceTimestamp;
pub(in crate::capture_file) use timestamp::{
    Subnanosecond, timestamp_from_ticks, timestamp_to_ticks, validate_timestamp_resolution,
};
