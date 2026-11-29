// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::error::{Classification, Classified, Kind};

pub const DEFAULT_MAX_SIZE: usize = 16 * 1024 * 1024;

/// Open numeric libpcap link-layer type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LinkType(pub u32);

impl std::fmt::Display for LinkType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lengths {
    pub captured: u32,
    pub original: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Inbound,
    Outbound,
    Unknown,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    #[error("captured frame contains {actual} bytes, exceeding the u32 capture-record limit")]
    CapturedLengthTooLarge { actual: usize },
    #[error("frame captured length says {declared} bytes but contains {actual}")]
    CapturedLengthMismatch { declared: u32, actual: usize },
    #[error("frame original length {original} is smaller than captured length {captured}")]
    OriginalLengthTooSmall { captured: u32, original: u32 },
    #[error("time bounds are reversed: the start is after the end")]
    ReversedTimeBounds { start: SystemTime, end: SystemTime },
}

impl Classified for Error {
    fn classification(&self) -> Classification {
        match self {
            Self::CapturedLengthTooLarge { .. }
            | Self::CapturedLengthMismatch { .. }
            | Self::OriginalLengthTooSmall { .. } => Classification::new(
                crate::error::Code::PacketFrameMetadata,
                Kind::Packet,
                Some("repair the capture record whose declared and actual frame lengths disagree"),
            ),
            Self::ReversedTimeBounds { .. } => Classification::new(
                crate::error::Code::CliReversedTimeBounds,
                Kind::Usage,
                Some("order the bounds so the earlier time comes first"),
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Frame {
    /// Serialized as floored Unix seconds and a nonnegative nanosecond fraction.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_timestamp"
    )]
    pub timestamp: Option<SystemTime>,
    captured_length: u32,
    original_length: u32,
    pub link_type: LinkType,
    /// Capture-wide interface index, normalized across PCAPNG sections.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<Direction>,
    bytes: Bytes,
}

impl Frame {
    pub fn new(
        timestamp: Option<SystemTime>,
        link_type: LinkType,
        bytes: impl Into<Bytes>,
    ) -> Result<Self, Error> {
        let bytes = bytes.into();
        let length = u32::try_from(bytes.len()).map_err(|_| Error::CapturedLengthTooLarge {
            actual: bytes.len(),
        })?;
        Self::try_with_optional_timestamp(
            timestamp,
            link_type,
            Lengths {
                captured: length,
                original: length,
            },
            bytes,
        )
    }

    pub fn try_with_optional_timestamp(
        timestamp: Option<SystemTime>,
        link_type: LinkType,
        lengths: Lengths,
        bytes: impl Into<Bytes>,
    ) -> Result<Self, Error> {
        let bytes = bytes.into();
        if usize::try_from(lengths.captured) != Ok(bytes.len()) {
            return Err(Error::CapturedLengthMismatch {
                declared: lengths.captured,
                actual: bytes.len(),
            });
        }
        if lengths.original < lengths.captured {
            return Err(Error::OriginalLengthTooSmall {
                captured: lengths.captured,
                original: lengths.original,
            });
        }
        Ok(Self {
            timestamp,
            captured_length: lengths.captured,
            original_length: lengths.original,
            link_type,
            interface: None,
            direction: None,
            bytes,
        })
    }

    /// A copy retaining at most `max_bytes` captured bytes, preserving the
    /// original length so writers can still emit a valid truncated record.
    #[must_use]
    pub fn truncated(&self, max_bytes: usize) -> Self {
        if self.bytes.len() <= max_bytes {
            return self.clone();
        }
        Self {
            captured_length: u32::try_from(max_bytes).unwrap_or(u32::MAX),
            bytes: self.bytes.slice(..max_bytes),
            ..self.clone()
        }
    }

    pub fn captured_length(&self) -> u32 {
        self.captured_length
    }

    pub fn original_length(&self) -> u32 {
        self.original_length
    }

    pub fn is_truncated(&self) -> bool {
        self.captured_length < self.original_length
    }

    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }
}

/// Splits `time` into whole Unix seconds, floored, and the nanoseconds past that second.
#[must_use]
pub fn unix_floor(time: SystemTime) -> (i128, u32) {
    // seconds come from a `u64` and `subsec_nanos` is below one billion, so nothing can overflow
    match time.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => (i128::from(elapsed.as_secs()), elapsed.subsec_nanos()),
        Err(error) => {
            let elapsed = error.duration();
            if elapsed.subsec_nanos() == 0 {
                (-i128::from(elapsed.as_secs()), 0)
            } else {
                (
                    -i128::from(elapsed.as_secs()) - 1,
                    1_000_000_000 - elapsed.subsec_nanos(),
                )
            }
        }
    }
}

pub(crate) fn time_from_unix(seconds: i128, nanoseconds: u32) -> Option<SystemTime> {
    if seconds >= 0 {
        UNIX_EPOCH.checked_add(Duration::new(u64::try_from(seconds).ok()?, nanoseconds))
    } else {
        let magnitude = seconds.checked_neg()?;
        if nanoseconds == 0 {
            UNIX_EPOCH.checked_sub(Duration::from_secs(u64::try_from(magnitude).ok()?))
        } else {
            UNIX_EPOCH.checked_sub(Duration::new(
                u64::try_from(magnitude - 1).ok()?,
                1_000_000_000_u32.checked_sub(nanoseconds)?,
            ))
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename = "SystemTime")]
struct UnixTimestamp {
    secs_since_epoch: i64,
    nanos_since_epoch: u32,
}

fn serialize_timestamp<S: Serializer>(
    timestamp: &Option<SystemTime>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let timestamp = timestamp
        .map(|timestamp| {
            let (seconds, nanos_since_epoch) = unix_floor(timestamp);
            Ok(UnixTimestamp {
                secs_since_epoch: i64::try_from(seconds).map_err(serde::ser::Error::custom)?,
                nanos_since_epoch,
            })
        })
        .transpose()?;
    timestamp.serialize(serializer)
}

pub(crate) fn checked_slice(bytes: &Bytes, start: usize, end: usize) -> Option<Bytes> {
    if start > end || end > bytes.len() {
        return None;
    }
    Some(bytes.slice(start..end))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeBounds {
    start: Option<SystemTime>,
    end: Option<SystemTime>,
}

impl TimeBounds {
    /// Reversed bounds are rejected rather than matching nothing.
    pub fn new(start: Option<SystemTime>, end: Option<SystemTime>) -> Result<Self, Error> {
        if let (Some(start), Some(end)) = (start, end)
            && start > end
        {
            return Err(Error::ReversedTimeBounds { start, end });
        }
        Ok(Self { start, end })
    }

    pub fn start(&self) -> Option<SystemTime> {
        self.start
    }

    pub fn end(&self) -> Option<SystemTime> {
        self.end
    }

    pub fn contains(&self, timestamp: Option<SystemTime>) -> bool {
        timestamp.is_some_and(|timestamp| {
            self.start.is_none_or(|start| timestamp >= start)
                && self.end.is_none_or(|end| timestamp <= end)
        })
    }
}

impl<'de> Deserialize<'de> for Frame {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Record {
            timestamp: Option<UnixTimestamp>,
            captured_length: u32,
            original_length: u32,
            link_type: LinkType,
            interface: Option<u32>,
            direction: Option<Direction>,
            bytes: Bytes,
        }

        let record = Record::deserialize(deserializer)?;
        let timestamp = record
            .timestamp
            .map(|timestamp| {
                let seconds = i128::from(timestamp.secs_since_epoch)
                    + i128::from(timestamp.nanos_since_epoch / 1_000_000_000);
                time_from_unix(seconds, timestamp.nanos_since_epoch % 1_000_000_000)
                    .ok_or_else(|| serde::de::Error::custom("timestamp out of range"))
            })
            .transpose()?;
        let mut frame = Self::try_with_optional_timestamp(
            timestamp,
            record.link_type,
            Lengths {
                captured: record.captured_length,
                original: record.original_length,
            },
            record.bytes,
        )
        .map_err(serde::de::Error::custom)?;
        frame.interface = record.interface;
        frame.direction = record.direction;
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_timestamps_round_trip_on_both_sides_of_the_epoch() {
        let fraction = Duration::from_millis(250);
        for (timestamp, seconds, nanos) in [
            (UNIX_EPOCH + fraction, 0, 250_000_000),
            (UNIX_EPOCH - fraction, -1, 750_000_000),
            (UNIX_EPOCH - Duration::from_secs(1), -1, 0),
        ] {
            let frame = Frame::new(Some(timestamp), LinkType::ETHERNET, vec![1, 2]).unwrap();
            let value = serde_json::to_value(&frame).unwrap();
            assert_eq!(
                value["timestamp"],
                serde_json::json!({"secs_since_epoch": seconds, "nanos_since_epoch": nanos})
            );
            assert_eq!(serde_json::from_value::<Frame>(value).unwrap(), frame);
        }
    }

    #[test]
    fn truncated_preserves_original_length_and_metadata() {
        let mut frame = Frame::new(None, LinkType::ETHERNET, vec![1, 2, 3, 4]).unwrap();
        frame.interface = Some(3);
        let truncated = frame.truncated(2);
        assert_eq!(&truncated.bytes()[..], &[1, 2]);
        assert_eq!(truncated.captured_length(), 2);
        assert_eq!(truncated.original_length(), 4);
        assert!(truncated.is_truncated());
        assert_eq!(truncated.interface, Some(3));
        assert_eq!(frame.truncated(99), frame);
    }
}
