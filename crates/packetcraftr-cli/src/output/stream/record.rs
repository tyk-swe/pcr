// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Serializing one NDJSON record under its byte ceiling, optionally metering
//! the bytes its application result occupies.

use std::cell::Cell;
use std::io::{self, Write};

use serde::Serialize;

use super::EncodeError;

#[derive(Debug)]
pub(crate) enum MeteredError {
    Limit,
    Encode(EncodeError),
    Serialize(serde_json::Error),
}

pub(super) struct ResultMeter {
    pub(super) limit: usize,
    pub(super) active: Cell<bool>,
    pub(super) bytes: Cell<usize>,
    pub(super) exceeded: Cell<bool>,
    pub(super) value_failed: Cell<bool>,
}

impl ResultMeter {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            active: Cell::new(false),
            bytes: Cell::new(0),
            exceeded: Cell::new(false),
            value_failed: Cell::new(false),
        }
    }
}

pub(super) struct Counted<'a, T> {
    pub(super) value: T,
    pub(super) meter: Option<&'a ResultMeter>,
}
impl<T: Serialize> Serialize for Counted<'_, T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Some(meter) = self.meter {
            meter.active.set(true);
        }
        let result = self.value.serialize(serializer);
        if let Some(meter) = self.meter {
            meter.active.set(false);
            meter.value_failed.set(result.is_err());
        }
        result
    }
}

/// Maximum encoded NDJSON record bytes, including its newline.
pub const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

/// Fits a typical dissected frame, so most records never reallocate.
const LINE_CAPACITY: usize = 8 * 1024;

pub(super) fn serialize_line(
    record: &impl Serialize,
    sequence: u64,
    limit: usize,
    meter: Option<&ResultMeter>,
) -> Result<Vec<u8>, EncodeError> {
    let mut bytes = Vec::with_capacity(LINE_CAPACITY.min(limit));
    serialize_line_into(&mut bytes, record, sequence, limit, meter)?;
    Ok(bytes)
}

pub(super) fn serialize_line_into(
    out: &mut Vec<u8>,
    record: &impl Serialize,
    sequence: u64,
    limit: usize,
    meter: Option<&ResultMeter>,
) -> Result<(), EncodeError> {
    struct BoundedLine<'a> {
        meter: Option<&'a ResultMeter>,
        bytes: &'a mut Vec<u8>,
        start_len: usize,
        limit: usize,
        exceeded: bool,
    }
    impl BoundedLine<'_> {
        #[inline]
        fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
            if let Some(meter) = self.meter.filter(|meter| meter.active.get()) {
                if bytes.len() > meter.limit.saturating_sub(meter.bytes.get()) {
                    meter.exceeded.set(true);
                    return Err(io::Error::other(
                        "application JSON value byte ceiling exceeded",
                    ));
                }
                meter.bytes.set(meter.bytes.get() + bytes.len());
            }
            let record_len = self.bytes.len() - self.start_len;
            if bytes.len() > self.limit.saturating_sub(record_len) {
                self.exceeded = true;
                return Err(io::Error::other("NDJSON record byte ceiling exceeded"));
            }
            let required = self.bytes.len() + bytes.len();
            if required > self.bytes.capacity() {
                let max_capacity = self.start_len.saturating_add(self.limit);
                let capacity = required
                    .max(self.bytes.capacity().saturating_mul(2))
                    .max(self.start_len.saturating_add(LINE_CAPACITY))
                    .min(max_capacity);
                self.bytes
                    .try_reserve_exact(capacity - self.bytes.len())
                    .map_err(io::Error::other)?;
            }
            self.bytes.extend_from_slice(bytes);
            Ok(())
        }
    }
    impl Write for BoundedLine<'_> {
        #[inline]
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.append(bytes)?;
            Ok(bytes.len())
        }
        #[inline]
        fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.append(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let start_len = out.len();
    let mut line = BoundedLine {
        meter,
        bytes: out,
        start_len,
        limit,
        exceeded: false,
    };
    let result = serde_json::to_writer(&mut line, record);
    if line.exceeded || limit == 0 {
        super::rollback_pending(line.bytes, start_len);
        return Err(EncodeError::RecordLimit { sequence, limit });
    }
    if let Err(source) = result {
        super::rollback_pending(line.bytes, start_len);
        return Err(EncodeError::Serialize { sequence, source });
    }
    if let Err(source) = line.write_all(b"\n") {
        let exceeded = line.exceeded;
        super::rollback_pending(line.bytes, start_len);
        if exceeded {
            return Err(EncodeError::RecordLimit { sequence, limit });
        }
        return Err(EncodeError::Serialize {
            sequence,
            source: serde_json::Error::io(source),
        });
    }
    Ok(())
}
