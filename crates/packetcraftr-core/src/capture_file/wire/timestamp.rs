// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::cmp::Ordering;
use std::time::SystemTime;

use crate::capture_file::error::Error;
use crate::capture_file::format::{Format, TimestampResolution};
use crate::frame::{time_from_unix, unix_floor};

/// Exact source packet timestamp preserving the interface's native tick resolution.
#[derive(Clone, Copy, Debug)]
pub struct SourceTimestamp {
    whole_seconds: i128,
    fractional_ticks: u64,
    resolution: TimestampResolution,
}

impl SourceTimestamp {
    pub(in crate::capture_file) const fn from_unix_nanos(
        whole_seconds: i128,
        nanoseconds: u32,
    ) -> Self {
        Self {
            whole_seconds,
            fractional_ticks: nanoseconds as u64,
            resolution: TimestampResolution::Decimal(9),
        }
    }
}

impl Ord for SourceTimestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.whole_seconds.cmp(&other.whole_seconds).then_with(|| {
            compare_fractions(
                self.fractional_ticks,
                self.resolution,
                other.fractional_ticks,
                other.resolution,
            )
        })
    }
}

impl PartialOrd for SourceTimestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for SourceTimestamp {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for SourceTimestamp {}

fn compare_fractions(
    a_num: u64,
    a_res: TimestampResolution,
    b_num: u64,
    b_res: TimestampResolution,
) -> Ordering {
    if a_num == 0 || b_num == 0 || a_res == b_res {
        return a_num.cmp(&b_num);
    }
    match (a_res, b_res) {
        (TimestampResolution::Decimal(ea), TimestampResolution::Decimal(eb)) => {
            compare_same_base(a_num, ea, b_num, eb, 10, 19)
        }
        (TimestampResolution::Binary(ea), TimestampResolution::Binary(eb)) => {
            compare_same_base(a_num, ea, b_num, eb, 2, 63)
        }
        (TimestampResolution::Decimal(ed), TimestampResolution::Binary(eb)) => {
            compare_decimal_vs_binary(a_num, ed, b_num, eb)
        }
        (TimestampResolution::Binary(eb), TimestampResolution::Decimal(ed)) => {
            compare_decimal_vs_binary(b_num, ed, a_num, eb).reverse()
        }
    }
}

fn compare_same_base(a_num: u64, ea: u8, b_num: u64, eb: u8, base: u128, max_diff: u8) -> Ordering {
    if ea > eb {
        return compare_same_base(b_num, eb, a_num, ea, base, max_diff).reverse();
    }
    let diff = eb - ea;
    if diff > max_diff {
        return Ordering::Greater;
    }
    let scaled = u128::from(a_num) * base.pow(u32::from(diff));
    scaled.cmp(&u128::from(b_num))
}

fn compare_decimal_vs_binary(d_num: u64, ed: u8, b_num: u64, eb: u8) -> Ordering {
    // Compare d_num * 2^eb against b_num * 10^ed after canceling shared factors of 2.
    // Exponents are at most 127 (7-bit if_tsresol), so both products fit in 512 bits.
    let mut lhs = [0_u64; 8];
    lhs[0] = d_num;
    shl_512(&mut lhs, u32::from(eb.saturating_sub(ed)));

    let mut rhs = [0_u64; 8];
    rhs[0] = b_num;
    shl_512(&mut rhs, u32::from(ed.saturating_sub(eb)));
    let mut rem = u32::from(ed);
    while rem > 0 {
        let step = rem.min(27);
        mul_u64_512(&mut rhs, 5_u64.pow(step));
        rem -= step;
    }

    lhs.iter().rev().cmp(rhs.iter().rev())
}

fn shl_512(words: &mut [u64; 8], bits: u32) {
    let word_shift = (bits / 64) as usize;
    let bit_shift = bits % 64;
    if word_shift >= words.len() {
        words.fill(0);
        return;
    }
    for i in (word_shift..words.len()).rev() {
        let low = words[i - word_shift] << bit_shift;
        let high = if bit_shift != 0 && i > word_shift {
            words[i - word_shift - 1] >> (64 - bit_shift)
        } else {
            0
        };
        words[i] = low | high;
    }
    words[..word_shift].fill(0);
}

fn mul_u64_512(words: &mut [u64; 8], factor: u64) {
    let mut carry = 0_u128;
    for word in words.iter_mut() {
        let product = u128::from(*word) * u128::from(factor) + carry;
        *word = product as u64;
        carry = product >> 64;
    }
}

impl TimestampResolution {
    pub(in crate::capture_file) fn ticks_per_second(self) -> Option<u128> {
        match self {
            Self::Decimal(exponent) => 10_u128.checked_pow(u32::from(exponent)),
            Self::Binary(exponent) => 1_u128.checked_shl(u32::from(exponent)),
        }
    }

    /// The `if_tsresol` byte: the exponent, with the high bit set for base 2.
    pub(in crate::capture_file) fn to_tsresol(self) -> Result<u8, Error> {
        match self {
            Self::Decimal(exponent) if exponent <= 0x7f => Ok(exponent),
            Self::Binary(exponent) if exponent <= 0x7f => Ok(exponent | 0x80),
            Self::Decimal(exponent) => {
                Err(Error::InvalidTimestampResolution { base: 10, exponent })
            }
            Self::Binary(exponent) => Err(Error::InvalidTimestampResolution { base: 2, exponent }),
        }
    }

    pub(in crate::capture_file) fn from_tsresol(tsresol: u8) -> Self {
        if tsresol & 0x80 == 0 {
            Self::Decimal(tsresol)
        } else {
            Self::Binary(tsresol & 0x7f)
        }
    }
}

pub(in crate::capture_file) fn validate_timestamp_resolution(
    resolution: TimestampResolution,
) -> Result<(), Error> {
    resolution.to_tsresol().map(|_| ())
}

fn out_of_range() -> Error {
    Error::TimestampOutOfRange {
        format: Format::PcapNg,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::capture_file) enum Subnanosecond {
    Reject,
    Floor,
}

pub(in crate::capture_file) fn timestamp_from_ticks(
    ticks: u64,
    resolution: TimestampResolution,
    offset_seconds: i64,
    subnanosecond: Subnanosecond,
) -> Result<(SystemTime, SourceTimestamp), Error> {
    let (whole_seconds, fractional_ticks, nanoseconds) = match resolution.ticks_per_second() {
        Some(exact_ticks_per_second) => {
            // A power that fits in u128 is never zero, so every division below is defined.
            let wide_ticks = u128::from(ticks);
            let whole_seconds = wide_ticks / exact_ticks_per_second;
            let remainder = wide_ticks % exact_ticks_per_second;
            let scaled = remainder
                .checked_mul(1_000_000_000)
                .expect("u64 ticks multiplied by one billion fit in u128");
            if subnanosecond == Subnanosecond::Reject
                && !scaled.is_multiple_of(exact_ticks_per_second)
            {
                return Err(Error::MetadataNotRepresentable {
                    format: Format::PcapNg,
                    field: "sub-nanosecond timestamp",
                });
            }
            // scaled is a sub-second remainder times one billion, so the quotient fits u32
            let nanoseconds = (scaled / exact_ticks_per_second) as u32;
            // remainder <= ticks <= u64::MAX
            (whole_seconds, remainder as u64, nanoseconds)
        }
        None => {
            // A denominator beyond u128 dwarfs any u64 timestamp, so only zero ticks are exact.
            if subnanosecond == Subnanosecond::Reject && ticks != 0 {
                return Err(Error::MetadataNotRepresentable {
                    format: Format::PcapNg,
                    field: "sub-nanosecond timestamp",
                });
            }
            (0, ticks, 0)
        }
    };
    let unix_seconds = i128::try_from(whole_seconds)
        .ok()
        .and_then(|seconds| seconds.checked_add(i128::from(offset_seconds)))
        .ok_or_else(out_of_range)?;
    let system_time = system_time_from_signed_unix(unix_seconds, nanoseconds)?;
    let source = SourceTimestamp {
        whole_seconds: unix_seconds,
        fractional_ticks,
        resolution,
    };
    Ok((system_time, source))
}

pub(in crate::capture_file) fn timestamp_to_ticks(
    timestamp: SystemTime,
    resolution: TimestampResolution,
    offset_seconds: i64,
) -> Result<u64, Error> {
    let (unix_seconds, nanoseconds) = unix_floor(timestamp);
    let relative_seconds = unix_seconds
        .checked_sub(i128::from(offset_seconds))
        .ok_or_else(out_of_range)?;
    if relative_seconds < 0 {
        return Err(out_of_range());
    }
    if relative_seconds == 0 && nanoseconds == 0 {
        return Ok(0);
    }
    let ticks_per_second = resolution.ticks_per_second().ok_or_else(out_of_range)?;
    let whole_seconds = u128::try_from(relative_seconds).map_err(|_| out_of_range())?;
    let fractional_numerator = u128::from(nanoseconds)
        .checked_mul(ticks_per_second)
        .ok_or_else(out_of_range)?;
    if !fractional_numerator.is_multiple_of(1_000_000_000) {
        return Err(Error::MetadataNotRepresentable {
            format: Format::PcapNg,
            field: "timestamp resolution",
        });
    }
    let fractional = fractional_numerator / 1_000_000_000;
    let ticks = whole_seconds
        .checked_mul(ticks_per_second)
        .and_then(|whole_ticks| whole_ticks.checked_add(fractional))
        .ok_or_else(out_of_range)?;
    u64::try_from(ticks).map_err(|_| out_of_range())
}

pub(in crate::capture_file) fn system_time_from_signed_unix(
    seconds: i128,
    nanoseconds: u32,
) -> Result<SystemTime, Error> {
    time_from_unix(seconds, nanoseconds).ok_or_else(out_of_range)
}
