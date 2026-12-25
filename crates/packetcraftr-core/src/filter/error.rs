// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use thiserror::Error;

use crate::error::{Classification, Classified, Kind};

#[derive(Debug, Error, Clone)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Decode(Arc<crate::decode::Error>),
    #[error(
        "display filter reads a conversation index, which frame-at-a-time selection does not assign"
    )]
    StreamIndexUnavailable,
    #[error(
        "display filter requires frame.time_epoch or frame.time_nsec, but the frame has no timestamp"
    )]
    TimestampUnavailable,
    #[error("display filter is empty")]
    Empty,
    #[error("display filter has {actual} bytes, exceeding limit {limit}")]
    SizeLimit { actual: usize, limit: usize },
    #[error("display filter nesting exceeds configured limit {limit}")]
    NestingLimit { limit: usize },
    #[error("display filter nesting limit {value} exceeds stable maximum {maximum}")]
    InvalidNestingLimit { value: usize, maximum: usize },
    #[error("display filter term limit {value} exceeds stable maximum {maximum}")]
    InvalidTermLimit { value: usize, maximum: usize },
    #[error("display filter has more than {limit} terms")]
    TermLimit { limit: usize },
    #[error("display filter set has more than {limit} members")]
    SetMemberLimit { limit: usize },
    #[error("display filter set-member limit {value} exceeds stable maximum {maximum}")]
    InvalidSetMemberLimit { value: usize, maximum: usize },
    #[error("display filter regex size limit {value} exceeds stable maximum {maximum}")]
    InvalidRegexSizeLimit { value: usize, maximum: usize },
    #[error("display filter regex DFA size limit {value} exceeds stable maximum {maximum}")]
    InvalidRegexDfaSizeLimit { value: usize, maximum: usize },
    #[error("display filter regex nesting limit {value} exceeds stable maximum {maximum}")]
    InvalidRegexNestingLimit { value: u32, maximum: u32 },
    #[error("invalid display filter regex at byte {offset}: {message}")]
    InvalidRegex { offset: usize, message: String },
    #[error("display filter regex at byte {offset} exceeds compiled size limit {limit}")]
    RegexSizeLimit { offset: usize, limit: usize },
    #[error("display filter regex at byte {offset} exceeds nesting limit {limit}")]
    RegexNestingLimit { offset: usize, limit: u32 },
    #[error("display filter syntax error at byte {offset}: {message}")]
    Syntax { offset: usize, message: String },
    #[error("{}", format_unknown_field(path, *offset, suggestions, *protocol))]
    UnknownField {
        offset: usize,
        path: String,
        suggestions: Vec<String>,
        protocol: Option<crate::layer::Id>,
    },
    #[error("field {path} at byte {offset} is not a byte sequence, so it cannot be sliced")]
    UnsliceableField { offset: usize, path: String },
    #[error("field {path} at byte {offset} holds {kind}, which cannot be compared to {literal}")]
    IncompatibleLiteral {
        offset: usize,
        path: String,
        kind: &'static str,
        literal: String,
    },
    #[error(
        "unquoted word {literal} at byte {offset} for field {path} is neither separated bytes nor quoted text"
    )]
    UnquotedByteWord {
        offset: usize,
        path: String,
        literal: String,
    },
    #[error(
        "field {path} at byte {offset} is compared to prefix {literal}, \
         which only `==` and `!=` can test"
    )]
    OrderedPrefixComparison {
        offset: usize,
        path: String,
        literal: String,
    },
    #[error(
        "field {path} at byte {offset} is compared to range {literal}, \
         which only `==`, `!=`, and `in` can test"
    )]
    OrderedRangeComparison {
        offset: usize,
        path: String,
        literal: String,
    },
    #[error("range {literal} for field {path} at byte {offset} is invalid: {reason}")]
    InvalidRange {
        offset: usize,
        path: String,
        literal: String,
        reason: &'static str,
    },
    #[error("field {path} at byte {offset} holds {kind}, which cannot take a bitwise `&` mask")]
    MaskedField {
        offset: usize,
        path: String,
        kind: &'static str,
    },
    #[error(
        "bitwise mask on field {path} at byte {offset} needs an unsigned number, found {found}"
    )]
    MaskOperand {
        offset: usize,
        path: String,
        found: String,
    },
    #[error("protocol {protocol} defines no protocol fields, so {path} cannot be resolved")]
    UnresolvableProtocol {
        path: String,
        protocol: crate::layer::Id,
    },
    #[error("invalid projection field")]
    ProjectionField {
        #[source]
        source: Box<Self>,
    },
    #[error("projection exceeds {field}={limit}")]
    ProjectionLimit { field: &'static str, limit: usize },
}

impl From<crate::decode::Error> for Error {
    fn from(source: crate::decode::Error) -> Self {
        Self::Decode(Arc::new(source))
    }
}

impl Classified for Error {
    fn classification(&self) -> Classification {
        match self {
            Self::Decode(source) => source.classification(),
            Self::StreamIndexUnavailable => Classification::new(
                crate::error::Code::CliFilterUnsupportedField,
                Kind::Usage,
                Some("select by conversation with an analysis pass, or filter on header fields"),
            ),
            Self::ProjectionField { .. } => Classification::new(
                crate::error::Code::CliProjectionField,
                Kind::Usage,
                Some("select registered field paths"),
            ),
            Self::ProjectionLimit { .. } => Classification::new(
                crate::error::Code::PolicyProjectionLimit,
                Kind::Policy,
                Some("select fewer or smaller fields within the finite projection budget"),
            ),
            Self::TimestampUnavailable => Classification::new(
                crate::error::Code::PacketTimestampUnavailable,
                Kind::Packet,
                Some(
                    "remove frame.time_epoch and frame.time_nsec from the filter or use timestamped packet blocks",
                ),
            ),
            Self::UnknownField { .. } | Self::UnresolvableProtocol { .. } => cli_filter(
                "run `packetcraftr reference protocols` to list registered protocols and their fields",
            ),
            Self::IncompatibleLiteral { .. }
            | Self::OrderedPrefixComparison { .. }
            | Self::OrderedRangeComparison { .. } => {
                cli_filter("compare the field against a value of its own type")
            }
            Self::InvalidRange { .. } => cli_filter(
                "write a range as LOW..HIGH with two unsigned numbers or two addresses of one family, LOW not above HIGH",
            ),
            Self::MaskedField { .. } | Self::MaskOperand { .. } => cli_filter(
                "mask only unsigned number fields, as in `tcp.flags & 0x12 == 0x12`, with unsigned masks and values",
            ),
            Self::UnquotedByteWord { .. } => cli_filter(
                "write bytes as two-digit groups with separators such as c0:00; on byte fields, quote the word to match it as ASCII text",
            ),
            Self::UnsliceableField { .. } => {
                cli_filter("slice only fields that hold bytes, such as an address or a byte string")
            }
            Self::SizeLimit { .. }
            | Self::NestingLimit { .. }
            | Self::TermLimit { .. }
            | Self::SetMemberLimit { .. }
            | Self::InvalidNestingLimit { .. }
            | Self::InvalidTermLimit { .. }
            | Self::InvalidSetMemberLimit { .. }
            | Self::InvalidRegexSizeLimit { .. }
            | Self::InvalidRegexDfaSizeLimit { .. }
            | Self::InvalidRegexNestingLimit { .. } => {
                cli_filter("simplify the filter to fit the stable bounds")
            }
            Self::InvalidRegex { .. } => cli_filter(
                "fix the regular expression syntax; linear-time patterns do not support lookarounds or backreferences",
            ),
            Self::RegexSizeLimit { .. } | Self::RegexNestingLimit { .. } => cli_filter(
                "simplify the regular expression or reduce repetition and nesting to fit the configured regex limits",
            ),
            Self::Empty | Self::Syntax { .. } => cli_filter(
                "check the filter syntax; see `packetcraftr reference topics filters` for syntax and examples",
            ),
        }
    }
}

fn cli_filter(remediation: &'static str) -> Classification {
    Classification::new(
        crate::error::Code::CliFilter,
        Kind::Usage,
        Some(remediation),
    )
}

fn format_unknown_field(
    path: &str,
    offset: usize,
    suggestions: &[String],
    protocol: Option<crate::layer::Id>,
) -> String {
    let mut message = format!("unknown display filter field {path} at byte {offset}");
    if !suggestions.is_empty() {
        message.push_str("; did you mean ");
        match suggestions {
            [only] => {
                message.push('`');
                message.push_str(only);
                message.push('`');
            }
            [first, second] => {
                message.push('`');
                message.push_str(first);
                message.push_str("` or `");
                message.push_str(second);
                message.push('`');
            }
            [prefix @ .., last] => {
                for item in prefix {
                    message.push('`');
                    message.push_str(item);
                    message.push_str("`, ");
                }
                message.push_str("or `");
                message.push_str(last);
                message.push('`');
            }
            [] => {}
        }
        message.push('?');
    }
    if let Some(protocol) = protocol {
        if suggestions.is_empty() {
            message.push_str("; ");
        } else {
            message.push(' ');
        }
        message.push_str("run `packetcraftr reference protocols ");
        message.push_str(protocol.as_str());
        message.push_str("` to list its fields");
    }
    message
}
