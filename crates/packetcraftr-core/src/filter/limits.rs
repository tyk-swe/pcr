// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::error::Error;

pub const DEFAULT_MAX_FILTER_BYTES: usize = 64 * 1024;
pub const MAX_FILTER_NESTING: usize = 64;
pub const MAX_FILTER_TERMS: usize = 1024;
pub const MAX_FILTER_SET_MEMBERS: usize = 1024;
pub const MAX_REGEX_SIZE: usize = 1024 * 1024;
pub const MAX_REGEX_DFA_SIZE: usize = 2 * 1024 * 1024;
pub const MAX_REGEX_NESTING: u32 = 64;

/// Ceilings on one display filter, applied while compiling it.
///
/// Every value is honored as given. `max_nesting`, `max_terms`,
/// `max_set_members`, `max_regex_size`, `max_regex_dfa_size`, and
/// `max_regex_nesting` also have stable maxima, which
/// [`validate`](Self::validate) enforces; `max_bytes` has none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_nesting: usize,
    pub max_terms: usize,
    pub max_set_members: usize,
    pub max_regex_size: usize,
    pub max_regex_dfa_size: usize,
    pub max_regex_nesting: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_FILTER_BYTES,
            max_nesting: MAX_FILTER_NESTING,
            max_terms: MAX_FILTER_TERMS,
            max_set_members: MAX_FILTER_SET_MEMBERS,
            max_regex_size: MAX_REGEX_SIZE,
            max_regex_dfa_size: MAX_REGEX_DFA_SIZE,
            max_regex_nesting: MAX_REGEX_NESTING,
        }
    }
}

impl Limits {
    /// Checks the ceilings against their stable maxima.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidNestingLimit`], [`Error::InvalidTermLimit`],
    /// [`Error::InvalidSetMemberLimit`], [`Error::InvalidRegexSizeLimit`],
    /// [`Error::InvalidRegexDfaSizeLimit`], or
    /// [`Error::InvalidRegexNestingLimit`] when the matching ceiling exceeds
    /// its stable maximum.
    pub fn validate(&self) -> Result<(), Error> {
        if self.max_nesting > MAX_FILTER_NESTING {
            return Err(Error::InvalidNestingLimit {
                value: self.max_nesting,
                maximum: MAX_FILTER_NESTING,
            });
        }
        if self.max_terms > MAX_FILTER_TERMS {
            return Err(Error::InvalidTermLimit {
                value: self.max_terms,
                maximum: MAX_FILTER_TERMS,
            });
        }
        if self.max_set_members > MAX_FILTER_SET_MEMBERS {
            return Err(Error::InvalidSetMemberLimit {
                value: self.max_set_members,
                maximum: MAX_FILTER_SET_MEMBERS,
            });
        }
        if self.max_regex_size > MAX_REGEX_SIZE {
            return Err(Error::InvalidRegexSizeLimit {
                value: self.max_regex_size,
                maximum: MAX_REGEX_SIZE,
            });
        }
        if self.max_regex_dfa_size > MAX_REGEX_DFA_SIZE {
            return Err(Error::InvalidRegexDfaSizeLimit {
                value: self.max_regex_dfa_size,
                maximum: MAX_REGEX_DFA_SIZE,
            });
        }
        if self.max_regex_nesting > MAX_REGEX_NESTING {
            return Err(Error::InvalidRegexNestingLimit {
                value: self.max_regex_nesting,
                maximum: MAX_REGEX_NESTING,
            });
        }
        Ok(())
    }
}
