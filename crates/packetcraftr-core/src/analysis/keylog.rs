// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded NSS TLS key log store shared across TLS and QUIC analyses.

use std::collections::BTreeMap;
use std::fmt;

use crate::field::hex::decode_pairs;

/// Default memory ceiling for loaded TLS secrets (16 MiB).
pub const DEFAULT_KEYLOG_LIMIT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum distinct `(client_random, label)` entries retained in one [`KeyLog`].
pub const MAX_KEYLOG_ENTRIES: usize = 65_536;
const MAX_LINE_BYTES: usize = 512;

#[derive(Clone)]
pub(crate) struct Secret(pub(crate) Vec<u8>);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Label {
    Early,
    ClientHandshake,
    ServerHandshake,
    ClientTraffic,
    ServerTraffic,
    ClientRandom,
}

impl Label {
    fn parse(input: &str) -> Option<Self> {
        match input {
            "CLIENT_EARLY_TRAFFIC_SECRET" => Some(Self::Early),
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => Some(Self::ClientHandshake),
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => Some(Self::ServerHandshake),
            "CLIENT_TRAFFIC_SECRET_0" => Some(Self::ClientTraffic),
            "SERVER_TRAFFIC_SECRET_0" => Some(Self::ServerTraffic),
            "CLIENT_RANDOM" => Some(Self::ClientRandom),
            _ => None,
        }
    }

    fn valid_secret_len(self, len: usize) -> bool {
        match self {
            Self::ClientRandom => len == 48,
            Self::Early
            | Self::ClientHandshake
            | Self::ServerHandshake
            | Self::ClientTraffic
            | Self::ServerTraffic => matches!(len, 32 | 48),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Import {
    pub added: u64,
    pub rejected: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AllowedLabels {
    All,
    Tls13Only,
}

#[derive(Clone)]
pub struct KeyLog {
    secrets: BTreeMap<([u8; 32], Label), Secret>,
    partial: Vec<u8>,
    discard: bool,
    bytes: usize,
    revision: u64,
    limit: usize,
    allowed: AllowedLabels,
}

impl fmt::Debug for KeyLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyLog")
            .field("entries", &self.secrets.len())
            .field("revision", &self.revision)
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl KeyLog {
    pub fn new() -> Self {
        Self::with_limit(DEFAULT_KEYLOG_LIMIT_BYTES)
    }

    pub fn with_limit(limit: usize) -> Self {
        Self::with_mode(limit, AllowedLabels::All)
    }

    pub(crate) fn with_limit_tls13_only(limit: usize) -> Self {
        Self::with_mode(limit, AllowedLabels::Tls13Only)
    }

    fn with_mode(limit: usize, allowed: AllowedLabels) -> Self {
        Self {
            secrets: BTreeMap::new(),
            partial: Vec::new(),
            discard: false,
            bytes: 0,
            revision: 0,
            limit,
            allowed,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.secrets.len()
    }

    pub fn append(&mut self, bytes: &[u8], finish: bool) -> Import {
        let mut result = Import::default();
        for &byte in bytes {
            if byte == b'\n' || byte == b'\r' {
                if !self.discard {
                    self.line(&mut result);
                }
                self.partial.clear();
                self.discard = false;
            } else if !self.discard {
                if self.partial.len() == MAX_LINE_BYTES {
                    self.partial.clear();
                    self.discard = true;
                    result.rejected += 1;
                } else {
                    self.partial.push(byte);
                }
            }
        }
        if finish {
            if !self.partial.is_empty() && !self.discard {
                self.line(&mut result);
            }
            self.partial.clear();
            self.discard = false;
        }
        result
    }

    fn line(&mut self, result: &mut Import) {
        let Ok(line) = std::str::from_utf8(&self.partial) else {
            result.rejected += 1;
            return;
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return;
        }
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next().and_then(Label::parse) else {
            return;
        };
        if self.allowed == AllowedLabels::Tls13Only && label == Label::ClientRandom {
            return;
        }
        let parsed = parts
            .next()
            .and_then(|text| decode_pairs(text).ok())
            .and_then(|random| {
                let random: [u8; 32] = random.try_into().ok()?;
                let secret = decode_pairs(parts.next()?).ok()?;
                if parts.next().is_some() || !label.valid_secret_len(secret.len()) {
                    return None;
                }
                Some((random, Secret(secret)))
            });
        let Some((random, secret)) = parsed else {
            result.rejected += 1;
            return;
        };
        if let Some(old) = self.secrets.get(&(random, label)) {
            if old.0 != secret.0 {
                result.rejected += 1;
            }
            return;
        }
        let charge = 128 + secret.0.len();
        if self.secrets.len() >= MAX_KEYLOG_ENTRIES
            || self.bytes.saturating_add(charge) > self.limit
        {
            result.rejected += 1;
            return;
        }
        self.bytes += charge;
        self.secrets.insert((random, label), secret);
        self.revision += 1;
        result.added += 1;
    }

    pub(crate) fn get(&self, random: &[u8; 32], label: Label) -> Option<&Secret> {
        self.secrets.get(&(*random, label))
    }

    pub(crate) fn entries_for_label(
        &self,
        label: Label,
    ) -> impl Iterator<Item = (&[u8; 32], &Secret)> {
        self.secrets
            .iter()
            .filter(move |((_, entry_label), _)| *entry_label == label)
            .map(|((random, _), secret)| (random, secret))
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    pub(crate) fn memory(&self) -> usize {
        self.bytes + self.partial.capacity()
    }
}

impl Default for KeyLog {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[test]
    fn parses_tls12_client_random_and_redacts_debug() {
        let random = [0xab; 32];
        let master = [0xcd; 48];
        let line = format!("CLIENT_RANDOM {} {}\n", hex(&random), hex(&master));
        let mut log = KeyLog::new();
        let import = log.append(line.as_bytes(), true);
        assert_eq!(
            import,
            Import {
                added: 1,
                rejected: 0
            }
        );
        assert_eq!(log.len(), 1);
        let secret = log.get(&random, Label::ClientRandom).expect("stored");
        assert_eq!(secret.0, master);

        let debug_secret = format!("{secret:?}");
        assert_eq!(debug_secret, "[redacted]");
        let debug_log = format!("{log:?}");
        assert!(!debug_log.contains(&hex(&master)));
        assert!(!debug_log.contains(&hex(&random)));
    }

    #[test]
    fn rejects_wrong_length_client_random() {
        let random = [0x11; 32];
        let too_short = [0x22; 32];
        let line = format!("CLIENT_RANDOM {} {}\n", hex(&random), hex(&too_short));
        let mut log = KeyLog::new();
        let import = log.append(line.as_bytes(), true);
        assert_eq!(
            import,
            Import {
                added: 0,
                rejected: 1
            }
        );
        assert!(log.is_empty());
    }

    #[test]
    fn parses_cr_only_and_crlf_line_endings() {
        let r1 = [0x01; 32];
        let r2 = [0x02; 32];
        let r3 = [0x03; 32];
        let s1 = [0x11; 32];
        let s2 = [0x22; 32];
        let s3 = [0x33; 48];
        let payload = format!(
            "CLIENT_TRAFFIC_SECRET_0 {} {}\rSERVER_TRAFFIC_SECRET_0 {} {}\r\nCLIENT_RANDOM {} {}\r",
            hex(&r1),
            hex(&s1),
            hex(&r2),
            hex(&s2),
            hex(&r3),
            hex(&s3),
        );
        let mut log = KeyLog::new();
        let split = payload.find("\r\n").unwrap() + 1;
        let first = log.append(&payload.as_bytes()[..split], false);
        let second = log.append(&payload.as_bytes()[split..], true);
        assert_eq!(first.added + second.added, 3);
        assert_eq!(first.rejected + second.rejected, 0);
        assert_eq!(log.get(&r1, Label::ClientTraffic).unwrap().0, s1);
        assert_eq!(log.get(&r2, Label::ServerTraffic).unwrap().0, s2);
        assert_eq!(log.get(&r3, Label::ClientRandom).unwrap().0, s3);
    }
}
