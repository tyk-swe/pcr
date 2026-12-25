// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Cryptographic primitives for TLS 1.2 AEAD (RFC 5246, RFC 5288, RFC 7905)
//! and TLS 1.3 AEAD (RFC 8446) record decryption.

use std::fmt;

use bytes::Bytes;
use ring::{aead, hkdf, hmac};

use crate::analysis::keylog::{KeyLog, Label, Secret};
use crate::protocol::application::tls::{CONTENT_TYPE_APPLICATION_DATA, Record, extension};

pub(crate) const TLS_VERSION_12: u16 = 0x0303;
pub(crate) const TLS_VERSION_13: u16 = 0x0304;

pub(crate) const HANDSHAKE_END_OF_EARLY_DATA: u8 = 5;
pub(crate) const HANDSHAKE_ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const HANDSHAKE_FINISHED: u8 = 20;
pub(crate) const HANDSHAKE_KEY_UPDATE: u8 = 24;

const AEAD_TAG_LEN: usize = 16;
const TLS12_EXPLICIT_NONCE_LEN: usize = 8;
pub(crate) const MAX_ECH_TRIAL_RECORDS_PER_SIDE: usize = 8;
const MAX_ECH_TRIAL_ATTEMPTS: usize = 512;

/// Resolves the RFC 9850 §2.1 ECH inner `client_random` from `keylog` by trial
/// decrypting buffered TLS 1.3 encrypted records against candidate secrets.
pub(crate) fn resolve_tls13_ech_random(
    keylog: &KeyLog,
    suite: Tls13Suite,
    client_records: &[&Record],
    server_records: &[&Record],
) -> Option<[u8; 32]> {
    let client_app: Vec<&Record> = client_records
        .iter()
        .copied()
        .filter(|record| record.content_type == CONTENT_TYPE_APPLICATION_DATA)
        .take(MAX_ECH_TRIAL_RECORDS_PER_SIDE)
        .collect();
    let server_app: Vec<&Record> = server_records
        .iter()
        .copied()
        .filter(|record| record.content_type == CONTENT_TYPE_APPLICATION_DATA)
        .take(MAX_ECH_TRIAL_RECORDS_PER_SIDE)
        .collect();
    if client_app.is_empty() && server_app.is_empty() {
        return None;
    }

    let mut attempts = 0usize;
    let mut try_label = |label: Label, records: &[&Record]| -> Option<[u8; 32]> {
        if records.is_empty() || attempts >= MAX_ECH_TRIAL_ATTEMPTS {
            return None;
        }
        for (random, secret) in keylog.entries_for_label(label) {
            if attempts >= MAX_ECH_TRIAL_ATTEMPTS {
                return None;
            }
            let Ok(mut cipher) = Tls13Cipher::new(suite, secret) else {
                continue;
            };
            for record in records {
                if attempts >= MAX_ECH_TRIAL_ATTEMPTS {
                    return None;
                }
                attempts += 1;
                if cipher.decrypt_record(record).is_ok() {
                    return Some(*random);
                }
            }
        }
        None
    };

    try_label(
        Label::ServerHandshake,
        &server_app[..server_app.len().min(1)],
    )
    .or_else(|| try_label(Label::ClientHandshake, &client_app))
    .or_else(|| try_label(Label::Early, &client_app[..client_app.len().min(1)]))
    .or_else(|| try_label(Label::ServerTraffic, &server_app))
    .or_else(|| try_label(Label::ClientTraffic, &client_app))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecryptError {
    InvalidKeyLength,
    TruncatedRecord,
    SequenceExhausted,
    AuthenticationFailed,
    MalformedPlaintext,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tls13Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Suite {
    pub(crate) const fn from_cipher_suite(suite: u16) -> Option<Self> {
        match suite {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub(crate) fn hkdf_algorithm(self) -> hkdf::Algorithm {
        match self {
            Self::Aes256GcmSha384 => hkdf::HKDF_SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hkdf::HKDF_SHA256,
        }
    }

    pub(crate) const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub(crate) const fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub(crate) fn aead_algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &aead::AES_128_GCM,
            Self::Aes256GcmSha384 => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tls12Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls12Suite {
    pub(crate) const fn from_cipher_suite(suite: u16) -> Option<Self> {
        match suite {
            0x009c | 0x009e | 0x00a0 | 0x00a2 | 0x00a4 | 0x00a6 | 0x00a8 | 0x00aa | 0x00ac
            | 0xc02b | 0xc02d | 0xc02f | 0xc031 | 0xd001 => Some(Self::Aes128GcmSha256),
            0x009d | 0x009f | 0x00a1 | 0x00a3 | 0x00a5 | 0x00a7 | 0x00a9 | 0x00ab | 0x00ad
            | 0xc02c | 0xc02e | 0xc030 | 0xc032 | 0xd002 => Some(Self::Aes256GcmSha384),
            0xcca8..=0xccae => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn hmac_algorithm(self) -> hmac::Algorithm {
        match self {
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
        }
    }

    const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    const fn fixed_iv_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 4,
            Self::ChaCha20Poly1305Sha256 => 12,
        }
    }

    const fn has_explicit_nonce(self) -> bool {
        matches!(self, Self::Aes128GcmSha256 | Self::Aes256GcmSha384)
    }

    fn aead_algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &aead::AES_128_GCM,
            Self::Aes256GcmSha384 => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
        }
    }
}

struct HkdfLength(usize);

impl hkdf::KeyType for HkdfLength {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(
    prk: &hkdf::Prk,
    label: &[u8],
    length: usize,
) -> Result<Vec<u8>, DecryptError> {
    let mut info = Vec::with_capacity(label.len() + 10);
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let mut output = vec![0_u8; length];
    prk.expand(&[&info], HkdfLength(length))
        .map_err(|_| DecryptError::InvalidKeyLength)?
        .fill(&mut output)
        .map_err(|_| DecryptError::InvalidKeyLength)?;
    Ok(output)
}

/// RFC 5246 section 5 PRF using HMAC-SHA256 or HMAC-SHA384.
fn tls12_prf(
    algorithm: hmac::Algorithm,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    length: usize,
) -> Vec<u8> {
    let key = hmac::Key::new(algorithm, secret);
    let mut full_seed = Vec::with_capacity(label.len() + seed.len());
    full_seed.extend_from_slice(label);
    full_seed.extend_from_slice(seed);

    let mut output = Vec::with_capacity(length);
    let mut a = hmac::sign(&key, &full_seed);
    while output.len() < length {
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(a.as_ref());
        ctx.update(&full_seed);
        let block = ctx.sign();
        let remaining = length - output.len();
        let take = remaining.min(block.as_ref().len());
        output.extend_from_slice(&block.as_ref()[..take]);
        a = hmac::sign(&key, a.as_ref());
    }
    output
}

/// TLS 1.3 unidirectional AEAD record cipher state.
pub(crate) struct Tls13Cipher {
    suite: Tls13Suite,
    secret: Secret,
    key: aead::LessSafeKey,
    iv: [u8; 12],
    sequence: u64,
    exhausted: bool,
}

impl fmt::Debug for Tls13Cipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls13Cipher")
            .field("suite", &self.suite)
            .field("sequence", &self.sequence)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Tls13Cipher {
    pub(crate) fn new(suite: Tls13Suite, secret: &Secret) -> Result<Self, DecryptError> {
        if secret.0.len() != suite.hash_len() {
            return Err(DecryptError::InvalidKeyLength);
        }
        let prk = hkdf::Prk::new_less_safe(suite.hkdf_algorithm(), &secret.0);
        let key_bytes = hkdf_expand_label(&prk, b"key", suite.key_len())?;
        let iv_bytes = hkdf_expand_label(&prk, b"iv", 12)?;
        let iv: [u8; 12] = iv_bytes
            .try_into()
            .map_err(|_| DecryptError::InvalidKeyLength)?;
        let unbound = aead::UnboundKey::new(suite.aead_algorithm(), &key_bytes)
            .map_err(|_| DecryptError::InvalidKeyLength)?;
        Ok(Self {
            suite,
            secret: secret.clone(),
            key: aead::LessSafeKey::new(unbound),
            iv,
            sequence: 0,
            exhausted: false,
        })
    }

    /// Derives the next traffic secret via RFC 8446 section 7.2 `KeyUpdate`
    /// and resets the record sequence counter to zero.
    pub(crate) fn update_key(&self) -> Result<Self, DecryptError> {
        let prk = hkdf::Prk::new_less_safe(self.suite.hkdf_algorithm(), &self.secret.0);
        let next_secret = Secret(hkdf_expand_label(
            &prk,
            b"traffic upd",
            self.suite.hash_len(),
        )?);
        Self::new(self.suite, &next_secret)
    }

    /// Decrypts one TLS 1.3 ciphertext record and returns `(inner_content_type, plaintext)`.
    pub(crate) fn decrypt_record(
        &mut self,
        record: &Record,
    ) -> Result<(u8, Vec<u8>), DecryptError> {
        if self.exhausted {
            return Err(DecryptError::SequenceExhausted);
        }
        if record.body.len() < AEAD_TAG_LEN {
            return Err(DecryptError::TruncatedRecord);
        }
        let len = u16::try_from(record.body.len()).map_err(|_| DecryptError::TruncatedRecord)?;
        let mut aad = [0_u8; 5];
        aad[0] = record.content_type;
        aad[1..3].copy_from_slice(&record.legacy_version.to_be_bytes());
        aad[3..5].copy_from_slice(&len.to_be_bytes());

        let mut nonce = self.iv;
        for (out, byte) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *out ^= byte;
        }
        let mut buf = record.body.to_vec();
        let plaintext_len = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| DecryptError::AuthenticationFailed)?
            .len();
        buf.truncate(plaintext_len);

        // Strip RFC 8446 section 5.4 zero padding and extract the trailing inner content type.
        while buf.last() == Some(&0) {
            buf.pop();
        }
        let inner_type = buf.pop().ok_or(DecryptError::MalformedPlaintext)?;
        match self.sequence.checked_add(1) {
            Some(next) => self.sequence = next,
            None => self.exhausted = true,
        }
        Ok((inner_type, buf))
    }

    /// Encrypts one TLS 1.3 inner record for tests.
    #[cfg(test)]
    pub(crate) fn encrypt_record(
        &mut self,
        inner_type: u8,
        plaintext: &[u8],
        padding: usize,
    ) -> Record {
        let mut buf = Vec::with_capacity(plaintext.len() + 1 + padding + AEAD_TAG_LEN);
        buf.extend_from_slice(plaintext);
        buf.push(inner_type);
        buf.resize(buf.len() + padding, 0);

        let wire_len = (buf.len() + AEAD_TAG_LEN) as u16;
        let mut aad = [0_u8; 5];
        aad[0] = crate::protocol::application::tls::CONTENT_TYPE_APPLICATION_DATA;
        aad[1..3].copy_from_slice(&TLS_VERSION_12.to_be_bytes());
        aad[3..5].copy_from_slice(&wire_len.to_be_bytes());

        let mut nonce = self.iv;
        for (out, byte) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *out ^= byte;
        }
        self.key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                &mut buf,
            )
            .expect("TLS 1.3 test record encryption succeeds");
        self.sequence += 1;
        Record {
            content_type: crate::protocol::application::tls::CONTENT_TYPE_APPLICATION_DATA,
            legacy_version: TLS_VERSION_12,
            body: Bytes::from(buf),
        }
    }
}

/// TLS 1.2 unidirectional AEAD record cipher state.
pub(crate) struct Tls12Cipher {
    suite: Tls12Suite,
    key: aead::LessSafeKey,
    fixed_iv: Vec<u8>,
    sequence: u64,
    exhausted: bool,
}

impl fmt::Debug for Tls12Cipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12Cipher")
            .field("suite", &self.suite)
            .field("sequence", &self.sequence)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Tls12Cipher {
    /// Derives `(client_write_cipher, server_write_cipher)` from the 48-byte
    /// master secret and handshake randoms per RFC 5246 section 6.3.
    pub(crate) fn derive_pair(
        suite: Tls12Suite,
        master_secret: &Secret,
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> Result<(Self, Self), DecryptError> {
        if master_secret.0.len() != 48 {
            return Err(DecryptError::InvalidKeyLength);
        }
        let mut seed = [0_u8; 64];
        seed[..32].copy_from_slice(server_random);
        seed[32..].copy_from_slice(client_random);

        let key_len = suite.key_len();
        let iv_len = suite.fixed_iv_len();
        let key_block_len = 2 * key_len + 2 * iv_len;
        let key_block = tls12_prf(
            suite.hmac_algorithm(),
            &master_secret.0,
            b"key expansion",
            &seed,
            key_block_len,
        );

        let client_key = &key_block[..key_len];
        let server_key = &key_block[key_len..2 * key_len];
        let client_iv = &key_block[2 * key_len..2 * key_len + iv_len];
        let server_iv = &key_block[2 * key_len + iv_len..];

        let client = Self::from_parts(suite, client_key, client_iv)?;
        let server = Self::from_parts(suite, server_key, server_iv)?;
        Ok((client, server))
    }

    fn from_parts(
        suite: Tls12Suite,
        key_bytes: &[u8],
        iv_bytes: &[u8],
    ) -> Result<Self, DecryptError> {
        let unbound = aead::UnboundKey::new(suite.aead_algorithm(), key_bytes)
            .map_err(|_| DecryptError::InvalidKeyLength)?;
        Ok(Self {
            suite,
            key: aead::LessSafeKey::new(unbound),
            fixed_iv: iv_bytes.to_vec(),
            sequence: 0,
            exhausted: false,
        })
    }

    /// Decrypts one TLS 1.2 AEAD record and returns its plaintext.
    pub(crate) fn decrypt_record(&mut self, record: &Record) -> Result<Vec<u8>, DecryptError> {
        if self.exhausted {
            return Err(DecryptError::SequenceExhausted);
        }
        let (nonce, ciphertext) = if self.suite.has_explicit_nonce() {
            let min_len = TLS12_EXPLICIT_NONCE_LEN + AEAD_TAG_LEN;
            if record.body.len() < min_len {
                return Err(DecryptError::TruncatedRecord);
            }
            let mut nonce = [0_u8; 12];
            nonce[..4].copy_from_slice(&self.fixed_iv[..4]);
            nonce[4..12].copy_from_slice(&record.body[..TLS12_EXPLICIT_NONCE_LEN]);
            (nonce, &record.body[TLS12_EXPLICIT_NONCE_LEN..])
        } else {
            if record.body.len() < AEAD_TAG_LEN {
                return Err(DecryptError::TruncatedRecord);
            }
            let mut nonce = [0_u8; 12];
            nonce.copy_from_slice(&self.fixed_iv[..12]);
            for (out, byte) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
                *out ^= byte;
            }
            (nonce, &record.body[..])
        };

        let plaintext_len = ciphertext.len() - AEAD_TAG_LEN;
        let plaintext_len_u16 =
            u16::try_from(plaintext_len).map_err(|_| DecryptError::TruncatedRecord)?;
        let mut aad = [0_u8; 13];
        aad[..8].copy_from_slice(&self.sequence.to_be_bytes());
        aad[8] = record.content_type;
        aad[9..11].copy_from_slice(&record.legacy_version.to_be_bytes());
        aad[11..13].copy_from_slice(&plaintext_len_u16.to_be_bytes());

        let mut buf = ciphertext.to_vec();
        let opened_len = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| DecryptError::AuthenticationFailed)?
            .len();
        buf.truncate(opened_len);
        match self.sequence.checked_add(1) {
            Some(next) => self.sequence = next,
            None => self.exhausted = true,
        }
        Ok(buf)
    }

    /// Encrypts one TLS 1.2 AEAD record for tests.
    #[cfg(test)]
    pub(crate) fn encrypt_record(&mut self, content_type: u8, plaintext: &[u8]) -> Record {
        let plaintext_len_u16 = plaintext.len() as u16;
        let mut aad = [0_u8; 13];
        aad[..8].copy_from_slice(&self.sequence.to_be_bytes());
        aad[8] = content_type;
        aad[9..11].copy_from_slice(&TLS_VERSION_12.to_be_bytes());
        aad[11..13].copy_from_slice(&plaintext_len_u16.to_be_bytes());

        let mut buf = plaintext.to_vec();
        let body = if self.suite.has_explicit_nonce() {
            let explicit = self.sequence.to_be_bytes();
            let mut nonce = [0_u8; 12];
            nonce[..4].copy_from_slice(&self.fixed_iv[..4]);
            nonce[4..12].copy_from_slice(&explicit);
            self.key
                .seal_in_place_append_tag(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::from(aad),
                    &mut buf,
                )
                .expect("TLS 1.2 GCM test record encryption succeeds");
            let mut out = Vec::with_capacity(TLS12_EXPLICIT_NONCE_LEN + buf.len());
            out.extend_from_slice(&explicit);
            out.extend_from_slice(&buf);
            Bytes::from(out)
        } else {
            let mut nonce = [0_u8; 12];
            nonce.copy_from_slice(&self.fixed_iv[..12]);
            for (out, byte) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
                *out ^= byte;
            }
            self.key
                .seal_in_place_append_tag(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::from(aad),
                    &mut buf,
                )
                .expect("TLS 1.2 ChaCha test record encryption succeeds");
            Bytes::from(buf)
        };
        self.sequence += 1;
        Record {
            content_type,
            legacy_version: TLS_VERSION_12,
            body,
        }
    }
}

/// Extracts the negotiated ALPN protocol bytes from a TLS 1.3
/// `EncryptedExtensions` handshake message body (after the 4-byte handshake header).
pub(crate) fn parse_encrypted_extensions_alpn(body: &[u8]) -> Option<Bytes> {
    if body.len() < 2 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let mut rest = body.get(2..2 + list_len)?;
    while rest.len() >= 4 {
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        let ext_len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let data = rest.get(4..4 + ext_len)?;
        rest = &rest[4 + ext_len..];
        if kind == extension::ALPN {
            if data.len() < 3 {
                return None;
            }
            let names_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
            let names = data.get(2..2 + names_len)?;
            let proto_len = usize::from(*names.first()?);
            if proto_len == 0 {
                return None;
            }
            let proto = names.get(1..1 + proto_len)?;
            return Some(Bytes::copy_from_slice(proto));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::application::tls::CONTENT_TYPE_APPLICATION_DATA;

    #[test]
    fn tls13_all_aead_suites_round_trip_and_key_update() {
        for (code, secret_len) in [(0x1301_u16, 32), (0x1302, 48), (0x1303, 32)] {
            let suite = Tls13Suite::from_cipher_suite(code).unwrap();
            let secret = Secret(vec![0x42; secret_len]);
            let mut enc = Tls13Cipher::new(suite, &secret).unwrap();
            let mut dec = Tls13Cipher::new(suite, &secret).unwrap();

            let rec1 = enc.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, b"GET / HTTP/1.1\r\n", 5);
            let (ty1, pt1) = dec.decrypt_record(&rec1).unwrap();
            assert_eq!(ty1, CONTENT_TYPE_APPLICATION_DATA);
            assert_eq!(pt1, b"GET / HTTP/1.1\r\n");

            let mut enc2 = enc.update_key().unwrap();
            let mut dec2 = dec.update_key().unwrap();
            let rec2 = enc2.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, b"after update", 0);
            let (ty2, pt2) = dec2.decrypt_record(&rec2).unwrap();
            assert_eq!(ty2, CONTENT_TYPE_APPLICATION_DATA);
            assert_eq!(pt2, b"after update");

            // Redacted Debug never prints secret bytes.
            let debug = format!("{dec2:?}");
            assert!(debug.contains("<redacted>"));
            assert!(!debug.contains("4242"));
        }
    }

    #[test]
    fn tls12_all_aead_suites_round_trip() {
        let master = Secret(vec![0x11; 48]);
        let client_random = [0x22; 32];
        let server_random = [0x33; 32];

        for code in [0xc02f_u16, 0xc030, 0xcca8] {
            let suite = Tls12Suite::from_cipher_suite(code).unwrap();
            let (mut c_enc, mut s_enc) =
                Tls12Cipher::derive_pair(suite, &master, &client_random, &server_random).unwrap();
            let (mut c_dec, mut s_dec) =
                Tls12Cipher::derive_pair(suite, &master, &client_random, &server_random).unwrap();

            let c_rec = c_enc.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, b"hello server");
            let c_pt = c_dec.decrypt_record(&c_rec).unwrap();
            assert_eq!(c_pt, b"hello server");

            let s_rec = s_enc.encrypt_record(CONTENT_TYPE_APPLICATION_DATA, b"hello client");
            let s_pt = s_dec.decrypt_record(&s_rec).unwrap();
            assert_eq!(s_pt, b"hello client");

            let debug = format!("{c_dec:?}");
            assert!(debug.contains("<redacted>"));
            assert!(!debug.contains("1111"));
        }
    }

    #[test]
    fn encrypted_extensions_alpn_parses_h2() {
        // Extensions list: ALPN (0x0010), len 5, list len 3, proto len 2, "h2"
        let body = [
            0x00, 0x09, // extensions length
            0x00, 0x10, // ALPN
            0x00, 0x05, // ext data length
            0x00, 0x03, // protocol_name_list length
            0x02, b'h', b'2',
        ];
        assert_eq!(
            parse_encrypted_extensions_alpn(&body),
            Some(Bytes::from_static(b"h2"))
        );
    }
}
