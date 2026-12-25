// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Shared TCP TLS 1.2 (AEAD) and TLS 1.3 (AEAD) record decryption.

pub(crate) mod crypto;
mod decrypting;
mod direction;
pub(crate) mod stream;
#[cfg(test)]
mod tests;

pub(crate) use stream::TcpTlsDecryptor;
