// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Unidirectional TLS 1.2 and TLS 1.3 record epoch state machines.

use bytes::{Bytes, BytesMut};

use crate::analysis::keylog::{KeyLog, Label};
use crate::protocol::application::tls::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE, HANDSHAKE_HEADER_LEN, Record,
};

use super::crypto::{
    HANDSHAKE_ENCRYPTED_EXTENSIONS, HANDSHAKE_END_OF_EARLY_DATA, HANDSHAKE_FINISHED,
    HANDSHAKE_KEY_UPDATE, Tls12Cipher, Tls13Cipher, Tls13Suite, parse_encrypted_extensions_alpn,
};
use super::stream::MAX_DIRECTION_BUFFER;

pub(super) enum CipherOutput {
    ApplicationData(Vec<u8>),
    Control,
    NeedKey,
    Failed,
}

#[derive(Debug)]
pub(super) enum DirectionCipher {
    Tls13(Box<Tls13Direction>),
    Tls12(Box<Tls12Direction>),
}

impl DirectionCipher {
    pub(super) fn decrypt(&mut self, record: &Record) -> CipherOutput {
        match self {
            Self::Tls13(dir) => dir.decrypt(record),
            Self::Tls12(dir) => dir.decrypt(record),
        }
    }

    pub(super) fn refresh_keys(&mut self, keylog: &KeyLog) -> bool {
        match self {
            Self::Tls13(dir) => dir.refresh_keys(keylog),
            Self::Tls12(_) => false,
        }
    }

    pub(super) fn alpn(&self) -> Option<Bytes> {
        match self {
            Self::Tls13(dir) => dir.negotiated_alpn.clone(),
            Self::Tls12(_) => None,
        }
    }

    pub(super) fn buffered_bytes(&self) -> usize {
        match self {
            Self::Tls13(dir) => dir.handshake_buf.len(),
            Self::Tls12(_) => 0,
        }
    }

    pub(super) fn enable_unkeyed_handshake_skip(&mut self) -> bool {
        match self {
            Self::Tls13(dir) => dir.enable_unkeyed_handshake_skip(),
            Self::Tls12(_) => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tls13Epoch {
    Early,
    Handshake,
    Application,
}

#[derive(Debug)]
pub(super) struct Tls13Direction {
    suite: Tls13Suite,
    client_random: [u8; 32],
    is_client: bool,
    early: Option<Tls13Cipher>,
    handshake: Option<Tls13Cipher>,
    app: Option<Tls13Cipher>,
    epoch: Tls13Epoch,
    decrypted_any: bool,
    skip_unkeyed_handshake: bool,
    negotiated_alpn: Option<Bytes>,
    handshake_buf: BytesMut,
}

impl Tls13Direction {
    pub(super) fn new(
        suite: Tls13Suite,
        client_random: [u8; 32],
        is_client: bool,
        early: Option<Tls13Cipher>,
        handshake: Option<Tls13Cipher>,
        app: Option<Tls13Cipher>,
    ) -> Self {
        let epoch = if early.is_some() {
            Tls13Epoch::Early
        } else {
            Tls13Epoch::Handshake
        };
        Self {
            suite,
            client_random,
            is_client,
            early,
            handshake,
            app,
            epoch,
            decrypted_any: false,
            skip_unkeyed_handshake: false,
            negotiated_alpn: None,
            handshake_buf: BytesMut::new(),
        }
    }

    fn enable_unkeyed_handshake_skip(&mut self) -> bool {
        if self.epoch == Tls13Epoch::Application
            || self.handshake.is_some()
            || self.app.is_none()
            || self.skip_unkeyed_handshake
        {
            return false;
        }
        self.skip_unkeyed_handshake = true;
        true
    }

    fn refresh_keys(&mut self, keylog: &KeyLog) -> bool {
        let mut updated = false;
        if self.is_client
            && !self.decrypted_any
            && self.early.is_none()
            && let Some(early) = keylog
                .get(&self.client_random, Label::Early)
                .and_then(|s| Tls13Cipher::new(self.suite, s).ok())
        {
            self.early = Some(early);
            self.epoch = Tls13Epoch::Early;
            updated = true;
        }
        let (hs_label, app_label) = if self.is_client {
            (Label::ClientHandshake, Label::ClientTraffic)
        } else {
            (Label::ServerHandshake, Label::ServerTraffic)
        };
        if self.epoch != Tls13Epoch::Application
            && self.handshake.is_none()
            && let Some(hs) = keylog
                .get(&self.client_random, hs_label)
                .and_then(|s| Tls13Cipher::new(self.suite, s).ok())
        {
            self.handshake = Some(hs);
            updated = true;
        }
        if self.app.is_none()
            && let Some(app) = keylog
                .get(&self.client_random, app_label)
                .and_then(|s| Tls13Cipher::new(self.suite, s).ok())
        {
            self.app = Some(app);
            updated = true;
        }
        updated
    }

    fn decrypt(&mut self, record: &Record) -> CipherOutput {
        match record.content_type {
            CONTENT_TYPE_CHANGE_CIPHER_SPEC | CONTENT_TYPE_HANDSHAKE | CONTENT_TYPE_ALERT => {
                CipherOutput::Control
            }
            CONTENT_TYPE_APPLICATION_DATA => {
                if self.epoch == Tls13Epoch::Application {
                    return self.decrypt_app(record);
                }
                if self.epoch == Tls13Epoch::Early {
                    if let Some(early) = self.early.as_mut()
                        && let Ok((inner_type, plaintext)) = early.decrypt_record(record)
                    {
                        self.decrypted_any = true;
                        return self.handle_early_inner(inner_type, plaintext);
                    }
                    self.epoch = Tls13Epoch::Handshake;
                    self.early = None;
                    self.handshake_buf.clear();
                }
                self.decrypt_handshake_or_app(record)
            }
            _ => CipherOutput::Control,
        }
    }

    fn handle_early_inner(&mut self, inner_type: u8, plaintext: Vec<u8>) -> CipherOutput {
        match inner_type {
            CONTENT_TYPE_APPLICATION_DATA => CipherOutput::ApplicationData(plaintext),
            CONTENT_TYPE_HANDSHAKE => {
                if self.scan_handshake_for_kind(&plaintext, HANDSHAKE_END_OF_EARLY_DATA, true) {
                    self.epoch = Tls13Epoch::Handshake;
                    self.early = None;
                    self.handshake_buf.clear();
                }
                CipherOutput::Control
            }
            _ => CipherOutput::Control,
        }
    }

    fn decrypt_handshake_or_app(&mut self, record: &Record) -> CipherOutput {
        if let Some(hs) = self.handshake.as_mut() {
            match hs.decrypt_record(record) {
                Ok((inner_type, plaintext)) => {
                    self.decrypted_any = true;
                    if inner_type == CONTENT_TYPE_HANDSHAKE
                        && self.scan_handshake_for_kind(&plaintext, HANDSHAKE_FINISHED, true)
                    {
                        self.epoch = Tls13Epoch::Application;
                        self.handshake = None;
                        self.handshake_buf.clear();
                    }
                    return CipherOutput::Control;
                }
                Err(_) => {
                    let Some(app) = self.app.as_mut() else {
                        return CipherOutput::NeedKey;
                    };
                    if let Ok((inner_type, plaintext)) = app.decrypt_record(record) {
                        self.decrypted_any = true;
                        self.epoch = Tls13Epoch::Application;
                        self.handshake = None;
                        self.handshake_buf.clear();
                        return self.handle_app_inner(inner_type, plaintext);
                    }
                    return CipherOutput::Failed;
                }
            }
        }
        if let Some(app) = self.app.as_mut() {
            if let Ok((inner_type, plaintext)) = app.decrypt_record(record) {
                self.decrypted_any = true;
                self.epoch = Tls13Epoch::Application;
                return self.handle_app_inner(inner_type, plaintext);
            }
            if self.skip_unkeyed_handshake {
                return CipherOutput::Control;
            }
            return CipherOutput::NeedKey;
        }
        CipherOutput::NeedKey
    }

    fn decrypt_app(&mut self, record: &Record) -> CipherOutput {
        let Some(app) = self.app.as_mut() else {
            return CipherOutput::NeedKey;
        };
        match app.decrypt_record(record) {
            Ok((inner_type, plaintext)) => {
                self.decrypted_any = true;
                self.handle_app_inner(inner_type, plaintext)
            }
            Err(_) => CipherOutput::Failed,
        }
    }

    fn handle_app_inner(&mut self, inner_type: u8, plaintext: Vec<u8>) -> CipherOutput {
        match inner_type {
            CONTENT_TYPE_APPLICATION_DATA => CipherOutput::ApplicationData(plaintext),
            CONTENT_TYPE_HANDSHAKE => {
                if self.scan_handshake_for_kind(&plaintext, HANDSHAKE_KEY_UPDATE, false)
                    && let Some(app) = self.app.as_ref()
                {
                    match app.update_key() {
                        Ok(next) => self.app = Some(next),
                        Err(_) => return CipherOutput::Failed,
                    }
                }
                CipherOutput::Control
            }
            _ => CipherOutput::Control,
        }
    }

    fn scan_handshake_for_kind(&mut self, bytes: &[u8], target: u8, stop_on_match: bool) -> bool {
        if self.handshake_buf.len().saturating_add(bytes.len()) > MAX_DIRECTION_BUFFER {
            self.handshake_buf.clear();
            return false;
        }
        self.handshake_buf.extend_from_slice(bytes);
        let mut matched = false;
        while self.handshake_buf.len() >= HANDSHAKE_HEADER_LEN {
            let kind = self.handshake_buf[0];
            let body_len = ((usize::from(self.handshake_buf[1])) << 16)
                | ((usize::from(self.handshake_buf[2])) << 8)
                | usize::from(self.handshake_buf[3]);
            let total = HANDSHAKE_HEADER_LEN.saturating_add(body_len);
            if self.handshake_buf.len() < total {
                break;
            }
            let msg = self.handshake_buf.split_to(total);
            if !self.is_client
                && kind == HANDSHAKE_ENCRYPTED_EXTENSIONS
                && let Some(alpn) = parse_encrypted_extensions_alpn(&msg[HANDSHAKE_HEADER_LEN..])
            {
                self.negotiated_alpn = Some(alpn);
            }
            if kind == target {
                matched = true;
                if stop_on_match {
                    break;
                }
            }
        }
        matched
    }
}

#[derive(Debug)]
pub(super) struct Tls12Direction {
    cipher: Tls12Cipher,
    encrypted: bool,
}

impl Tls12Direction {
    pub(super) const fn new(cipher: Tls12Cipher) -> Self {
        Self {
            cipher,
            encrypted: false,
        }
    }

    fn decrypt(&mut self, record: &Record) -> CipherOutput {
        if !self.encrypted {
            if record.content_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC {
                self.encrypted = true;
            }
            return CipherOutput::Control;
        }
        match self.cipher.decrypt_record(record) {
            Ok(plaintext) => {
                if record.content_type == CONTENT_TYPE_APPLICATION_DATA {
                    CipherOutput::ApplicationData(plaintext)
                } else {
                    CipherOutput::Control
                }
            }
            Err(_) => CipherOutput::Failed,
        }
    }
}
