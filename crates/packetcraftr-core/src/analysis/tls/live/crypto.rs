// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Post-ServerHello TLS 1.2/1.3 record decryption and ECH inner-random
//! resolution for [`Live`] handshake analysis.

use crate::analysis::keylog::{KeyLog, Label};
use crate::analysis::tls_decrypt::crypto::{
    HANDSHAKE_ENCRYPTED_EXTENSIONS, HANDSHAKE_FINISHED, HANDSHAKE_KEY_UPDATE,
    MAX_ECH_TRIAL_RECORDS_PER_SIDE, TLS_VERSION_12, TLS_VERSION_13, Tls12Cipher, Tls12Suite,
    Tls13Cipher, Tls13Suite, parse_encrypted_extensions_alpn, resolve_tls13_ech_random,
};
use crate::protocol::application::tls::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE, HANDSHAKE_HEADER_LEN, Record, escape_wire_bytes,
};

use super::super::session::Status;
use super::{Live, PENDING_RECORD_OVERHEAD, REASON_HANDSHAKE_CEILING, Role, Side, Verdict};

#[derive(Debug)]
pub(super) enum LiveCrypto {
    Tls13 {
        client_hs: Option<Box<Tls13Cipher>>,
        server_hs: Option<Box<Tls13Cipher>>,
        client_app: Option<Box<Tls13Cipher>>,
        server_app: Option<Box<Tls13Cipher>>,
        client_in_app: bool,
        server_in_app: bool,
    },
    Tls12 {
        client: Box<Tls12Cipher>,
        server: Box<Tls12Cipher>,
        client_encrypted: bool,
        server_encrypted: bool,
    },
}

impl Live {
    pub(in super::super) fn retry_activate_crypto(
        &mut self,
        keylog: &KeyLog,
        ceiling: usize,
        limit_hits: &mut u64,
    ) -> Verdict {
        let updated = if self.crypto.is_none() {
            self.has_both_hellos() && self.try_activate_crypto(keylog)
        } else {
            self.refresh_crypto_keys(keylog)
        };
        if !updated || self.pending_post_hello.is_empty() {
            return Verdict::Open;
        }
        let pending = std::mem::take(&mut self.pending_post_hello);
        self.pending_post_hello_bytes = 0;
        for (side, record) in pending {
            match self.apply_post_hello_record(side, &record, ceiling, limit_hits, true) {
                Verdict::Open => {}
                verdict => return verdict,
            }
        }
        Verdict::Open
    }

    fn refresh_crypto_keys(&mut self, keylog: &KeyLog) -> bool {
        let (Some(client_random), Some(server)) = (self.client_random, self.server.as_ref()) else {
            return false;
        };
        let has_pending = !self.pending_post_hello.is_empty();
        let Some(LiveCrypto::Tls13 {
            client_hs,
            server_hs,
            client_app,
            server_app,
            client_in_app,
            server_in_app,
        }) = self.crypto.as_mut()
        else {
            return false;
        };
        let Some(suite) = Tls13Suite::from_cipher_suite(server.cipher_suite) else {
            return false;
        };
        let mut updated = false;
        if (!*client_in_app || has_pending)
            && client_hs.is_none()
            && let Some(cipher) = keylog
                .get(&client_random, Label::ClientHandshake)
                .and_then(|s| Tls13Cipher::new(suite, s).ok())
        {
            *client_hs = Some(Box::new(cipher));
            updated = true;
        }
        if (!*server_in_app || has_pending)
            && server_hs.is_none()
            && let Some(cipher) = keylog
                .get(&client_random, Label::ServerHandshake)
                .and_then(|s| Tls13Cipher::new(suite, s).ok())
        {
            *server_hs = Some(Box::new(cipher));
            updated = true;
        }
        if client_app.is_none()
            && let Some(cipher) = keylog
                .get(&client_random, Label::ClientTraffic)
                .and_then(|s| Tls13Cipher::new(suite, s).ok())
        {
            *client_app = Some(Box::new(cipher));
            updated = true;
        }
        if server_app.is_none()
            && let Some(cipher) = keylog
                .get(&client_random, Label::ServerTraffic)
                .and_then(|s| Tls13Cipher::new(suite, s).ok())
        {
            *server_app = Some(Box::new(cipher));
            updated = true;
        }
        updated
    }

    pub(super) fn buffer_post_hello_record(
        &mut self,
        direction: Side,
        record: Record,
        ceiling: usize,
    ) -> Verdict {
        let charge = record.body.len().saturating_add(PENDING_RECORD_OVERHEAD);
        if self.pending_post_hello_bytes.saturating_add(charge) > ceiling {
            self.pending_post_hello.clear();
            self.pending_post_hello_bytes = 0;
            self.first_direction.finish();
            self.reverse_direction.finish();
            return Verdict::Finished {
                status: Status::Complete,
                reason: None,
            };
        }
        self.pending_post_hello_bytes = self.pending_post_hello_bytes.saturating_add(charge);
        self.pending_post_hello.push((direction, record));
        Verdict::Open
    }

    pub(super) fn apply_post_hello_record(
        &mut self,
        direction: Side,
        record: &Record,
        ceiling: usize,
        limit_hits: &mut u64,
        replaying: bool,
    ) -> Verdict {
        enum PostHelloOutcome {
            Decrypted(u8, Vec<u8>),
            NeedKey,
            Skip,
            Failed,
        }
        let role = self.role(direction);
        let can_try_app_without_hs = matches!(
            &self.crypto,
            Some(LiveCrypto::Tls13 {
                client_hs,
                server_hs,
                client_app,
                server_app,
                client_in_app,
                server_in_app,
            }) if match role {
                Role::Client => client_hs.is_none() && client_app.is_some() && !*client_in_app,
                Role::Server => server_hs.is_none() && server_app.is_some() && !*server_in_app,
            }
        );
        if !replaying
            && !can_try_app_without_hs
            && self
                .pending_post_hello
                .iter()
                .any(|(side, _)| *side == direction)
        {
            return self.buffer_post_hello_record(direction, record.clone(), ceiling);
        }
        let outcome = match self.crypto.as_mut() {
            Some(LiveCrypto::Tls13 {
                client_hs,
                server_hs,
                client_app,
                server_app,
                client_in_app,
                server_in_app,
            }) => {
                if record.content_type != CONTENT_TYPE_APPLICATION_DATA {
                    PostHelloOutcome::Skip
                } else {
                    let (hs, app, in_app) = match role {
                        Role::Client => (client_hs, client_app, client_in_app),
                        Role::Server => (server_hs, server_app, server_in_app),
                    };
                    if *in_app && !(replaying && hs.is_some()) {
                        match app.as_mut() {
                            Some(cipher) => match cipher.decrypt_record(record) {
                                Ok((inner, pt)) => PostHelloOutcome::Decrypted(inner, pt),
                                Err(_) => PostHelloOutcome::Failed,
                            },
                            None => PostHelloOutcome::NeedKey,
                        }
                    } else if let Some(cipher) = hs.as_mut() {
                        match cipher.decrypt_record(record) {
                            Ok((inner, pt)) => PostHelloOutcome::Decrypted(inner, pt),
                            Err(_) => match app.as_mut() {
                                Some(app_cipher) => match app_cipher.decrypt_record(record) {
                                    Ok((inner, pt)) => {
                                        *in_app = true;
                                        *hs = None;
                                        PostHelloOutcome::Decrypted(inner, pt)
                                    }
                                    Err(_) => PostHelloOutcome::Failed,
                                },
                                None => PostHelloOutcome::NeedKey,
                            },
                        }
                    } else if let Some(app_cipher) = app.as_mut() {
                        match app_cipher.decrypt_record(record) {
                            Ok((inner, pt)) => {
                                *in_app = true;
                                PostHelloOutcome::Decrypted(inner, pt)
                            }
                            Err(_) => PostHelloOutcome::NeedKey,
                        }
                    } else {
                        PostHelloOutcome::NeedKey
                    }
                }
            }
            Some(LiveCrypto::Tls12 {
                client,
                server,
                client_encrypted,
                server_encrypted,
            }) => {
                let (cipher, encrypted) = match role {
                    Role::Client => (client, client_encrypted),
                    Role::Server => (server, server_encrypted),
                };
                if !*encrypted {
                    if record.content_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC {
                        *encrypted = true;
                    } else if record.content_type == CONTENT_TYPE_ALERT {
                        return self.apply_alert_bytes(
                            direction,
                            &record.body,
                            ceiling,
                            limit_hits,
                        );
                    }
                    PostHelloOutcome::Skip
                } else {
                    match cipher.decrypt_record(record) {
                        Ok(pt) => PostHelloOutcome::Decrypted(record.content_type, pt),
                        Err(_) => PostHelloOutcome::Failed,
                    }
                }
            }
            None => PostHelloOutcome::Skip,
        };

        let (inner_type, plaintext) = match outcome {
            PostHelloOutcome::Decrypted(inner, pt) => (inner, pt),
            PostHelloOutcome::NeedKey => {
                return self.buffer_post_hello_record(direction, record.clone(), ceiling);
            }
            PostHelloOutcome::Skip => return Verdict::Open,
            PostHelloOutcome::Failed => {
                self.side_mut(direction).finish();
                if self.first_direction.done && self.reverse_direction.done {
                    return Verdict::Finished {
                        status: Status::Complete,
                        reason: None,
                    };
                }
                return Verdict::Open;
            }
        };

        match inner_type {
            CONTENT_TYPE_HANDSHAKE if matches!(self.crypto, Some(LiveCrypto::Tls13 { .. })) => {
                if let Some(verdict) = self.refuse_past_ceiling(
                    direction,
                    plaintext.len(),
                    ceiling,
                    limit_hits,
                    REASON_HANDSHAKE_CEILING,
                ) {
                    return verdict;
                }
                self.side_mut(direction)
                    .messages
                    .extend_from_slice(&plaintext);
                self.drain_encrypted_tls13_handshakes(direction, role);
                Verdict::Open
            }
            CONTENT_TYPE_ALERT => {
                self.apply_alert_bytes(direction, &plaintext, ceiling, limit_hits)
            }
            _ => Verdict::Open,
        }
    }

    fn drain_encrypted_tls13_handshakes(&mut self, direction: Side, role: Role) {
        loop {
            let (kind, total) = {
                let buf = &self.side(direction).messages;
                if buf.len() < HANDSHAKE_HEADER_LEN {
                    break;
                }
                let kind = buf[0];
                let body_len = ((usize::from(buf[1])) << 16)
                    | ((usize::from(buf[2])) << 8)
                    | usize::from(buf[3]);
                let total = HANDSHAKE_HEADER_LEN.saturating_add(body_len);
                if buf.len() < total {
                    break;
                }
                (kind, total)
            };
            let msg = self.side_mut(direction).messages.split_to(total);
            let body = &msg[HANDSHAKE_HEADER_LEN..];
            match kind {
                HANDSHAKE_ENCRYPTED_EXTENSIONS if role == Role::Server => {
                    if let Some(alpn) = parse_encrypted_extensions_alpn(body)
                        && let Some(server) = self.server.as_mut()
                    {
                        server.alpn = Some(escape_wire_bytes(&alpn));
                    }
                }
                HANDSHAKE_FINISHED => {
                    if let Some(LiveCrypto::Tls13 {
                        client_hs,
                        server_hs,
                        client_in_app,
                        server_in_app,
                        ..
                    }) = self.crypto.as_mut()
                    {
                        match role {
                            Role::Client => {
                                *client_in_app = true;
                                *client_hs = None;
                            }
                            Role::Server => {
                                *server_in_app = true;
                                *server_hs = None;
                            }
                        }
                    }
                }
                HANDSHAKE_KEY_UPDATE => {
                    if let Some(LiveCrypto::Tls13 {
                        client_app,
                        server_app,
                        ..
                    }) = self.crypto.as_mut()
                    {
                        let slot = match role {
                            Role::Client => client_app,
                            Role::Server => server_app,
                        };
                        if let Some(next) = slot.as_ref().and_then(|c| c.update_key().ok()) {
                            *slot = Some(Box::new(next));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    pub(super) fn supports_decryption(&self) -> bool {
        let Some(server) = self.server.as_ref() else {
            return false;
        };
        match server.selected_version {
            TLS_VERSION_13 => Tls13Suite::from_cipher_suite(server.cipher_suite).is_some(),
            TLS_VERSION_12 => Tls12Suite::from_cipher_suite(server.cipher_suite).is_some(),
            _ => false,
        }
    }

    pub(super) fn try_activate_crypto(&mut self, keylog: &KeyLog) -> bool {
        if keylog.is_empty() {
            return false;
        }
        let (Some(client_random), Some(server_random), Some(server)) =
            (self.client_random, self.server_random, self.server.as_ref())
        else {
            return false;
        };
        match server.selected_version {
            TLS_VERSION_13 => {
                let Some(suite) = Tls13Suite::from_cipher_suite(server.cipher_suite) else {
                    return false;
                };
                let lookup_tls13 = |random: &[u8; 32]| {
                    let client_hs = keylog
                        .get(random, Label::ClientHandshake)
                        .and_then(|s| Tls13Cipher::new(suite, s).ok())
                        .map(Box::new);
                    let server_hs = keylog
                        .get(random, Label::ServerHandshake)
                        .and_then(|s| Tls13Cipher::new(suite, s).ok())
                        .map(Box::new);
                    let client_app = keylog
                        .get(random, Label::ClientTraffic)
                        .and_then(|s| Tls13Cipher::new(suite, s).ok())
                        .map(Box::new);
                    let server_app = keylog
                        .get(random, Label::ServerTraffic)
                        .and_then(|s| Tls13Cipher::new(suite, s).ok())
                        .map(Box::new);
                    (client_hs, server_hs, client_app, server_app)
                };
                let (mut client_hs, mut server_hs, mut client_app, mut server_app) =
                    lookup_tls13(&client_random);
                if client_hs.is_none()
                    && server_hs.is_none()
                    && client_app.is_none()
                    && server_app.is_none()
                {
                    if !self.client.as_ref().is_some_and(|c| c.ech) {
                        return false;
                    }
                    let mut client_records = Vec::new();
                    let mut server_records = Vec::new();
                    for (side, record) in &self.pending_post_hello {
                        if record.content_type != CONTENT_TYPE_APPLICATION_DATA {
                            continue;
                        }
                        if self.role(*side) == Role::Client {
                            if client_records.len() < MAX_ECH_TRIAL_RECORDS_PER_SIDE {
                                client_records.push(record);
                            }
                        } else if server_records.len() < MAX_ECH_TRIAL_RECORDS_PER_SIDE {
                            server_records.push(record);
                        }
                    }
                    if client_records.is_empty() && server_records.is_empty() {
                        return false;
                    }
                    let probe_state = (
                        keylog.revision(),
                        client_records.len(),
                        server_records.len(),
                    );
                    if self.ech_probe_state == Some(probe_state) {
                        return false;
                    }
                    self.ech_probe_state = Some(probe_state);
                    let Some(inner_random) =
                        resolve_tls13_ech_random(keylog, suite, &client_records, &server_records)
                    else {
                        return false;
                    };
                    self.client_random = Some(inner_random);
                    (client_hs, server_hs, client_app, server_app) = lookup_tls13(&inner_random);
                    if client_hs.is_none()
                        && server_hs.is_none()
                        && client_app.is_none()
                        && server_app.is_none()
                    {
                        return false;
                    }
                }
                self.crypto = Some(LiveCrypto::Tls13 {
                    client_hs,
                    server_hs,
                    client_app,
                    server_app,
                    client_in_app: false,
                    server_in_app: false,
                });
                true
            }
            TLS_VERSION_12 => {
                let Some(suite) = Tls12Suite::from_cipher_suite(server.cipher_suite) else {
                    return false;
                };
                let Some(master) = keylog.get(&client_random, Label::ClientRandom) else {
                    return false;
                };
                let Ok((client, server)) =
                    Tls12Cipher::derive_pair(suite, master, &client_random, &server_random)
                else {
                    return false;
                };
                self.crypto = Some(LiveCrypto::Tls12 {
                    client: Box::new(client),
                    server: Box::new(server),
                    client_encrypted: false,
                    server_encrypted: false,
                });
                true
            }
            _ => false,
        }
    }
}
