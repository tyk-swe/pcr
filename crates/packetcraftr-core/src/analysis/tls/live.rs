// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! The in-flight handshake state machine one conversation carries while
//! either direction can still contribute bytes.

use std::time::SystemTime;

use bytes::{Buf as _, BytesMut};

use crate::analysis::Endpoint;
use crate::analysis::ScopedFlowKey;
use crate::analysis::keylog::{KeyLog, Label};
use crate::analysis::tls_decrypt::crypto::{
    HANDSHAKE_ENCRYPTED_EXTENSIONS, HANDSHAKE_FINISHED, HANDSHAKE_KEY_UPDATE,
    MAX_ECH_TRIAL_RECORDS_PER_SIDE, TLS_VERSION_12, TLS_VERSION_13, Tls12Cipher, Tls12Suite,
    Tls13Cipher, Tls13Suite, parse_encrypted_extensions_alpn, resolve_tls13_ech_random,
};
use crate::protocol::application::tls::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_APPLICATION_DATA, CONTENT_TYPE_CHANGE_CIPHER_SPEC,
    CONTENT_TYPE_HANDSHAKE, ClientHello, HANDSHAKE_HEADER_LEN, Handshake, Outcome, Record,
    ServerHello, escape_wire_bytes, parse_handshake, parse_record,
};

use super::session::{
    ALERT_LEVEL_FATAL, Alert, ClientSummary, MAX_ALERTS, ServerSummary, Session, Status,
};

/// Bytes one retained alert charges against the aggregate buffer budget.
const ALERT_CHARGE: usize = size_of::<Alert>();
/// Per-entry overhead one retained post-ServerHello record charges against the buffer budget.
const PENDING_RECORD_OVERHEAD: usize = size_of::<(Side, Record)>();

const REASON_RECORD_CEILING: &str = "one direction's record buffer reached its ceiling";
const REASON_HANDSHAKE_CEILING: &str = "one direction's handshake buffer reached its ceiling";

pub(super) enum Verdict {
    Open,
    /// The session reached a terminal status and must be emitted.
    Finished {
        status: Status,
        reason: Option<String>,
    },
}

fn finished(status: Status, reason: impl Into<String>) -> Verdict {
    Verdict::Finished {
        status,
        reason: Some(reason.into()),
    }
}

#[derive(Debug, Default)]
struct DirectionState {
    /// Bytes of the record currently being framed. Never more than one whole
    /// record, because bytes move into `messages` as soon as a record closes.
    partial: BytesMut,
    /// Concatenated handshake record bodies not yet consumed by a complete
    /// handshake message.
    messages: BytesMut,
    alert_level: Option<u8>,
    /// Whether a `change_cipher_spec` record has already been skipped. TLS
    /// 1.3 middlebox-compatibility mode sends exactly one in each direction
    /// mid-handshake; a second one ends the handshake this collector can see.
    change_cipher_spec_skipped: bool,
    /// Whether this direction has stopped contributing handshake bytes.
    done: bool,
}

impl DirectionState {
    fn charged(&self) -> usize {
        self.partial
            .len()
            .saturating_add(self.messages.len())
            .saturating_add(usize::from(self.alert_level.is_some()))
    }

    fn finish(&mut self) {
        self.done = true;
        self.partial = BytesMut::new();
        self.messages = BytesMut::new();
        self.alert_level = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

/// A captured direction of a conversation, named relative to the flow of
/// its first captured frame. It never moves, even when the client and
/// server roles turn out to be the other way round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Side {
    /// The flow of the first captured frame.
    First,
    /// The reverse of that flow.
    Reverse,
}

impl Side {
    fn other(self) -> Self {
        match self {
            Self::First => Self::Reverse,
            Self::Reverse => Self::First,
        }
    }
}

/// One conversation whose handshake is still being assembled.
#[derive(Debug)]
pub(super) struct Live {
    tcp_stream: u64,
    scope: crate::analysis::scope::Definition,
    /// First captured flow, fixed for the session lifetime. [`Side::First`] and
    /// [`Side::Reverse`] keep deduplication tied to capture direction even if
    /// client and server roles swap.
    first_flow: ScopedFlowKey,
    /// Which captured direction turned out to be the client. It starts as
    /// [`Side::First`], and [`Side::Reverse`] marks the one permitted swap.
    client_side: Side,
    first_direction: DirectionState,
    reverse_direction: DirectionState,
    /// First frame that delivered handshake bytes, set on that delivery.
    first_frame: Option<u64>,
    last_frame: u64,
    frame_time: Option<SystemTime>,
    client: Option<ClientSummary>,
    client_random: Option<[u8; 32]>,
    client_time: Option<SystemTime>,
    server: Option<ServerSummary>,
    server_random: Option<[u8; 32]>,
    server_time: Option<SystemTime>,
    crypto: Option<LiveCrypto>,
    ech_probe_state: Option<(u64, usize, usize)>,
    pending_post_hello: Vec<(Side, Record)>,
    pending_post_hello_bytes: usize,
    hello_retry: bool,
    alerts: Vec<Alert>,
    alerts_dropped: u64,
    source_frames: Vec<u64>,
}

#[derive(Debug)]
enum LiveCrypto {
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
    pub(super) fn new(
        tcp_stream: u64,
        first_flow: ScopedFlowKey,
        scope: crate::analysis::scope::Definition,
    ) -> Self {
        Self {
            tcp_stream,
            scope,
            first_flow,
            client_side: Side::First,
            first_direction: DirectionState::default(),
            reverse_direction: DirectionState::default(),
            first_frame: None,
            last_frame: 0,
            frame_time: None,
            client: None,
            client_random: None,
            client_time: None,
            server: None,
            server_random: None,
            server_time: None,
            crypto: None,
            ech_probe_state: None,
            pending_post_hello: Vec::new(),
            pending_post_hello_bytes: 0,
            hello_retry: false,
            alerts: Vec::new(),
            alerts_dropped: 0,
            source_frames: Vec::new(),
        }
    }

    /// Bytes this session charges against the run's aggregate buffer budget:
    /// both directions' buffers plus the alerts it retained.
    pub(super) fn buffered(&self) -> usize {
        self.first_direction
            .charged()
            .saturating_add(self.reverse_direction.charged())
            .saturating_add(self.pending_post_hello_bytes)
            .saturating_add(self.alerts.len().saturating_mul(ALERT_CHARGE))
    }

    pub(super) fn has_pending_encrypted(&self) -> bool {
        self.supports_decryption() && !self.pending_post_hello.is_empty()
    }

    pub(super) fn retry_activate_crypto(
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

    fn buffer_post_hello_record(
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

    /// How much of a `length`-byte delivery this direction can still retain,
    /// or `None` when the direction has stopped contributing handshake bytes
    /// and will retain nothing at all.
    pub(super) fn retainable(
        &self,
        direction: Side,
        length: usize,
        ceiling: usize,
    ) -> Option<usize> {
        let state = self.side(direction);
        if state.done {
            return None;
        }
        Some(length.min(ceiling.saturating_sub(state.charged())))
    }

    /// Whether anything of a handshake was assembled, which is what makes the
    /// conversation a session worth reporting at all.
    pub(super) fn is_session(&self) -> bool {
        self.client.is_some() || self.server.is_some()
    }

    fn side(&self, side: Side) -> &DirectionState {
        match side {
            Side::First => &self.first_direction,
            Side::Reverse => &self.reverse_direction,
        }
    }

    fn side_mut(&mut self, side: Side) -> &mut DirectionState {
        match side {
            Side::First => &mut self.first_direction,
            Side::Reverse => &mut self.reverse_direction,
        }
    }

    pub(super) fn last_frame(&self) -> u64 {
        self.last_frame
    }

    /// The captured direction a delivery belongs to, or `None` when the flow
    /// is not part of this conversation.
    pub(super) fn direction_of(&self, flow: &ScopedFlowKey) -> Option<Side> {
        if *flow == self.first_flow {
            Some(Side::First)
        } else if *flow == self.first_flow.reverse() {
            Some(Side::Reverse)
        } else {
            None
        }
    }

    /// Records the capture time of the frame now being folded in, which is
    /// what a completed hello is timestamped with.
    pub(super) fn note_frame(&mut self, time: Option<SystemTime>) {
        self.frame_time = time;
    }

    pub(super) fn note_sources(&mut self, sources: &crate::analysis::reassembly::tcp::DataSources) {
        for set in sources.sets() {
            for frame in set.frames() {
                if self.source_frames.len() >= 64 || self.source_frames.contains(&frame.number) {
                    continue;
                }
                self.source_frames.push(frame.number);
            }
        }
    }

    pub(super) fn note_delivery(&mut self, number: u64) {
        self.first_frame.get_or_insert(number);
        self.last_frame = number;
    }

    /// Stops a direction that cannot take `extra` more bytes without passing
    /// its ceiling, and says why. `None` means the bytes fit.
    fn refuse_past_ceiling(
        &mut self,
        direction: Side,
        extra: usize,
        ceiling: usize,
        limit_hits: &mut u64,
        reason: &'static str,
    ) -> Option<Verdict> {
        if self.side_mut(direction).charged().saturating_add(extra) <= ceiling {
            return None;
        }
        *limit_hits = limit_hits.saturating_add(1);
        self.side_mut(direction).finish();
        Some(finished(Status::Malformed, reason))
    }

    /// Folds one direction's reassembled payload into the handshake state.
    ///
    /// Records are framed out of `chunk` without ever holding more than one
    /// record's worth of unframed bytes, so a single large delivery cannot
    /// push a direction past its ceiling on its own.
    pub(super) fn feed(
        &mut self,
        direction: Side,
        chunk: &[u8],
        ceiling: usize,
        limit_hits: &mut u64,
        keylog: &KeyLog,
    ) -> Verdict {
        let mut offset = 0;
        loop {
            if self.side_mut(direction).done {
                return Verdict::Open;
            }
            if self.side_mut(direction).partial.is_empty() {
                let Some(rest) = chunk.get(offset..) else {
                    return Verdict::Open;
                };
                if rest.is_empty() {
                    return Verdict::Open;
                }
                match parse_record(rest) {
                    Outcome::Complete { consumed, value } => {
                        offset = offset.saturating_add(consumed);
                        match self.apply_record(direction, value, ceiling, limit_hits, keylog) {
                            Verdict::Open => {}
                            verdict => return verdict,
                        }
                    }
                    Outcome::NeedMore { .. } => {
                        if let Some(verdict) = self.refuse_past_ceiling(
                            direction,
                            rest.len(),
                            ceiling,
                            limit_hits,
                            REASON_RECORD_CEILING,
                        ) {
                            return verdict;
                        }
                        self.side_mut(direction).partial.extend_from_slice(rest);
                        return Verdict::Open;
                    }
                    Outcome::Malformed(error) => {
                        self.side_mut(direction).finish();
                        return finished(Status::Malformed, crate::error::render(&error));
                    }
                }
                continue;
            }
            match parse_record(&self.side_mut(direction).partial) {
                Outcome::Complete { consumed, value } => {
                    self.side_mut(direction).partial.advance(consumed);
                    match self.apply_record(direction, value, ceiling, limit_hits, keylog) {
                        Verdict::Open => {}
                        verdict => return verdict,
                    }
                }
                Outcome::NeedMore { minimum } => {
                    let held = self.side_mut(direction).partial.len();
                    let wanted = minimum.saturating_sub(held);
                    let Some(rest) = chunk.get(offset..) else {
                        return Verdict::Open;
                    };
                    let taken = wanted.min(rest.len());
                    if taken == 0 {
                        return Verdict::Open;
                    }
                    if let Some(verdict) = self.refuse_past_ceiling(
                        direction,
                        taken,
                        ceiling,
                        limit_hits,
                        REASON_RECORD_CEILING,
                    ) {
                        return verdict;
                    }
                    let Some(taken_bytes) = rest.get(..taken) else {
                        return Verdict::Open;
                    };
                    self.side_mut(direction)
                        .partial
                        .extend_from_slice(taken_bytes);
                    offset = offset.saturating_add(taken);
                }
                Outcome::Malformed(error) => {
                    self.side_mut(direction).finish();
                    return finished(Status::Malformed, crate::error::render(&error));
                }
            }
        }
    }

    fn apply_record(
        &mut self,
        direction: Side,
        record: Record,
        ceiling: usize,
        limit_hits: &mut u64,
        keylog: &KeyLog,
    ) -> Verdict {
        if self.crypto.is_some() {
            return self.apply_post_hello_record(direction, &record, ceiling, limit_hits, false);
        }
        if self.has_both_hellos() && self.supports_decryption() {
            let cleartext_alert = record.content_type == CONTENT_TYPE_ALERT
                && (self
                    .server
                    .as_ref()
                    .is_some_and(|s| s.selected_version == TLS_VERSION_13)
                    || !self.side(direction).change_cipher_spec_skipped);
            if cleartext_alert {
                return self.apply_alert_bytes(direction, &record.body, ceiling, limit_hits);
            }
            if record.content_type == CONTENT_TYPE_CHANGE_CIPHER_SPEC {
                self.side_mut(direction).change_cipher_spec_skipped = true;
            }
            let is_app_data = record.content_type == CONTENT_TYPE_APPLICATION_DATA;
            let verdict = self.buffer_post_hello_record(direction, record, ceiling);
            if matches!(verdict, Verdict::Open)
                && is_app_data
                && self.client.as_ref().is_some_and(|c| c.ech)
                && !keylog.is_empty()
            {
                return self.retry_activate_crypto(keylog, ceiling, limit_hits);
            }
            return verdict;
        }
        match record.content_type {
            CONTENT_TYPE_HANDSHAKE => {
                if let Some(verdict) = self.refuse_past_ceiling(
                    direction,
                    record.body.len(),
                    ceiling,
                    limit_hits,
                    REASON_HANDSHAKE_CEILING,
                ) {
                    return verdict;
                }
                self.side_mut(direction)
                    .messages
                    .extend_from_slice(&record.body);
                self.drain_messages(direction, keylog)
            }
            CONTENT_TYPE_CHANGE_CIPHER_SPEC => {
                // TLS 1.3 middlebox-compatibility mode sends one of these
                // mid-handshake, between a HelloRetryRequest and the second
                // ClientHello. Skipping exactly one keeps that handshake
                // assemblable; a second one means the handshake moved on.
                if self.side_mut(direction).change_cipher_spec_skipped {
                    self.side_mut(direction).finish();
                } else {
                    self.side_mut(direction).change_cipher_spec_skipped = true;
                }
                Verdict::Open
            }
            CONTENT_TYPE_ALERT => {
                self.apply_alert_bytes(direction, &record.body, ceiling, limit_hits)
            }
            CONTENT_TYPE_APPLICATION_DATA => {
                // Encrypted traffic: nothing further in this direction is
                // readable, whatever it turns out to contain.
                self.side_mut(direction).finish();
                Verdict::Open
            }
            // The parser admits content types 20..=23 only, so nothing else
            // reaches here.
            _ => Verdict::Open,
        }
    }

    fn apply_alert_bytes(
        &mut self,
        direction: Side,
        bytes: &[u8],
        ceiling: usize,
        limit_hits: &mut u64,
    ) -> Verdict {
        let mut level = self.side_mut(direction).alert_level.take();
        for &byte in bytes {
            let Some(alert_level) = level.take() else {
                level = Some(byte);
                continue;
            };
            let alert = Alert {
                level: alert_level,
                description: byte,
            };
            if self.alerts.len() < MAX_ALERTS {
                self.alerts.push(alert);
            } else if alert.level == ALERT_LEVEL_FATAL {
                // The terminal alert displaces a warning when retention is full.
                self.alerts.pop();
                self.alerts.push(alert);
                self.alerts_dropped = self.alerts_dropped.saturating_add(1);
            } else {
                self.alerts_dropped = self.alerts_dropped.saturating_add(1);
            }
            if alert.level == ALERT_LEVEL_FATAL {
                self.first_direction.finish();
                self.reverse_direction.finish();
                return Verdict::Finished {
                    status: Status::Alert,
                    reason: None,
                };
            }
        }
        if level.is_some()
            && let Some(verdict) =
                self.refuse_past_ceiling(direction, 1, ceiling, limit_hits, REASON_RECORD_CEILING)
        {
            return verdict;
        }
        self.side_mut(direction).alert_level = level;
        Verdict::Open
    }

    fn apply_post_hello_record(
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

    fn drain_messages(&mut self, direction: Side, keylog: &KeyLog) -> Verdict {
        loop {
            let outcome = parse_handshake(&self.side_mut(direction).messages);
            match outcome {
                Outcome::Complete { consumed, value } => {
                    self.side_mut(direction).messages.advance(consumed);
                    match self.apply_handshake(direction, value, keylog) {
                        Verdict::Open => {}
                        verdict => return verdict,
                    }
                    if self.side_mut(direction).done {
                        return Verdict::Open;
                    }
                }
                Outcome::NeedMore { .. } => return Verdict::Open,
                Outcome::Malformed(error) => {
                    self.side_mut(direction).finish();
                    return finished(Status::Malformed, crate::error::render(&error));
                }
            }
        }
    }

    fn apply_handshake(&mut self, direction: Side, message: Handshake, keylog: &KeyLog) -> Verdict {
        match message {
            Handshake::ClientHello(hello) => self.apply_client_hello(direction, &hello, keylog),
            Handshake::ServerHello(hello) => self.apply_server_hello(direction, &hello, keylog),
            // Certificates, key exchange, and the rest carry nothing this
            // record reports, so they are consumed and dropped.
            Handshake::Other { .. } => Verdict::Open,
        }
    }

    fn role(&self, direction: Side) -> Role {
        if direction == self.client_side {
            Role::Client
        } else {
            Role::Server
        }
    }

    fn apply_client_hello(
        &mut self,
        direction: Side,
        hello: &ClientHello,
        keylog: &KeyLog,
    ) -> Verdict {
        if self.role(direction) == Role::Server {
            // The capture began with a server frame, so the roles were
            // elected the wrong way round. A ClientHello settles it — once.
            if self.client_side == Side::Reverse || self.client.is_some() {
                return finished(
                    Status::Malformed,
                    "ClientHello observed in both directions of one connection",
                );
            }
            self.client_side = direction;
        }
        if self.client.is_some() {
            // The second hello of a HelloRetryRequest exchange. The retained
            // fingerprints stay the first hello's, which is what the JA4
            // specification fingerprints.
            return Verdict::Open;
        }
        self.client = Some(ClientSummary::new(hello));
        self.client_random = Some(hello.random);
        self.client_time = self.frame_time;
        self.hello_verdict(keylog)
    }

    fn apply_server_hello(
        &mut self,
        direction: Side,
        hello: &ServerHello,
        keylog: &KeyLog,
    ) -> Verdict {
        if self.role(direction) == Role::Client {
            if self.client_side == Side::Reverse || self.client.is_some() {
                return finished(
                    Status::Malformed,
                    "ServerHello observed on the client's direction",
                );
            }
            self.client_side = direction.other();
        }
        if hello.is_hello_retry_request {
            // Not a decision yet: the client answers with a second hello and
            // the real ServerHello follows, so this direction keeps buffering.
            self.hello_retry = true;
            return Verdict::Open;
        }
        self.server = Some(ServerSummary::new(hello));
        self.server_random = Some(hello.random);
        self.server_time = self.frame_time;
        let verdict = self.hello_verdict(keylog);
        if self.crypto.is_none() && !self.supports_decryption() {
            // Without a supported decryption suite, nothing further from the server is readable.
            self.side_mut(direction).finish();
        }
        verdict
    }

    fn supports_decryption(&self) -> bool {
        let Some(server) = self.server.as_ref() else {
            return false;
        };
        match server.selected_version {
            TLS_VERSION_13 => Tls13Suite::from_cipher_suite(server.cipher_suite).is_some(),
            TLS_VERSION_12 => Tls12Suite::from_cipher_suite(server.cipher_suite).is_some(),
            _ => false,
        }
    }

    fn hello_verdict(&mut self, keylog: &KeyLog) -> Verdict {
        if self.client.is_some() && self.server.is_some() {
            if self.try_activate_crypto(keylog) || self.supports_decryption() {
                return Verdict::Open;
            }
            Verdict::Finished {
                status: Status::Complete,
                reason: None,
            }
        } else {
            Verdict::Open
        }
    }

    fn try_activate_crypto(&mut self, keylog: &KeyLog) -> bool {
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

    pub(super) fn has_both_hellos(&self) -> bool {
        self.client.is_some() && self.server.is_some()
    }

    pub(super) fn awaiting_client_hello(&self) -> bool {
        self.server.is_some() && self.client.is_none()
    }

    /// The status a connection close implies, or `None` when the close says
    /// nothing this collector should report.
    pub(super) fn close_status(&self) -> Option<Status> {
        if self.has_both_hellos() {
            return Some(Status::Complete);
        }
        if self.awaiting_client_hello() {
            return Some(Status::Gap);
        }
        self.client.as_ref()?;
        if self.hello_retry {
            Some(Status::Retry)
        } else {
            Some(Status::ClientOnly)
        }
    }

    pub(super) fn into_session(
        self,
        session: u64,
        status: Status,
        reason: Option<String>,
    ) -> Session {
        let client_flow = if self.client_side == Side::First {
            self.first_flow.clone()
        } else {
            self.first_flow.reverse()
        };
        // A capture merged from several clocks can timestamp the answer
        // before the question, which is reported as a negative round trip
        // rather than hidden.
        let handshake_rtt_ms = match (self.client_time, self.server_time) {
            (Some(client), Some(server)) => Some(match server.duration_since(client) {
                Ok(elapsed) => elapsed.as_secs_f64() * 1_000.0,
                Err(backwards) => -(backwards.duration().as_secs_f64() * 1_000.0),
            }),
            _ => None,
        };
        Session {
            session,
            tcp_stream: self.tcp_stream,
            scope: self.scope,
            client_endpoint: Endpoint {
                address: client_flow.flow.source,
                port: client_flow.flow.source_port,
            },
            server_endpoint: Endpoint {
                address: client_flow.flow.destination,
                port: client_flow.flow.destination_port,
            },
            first_frame: self.first_frame.unwrap_or(self.last_frame),
            last_frame: self.last_frame,
            handshake_rtt_ms,
            client: self.client,
            server: self.server,
            hello_retry: self.hello_retry,
            alerts: self.alerts,
            alerts_dropped: self.alerts_dropped,
            source_frames: self.source_frames,
            status,
            reason,
        }
    }
}
