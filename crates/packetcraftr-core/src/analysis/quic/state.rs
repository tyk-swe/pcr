use super::crypto::Keys;
use super::ranges::{Ranges, StreamState};
use super::{Connection, Datagram, Diagnostic, Direction, EarlyData, Limits, Metrics};
use crate::analysis::{Endpoint, FlowKey};
use crate::field::hex::compact_hex;
use crate::protocol::application::quic::{Packet, PacketKind, Version};
use bytes::Bytes;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::SystemTime;

#[derive(Clone, Copy)]
pub(super) struct Observation<'a> {
    pub(super) direction: Direction,
    pub(super) number: u64,
    pub(super) timestamp: SystemTime,
    pub(super) flow: &'a FlowKey,
}
pub(super) struct Cid {
    pub(super) id: Vec<u8>,
    pub(super) owner: Direction,
    pub(super) sequence: Option<u64>,
    pub(super) token: Option<[u8; 16]>,
    pub(super) retired: bool,
}
pub(super) struct IssuedCid<'a> {
    pub(super) id: &'a [u8],
    pub(super) owner: Direction,
    pub(super) sequence: u64,
    pub(super) token: [u8; 16],
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingReason {
    MissingSecrets,
    Authentication,
}
pub(super) struct Pending {
    pub(super) reason: PendingReason,
    pub(super) kind: PacketKind,
    pub(super) bytes: Bytes,
    pub(super) direction: Direction,
    pub(super) dcid_length: usize,
    pub(super) number: u64,
    pub(super) timestamp: SystemTime,
    pub(super) flow: FlowKey,
    pub(super) keylog_revision: u64,
    pub(super) attempted_epoch: u64,
}
#[derive(Default)]
pub(super) struct Protection {
    pub(super) initial: Option<Keys>,
    pub(super) previous_initial: Option<Keys>,
    pub(super) handshake: Option<Keys>,
    pub(super) early: Option<Keys>,
    pub(super) application: Option<Keys>,
    pub(super) previous: Option<Keys>,
    pub(super) key_phase: bool,
    pub(super) generation_start: Option<u64>,
    pub(super) largest: [Option<u64>; 3],
    pub(super) seen: [BTreeSet<u64>; 3],
    pub(super) sent: [BTreeMap<u64, SystemTime>; 3],
    pub(super) level_epochs: [u64; 4],
}
#[derive(Default)]
pub(super) struct CryptoStream {
    pub(super) ranges: Ranges,
    pub(super) consumed: u64,
}
pub(super) struct State {
    pub(super) report: Connection,
    pub(super) version: Version,
    pub(super) cids: Vec<Cid>,
    pub(super) indexed_cids: usize,
    pub(super) indexed_paths: usize,
    pub(super) indexed_tokens: BTreeSet<[u8; 16]>,
    pub(super) indexed_time: Option<SystemTime>,
    pub(super) reset_index_dirty: bool,
    pub(super) charged_memory: usize,
    cid_bytes: usize,
    pending_bytes: usize,
    diagnostic_bytes: usize,
    pub(super) stream_bytes: usize,
    tls_bytes: usize,
    retire_before: [u64; 2],
    retired_sequences: BTreeSet<(Direction, u64)>,
    pub(super) original_dcid: Vec<u8>,
    pub(super) initial_dcid: Vec<u8>,
    pub(super) random: Option<[u8; 32]>,
    pub(super) protections: [Protection; 2],
    pub(super) crypto: [[CryptoStream; 3]; 2],
    pub(super) streams: BTreeMap<(u64, Direction, bool), StreamState>,
    pending: VecDeque<Pending>,
    pub(super) challenges: BTreeMap<[u8; 8], (Direction, FlowKey)>,
    pub(super) last_time: SystemTime,
    pub(super) hello_time: Option<SystemTime>,
    pub(super) last_packet: Option<(Direction, PacketKind, u64)>,
    pub(super) key_revision: u64,
    pub(super) context_changed: bool,
    pub(super) retry_seen: bool,
    pub(super) early_acceptance: Option<bool>,
    pub(super) source_frames: BTreeSet<u64>,
    last_datagram: Option<u64>,
}
impl State {
    pub(super) fn new(
        index: u64,
        version: Version,
        input: &super::Datagram<'_>,
        packet: &Packet<'_>,
    ) -> Self {
        let flow = &input.flow.flow;
        let scope = input.scope.clone();
        let frame = input.number;
        let timestamp = input.timestamp;
        let dcid = packet.dcid;
        let scid = packet.scid;
        let report = Connection {
            connection: index,
            scope,
            version: version.wire(),
            client_endpoint: Endpoint {
                address: flow.source,
                port: flow.source_port,
            },
            server_endpoint: Endpoint {
                address: flow.destination,
                port: flow.destination_port,
            },
            first_frame: frame,
            last_frame: frame,
            connection_ids: Vec::new(),
            paths: vec![flow.clone()],
            sni: None,
            sni_is_outer: false,
            offered_alpn: Vec::new(),
            negotiated_alpn: None,
            cipher_suite: None,
            ja3: None,
            ja4: None,
            client_hello_frame: None,
            server_hello_frame: None,
            hello_elapsed_ms: None,
            client_finished_frame: None,
            server_finished_frame: None,
            handshake_done_frame: None,
            early_data: EarlyData::NotObserved,
            client_transport_parameters: Vec::new(),
            server_transport_parameters: Vec::new(),
            streams: Vec::new(),
            metrics: Metrics::default(),
            diagnostics: Vec::new(),
            diagnostics_omitted: 0,
            pending_packets: 0,
            closed: false,
            close_error: None,
            close_reason: None,
            stateless_reset: false,
            incomplete: false,
            end_reason: String::new(),
            source_frames: Vec::new(),
            source_frames_omitted: 0,
        };
        Self {
            report,
            version,
            cids: vec![
                Cid {
                    id: dcid.to_vec(),
                    owner: Direction::Server,
                    sequence: None,
                    token: None,
                    retired: false,
                },
                Cid {
                    id: scid.to_vec(),
                    owner: Direction::Client,
                    sequence: Some(0),
                    token: None,
                    retired: false,
                },
            ],
            indexed_cids: 0,
            indexed_paths: 0,
            indexed_tokens: BTreeSet::new(),
            indexed_time: None,
            reset_index_dirty: false,
            charged_memory: 0,
            cid_bytes: 256 + dcid.len() + scid.len(),
            pending_bytes: 0,
            diagnostic_bytes: 0,
            stream_bytes: 0,
            tls_bytes: 0,
            original_dcid: dcid.to_vec(),
            retire_before: [0; 2],
            retired_sequences: BTreeSet::new(),
            initial_dcid: dcid.to_vec(),
            random: None,
            protections: std::array::from_fn(|_| Protection::default()),
            crypto: std::array::from_fn(|_| std::array::from_fn(|_| CryptoStream::default())),
            streams: BTreeMap::new(),
            pending: VecDeque::new(),
            challenges: BTreeMap::new(),
            last_time: timestamp,
            hello_time: None,
            last_packet: None,
            key_revision: 0,
            context_changed: false,
            retry_seen: false,
            early_acceptance: None,
            source_frames: BTreeSet::new(),
            last_datagram: None,
        }
    }
    pub(super) fn record_datagram(&mut self, input: &Datagram<'_>, limits: &Limits) {
        if self.last_datagram == Some(input.number) {
            return;
        }
        self.last_datagram = Some(input.number);
        self.record_sources(input, limits);
    }
    pub(super) fn record_sources(&mut self, input: &Datagram<'_>, limits: &Limits) {
        self.report.last_frame = self.report.last_frame.max(input.number);
        self.last_time = self.last_time.max(input.timestamp);
        for &frame in input.source_frames {
            if self.source_frames.len() < limits.max_ranges {
                self.source_frames.insert(frame);
            } else if !self.source_frames.contains(&frame) {
                self.report.source_frames_omitted += 1;
                self.report.incomplete = true;
            }
        }
        if input.truncated {
            self.diagnostic(
                input.number,
                "capture_truncated",
                "UDP datagram is truncated in the capture",
                limits,
            );
        }
    }
    pub(super) fn issue_cid(
        &mut self,
        issued: IssuedCid<'_>,
        retire_before: u64,
        limits: &Limits,
    ) -> Result<(), super::Error> {
        if self.cids.iter().any(|cid| {
            cid.owner == issued.owner
                && ((cid.sequence == Some(issued.sequence)
                    && (cid.id != issued.id
                        || cid.token.is_some_and(|token| token != issued.token)))
                    || (cid.id == issued.id
                        && cid
                            .sequence
                            .is_some_and(|sequence| sequence != issued.sequence)))
        }) {
            return Err(super::Error::Invalid);
        }
        self.reset_index_dirty = true;
        let retire_before = retire_before.max(self.retire_before[issued.owner.index()]);
        self.retire_before[issued.owner.index()] = retire_before;
        for cid in &mut self.cids {
            if cid.owner == issued.owner
                && cid
                    .sequence
                    .is_some_and(|sequence| sequence < retire_before)
            {
                cid.retired = true;
            }
        }
        self.retired_sequences
            .retain(|&(owner, sequence)| owner != issued.owner || sequence >= retire_before);
        let retired = issued.sequence < retire_before
            || self
                .retired_sequences
                .contains(&(issued.owner, issued.sequence));
        if let Some(cid) = self
            .cids
            .iter_mut()
            .find(|cid| cid.owner == issued.owner && cid.sequence == Some(issued.sequence))
        {
            cid.token = Some(issued.token);
            cid.retired |= retired;
        } else {
            if self.cids.len() >= limits.max_connection_ids {
                return Err(super::Error::Limit);
            }
            self.cid_bytes += 128 + issued.id.len();
            self.cids.push(Cid {
                id: issued.id.to_vec(),
                owner: issued.owner,
                sequence: Some(issued.sequence),
                token: Some(issued.token),
                retired,
            });
        }
        self.retired_sequences
            .remove(&(issued.owner, issued.sequence));
        self.protections[issued.owner.index()].level_epochs[3] += 1;
        self.context_changed = true;
        Ok(())
    }
    pub(super) fn retire_cid(
        &mut self,
        owner: Direction,
        sequence: u64,
        limits: &Limits,
    ) -> Result<(), super::Error> {
        if let Some(cid) = self
            .cids
            .iter_mut()
            .find(|cid| cid.owner == owner && cid.sequence == Some(sequence))
        {
            self.reset_index_dirty |= !cid.retired && cid.token.is_some();
            cid.retired = true;
            return Ok(());
        }
        if sequence < self.retire_before[owner.index()]
            || self.retired_sequences.contains(&(owner, sequence))
        {
            return Ok(());
        }
        if self.retired_sequences.len() >= limits.max_connection_ids {
            return Err(super::Error::Limit);
        }
        self.retired_sequences.insert((owner, sequence));
        Ok(())
    }
    pub(super) fn diagnostic(
        &mut self,
        frame: u64,
        code: &str,
        message: impl Into<String>,
        limits: &Limits,
    ) {
        self.report.incomplete = true;
        if self.report.diagnostics.len() >= limits.max_diagnostics {
            self.report.diagnostics_omitted += 1;
            return;
        }
        let mut message = message.into();
        if message.len() > 512 {
            let mut end = 512;
            while !message.is_char_boundary(end) {
                end -= 1;
            }
            message.truncate(end);
        }
        let code = code.to_owned();
        self.diagnostic_bytes += 128 + code.capacity() + message.capacity();
        self.report.diagnostics.push(Diagnostic {
            frame,
            code,
            message,
        });
    }
    pub(super) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub(super) fn level_epoch(&self, direction: Direction, kind: PacketKind) -> u64 {
        let level = match kind {
            PacketKind::Initial => 0,
            PacketKind::Handshake => 1,
            PacketKind::ZeroRtt => 2,
            _ => 3,
        };
        self.protections[direction.index()].level_epochs[level]
    }

    pub(super) fn discard_pending(&mut self) {
        if let Some(pending) = self.pending.pop_front() {
            self.pending_bytes -= 256 + pending.bytes.len();
        }
    }

    pub(super) fn push_pending(&mut self, pending: Pending) {
        self.pending_bytes += 256 + pending.bytes.len();
        self.pending.push_back(pending);
    }

    pub(super) fn take_pending(&mut self) -> VecDeque<Pending> {
        self.pending_bytes = 0;
        std::mem::take(&mut self.pending)
    }

    pub(super) fn charge_tls(&mut self) {
        self.tls_bytes = self
            .report
            .offered_alpn
            .iter()
            .map(|s| s.capacity() + 32)
            .sum::<usize>()
            + self.report.sni.as_ref().map_or(0, String::capacity)
            + self
                .report
                .client_transport_parameters
                .iter()
                .chain(&self.report.server_transport_parameters)
                .map(|p| p.value_hex.capacity() + 64)
                .sum::<usize>();
    }

    pub(super) fn memory(&self) -> usize {
        8192 + self.pending_bytes
            + self.stream_bytes
            + self
                .crypto
                .iter()
                .flatten()
                .map(|c| 128 + c.ranges.memory())
                .sum::<usize>()
            + self
                .protections
                .iter()
                .map(|p| {
                    p.seen.iter().map(|s| s.len() * 64).sum::<usize>()
                        + p.sent.iter().map(|s| s.len() * 80).sum::<usize>()
                })
                .sum::<usize>()
            + self.cid_bytes
            + self.report.paths.len() * 256
            + self.challenges.len() * 256
            + self.source_frames.len() * 64
            + self.retired_sequences.len() * 64
            + self.diagnostic_bytes
            + self.tls_bytes
    }
    pub(super) fn finish(mut self, reason: &str, limits: &Limits) -> Connection {
        self.report.end_reason = reason.to_owned();
        self.report.pending_packets = self.pending.len() as u64;
        if self
            .pending
            .iter()
            .any(|p| p.reason == PendingReason::MissingSecrets)
        {
            let code = if self.random.is_none() || self.report.cipher_suite.is_none() {
                "missing_context"
            } else {
                "missing_secrets"
            };
            self.diagnostic(self.report.last_frame, code, "Buffered packets need handshake context or traffic secrets that were not available", limits);
        }
        if self
            .pending
            .iter()
            .any(|p| p.reason == PendingReason::Authentication)
        {
            self.diagnostic(
                self.report.last_frame,
                "authentication_failed",
                "Buffered packets could not be authenticated with the available keys",
                limits,
            );
        }
        if !self.report.closed {
            self.report.incomplete = true;
        }
        self.report.connection_ids = self.cids.iter().map(|c| compact_hex(&c.id)).collect();
        self.report.source_frames = self.source_frames.into_iter().collect();
        self.report.streams = self
            .streams
            .into_iter()
            .map(|((id, direction, early), state)| state.finish(id, direction, early))
            .collect();
        if self
            .report
            .streams
            .iter()
            .any(|s| !s.complete || (s.early_data && self.report.early_data != EarlyData::Accepted))
        {
            self.report.incomplete = true;
        }
        self.report
    }
    pub(super) fn learn_cid(
        &mut self,
        id: &[u8],
        owner: Direction,
        sequence: Option<u64>,
        limits: &Limits,
        frame: u64,
    ) {
        if let Some(cid) = self
            .cids
            .iter_mut()
            .find(|c| c.id == id && c.owner == owner)
        {
            cid.sequence = cid.sequence.or(sequence);
            let was_retired = cid.retired;
            cid.retired |= cid.sequence.is_some_and(|sequence| {
                sequence < self.retire_before[owner.index()]
                    || self.retired_sequences.contains(&(owner, sequence))
            });
            self.reset_index_dirty |= !was_retired && cid.retired && cid.token.is_some();
            return;
        }
        if self.cids.len() >= limits.max_connection_ids {
            self.diagnostic(
                frame,
                "connection_id_limit",
                "Connection ID tracking limit reached",
                limits,
            );
            return;
        }
        self.cid_bytes += 128 + id.len();
        self.cids.push(Cid {
            id: id.to_vec(),
            owner,
            sequence,
            token: None,
            retired: sequence.is_some_and(|sequence| {
                sequence < self.retire_before[owner.index()]
                    || self.retired_sequences.contains(&(owner, sequence))
            }),
        });
    }
}
