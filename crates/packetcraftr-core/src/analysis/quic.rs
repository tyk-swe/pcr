mod crypto;
mod handshake;
mod model;
mod protection;
mod ranges;
mod reset;
mod state;
mod transport;

use crate::analysis::keylog::Label;
pub use crate::analysis::keylog::{Import, KeyLog};
use crate::analysis::{FlowKey, FrameRecord, ScopedFlowKey, adapter, scope, session};
use crate::error::BoundaryError;
pub use crate::protocol::application::quic::Error;
use crate::protocol::application::quic::{Packet, PacketKind, Version, parse_packet};
use bytes::Bytes;
pub use model::{
    Connection, Diagnostic, Direction, EarlyData, Event, Limits, Metrics, Range, Stream, Summary,
    TransportParameter,
};
use state::{Observation, Pending, PendingReason, State};
use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

type CidIndex = BTreeMap<u32, BTreeMap<Vec<u8>, BTreeSet<(u64, Direction)>>>;
type CidLengthIndex = BTreeMap<u32, CidLengths>;
type ZeroCidPathIndex = BTreeMap<(u32, FlowKey), BTreeSet<(u64, Direction)>>;
type ResetIndex = BTreeMap<(u32, [u8; 16]), BTreeSet<u64>>;

#[derive(Default)]
struct CidLengths {
    mask: u32,
    counts: [usize; 21],
}

fn index_cid(
    cids: &mut CidIndex,
    cid_lengths: &mut CidLengthIndex,
    scope: u32,
    id: &[u8],
    owner: (u64, Direction),
) {
    let ids = cids.entry(scope).or_default();
    match ids.get_mut(id) {
        Some(owners) => {
            owners.insert(owner);
        }
        None => {
            ids.insert(id.to_vec(), BTreeSet::from([owner]));
            if let Some(len) = (id.len() <= 20).then_some(id.len()) {
                let entry = cid_lengths.entry(scope).or_default();
                entry.counts[len] += 1;
                entry.mask |= 1u32 << len;
            }
        }
    }
}

fn unindex_cid(
    cids: &mut CidIndex,
    cid_lengths: &mut CidLengthIndex,
    scope: u32,
    id: &[u8],
    owner: &(u64, Direction),
) {
    let Some(ids) = cids.get_mut(&scope) else {
        return;
    };
    let mut removed_id = false;
    if let Some(owners) = ids.get_mut(id) {
        owners.remove(owner);
        if owners.is_empty() {
            ids.remove(id);
            removed_id = true;
        }
    }
    if ids.is_empty() {
        cids.remove(&scope);
    }
    if removed_id
        && id.len() <= 20
        && let Some(entry) = cid_lengths.get_mut(&scope)
    {
        entry.counts[id.len()] = entry.counts[id.len()].saturating_sub(1);
        if entry.counts[id.len()] == 0 {
            entry.mask &= !(1u32 << id.len());
            if entry.mask == 0 {
                cid_lengths.remove(&scope);
            }
        }
    }
}

pub struct Datagram<'a> {
    pub number: u64,
    pub timestamp: SystemTime,
    pub flow: &'a ScopedFlowKey,
    pub scope: &'a scope::Definition,
    pub payload: &'a [u8],
    pub source_frames: &'a [u64],
    pub truncated: bool,
}

pub struct Collector {
    limits: Limits,
    keylog: KeyLog,
    refreshed_revision: u64,
    states: BTreeMap<u64, State>,
    cids: CidIndex,
    cid_lengths: CidLengthIndex,
    zero_cid_paths: ZeroCidPathIndex,
    resets: ResetIndex,
    lru: BTreeSet<(SystemTime, u64)>,
    summary: Summary,
    memory: usize,
    next_reset_id: u64,
    reset_candidates: BTreeMap<u64, reset::Candidate>,
    reset_candidate_expiry: BTreeSet<(SystemTime, u64)>,
    reset_candidate_tokens: ResetIndex,
    reset_memory: usize,
    next_connection: u64,
    capture_incomplete: bool,
}
impl Collector {
    pub fn mark_capture_incomplete(&mut self) {
        self.capture_incomplete = true;
        for state in self.states.values_mut() {
            state.report.incomplete = true;
        }
    }
    pub fn new(limits: Limits) -> Result<Self, Error> {
        limits.validate()?;
        let keylog_limit = (limits.max_buffered_bytes / 4).min(16 * 1024 * 1024);
        Ok(Self {
            limits,
            keylog: KeyLog::with_limit_tls13_only(keylog_limit),
            refreshed_revision: 0,
            states: BTreeMap::new(),
            cids: BTreeMap::new(),
            cid_lengths: BTreeMap::new(),
            zero_cid_paths: BTreeMap::new(),
            resets: BTreeMap::new(),
            lru: BTreeSet::new(),
            summary: Summary::default(),
            memory: 0,
            next_reset_id: 0,
            reset_candidates: BTreeMap::new(),
            reset_candidate_expiry: BTreeSet::new(),
            reset_candidate_tokens: BTreeMap::new(),
            reset_memory: 0,
            next_connection: 0,
            capture_incomplete: false,
        })
    }
    pub fn append_keylog(&mut self, bytes: &[u8], finish: bool) -> Import {
        let result = self.keylog.append(bytes, finish);
        self.summary.keylog_records_added += result.added;
        self.summary.keylog_records_rejected += result.rejected;
        result
    }
    pub fn observe(&mut self, record: &FrameRecord<'_>) -> Result<Vec<Event>, Error> {
        for secrets in record.tls_secrets {
            self.append_keylog(secrets, true);
        }
        if record.decoded.frame.is_truncated() {
            self.mark_capture_incomplete();
        }
        let Some(view) = record.udp else {
            return Ok(self.expire_without_datagram(record.timestamp));
        };
        let Some(conversation) = view.conversation else {
            return Ok(self.expire_without_datagram(record.timestamp));
        };
        let Some(scope) = record.scope_definition(conversation.flow.scope) else {
            return Err(Error::Invalid);
        };
        let Some((range, expected)) = adapter::udp_payload(view.decoded, view.layer) else {
            return Ok(self.expire_without_datagram(record.timestamp));
        };
        let payload = view
            .decoded
            .frame
            .bytes()
            .get(range)
            .ok_or(Error::Truncated)?;
        let frames: Vec<_> = record.udp_sources().map_or_else(
            || vec![record.number],
            |sources| sources.frames().iter().map(|f| f.number).collect(),
        );
        self.ingest(Datagram {
            number: record.number,
            timestamp: record.timestamp,
            flow: conversation.flow,
            scope,
            payload,
            source_frames: &frames,
            truncated: payload.len() != expected,
        })
    }
    pub fn ingest(&mut self, input: Datagram<'_>) -> Result<Vec<Event>, Error> {
        let mut events = Vec::new();
        if input.truncated {
            self.mark_capture_incomplete();
        }
        self.expire(input.timestamp, &mut events);
        let mut offset = 0;
        let mut count = 0;
        while offset < input.payload.len() {
            if count >= self.limits.max_ranges {
                self.summary.malformed_datagrams += 1;
                break;
            }
            count += 1;
            let remaining = &input.payload[offset..];
            let short = remaining[0] & 0x80 == 0;
            let matched = if short {
                self.match_short(input.flow, remaining)
            } else {
                match crate::protocol::application::quic::long_destination_connection_id(remaining)
                {
                    Ok(dcid) => self.match_id(input.flow, dcid),
                    Err(_) => {
                        if input.flow.flow.source_port == 443
                            || input.flow.flow.destination_port == 443
                        {
                            self.summary.malformed_datagrams += 1;
                        }
                        break;
                    }
                }
            };
            let mut association = match matched {
                Association::One {
                    connection,
                    direction,
                    length,
                } => Some((connection, direction, length)),
                Association::Ambiguous => {
                    self.summary.ambiguous_packets += 1;
                    break;
                }
                Association::None => None,
            };
            let packet = match parse_packet(remaining, association.map(|(_, _, len)| len)) {
                Ok(packet) => packet,
                Err(error) => {
                    if short && self.stateless_reset(&input, remaining) {
                        break;
                    }
                    if association.is_some()
                        || input.flow.flow.source_port == 443
                        || input.flow.flow.destination_port == 443
                    {
                        self.summary.malformed_datagrams += 1;
                    }
                    if let Some((index, _, _)) = association
                        && let Some(mut state) = self.states.remove(&index)
                    {
                        state.record_datagram(&input, &self.limits);
                        state.report.metrics.packets += 1;
                        self.summary.packets += 1;
                        state.diagnostic(
                            input.number,
                            "malformed_packet",
                            error.to_string(),
                            &self.limits,
                        );
                        self.store(index, state);
                    }
                    break;
                }
            };
            offset += packet.bytes.len();
            if packet.kind == PacketKind::Unsupported {
                if association.is_some()
                    || input.flow.flow.source_port == 443
                    || input.flow.flow.destination_port == 443
                {
                    self.summary.unsupported_versions += 1;
                }
                if association.is_none() {
                    continue;
                }
            }
            if association.is_none() && packet.kind == PacketKind::Initial {
                match self.match_initial_source(input.flow, &packet) {
                    Association::One {
                        connection,
                        direction,
                        length,
                    } => {
                        association = Some((connection, direction, length));
                    }
                    Association::Ambiguous => {
                        self.summary.ambiguous_packets += 1;
                        continue;
                    }
                    Association::None => {}
                }
            }
            let (index, direction, length) = if let Some(association) = association {
                association
            } else {
                if short && self.stateless_reset(&input, packet.bytes) {
                    continue;
                }
                if packet.kind != PacketKind::Initial {
                    let counted = input.flow.flow.source_port == 443
                        || input.flow.flow.destination_port == 443;
                    if counted {
                        self.summary.unassociated_packets += 1;
                    }
                    if short {
                        self.queue_reset(&input, packet.bytes, counted);
                    }
                    continue;
                }
                let Some(version) = Version::from_wire(packet.version) else {
                    continue;
                };
                let keys = crypto::Keys::initial(version, packet.dcid, true)?;
                if keys.open(&packet, None).is_err() {
                    self.summary.unassociated_packets += 1;
                    continue;
                }
                while self.states.len() >= self.limits.max_connections {
                    self.evict("connection_limit", &mut events);
                }
                let index = self.next_connection;
                self.next_connection += 1;
                let mut state = State::new(index, version, &input, &packet);
                state.report.incomplete |= self.capture_incomplete;
                self.summary.connections += 1;
                self.store(index, state);
                (index, Direction::Client, packet.dcid.len())
            };
            let mut state = self.states.remove(&index).ok_or(Error::Invalid)?;
            self.summary.packets += 1;
            state.record_datagram(&input, &self.limits);
            let before = state.report.metrics.decrypted_packets;
            let result = state.process(
                &packet,
                &Observation {
                    direction,
                    number: input.number,
                    timestamp: input.timestamp,
                    flow: &input.flow.flow,
                },
                &self.keylog,
                &self.limits,
                false,
            );
            let attempted_epoch = state.level_epoch(direction, packet.kind);
            self.handle_result(&mut state, result, &packet, input.number, |reason| {
                Pending {
                    reason,
                    kind: packet.kind,
                    bytes: Bytes::copy_from_slice(packet.bytes),
                    direction,
                    dcid_length: length,
                    number: input.number,
                    timestamp: input.timestamp,
                    flow: input.flow.flow.clone(),
                    keylog_revision: self.keylog.revision(),
                    attempted_epoch,
                }
            });
            self.retry(&mut state);
            if state.reset_index_dirty && !self.reset_candidates.is_empty() {
                self.replay_resets(&mut state);
            }
            self.summary.decrypted_packets += state.report.metrics.decrypted_packets - before;
            self.store(index, state);
            self.enforce_memory(&mut events);
        }
        self.enforce_memory(&mut events);
        Ok(events)
    }
    fn enforce_memory(&mut self, events: &mut Vec<Event>) {
        while self
            .memory
            .saturating_add(self.keylog.memory())
            .saturating_add(self.reset_memory)
            > self.limits.max_buffered_bytes
        {
            if self.drop_reset() {
                continue;
            }
            if self.states.is_empty() {
                break;
            }
            self.summary.buffer_limit_hits += 1;
            self.evict("buffer_limit", events);
        }
    }
    fn handle_result(
        &self,
        state: &mut State,
        result: Result<bool, Error>,
        packet: &Packet<'_>,
        number: u64,
        pending: impl FnOnce(PendingReason) -> Pending,
    ) {
        match result {
            Ok(true) => {}
            Ok(false) => self.defer(state, pending(PendingReason::MissingSecrets)),
            Err(Error::Authentication) => {
                state.report.metrics.authentication_failures += 1;
                if packet.number_offset.is_some() {
                    self.defer(state, pending(PendingReason::Authentication));
                } else {
                    state.diagnostic(
                        number,
                        "authentication_failed",
                        "QUIC packet authentication failed",
                        &self.limits,
                    );
                }
            }
            Err(error) => {
                let code = match error {
                    Error::Limit => "buffer_limit",
                    Error::UnsupportedFrame(_) => "unsupported_frame",
                    _ => "malformed_packet",
                };
                state.diagnostic(number, code, error.to_string(), &self.limits);
            }
        }
    }
    fn defer(&self, state: &mut State, pending: Pending) {
        if state.pending_len() >= self.limits.max_pending_packets {
            state.discard_pending();
            state.diagnostic(
                pending.number,
                "pending_limit",
                "Encrypted packet buffering limit reached",
                &self.limits,
            );
        }
        state.push_pending(pending);
    }
    fn retry(&self, state: &mut State) {
        if state.key_revision == self.keylog.revision() && !state.context_changed {
            return;
        }
        state.key_revision = self.keylog.revision();
        state.context_changed = false;
        if state.pending_len() == 0 {
            return;
        }
        for _ in 0..self.limits.max_pending_packets {
            state.install_keys(&self.keylog);
            let mut progressed = false;
            let pending = state.take_pending();
            for mut item in pending {
                let epoch = state.level_epoch(item.direction, item.kind);
                let early_secret_changed = item.kind == PacketKind::ZeroRtt
                    && item.keylog_revision != self.keylog.revision()
                    && state
                        .random
                        .and_then(|r| self.keylog.get(&r, Label::Early))
                        .is_some();
                if epoch == item.attempted_epoch && !early_secret_changed {
                    item.keylog_revision = self.keylog.revision();
                    state.push_pending(item);
                    continue;
                }
                let Ok(packet) = parse_packet(&item.bytes, Some(item.dcid_length)) else {
                    continue;
                };
                let result = state.process(
                    &packet,
                    &Observation {
                        direction: item.direction,
                        number: item.number,
                        timestamp: item.timestamp,
                        flow: &item.flow,
                    },
                    &self.keylog,
                    &self.limits,
                    true,
                );
                if result == Err(Error::Authentication)
                    && item.reason != PendingReason::Authentication
                {
                    state.report.metrics.authentication_failures += 1;
                }
                match result {
                    Ok(false) | Err(Error::Authentication) => {
                        item.reason = if result.is_err() {
                            PendingReason::Authentication
                        } else {
                            PendingReason::MissingSecrets
                        };
                        item.keylog_revision = self.keylog.revision();
                        item.attempted_epoch = state.level_epoch(item.direction, item.kind);
                        state.push_pending(item);
                    }
                    Ok(true) => progressed = true,
                    Err(error) => {
                        state.diagnostic(
                            item.number,
                            "packet_decode",
                            error.to_string(),
                            &self.limits,
                        );
                        progressed = true;
                    }
                }
            }
            if !progressed || !state.context_changed {
                break;
            }
            state.context_changed = false;
        }
        state.context_changed = false;
    }
    pub fn refresh<F>(
        &mut self,
        deadline: &crate::budget::Deadline,
        mut sink: F,
    ) -> Result<(), BoundaryError>
    where
        F: FnMut(Event) -> Result<(), BoundaryError>,
    {
        session::check(deadline)?;
        let revision = self.keylog.revision();
        if self.refreshed_revision == revision {
            return Ok(());
        }
        let indexes: Vec<_> = self.states.keys().copied().collect();
        for index in indexes {
            crate::analysis::session::check(deadline)?;
            let Some(mut state) = self.states.remove(&index) else {
                continue;
            };
            let before = state.report.metrics.decrypted_packets;
            self.retry(&mut state);
            if state.reset_index_dirty && !self.reset_candidates.is_empty() {
                self.replay_resets(&mut state);
            }
            self.summary.decrypted_packets += state.report.metrics.decrypted_packets - before;
            self.store(index, state);
            crate::analysis::session::check(deadline)?;
            let mut events = Vec::new();
            self.enforce_memory(&mut events);
            for event in events {
                sink(event)?;
            }
        }
        self.refreshed_revision = revision;
        Ok(())
    }
    pub fn finish<F>(
        mut self,
        deadline: &crate::budget::Deadline,
        mut sink: F,
    ) -> Result<Summary, BoundaryError>
    where
        F: FnMut(Event) -> Result<(), BoundaryError>,
    {
        self.refresh(deadline, |event| {
            session::check(deadline)?;
            sink(event)
        })?;
        while let Some(index) = self.states.keys().next().copied() {
            session::check(deadline)?;
            if let Some(mut state) = self.take(index) {
                self.replay_resets(&mut state);
                sink(Event::Connection {
                    connection: Box::new(state.finish("capture_end", &self.limits)),
                })?;
            }
        }
        Ok(self.summary)
    }
    fn store(&mut self, index: u64, mut state: State) {
        let scope = state.report.scope.id.get();
        for cid in &state.cids[state.indexed_cids..] {
            let owner = (index, cid.owner.reverse());
            index_cid(&mut self.cids, &mut self.cid_lengths, scope, &cid.id, owner);
            if cid.id.is_empty() {
                for path in &state.report.paths[..state.indexed_paths] {
                    self.zero_cid_paths
                        .entry((scope, path.clone()))
                        .or_default()
                        .insert(owner);
                }
            }
        }
        state.indexed_cids = state.cids.len();
        if state.indexed_paths < state.report.paths.len() {
            for path in &state.report.paths[state.indexed_paths..] {
                for cid in &state.cids {
                    if cid.id.is_empty() {
                        self.zero_cid_paths
                            .entry((scope, path.clone()))
                            .or_default()
                            .insert((index, cid.owner.reverse()));
                    }
                }
            }
            state.indexed_paths = state.report.paths.len();
        }
        let mut cleared = BTreeSet::new();
        if state.reset_index_dirty {
            let tokens: BTreeSet<_> = state
                .cids
                .iter()
                .filter(|cid| !cid.retired)
                .filter_map(|cid| cid.token)
                .collect();
            for token in state.indexed_tokens.difference(&tokens) {
                if let Some(owner) = self.unindex_reset(scope, *token, index) {
                    cleared.insert(owner);
                }
            }
            for token in tokens.difference(&state.indexed_tokens) {
                self.resets
                    .entry((scope, *token))
                    .or_default()
                    .insert(index);
            }
            state.indexed_tokens = tokens;
            state.reset_index_dirty = false;
        }
        if state.indexed_time != Some(state.last_time) {
            if let Some(previous) = state.indexed_time {
                self.lru.remove(&(previous, index));
            }
            self.lru.insert((state.last_time, index));
            state.indexed_time = Some(state.last_time);
        }
        let charge = state.memory();
        self.memory = self
            .memory
            .saturating_sub(state.charged_memory)
            .saturating_add(charge);
        state.charged_memory = charge;
        self.states.insert(index, state);
        self.replay_cleared_resets(cleared);
    }

    fn unindex_reset(&mut self, scope: u32, token: [u8; 16], index: u64) -> Option<u64> {
        let key = (scope, token);
        let entries = self.resets.get_mut(&key)?;
        if !entries.remove(&index) {
            return None;
        }
        if entries.is_empty() {
            self.resets.remove(&key);
            return None;
        }
        if entries.len() == 1 && self.reset_candidate_tokens.contains_key(&key) {
            return entries.first().copied();
        }
        None
    }

    fn take(&mut self, index: u64) -> Option<State> {
        let state = self.states.remove(&index)?;
        let scope = state.report.scope.id.get();
        for cid in &state.cids {
            let owner = (index, cid.owner.reverse());
            unindex_cid(
                &mut self.cids,
                &mut self.cid_lengths,
                scope,
                &cid.id,
                &owner,
            );
            if cid.id.is_empty() {
                for path in &state.report.paths[..state.indexed_paths] {
                    let key = (scope, path.clone());
                    if let Some(entries) = self.zero_cid_paths.get_mut(&key) {
                        entries.remove(&owner);
                        if entries.is_empty() {
                            self.zero_cid_paths.remove(&key);
                        }
                    }
                }
            }
        }
        let mut cleared = BTreeSet::new();
        for &token in &state.indexed_tokens {
            if let Some(owner) = self.unindex_reset(scope, token, index) {
                cleared.insert(owner);
            }
        }
        self.lru.remove(&(state.last_time, index));
        self.memory = self.memory.saturating_sub(state.charged_memory);
        self.replay_cleared_resets(cleared);
        Some(state)
    }
    fn expire_without_datagram(&mut self, now: SystemTime) -> Vec<Event> {
        let mut events = Vec::new();
        if self.connection_expired(now) {
            self.expire(now, &mut events);
        }
        events
    }
    fn connection_expired(&self, now: SystemTime) -> bool {
        self.lru.first().is_some_and(|&(time, _)| {
            now.duration_since(time)
                .is_ok_and(|idle| idle >= self.limits.idle_expiry)
        })
    }
    fn expire(&mut self, now: SystemTime, events: &mut Vec<Event>) {
        self.expire_resets(now);
        while self.connection_expired(now) {
            self.evict("idle_expiry", events);
        }
    }
    fn evict(&mut self, reason: &str, events: &mut Vec<Event>) {
        let Some(&(_, index)) = self.lru.first() else {
            return;
        };
        let Some(mut state) = self.take(index) else {
            return;
        };
        let before = state.report.metrics.decrypted_packets;
        self.retry(&mut state);
        self.replay_resets(&mut state);
        self.summary.decrypted_packets += state.report.metrics.decrypted_packets - before;
        if reason != "idle_expiry" {
            self.summary.connections_evicted += 1;
            state.diagnostic(
                state.report.last_frame,
                reason,
                "Connection retired because its analysis resource limit was reached",
                &self.limits,
            );
        }
        events.push(Event::Connection {
            connection: Box::new(state.finish(reason, &self.limits)),
        });
    }
    fn match_id(&self, flow: &ScopedFlowKey, id: &[u8]) -> Association {
        let scope = flow.scope.get();
        if id.is_empty() {
            let mut matches = Vec::new();
            if let Some(entries) = self.zero_cid_paths.get(&(scope, flow.flow.clone())) {
                matches.extend(
                    entries
                        .iter()
                        .copied()
                        .filter(|(_, dir)| *dir == Direction::Client),
                );
            }
            if let Some(entries) = self.zero_cid_paths.get(&(scope, flow.flow.reverse())) {
                matches.extend(
                    entries
                        .iter()
                        .copied()
                        .filter(|(_, dir)| *dir == Direction::Server),
                );
            }
            return self.choose(flow, &matches, 0);
        }
        let Some(candidates) = self.cids.get(&scope).and_then(|ids| ids.get(id)) else {
            return Association::None;
        };
        let matches: Vec<_> = candidates.iter().copied().collect();
        self.choose(flow, &matches, id.len())
    }
    fn choose(
        &self,
        flow: &ScopedFlowKey,
        matches: &[(u64, Direction)],
        length: usize,
    ) -> Association {
        match matches {
            [] => Association::None,
            [(connection, direction)] => Association::One {
                connection: *connection,
                direction: *direction,
                length,
            },
            _ => {
                let exact: Vec<_> = matches
                    .iter()
                    .copied()
                    .filter(|(id, dir)| {
                        self.states.get(id).is_some_and(|s| {
                            (length != 0 || !s.report.closed)
                                && s.report.paths.iter().any(|p| {
                                    if *dir == Direction::Client {
                                        *p == flow.flow
                                    } else {
                                        p.reverse() == flow.flow
                                    }
                                })
                        })
                    })
                    .collect();
                if let [(connection, direction)] = exact.as_slice() {
                    Association::One {
                        connection: *connection,
                        direction: *direction,
                        length,
                    }
                } else {
                    Association::Ambiguous
                }
            }
        }
    }
    fn match_initial_source(&self, flow: &ScopedFlowKey, packet: &Packet<'_>) -> Association {
        let scope = flow.scope.get();
        let candidates = if packet.scid.is_empty() {
            self.zero_cid_paths.get(&(scope, flow.flow.clone()))
        } else {
            self.cids.get(&scope).and_then(|ids| ids.get(packet.scid))
        };
        let Some(candidates) = candidates else {
            return Association::None;
        };
        let matches: Vec<_> = candidates
            .iter()
            .filter_map(|(index, direction)| {
                let state = self.states.get(index)?;
                (*direction == Direction::Server
                    && !state.report.closed
                    && state.version.wire() == packet.version)
                    .then_some((*index, Direction::Client))
            })
            .collect();
        self.choose(flow, &matches, packet.dcid.len())
    }
    fn match_short(&self, flow: &ScopedFlowKey, bytes: &[u8]) -> Association {
        let Some(mut mask) = self.cid_lengths.get(&flow.scope.get()).map(|l| l.mask) else {
            return Association::None;
        };
        let mut found = Vec::new();
        while mask != 0 {
            let length = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let Some(id) = bytes.get(1..1 + length) else {
                break;
            };
            match self.match_id(flow, id) {
                Association::One {
                    connection,
                    direction,
                    ..
                } => found.push((connection, direction, length)),
                Association::Ambiguous => return Association::Ambiguous,
                Association::None => {}
            }
        }
        if found
            .iter()
            .any(|(index, _, _)| self.states.get(index).is_some_and(|s| !s.report.closed))
        {
            found.retain(|(index, _, length)| {
                *length != 0 || self.states.get(index).is_some_and(|s| !s.report.closed)
            });
        }
        found.sort_unstable();
        found.dedup();
        match found.as_slice() {
            [] => Association::None,
            [(connection, direction, length)] => Association::One {
                connection: *connection,
                direction: *direction,
                length: *length,
            },
            _ => Association::Ambiguous,
        }
    }
    fn stateless_reset(&mut self, input: &Datagram<'_>, bytes: &[u8]) -> bool {
        if bytes.len() < 21 || bytes.first().is_none_or(|first| first & 0xc0 != 0x40) {
            return false;
        }
        let Ok(token) = <[u8; 16]>::try_from(&bytes[bytes.len() - 16..]) else {
            return false;
        };
        let Some(entries) = self.resets.get(&(input.flow.scope.get(), token)) else {
            return false;
        };
        if entries.len() != 1 {
            return false;
        }
        let Some(&index) = entries.first() else {
            return false;
        };
        let Some(mut state) = self.states.remove(&index) else {
            return false;
        };
        state.record_datagram(input, &self.limits);
        state.report.metrics.packets += 1;
        self.summary.packets += 1;
        state.report.stateless_reset = true;
        state.report.closed = true;
        self.store(index, state);
        true
    }
}
#[derive(Clone, Copy)]
enum Association {
    None,
    Ambiguous,
    One {
        connection: u64,
        direction: Direction,
        length: usize,
    },
}

impl session::Collector for Collector {
    type Event = Event;
    type Summary = Summary;
    fn needs(&self) -> session::CollectorNeeds {
        session::CollectorNeeds {
            udp_stream: true,
            ip_reassembly: true,
            track_sources: true,
            ..session::CollectorNeeds::default()
        }
    }
    fn observe(
        &mut self,
        record: &FrameRecord<'_>,
        _deadline: &crate::budget::Deadline,
    ) -> Result<Vec<Event>, BoundaryError> {
        Self::observe(self, record).map_err(BoundaryError::from_error)
    }
    fn finish(
        mut self,
        run: &crate::analysis::Summary,
        deadline: &crate::budget::Deadline,
        sink: &mut dyn FnMut(Event) -> Result<(), BoundaryError>,
    ) -> Result<Summary, BoundaryError> {
        for secrets in &run.trailing_tls_secrets {
            self.append_keylog(secrets, true);
        }
        if run.input_incomplete() {
            self.mark_capture_incomplete();
        }
        Self::finish(self, deadline, sink)
    }
}

#[cfg(test)]
mod tests;
