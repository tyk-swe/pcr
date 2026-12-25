use super::{Collector, Datagram, State};
use crate::analysis::{ScopedFlowKey, scope};
use bytes::Bytes;
use std::collections::BTreeSet;
use std::time::SystemTime;

pub(super) struct Candidate {
    number: u64,
    timestamp: SystemTime,
    flow: ScopedFlowKey,
    scope: scope::Definition,
    bytes: Bytes,
    token: [u8; 16],
    sources: Vec<u64>,
    truncated: bool,
    counted: bool,
}
impl Candidate {
    fn memory(&self) -> usize {
        512 + self.bytes.len() + self.sources.len() * 8
    }
    fn input(&self) -> Datagram<'_> {
        Datagram {
            number: self.number,
            timestamp: self.timestamp,
            flow: &self.flow,
            scope: &self.scope,
            payload: &self.bytes,
            source_frames: &self.sources,
            truncated: self.truncated,
        }
    }
}
impl Collector {
    fn unindex_reset_candidate(&mut self, scope: u32, token: [u8; 16], id: u64) {
        let key = (scope, token);
        if let Some(ids) = self.reset_candidate_tokens.get_mut(&key) {
            ids.remove(&id);
            if ids.is_empty() {
                self.reset_candidate_tokens.remove(&key);
            }
        }
    }
    fn remove_reset_candidate(&mut self, id: u64) -> Option<Candidate> {
        let candidate = self.reset_candidates.remove(&id)?;
        self.reset_candidate_expiry
            .remove(&(candidate.timestamp, id));
        self.unindex_reset_candidate(candidate.scope.id.get(), candidate.token, id);
        self.reset_memory = self.reset_memory.saturating_sub(candidate.memory());
        Some(candidate)
    }
    pub(super) fn queue_reset(&mut self, input: &Datagram<'_>, bytes: &[u8], counted: bool) {
        let Some((prefix, token)) = bytes.split_last_chunk::<16>() else {
            return;
        };
        if prefix.len() < 5 || prefix[0] & 0xc0 != 0x40 {
            return;
        }
        let size = 512usize
            .saturating_add(bytes.len())
            .saturating_add(input.source_frames.len().saturating_mul(8));
        let retained = self.memory.saturating_add(self.keylog.memory());
        if size > self.limits.max_buffered_bytes.saturating_sub(retained) {
            self.summary.buffer_limit_hits += 1;
            return;
        }
        while self.reset_candidates.len() >= self.limits.max_pending_packets
            || retained
                .saturating_add(self.reset_memory)
                .saturating_add(size)
                > self.limits.max_buffered_bytes
        {
            if !self.drop_reset() {
                break;
            }
        }
        let id = self.next_reset_id;
        self.next_reset_id += 1;
        let scope_id = input.scope.id.get();
        self.reset_candidates.insert(
            id,
            Candidate {
                number: input.number,
                timestamp: input.timestamp,
                flow: input.flow.clone(),
                scope: input.scope.clone(),
                bytes: Bytes::copy_from_slice(bytes),
                token: *token,
                sources: input.source_frames.to_vec(),
                truncated: input.truncated,
                counted,
            },
        );
        self.reset_candidate_expiry.insert((input.timestamp, id));
        self.reset_candidate_tokens
            .entry((scope_id, *token))
            .or_default()
            .insert(id);
        self.reset_memory = self.reset_memory.saturating_add(size);
    }
    pub(super) fn drop_reset(&mut self) -> bool {
        let Some(&id) = self.reset_candidates.keys().next() else {
            return false;
        };
        self.remove_reset_candidate(id);
        self.summary.buffer_limit_hits += 1;
        true
    }
    pub(super) fn expire_resets(&mut self, now: SystemTime) {
        while let Some(&(timestamp, id)) = self.reset_candidate_expiry.first() {
            if now
                .duration_since(timestamp)
                .is_ok_and(|age| age >= self.limits.idle_expiry)
            {
                self.remove_reset_candidate(id);
            } else {
                break;
            }
        }
    }
    pub(super) fn replay_cleared_resets(&mut self, owners: BTreeSet<u64>) {
        for owner in owners {
            let Some(mut state) = self.states.remove(&owner) else {
                continue;
            };
            self.replay_resets(&mut state);
            self.store(owner, state);
        }
    }
    pub(super) fn replay_resets(&mut self, state: &mut State) {
        if self.reset_candidates.is_empty() {
            return;
        }
        let scope = state.report.scope.id.get();
        let mut matched_ids = BTreeSet::new();
        for cid in &state.cids {
            if cid.retired {
                continue;
            }
            let Some(token) = cid.token else {
                continue;
            };
            if self.resets.get(&(scope, token)).is_some_and(|entries| {
                entries
                    .iter()
                    .any(|&index| index != state.report.connection)
            }) {
                continue;
            }
            if let Some(ids) = self.reset_candidate_tokens.get(&(scope, token)) {
                matched_ids.extend(ids.iter().copied());
            }
        }
        for id in matched_ids {
            let Some(candidate) = self.remove_reset_candidate(id) else {
                continue;
            };
            state.record_sources(&candidate.input(), &self.limits);
            state.report.metrics.packets += 1;
            state.report.stateless_reset = true;
            state.report.closed = true;
            self.summary.packets += 1;
            self.summary.unassociated_packets = self
                .summary
                .unassociated_packets
                .saturating_sub(u64::from(candidate.counted));
        }
    }
}
