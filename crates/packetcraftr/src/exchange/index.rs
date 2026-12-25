// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::ops::Range;

use packetcraftr_core::{
    packet::Packet,
    protocol::identity::{self, Identity},
    registry::{MatcherIdentity, Registry},
};

#[derive(Default)]
pub(super) struct CandidateIndex {
    buckets: HashMap<Identity, Vec<usize>>,
    fallback: Vec<usize>,
    indexed: usize,
}

pub(super) enum Candidates<'a> {
    All(Range<usize>),
    Slice(&'a [usize]),
    Owned(Vec<usize>),
}

pub(super) enum CandidateIter<'a> {
    Range(Range<usize>),
    Slice(std::slice::Iter<'a, usize>),
}

impl Iterator for CandidateIter<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Range(range) => range.next(),
            Self::Slice(slice) => slice.next().copied(),
        }
    }
}

impl Candidates<'_> {
    pub(super) fn iter(&self) -> CandidateIter<'_> {
        match self {
            Self::All(range) => CandidateIter::Range(range.clone()),
            Self::Slice(slice) => CandidateIter::Slice(slice.iter()),
            Self::Owned(indices) => CandidateIter::Slice(indices.iter()),
        }
    }
}

impl CandidateIndex {
    pub(super) fn len(&self) -> usize {
        self.indexed
    }

    pub(super) fn push(&mut self, packet: &Packet, registry: &Registry) {
        let index = self.indexed;
        self.indexed += 1;

        let keys = packet
            .iter()
            .filter_map(|layer| registry.matcher_identity(layer.protocol_id().as_str()))
            .all(|identity| identity == MatcherIdentity::Builtin)
            .then(|| identity::request(packet))
            .flatten();

        match keys {
            Some([first, second]) => {
                self.buckets.entry(first).or_default().push(index);
                if second != first {
                    self.buckets.entry(second).or_default().push(index);
                }
            }
            None => {
                self.fallback.push(index);
            }
        }
    }

    pub(super) fn lookup(&self, response: &Packet) -> Candidates<'_> {
        let Some(keys) = identity::response(response) else {
            return Candidates::All(0..self.indexed);
        };
        if keys.is_empty() {
            return Candidates::Slice(&self.fallback);
        }

        let mut single_bucket: Option<&[usize]> = None;
        let mut combined: Option<Vec<usize>> = None;

        for key in keys {
            let Some(bucket) = self.buckets.get(&key) else {
                continue;
            };
            if let Some(indices) = &mut combined {
                indices.extend_from_slice(bucket);
            } else if let Some(first) = single_bucket {
                let mut indices =
                    Vec::with_capacity(self.fallback.len() + first.len() + bucket.len());
                indices.extend_from_slice(&self.fallback);
                indices.extend_from_slice(first);
                indices.extend_from_slice(bucket);
                combined = Some(indices);
            } else {
                single_bucket = Some(bucket.as_slice());
            }
        }

        if let Some(mut indices) = combined {
            indices.sort_unstable();
            indices.dedup();
            return Candidates::Owned(indices);
        }

        match (single_bucket, self.fallback.is_empty()) {
            (None, _) => Candidates::Slice(&self.fallback),
            (Some(bucket), true) => Candidates::Slice(bucket),
            (Some(bucket), false) => {
                let mut indices = Vec::with_capacity(self.fallback.len() + bucket.len());
                indices.extend_from_slice(&self.fallback);
                indices.extend_from_slice(bucket);
                indices.sort_unstable();
                indices.dedup();
                Candidates::Owned(indices)
            }
        }
    }
}

#[cfg(test)]
mod tests;
