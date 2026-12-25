// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use packetcraftr_core::budget::Deadline;
use packetcraftr_core::error::BoundaryError;
use packetcraftr_core::frame::Frame;
use packetcraftr_netio::capture;
use packetcraftr_netio::interface;
use packetcraftr_netio::link::Mode;

use super::{ClientExecutor, Pending};
use crate::Stats;
use crate::clock::Clock;
use crate::neighbor::{
    BatchItem, BatchOptions, BatchOutcome, Bounds, HostBudget, NeighborCacheKey,
};
use crate::providers::PacketProviders;
use crate::scan::discovery::{Link, Neighbor, NeighborOutcome};
use crate::target::SelectedAddress;

pub(crate) struct NeighborTarget<'a> {
    pub(crate) index: usize,
    pub(crate) target: &'a SelectedAddress,
    pub(crate) host_budget: Option<HostBudget>,
}

struct BatchMember {
    index: usize,
    target: SelectedAddress,
    host_budget: Option<HostBudget>,
}

struct NeighborBatchEntry {
    request: crate::neighbor::Request,
    host_budget: Option<HostBudget>,
    members: Vec<BatchMember>,
}

pub(crate) struct NeighborInterfaceBatch {
    entries: Vec<NeighborBatchEntry>,
}

impl NeighborInterfaceBatch {
    fn anchor_address(&self) -> IpAddr {
        self.entries[0].members[0].target.address
    }

    fn error_address(&self, error: &crate::neighbor::Error) -> IpAddr {
        error
            .target()
            .and_then(|target| {
                self.entries
                    .iter()
                    .find(|entry| entry.request.target == target)
                    .map(|entry| entry.members[0].target.address)
            })
            .unwrap_or_else(|| self.anchor_address())
    }
}

pub(crate) struct PreparedNeighborDiscovery {
    pub(crate) immediate: Vec<(usize, Neighbor)>,
    pub(crate) batches: Vec<NeighborInterfaceBatch>,
}

pub(crate) struct DiscoveryBatchOutcome {
    pub(crate) index: usize,
    pub(crate) neighbor: Option<Neighbor>,
    pub(crate) started_at: Option<Instant>,
    pub(crate) host_expired: bool,
}

pub(crate) struct ExecutedNeighborDiscoveryBatch {
    pub(crate) outcomes: Vec<DiscoveryBatchOutcome>,
    pub(crate) stats: Stats,
    pub(crate) last_sent_at: Option<Instant>,
}

#[derive(Clone, Debug)]
pub(crate) struct SilentNextHop {
    interface: Arc<str>,
    target: IpAddr,
    attempts: u32,
    request_bytes: usize,
}

impl SilentNextHop {
    pub(crate) fn into_not_found(
        self,
        captured: Vec<Frame>,
        evidence_truncated: bool,
        capture_statistics: capture::Stats,
    ) -> crate::neighbor::Error {
        crate::neighbor::Error::NotFound {
            interface: self.interface.to_string(),
            target: self.target,
            attempts: self.attempts,
            request_bytes: self.request_bytes,
            captured,
            evidence_truncated,
            capture_statistics,
        }
    }
}

pub(crate) enum NextHopBatchOutcome {
    Resolved,
    Silent(SilentNextHop),
    HostExpired,
}

pub(crate) struct NextHopMemberOutcome {
    pub(crate) index: usize,
    pub(crate) started_at: Option<Instant>,
    pub(crate) outcome: NextHopBatchOutcome,
}

pub(crate) struct PreparedNextHops {
    pub(crate) immediate: Vec<NextHopMemberOutcome>,
    pub(crate) batches: Vec<NeighborInterfaceBatch>,
}

pub(crate) struct ExecutedNextHopBatch {
    pub(crate) outcomes: Vec<NextHopMemberOutcome>,
    pub(crate) stats: Stats,
    pub(crate) last_sent_at: Option<Instant>,
    pub(crate) captured: Vec<Frame>,
    pub(crate) evidence_truncated: bool,
}

impl ExecutedNextHopBatch {
    pub(crate) fn take_silent_error(&mut self, silent: SilentNextHop) -> crate::neighbor::Error {
        silent.into_not_found(
            std::mem::take(&mut self.captured),
            self.evidence_truncated,
            self.stats.capture,
        )
    }
}

struct InterfaceGrouper {
    interface_order: HashMap<interface::Id, usize>,
    key_index: HashMap<NeighborCacheKey, (usize, usize)>,
    batches: Vec<NeighborInterfaceBatch>,
}

impl InterfaceGrouper {
    fn new() -> Self {
        Self {
            interface_order: HashMap::new(),
            key_index: HashMap::new(),
            batches: Vec::new(),
        }
    }

    fn push(&mut self, request: crate::neighbor::Request, member: BatchMember) {
        let key = NeighborCacheKey::from(&request);
        if let Some(&(batch_idx, entry_idx)) = self.key_index.get(&key) {
            let entry = &mut self.batches[batch_idx].entries[entry_idx];
            entry.host_budget = HostBudget::latest(entry.host_budget, member.host_budget);
            entry.members.push(member);
            return;
        }
        let batch_idx = match self.interface_order.get(&request.interface).copied() {
            Some(idx) => idx,
            None => {
                let idx = self.batches.len();
                self.interface_order.insert(request.interface.clone(), idx);
                self.batches.push(NeighborInterfaceBatch {
                    entries: Vec::new(),
                });
                idx
            }
        };
        let entry_idx = self.batches[batch_idx].entries.len();
        self.key_index.insert(key, (batch_idx, entry_idx));
        self.batches[batch_idx].entries.push(NeighborBatchEntry {
            request,
            host_budget: member.host_budget,
            members: vec![member],
        });
    }

    fn finish(self) -> Vec<NeighborInterfaceBatch> {
        self.batches
    }
}

impl<P: PacketProviders, K: Clock> ClientExecutor<'_, P, K> {
    pub(crate) fn prepare_neighbor_discovery(
        &mut self,
        targets: &[NeighborTarget<'_>],
        deadline: &Deadline,
    ) -> Result<PreparedNeighborDiscovery, (IpAddr, BoundaryError)> {
        let mut immediate = Vec::new();
        let mut grouper = InterfaceGrouper::new();

        for item in targets {
            let pending = self
                .pending(item.target, true, deadline)
                .map_err(|error| (item.target.address, error))?;
            let (request, plan) = match pending {
                Pending::Request(request, plan) => (request, plan),
                Pending::Unsent(outcome, interface) => {
                    immediate.push((
                        item.index,
                        Neighbor {
                            outcome,
                            interface,
                            attempts: 0,
                            observed_at: Some(self.client.wall_now()),
                        },
                    ));
                    continue;
                }
            };
            let services = self.client;
            let client = self
                .configured()
                .map_err(|error| (item.target.address, error))?;
            if let Some(mac_address) = client
                .neighbors
                .cached_with_clock(&request, &services.clock)
                .map_err(|error| (item.target.address, BoundaryError::from_error(error)))?
            {
                immediate.push((
                    item.index,
                    Neighbor {
                        outcome: NeighborOutcome::Resolved(Link {
                            address: mac_address,
                            cached: true,
                        }),
                        interface: request.interface,
                        attempts: 0,
                        observed_at: Some(services.wall_now()),
                    },
                ));
                continue;
            }
            crate::engine::preparation::authorize_neighbor_request(
                &client.policy(&services.policy),
                &request,
                &plan,
            )
            .map_err(|error| (item.target.address, BoundaryError::from_error(error)))?;

            grouper.push(
                request,
                BatchMember {
                    index: item.index,
                    target: item.target.clone(),
                    host_budget: item.host_budget,
                },
            );
        }

        Ok(PreparedNeighborDiscovery {
            immediate,
            batches: grouper.finish(),
        })
    }

    pub(crate) fn execute_neighbor_discovery_batch(
        &mut self,
        batch: NeighborInterfaceBatch,
        timeout: Duration,
        options: BatchOptions,
        deadline: &Deadline,
    ) -> Result<ExecutedNeighborDiscoveryBatch, (IpAddr, BoundaryError)> {
        let anchor_address = batch.anchor_address();
        let services = self.client;
        let bounds = Bounds {
            attempt_timeout: timeout,
            ..self.neighbors.bounds
        };
        let client = self.configured().map_err(|error| (anchor_address, error))?;
        let state = client
            .neighbors
            .single_attempt(bounds)
            .map_err(|error| (anchor_address, BoundaryError::from_error(error)))?;

        let items: Vec<BatchItem> = batch
            .entries
            .iter()
            .map(|entry| BatchItem {
                request: entry.request.clone(),
                host_budget: entry.host_budget,
            })
            .collect();

        let providers = &services.providers;
        let resolution = state
            .over_with_clock(providers.transmit(), providers.capture(), &services.clock)
            .resolve_batch(&items, options, deadline)
            .map_err(|error| {
                (
                    batch.error_address(&error),
                    BoundaryError::from_error(error),
                )
            })?;

        self.operation.spend.record_neighbors(&resolution.stats);

        let mut outcomes = Vec::new();
        for (entry, outcome) in batch.entries.into_iter().zip(resolution.outcomes) {
            match outcome {
                BatchOutcome::Resolved {
                    mac_address,
                    attempts,
                    cache_hit,
                    observed_at,
                    started_at,
                    resolved_at: _,
                } => {
                    if attempts > 0 {
                        for member in &entry.members {
                            self.requested.insert(member.target.key());
                        }
                    }
                    let observed_at = if cache_hit {
                        Some(services.wall_now())
                    } else {
                        observed_at
                    };
                    for member in entry.members {
                        outcomes.push(DiscoveryBatchOutcome {
                            index: member.index,
                            neighbor: Some(Neighbor {
                                outcome: NeighborOutcome::Resolved(Link {
                                    address: mac_address,
                                    cached: cache_hit,
                                }),
                                interface: entry.request.interface.clone(),
                                attempts,
                                observed_at,
                            }),
                            started_at,
                            host_expired: false,
                        });
                    }
                }
                BatchOutcome::Silent {
                    attempts,
                    started_at,
                    completed_at,
                    ..
                } => {
                    if attempts > 0 {
                        for member in &entry.members {
                            self.requested.insert(member.target.key());
                        }
                    }
                    for member in entry.members {
                        let expired = member
                            .host_budget
                            .and_then(|budget| budget.deadline_for(started_at))
                            .is_some_and(|hd| completed_at >= hd);
                        outcomes.push(DiscoveryBatchOutcome {
                            index: member.index,
                            neighbor: Some(Neighbor {
                                outcome: NeighborOutcome::Silent,
                                interface: entry.request.interface.clone(),
                                attempts,
                                observed_at: Some(services.wall_now()),
                            }),
                            started_at,
                            host_expired: expired,
                        });
                    }
                }
                BatchOutcome::HostExpired {
                    completed_attempts,
                    started_at,
                } => {
                    if completed_attempts > 0 {
                        for member in &entry.members {
                            self.requested.insert(member.target.key());
                        }
                    }
                    for member in entry.members {
                        let neighbor = (completed_attempts > 0).then(|| Neighbor {
                            outcome: NeighborOutcome::Silent,
                            interface: entry.request.interface.clone(),
                            attempts: completed_attempts,
                            observed_at: Some(services.wall_now()),
                        });
                        outcomes.push(DiscoveryBatchOutcome {
                            index: member.index,
                            neighbor,
                            started_at,
                            host_expired: true,
                        });
                    }
                }
            }
        }

        Ok(ExecutedNeighborDiscoveryBatch {
            outcomes,
            stats: resolution.stats,
            last_sent_at: resolution.last_sent_at,
        })
    }

    pub(crate) fn prepare_next_hops(
        &mut self,
        targets: &[NeighborTarget<'_>],
        deadline: &Deadline,
    ) -> Result<PreparedNextHops, (IpAddr, BoundaryError)> {
        if self.send.plan.link_mode == Mode::Layer3 {
            return Ok(PreparedNextHops {
                immediate: targets
                    .iter()
                    .map(|item| NextHopMemberOutcome {
                        index: item.index,
                        started_at: None,
                        outcome: NextHopBatchOutcome::Resolved,
                    })
                    .collect(),
                batches: Vec::new(),
            });
        }

        let mut immediate = Vec::new();
        let mut grouper = InterfaceGrouper::new();

        for item in targets {
            let now = self.client.now();
            if item
                .host_budget
                .is_some_and(|budget| budget.is_expired_before_start(now))
            {
                immediate.push(NextHopMemberOutcome {
                    index: item.index,
                    started_at: None,
                    outcome: NextHopBatchOutcome::HostExpired,
                });
                continue;
            }
            let item_deadline = item
                .host_budget
                .and_then(|budget| budget.deadline_for(None));
            let scoped = item_deadline
                .map(|hd| {
                    deadline
                        .for_wait(hd.saturating_duration_since(now))
                        .map_err(|error| (item.target.address, BoundaryError::from_error(error)))
                })
                .transpose()?;
            let pending =
                match self.pending(item.target, false, scoped.as_ref().unwrap_or(deadline)) {
                    Ok(pending) => pending,
                    Err(error) => {
                        if item_deadline.is_some_and(|hd| self.client.now() >= hd) {
                            immediate.push(NextHopMemberOutcome {
                                index: item.index,
                                started_at: None,
                                outcome: NextHopBatchOutcome::HostExpired,
                            });
                            continue;
                        }
                        return Err((item.target.address, error));
                    }
                };
            let Pending::Request(request, plan) = pending else {
                immediate.push(NextHopMemberOutcome {
                    index: item.index,
                    started_at: None,
                    outcome: NextHopBatchOutcome::Resolved,
                });
                continue;
            };
            let already_requested = self.requested.contains(&item.target.key());
            let services = self.client;
            let client = self
                .configured()
                .map_err(|error| (item.target.address, error))?;
            if client
                .neighbors
                .cached_with_clock(&request, &services.clock)
                .map_err(|error| (item.target.address, BoundaryError::from_error(error)))?
                .is_some()
            {
                immediate.push(NextHopMemberOutcome {
                    index: item.index,
                    started_at: None,
                    outcome: NextHopBatchOutcome::Resolved,
                });
                continue;
            }
            if already_requested {
                return Err((
                    item.target.address,
                    BoundaryError::from_error(crate::Error::UnresolvedNeighbor {
                        target: request.target,
                        interface: request.interface.name,
                    }),
                ));
            }
            crate::engine::preparation::authorize_neighbor_request(
                &client.policy(&services.policy),
                &request,
                &plan,
            )
            .map_err(|error| (item.target.address, BoundaryError::from_error(error)))?;

            grouper.push(
                request,
                BatchMember {
                    index: item.index,
                    target: item.target.clone(),
                    host_budget: item.host_budget,
                },
            );
        }

        Ok(PreparedNextHops {
            immediate,
            batches: grouper.finish(),
        })
    }

    pub(crate) fn execute_next_hop_batch(
        &mut self,
        batch: NeighborInterfaceBatch,
        max_in_flight: usize,
        probes_per_second: Option<u32>,
        deadline: &Deadline,
    ) -> Result<ExecutedNextHopBatch, (IpAddr, BoundaryError)> {
        let anchor_address = batch.anchor_address();
        let services = self.client;
        let client = self.configured().map_err(|error| (anchor_address, error))?;
        let state = client.neighbors.clone();
        let options = BatchOptions {
            max_attempts: state.max_attempts(),
            max_in_flight,
            probes_per_second,
        };
        let items: Vec<BatchItem> = batch
            .entries
            .iter()
            .map(|entry| BatchItem {
                request: entry.request.clone(),
                host_budget: entry.host_budget,
            })
            .collect();

        let providers = &services.providers;
        let resolution = state
            .over_with_clock(providers.transmit(), providers.capture(), &services.clock)
            .resolve_batch(&items, options, deadline)
            .map_err(|error| {
                (
                    batch.error_address(&error),
                    BoundaryError::from_error(error),
                )
            })?;

        self.operation.spend.record_neighbors(&resolution.stats);

        let mut outcomes = Vec::new();
        for (entry, outcome) in batch.entries.into_iter().zip(resolution.outcomes) {
            match outcome {
                BatchOutcome::Resolved {
                    attempts,
                    started_at,
                    resolved_at,
                    ..
                } => {
                    if attempts > 0 {
                        for member in &entry.members {
                            self.requested.insert(member.target.key());
                        }
                    }
                    for member in entry.members {
                        let outcome = if member
                            .host_budget
                            .and_then(|budget| budget.deadline_for(started_at))
                            .is_some_and(|hd| resolved_at >= hd)
                        {
                            NextHopBatchOutcome::HostExpired
                        } else {
                            NextHopBatchOutcome::Resolved
                        };
                        outcomes.push(NextHopMemberOutcome {
                            index: member.index,
                            started_at,
                            outcome,
                        });
                    }
                }
                BatchOutcome::Silent {
                    attempts,
                    request_bytes,
                    started_at,
                    completed_at,
                } => {
                    if attempts > 0 {
                        for member in &entry.members {
                            self.requested.insert(member.target.key());
                        }
                    }
                    let interface: Arc<str> = Arc::from(entry.request.interface.name.as_str());
                    let target = entry.request.target;
                    for member in entry.members {
                        let outcome = if member
                            .host_budget
                            .and_then(|budget| budget.deadline_for(started_at))
                            .is_some_and(|hd| completed_at >= hd)
                        {
                            NextHopBatchOutcome::HostExpired
                        } else {
                            NextHopBatchOutcome::Silent(SilentNextHop {
                                interface: Arc::clone(&interface),
                                target,
                                attempts,
                                request_bytes,
                            })
                        };
                        outcomes.push(NextHopMemberOutcome {
                            index: member.index,
                            started_at,
                            outcome,
                        });
                    }
                }
                BatchOutcome::HostExpired {
                    completed_attempts,
                    started_at,
                } => {
                    if completed_attempts > 0 {
                        for member in &entry.members {
                            self.requested.insert(member.target.key());
                        }
                    }
                    for member in entry.members {
                        outcomes.push(NextHopMemberOutcome {
                            index: member.index,
                            started_at,
                            outcome: NextHopBatchOutcome::HostExpired,
                        });
                    }
                }
            }
        }

        Ok(ExecutedNextHopBatch {
            outcomes,
            stats: resolution.stats,
            last_sent_at: resolution.last_sent_at,
            captured: resolution.captured,
            evidence_truncated: resolution.evidence_truncated,
        })
    }
}
