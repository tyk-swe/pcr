// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::time::Instant;

use packetcraftr_core::error::BoundaryError;

use crate::clock::Clock;
use crate::neighbor::BatchOptions;
use crate::probe::enforce_deadline;
use crate::providers::PacketProviders;
use crate::scan::Error;
use crate::scan::discovery::{self, Composer};
use crate::scan::executor::{NeighborInterfaceBatch, NeighborTarget, NextHopBatchOutcome};
use crate::target::SelectedAddress;

use super::Prober;
use super::Scheduler;
use super::pipelined::add_stats;

/// Returns `target`'s host without starting it, or `Err(())` when it has
/// already expired. A host starts when its interface batch does, so an earlier
/// interface's batch never spends a later one's host timeout.
fn unexpired_host(
    scheduler: &mut Scheduler,
    target: &SelectedAddress,
    now: Instant,
) -> Result<Option<usize>, ()> {
    let host = scheduler.host_index(target);
    if scheduler.host_expired(host, now) {
        return Err(());
    }
    Ok(host)
}

fn start_batch_hosts(
    scheduler: &mut Scheduler,
    hosts: &[Option<usize>],
    batch: &mut NeighborInterfaceBatch,
    now: Instant,
) {
    batch.start_hosts(|index| {
        scheduler.host_started(hosts[index], now);
        host_deadline_at(scheduler, hosts[index], now)
    });
}

fn host_deadline_at(scheduler: &Scheduler, host: Option<usize>, now: Instant) -> Option<Instant> {
    let remaining = scheduler.host_remaining(host, now)?;
    now.checked_add(remaining)
}

/// Resolves each target's link address in batched per-interface waves over one
/// shared capture session per interface, then records outcomes in original
/// target selection order.
///
/// Returns the targets a frame can still be sent to: a target whose own
/// resolution stayed silent accepts nothing, so later stages skip it.
pub(super) fn discover_neighbors<P: PacketProviders, K: Clock>(
    prober: &mut Prober<'_, '_, P, K>,
    targets: &[SelectedAddress],
    composer: &mut Composer,
    stats: &mut crate::Stats,
    scheduler: &mut Scheduler,
) -> Result<Vec<bool>, Error> {
    let request = prober.request;
    let mut sendable = vec![true; targets.len()];
    let mut hosts: Vec<Option<usize>> = vec![None; targets.len()];
    let mut active_targets = Vec::with_capacity(targets.len());

    for (index, target) in targets.iter().enumerate() {
        let now = prober.clock.now();
        let Ok(host) = unexpired_host(scheduler, target, now) else {
            sendable[index] = false;
            continue;
        };
        hosts[index] = host;
        active_targets.push(NeighborTarget {
            index,
            target,
            host_deadline: host_deadline_at(scheduler, host, now),
        });
    }

    if active_targets.is_empty() {
        return Ok(sendable);
    }

    let prepared = prober
        .executor
        .prepare_neighbor_discovery(&active_targets, prober.deadline)
        .map_err(|(address, source)| Error::Neighbor { address, source })?;

    let mut outcomes: Vec<Option<discovery::Neighbor>> = vec![None; targets.len()];

    let options = BatchOptions {
        max_attempts: request.attempts,
        max_in_flight: request.max_in_flight.max(1),
        probes_per_second: request.probes_per_second,
    };

    for mut batch in prepared.batches {
        start_batch_hosts(scheduler, &hosts, &mut batch, prober.clock.now());
        prober.settle(stats)?;
        enforce_deadline::<Error>(prober.deadline)?;
        let executed = prober
            .executor
            .execute_neighbor_discovery_batch(batch, request.timeout, options, prober.deadline)
            .map_err(|(address, source)| Error::Neighbor { address, source })?;
        enforce_deadline::<Error>(prober.deadline)?;
        add_stats(stats, &executed.stats, 0)?;
        if executed.stats.packets_attempted > 0 {
            prober.owed.owe(1, executed.last_sent_at);
        }
        let now = prober.clock.now();
        for item in executed.outcomes {
            if item.host_expired {
                let _ = scheduler.host_expired(hosts[item.index], now);
            }
            outcomes[item.index] = item.neighbor;
        }
    }

    let now = prober.clock.now();
    for (index, neighbor) in prepared.immediate {
        scheduler.host_started(hosts[index], now);
        outcomes[index] = Some(neighbor);
    }

    for (index, outcome) in outcomes.into_iter().enumerate() {
        match outcome {
            Some(neighbor) => {
                sendable[index] = !matches!(neighbor.outcome, discovery::NeighborOutcome::Silent);
                composer.neighbor(index, neighbor);
            }
            None => sendable[index] = false,
        }
    }

    Ok(sendable)
}

pub(super) enum ReachOutcome {
    Resolved,
    Silent(BoundaryError),
    HostExpired,
}

/// Resolves the next hops of `targets` in batched per-interface waves,
/// deduplicating shared gateways by neighbor cache key, before the stage arms
/// any probe capture. Returns one outcome per target in input order.
pub(super) fn reach_next_hops<P: PacketProviders, K: Clock>(
    prober: &mut Prober<'_, '_, P, K>,
    targets: &[SelectedAddress],
    stats: &mut crate::Stats,
    sequence: u64,
    scheduler: &mut Scheduler,
) -> Result<Vec<ReachOutcome>, Error> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let mut outcomes: Vec<Option<ReachOutcome>> = (0..targets.len()).map(|_| None).collect();
    let mut hosts: Vec<Option<usize>> = vec![None; targets.len()];
    let mut active_targets = Vec::with_capacity(targets.len());

    for (index, target) in targets.iter().enumerate() {
        let now = prober.clock.now();
        let Ok(host) = unexpired_host(scheduler, target, now) else {
            outcomes[index] = Some(ReachOutcome::HostExpired);
            continue;
        };
        hosts[index] = host;
        active_targets.push(NeighborTarget {
            index,
            target,
            host_deadline: host_deadline_at(scheduler, host, now),
        });
    }

    if !active_targets.is_empty() {
        let prepared = prober
            .executor
            .prepare_next_hops(&active_targets, prober.deadline)
            .map_err(|(address, source)| Error::Neighbor { address, source })?;

        let max_in_flight = prober.request.max_in_flight.max(1);
        let probes_per_second = prober.request.probes_per_second;

        for mut batch in prepared.batches {
            start_batch_hosts(scheduler, &hosts, &mut batch, prober.clock.now());
            prober.settle(stats)?;
            enforce_deadline::<Error>(prober.deadline)?;
            let mut executed = prober
                .executor
                .execute_next_hop_batch(batch, max_in_flight, probes_per_second, prober.deadline)
                .map_err(|(address, source)| Error::Neighbor { address, source })?;
            enforce_deadline::<Error>(prober.deadline)?;
            add_stats(stats, &executed.stats, sequence)?;
            if executed.stats.packets_attempted > 0 {
                prober.owed.owe(1, executed.last_sent_at);
            }
            let now = prober.clock.now();
            for (index, outcome) in std::mem::take(&mut executed.outcomes) {
                outcomes[index] = Some(match outcome {
                    NextHopBatchOutcome::Resolved => ReachOutcome::Resolved,
                    NextHopBatchOutcome::Silent(silent) => ReachOutcome::Silent(
                        BoundaryError::from_error(executed.take_silent_error(silent)),
                    ),
                    NextHopBatchOutcome::HostExpired => {
                        let _ = scheduler.host_expired(hosts[index], now);
                        ReachOutcome::HostExpired
                    }
                });
            }
        }

        let now = prober.clock.now();
        for (index, outcome) in prepared.immediate {
            scheduler.host_started(hosts[index], now);
            outcomes[index] = Some(match outcome {
                NextHopBatchOutcome::Resolved => ReachOutcome::Resolved,
                NextHopBatchOutcome::Silent(silent) => {
                    ReachOutcome::Silent(BoundaryError::from_error(silent.into_not_found(
                        Vec::new(),
                        false,
                        packetcraftr_netio::capture::Stats::default(),
                    )))
                }
                NextHopBatchOutcome::HostExpired => {
                    let _ = scheduler.host_expired(hosts[index], now);
                    ReachOutcome::HostExpired
                }
            });
        }
    }

    Ok(outcomes
        .into_iter()
        .map(|outcome| outcome.unwrap_or(ReachOutcome::Resolved))
        .collect())
}
