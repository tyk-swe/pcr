// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;
use std::time::{Duration, Instant};

use packetcraftr_core::budget::{Deadline, POLL_INTERVAL};
use packetcraftr_netio::tcp::{self, Provider};

use super::super::adaptive::Ceilings;
use super::super::discovery::Sweep;
use super::super::error::duration_limit;
use super::super::report::RttAccumulator;
use super::super::{Error, Request, Stage};
use super::accounting::{Progress, record};
use super::attempts::{Active, Connector, connect_outcome, settle_active};
use super::planning::{StagePlan, planned};
use super::{Event, ProbeEvidence, Report, Stats, execution, invalid};
use crate::client::admission::approve_operation;
use crate::clock::Clock;
use crate::policy::{Authorizer, Operation, SocketOperation};
use crate::probe::enforce_deadline;
use crate::providers::{TargetProviders, TcpOf, TcpProviders};
use crate::target::ResolveTarget;
use crate::{Client, Sink};

impl<P: TargetProviders + TcpProviders, K: Clock> Client<P, K> {
    pub(crate) fn scan_connect_in<S>(
        &self,
        request: Request,
        sink: S,
        operation: &crate::engine::operation::Operation,
    ) -> Result<Report, Error>
    where
        S: Sink<Event, Ack = ()>,
    {
        let policy = operation.policy(&self.policy);
        let mut admission = crate::client::admission::Admission::new(
            std::borrow::Cow::Owned(policy),
            self.providers.resolver(),
            operation.admitted_at,
        );
        let started = self.now();
        let mut deadline = operation.deadline(self, request.limits.max_duration);
        let mut publish = crate::engine::execution::publisher(sink, Error::from, |source| {
            Error::Output { source }
        })?;
        run(
            Context {
                request: &request,
                authorizer: &mut admission,
                provider: &Arc::new(TcpOf(Arc::clone(&self.providers))),
                clock: &self.clock,
                deadline: &mut deadline,
                started,
                spend: operation.spend.clone(),
            },
            |probe, deadline| publish(Event::Probe(probe), deadline),
        )
    }
}

pub(super) struct Context<'a, Q, A, C> {
    request: &'a Request,
    authorizer: &'a mut A,
    provider: &'a Arc<Q>,
    clock: &'a C,
    deadline: &'a mut Deadline,
    started: Instant,
    spend: crate::engine::operation::SpendLedger,
}

pub(super) fn run<Q, A, C, F>(context: Context<'_, Q, A, C>, mut emit: F) -> Result<Report, Error>
where
    Q: Provider + 'static,
    Q::Stream: 'static,
    A: Authorizer + ResolveTarget,
    C: Clock,
    F: FnMut(ProbeEvidence, &Deadline) -> Result<(), Error>,
{
    let Context {
        request,
        authorizer,
        provider,
        clock,
        deadline,
        started,
        spend,
    } = context;
    enforce_deadline::<Error>(deadline)?;
    let (targets, planned) = planned(
        request,
        authorizer,
        deadline,
        std::mem::size_of::<Active<Q::Stream>>(),
    )?;
    let budget = tcp::ConnectBudget::new(request.max_in_flight);
    let mut connector = Connector {
        request,
        authorizer,
        provider,
        budget: &budget,
        clock,
        deadline,
        spend,
    };
    let mut controller = request.adaptive.map(|config| {
        super::super::adaptive::Controller::new(config, request.timeout, request.max_in_flight)
    });
    let mut progress = Progress {
        stats: Stats::default(),
        rtt: RttAccumulator::default(),
        evidence_bytes: 0,
        next_start: clock.now(),
        peak: 0,
        retries: 0,
        discovery: Vec::new(),
    };
    let options = &request.discovery;
    let mut sweep = Sweep::new(&targets, options.mode, options.unresponsive);
    let discovery = StagePlan::new(request, &planned, Stage::Discovery, &targets, 0)?;
    let scan_sequence = discovery.count as u64;
    run_stage(
        &mut connector,
        &discovery,
        &mut progress,
        &mut emit,
        controller.as_mut(),
    )?;
    sweep.observe_all(progress.discovery.drain(..))?;
    let discovered = sweep.finish_discovery(controller.as_ref());
    let scanned = discovered.scan_targets();
    let scan = StagePlan::new(request, &planned, Stage::Scan, &scanned, scan_sequence)?;
    run_stage(
        &mut connector,
        &scan,
        &mut progress,
        &mut emit,
        controller.as_mut(),
    )?;
    let hosts = discovered.finish_scan(controller.as_ref());
    enforce_deadline::<Error>(connector.deadline)?;
    let Progress {
        mut stats,
        rtt,
        evidence_bytes,
        peak,
        retries,
        ..
    } = progress;
    stats.elapsed = clock.now().saturating_duration_since(started);
    stats.rtt = rtt.finish();
    stats.retained_evidence_bytes = evidence_bytes;
    let ceilings = Ceilings {
        operation: Some(budget.capacity()),
        process: Some(tcp::MAX_PENDING_CONNECTIONS),
    };
    let scheduling = match controller {
        Some(controller) => controller.finish(ceilings),
        None => super::super::adaptive::fixed_scheduling(ceilings, peak, retries),
    };
    Ok(Report {
        target: request.targets.to_string(),
        resolved_addresses: targets.iter().map(|target| target.address).collect(),
        hosts,
        diagnostics: planned.diagnostics,
        planned_duration: planned.planned_duration,
        stats,
        scheduling,
    })
}

fn run_stage<Q, A, C, F>(
    connector: &mut Connector<'_, Q, A, C>,
    stage: &StagePlan<'_>,
    progress: &mut Progress,
    emit: &mut F,
    controller: Option<&mut super::super::adaptive::Controller>,
) -> Result<(), Error>
where
    Q: Provider + 'static,
    Q::Stream: 'static,
    A: Authorizer + ResolveTarget,
    C: Clock,
    F: FnMut(ProbeEvidence, &Deadline) -> Result<(), Error>,
{
    if let Some(controller) = controller {
        return run_stage_adaptive(connector, stage, progress, emit, controller);
    }
    let request = connector.request;
    let clock = connector.clock;
    let mut active: Vec<Active<Q::Stream>> = Vec::new();
    let effective = request.max_in_flight.min(tcp::MAX_PENDING_CONNECTIONS);
    let mut next = 0usize;
    while next < stage.count || !active.is_empty() {
        enforce_deadline::<Error>(connector.deadline)?;
        let observed = connector.budget.epoch();
        let mut admission_held = false;
        while next < stage.count && active.len() < effective && clock.now() >= progress.next_start {
            let Some(admitted) = connector.admit_next(stage, next)? else {
                admission_held = true;
                break;
            };
            active.push(admitted);
            progress.peak = progress.peak.max(active.len());
            progress.stats.connections_scheduled += 1;
            next += 1;
            progress.next_start = clock
                .now()
                .checked_add(stage.delay)
                .ok_or_else(|| invalid("rate", 0, "pacing deadline overflow"))?;
        }
        let mut index = 0;
        while index < active.len() {
            enforce_deadline::<Error>(connector.deadline)?;
            let Some((_, probe)) = settle_active(&mut active, index, clock.now())? else {
                index += 1;
                continue;
            };
            record(request, progress, &probe)?;
            emit(probe, connector.deadline)?;
        }
        if next < stage.count || !active.is_empty() {
            let now = clock.now();
            let sequence = stage.first_sequence + next as u64;
            let remaining = connector
                .deadline
                .remaining()
                .map_err(|error| duration_limit(sequence, error))?;
            let mut wait = remaining;
            if next < stage.count && active.len() < effective && !admission_held {
                wait = wait.min(progress.next_start.saturating_duration_since(now));
            }
            for entry in &active {
                wait = wait.min((entry.started + entry.timeout).saturating_duration_since(now));
            }
            if admission_held {
                wait = wait.min(POLL_INTERVAL);
            }
            if wait.is_zero() && remaining.is_zero() {
                connector
                    .deadline
                    .bounded_timeout(Duration::MAX)
                    .map_err(|error| duration_limit(sequence, error))?;
            }
            let mode = wait_mode(
                !active.is_empty(),
                admission_held,
                connector.budget,
                observed,
            );
            wait_for_progress(
                connector.budget,
                clock,
                connector.deadline,
                wait,
                mode,
                sequence,
            )?;
        }
    }
    Ok(())
}

fn run_stage_adaptive<Q, A, C, F>(
    connector: &mut Connector<'_, Q, A, C>,
    stage: &StagePlan<'_>,
    progress: &mut Progress,
    emit: &mut F,
    controller: &mut super::super::adaptive::Controller,
) -> Result<(), Error>
where
    Q: Provider + 'static,
    Q::Stream: 'static,
    A: Authorizer + ResolveTarget,
    C: Clock,
    F: FnMut(ProbeEvidence, &Deadline) -> Result<(), Error>,
{
    let (request, provider, budget, clock, spend) = (
        connector.request,
        connector.provider,
        connector.budget,
        connector.clock,
        connector.spend.clone(),
    );
    let authorizer = &mut *connector.authorizer;
    let deadline = &mut *connector.deadline;
    let mut work = controller.open_stage(
        stage.targets,
        stage.ports.len(),
        request.attempts,
        stage.first_sequence,
        clock.now(),
    );
    let mut active: Vec<Active<Q::Stream>> = Vec::new();
    loop {
        enforce_deadline::<Error>(deadline)?;
        let observed = budget.epoch();
        let mut index = 0;
        let mut settled = Vec::new();
        while index < active.len() {
            enforce_deadline::<Error>(deadline)?;
            let Some((entry, probe)) = settle_active(&mut active, index, clock.now())? else {
                index += 1;
                continue;
            };
            if let Some(selection) = entry.selection {
                if probe.attempted {
                    controller.note_attempted(selection);
                } else {
                    controller.mark_incomplete(selection.host);
                }
                settled.push((selection, connect_outcome(&probe)));
            }
            record(request, progress, &probe)?;
            emit(probe, deadline)?;
        }
        let settled_at = clock.now();
        for (selection, outcome) in settled {
            controller.settle(&mut work, selection, outcome, settled_at);
        }
        if work.done() && active.is_empty() {
            return Ok(());
        }
        let now = clock.now();
        let remaining = deadline
            .remaining()
            .map_err(|error| duration_limit(0_u64, error))?;
        let operation_end = now
            .checked_add(remaining)
            .ok_or_else(|| invalid("rate", 0, "pacing deadline overflow"))?;
        let capacity = controller
            .window()
            .min(request.max_in_flight.min(tcp::MAX_PENDING_CONNECTIONS))
            .saturating_sub(active.len());
        let wave = controller.select(&mut work, now, operation_end, capacity);
        let mut admission_held = false;
        let mut paced_until: Option<Instant> = None;
        for mut selection in wave.selections {
            if clock.now() >= selection.host_deadline {
                controller.mark_incomplete(selection.host);
                controller.settle(
                    &mut work,
                    selection,
                    super::super::adaptive::Outcome::Omitted,
                    clock.now(),
                );
                continue;
            }
            if clock.now() < progress.next_start {
                paced_until = Some(progress.next_start);
                break;
            }
            let (endpoint, scope) =
                stage.endpoint(selection.slot * stage.ports.len() + selection.endpoint);
            let sequence = selection.sequence;
            let final_endpoints = [endpoint];
            let operation = SocketOperation::new(&final_endpoints, *stage.limits)
                .map_err(|source| execution(sequence, source))?;
            approve_operation::<_, Error>(authorizer, Operation::Socket(operation), deadline)?;
            let now = clock.now();
            let host_remaining = selection.host_deadline.saturating_duration_since(now);
            if host_remaining.is_zero() {
                controller.mark_incomplete(selection.host);
                controller.settle(
                    &mut work,
                    selection,
                    super::super::adaptive::Outcome::Omitted,
                    clock.now(),
                );
                continue;
            }
            if let Some(ready_at) = controller.host_gap_ready_at(selection.host, now) {
                paced_until = Some(ready_at);
                break;
            }
            let timeout = deadline
                .bounded_timeout(selection.timeout)
                .map_err(|error| duration_limit(sequence, error))?
                .min(host_remaining);
            selection.host_limited = selection.host_limited || timeout < selection.timeout;
            let admitted = clock.now();
            let scheduled_at = clock.wall_now();
            let pending =
                match budget.start(Arc::clone(provider), endpoint, &deadline.for_wait(timeout)?) {
                    Ok(pending) => pending,
                    Err(tcp::Error::Capacity { .. }) => {
                        admission_held = true;
                        break;
                    }
                    Err(source) => return Err(execution(sequence, source)),
                };
            spend.record_traffic(1, 0);
            controller.admitted(&mut work, selection);
            controller.commit_attempt(&mut work, selection, admitted);
            active.push(Active {
                pending,
                sequence,
                stage: stage.stage,
                endpoint,
                scope,
                attempt: selection.attempt,
                started: admitted,
                scheduled_at,
                timeout,
                selection: Some(selection),
            });
            progress.stats.connections_scheduled += 1;
            progress.peak = progress.peak.max(active.len());
            controller.observe_active(active.len());
            progress.next_start = clock
                .now()
                .checked_add(stage.delay)
                .ok_or_else(|| invalid("rate", 0, "pacing deadline overflow"))?;
        }
        if work.done() && active.is_empty() {
            return Ok(());
        }
        let now = clock.now();
        let remaining = deadline
            .remaining()
            .map_err(|error| duration_limit(stage.first_sequence, error))?;
        let mut wait = remaining;
        if let Some(ready) = wave.next_ready {
            wait = wait.min(ready.saturating_duration_since(now));
        }
        if let Some(ready) = paced_until {
            wait = wait.min(ready.saturating_duration_since(now));
        }
        for entry in &active {
            wait = wait.min((entry.started + entry.timeout).saturating_duration_since(now));
        }
        if admission_held && !wave.done {
            wait = if wait.is_zero() {
                remaining.min(POLL_INTERVAL)
            } else {
                wait.min(POLL_INTERVAL)
            };
        }
        if wait.is_zero() && remaining.is_zero() {
            deadline
                .bounded_timeout(Duration::MAX)
                .map_err(|error| duration_limit(stage.first_sequence, error))?;
        }
        let mode = wait_mode(!active.is_empty(), admission_held, budget, observed);
        wait_for_progress(budget, clock, deadline, wait, mode, stage.first_sequence)?;
    }
}

#[derive(Clone, Copy)]
enum WaitMode {
    Budget(u64),
    Contended,
    Pacing,
}

fn wait_mode(
    has_active: bool,
    admission_held: bool,
    budget: &tcp::ConnectBudget,
    observed: u64,
) -> WaitMode {
    if admission_held && budget.has_capacity() {
        WaitMode::Contended
    } else if has_active || admission_held {
        WaitMode::Budget(observed)
    } else {
        WaitMode::Pacing
    }
}

fn wait_for_progress<C: Clock>(
    budget: &tcp::ConnectBudget,
    clock: &C,
    deadline: &mut Deadline,
    wait: Duration,
    mode: WaitMode,
    sequence: u64,
) -> Result<(), Error> {
    if wait.is_zero() {
        return Ok(());
    }
    deadline.start_accounting(Duration::ZERO)?;
    match (clock.is_realtime(), mode) {
        (true, WaitMode::Budget(observed)) => {
            budget.wait_change(observed, wait, deadline);
            Ok(())
        }
        (true, WaitMode::Contended | WaitMode::Pacing) | (false, WaitMode::Pacing) => {
            clock.sleep(wait, deadline).map_err(|source| Error::Clock {
                sequence,
                source: Box::new(source),
            })
        }
        (false, WaitMode::Budget(_) | WaitMode::Contended) => clock
            .sleep(wait.min(Duration::from_millis(1)), deadline)
            .map_err(|source| Error::Clock {
                sequence,
                source: Box::new(source),
            }),
    }
}

#[cfg(test)]
mod tests;
