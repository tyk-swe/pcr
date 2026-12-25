// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! The per-run plan and caller-provided options a pipeline run consumes.

use crate::analysis::reassembly::ip::OverlapPolicy;
use crate::filter::Filter;

use super::limits::Limits;

/// Required optional stages, independent of input accounting. The default
/// preserves full capture-global indexing and IP reconstruction semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    ip_reassembly: bool,
    tcp_index: bool,
    udp_index: bool,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            ip_reassembly: true,
            tcp_index: true,
            udp_index: true,
        }
    }
}

impl Plan {
    /// Derives the stages needed by a collector, its filter, and selected stream.
    /// Any collector index keeps both transports indexed because the flow ceiling
    /// and stream numbering apply to the whole capture before selection.
    pub fn for_collector(
        needs: crate::analysis::CollectorNeeds,
        filter: Option<&Filter>,
        stream: Option<crate::analysis::StreamRef>,
    ) -> Self {
        let requirements = filter.map_or_else(Default::default, Filter::requirements);
        let indexed = requirements.tcp_stream
            || requirements.udp_stream
            || needs.tcp_stream
            || needs.udp_stream
            || needs.tcp_events
            || stream.is_some();
        Self {
            ip_reassembly: indexed || needs.ip_reassembly,
            tcp_index: indexed,
            udp_index: indexed,
        }
    }

    /// Only the conversation indexes requested by compiled filters/projections,
    /// retaining IP reconstruction when needed for canonical stream numbering.
    /// IDs include reconstructed conversations before selection. Consumers use
    /// [`super::FrameRecord::physical_context`] to select and project only
    /// physical evidence; this plan does not push filters upstream.
    pub fn physical(requirements: crate::filter::Requirements) -> Self {
        Self {
            ip_reassembly: requirements.tcp_stream || requirements.udp_stream,
            tcp_index: requirements.tcp_stream,
            udp_index: requirements.udp_stream,
        }
    }
}

/// What one analysis run computes beyond dispatching matched frames.
#[derive(Clone, Debug, Default)]
pub struct Options<'a> {
    pub plan: Plan,
    /// Shared invocation ceiling; a local phase limit may tighten it.
    pub deadline: Option<std::sync::Arc<crate::budget::Deadline>>,
    /// Track contributing physical records through nested IP reconstruction.
    pub track_sources: bool,
    pub cancellation: Option<crate::budget::Cancellation>,
    /// Keeps only matching frames; compiled by the caller so filter mistakes
    /// surface before any input is read. Conversation indices are assigned
    /// before the filter runs, so `tcp.stream` and `udp.stream` resolve.
    /// This is input selection for TCP reassembly, not session presentation:
    /// IP reconstruction sees all input, but TCP and collectors see only matches.
    /// `tcp.stream == 7` preserves a conversation; `tls.sni == "example.test"`
    /// removes its ServerHello and segmented handshake bytes. Apply TLS status
    /// or SNI selection to completed sessions instead. Matching observations may
    /// first expose stream indices out of numerical order.
    pub filter: Option<&'a Filter>,
    /// Keeps only the frames of one conversation, applied with the filter
    /// and matching exactly what `tcp.stream == N` or `udp.stream == N`
    /// matches. The selected transport is indexed before selection.
    pub stream: Option<crate::analysis::StreamRef>,
    /// Inclusive capture-time bounds applied with the filter. Comparison uses
    /// the timestamp's full precision and assumes nothing about ordering, so
    /// regressing clocks still select by value. Like the filter, bounds apply
    /// after IP reconstruction and stream indexing for timestamped frames,
    /// even when they are excluded. All physical frames consume read budgets.
    /// Records without timestamps are skipped when bounds are set. Without
    /// bounds they are accepted by observation runs, but regular pipeline
    /// runs still reject them.
    pub time_bounds: Option<crate::frame::TimeBounds>,
    /// Drives bounded TCP reassembly over the matched frames and delivers
    /// its events with each record. Costs memory proportional to reordering,
    /// so commands that only count leave it off.
    pub tcp_events: bool,
    /// Deterministic policy applied when IP fragments carry conflicting bytes.
    pub ip_overlap: OverlapPolicy,
    /// Optional TLS keylog secrets used when `decrypt_tls` is enabled.
    pub keylog: Option<crate::analysis::keylog::KeyLog>,
    /// Decrypts TLS 1.2/1.3 TCP application data when matching secrets are
    /// provided via `keylog` or embedded PCAPNG Decryption Secrets Blocks.
    pub decrypt_tls: bool,
    pub limits: Limits,
}

#[derive(Clone, Copy)]
pub(super) struct ResolvedStages {
    pub(super) ip_reassembly: bool,
    pub(super) tcp_index: bool,
    pub(super) udp_index: bool,
}

impl Options<'_> {
    pub(super) fn stages(&self) -> ResolvedStages {
        let requirements = self
            .filter
            .map_or_else(Default::default, Filter::requirements);
        let transport = self.stream.map(|stream| stream.transport);
        let tcp_index = self.plan.tcp_index
            || requirements.tcp_stream
            || self.tcp_events
            || transport == Some(crate::analysis::StreamTransport::Tcp);
        let udp_index = self.plan.udp_index
            || requirements.udp_stream
            || transport == Some(crate::analysis::StreamTransport::Udp);
        ResolvedStages {
            ip_reassembly: self.plan.ip_reassembly || self.track_sources || tcp_index || udp_index,
            tcp_index,
            udp_index,
        }
    }
}
