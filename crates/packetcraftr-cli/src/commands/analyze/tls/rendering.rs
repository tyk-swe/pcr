// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::output::envelope::Published;
use std::fmt::Write as _;

use crate::output::contract::Format;

use packetcraftr_core as core;
use packetcraftr_core::analysis;
use packetcraftr_core::protocol::BuiltinProtocol;

use crate::output;

use crate::commands::retained::Retained;
use crate::errors::CliError;
use crate::invocation::StreamEncoder;
use crate::publication::emit_published;
use crate::terminal::{comma_separated, duration_text, render_optional, write_stdout_line};

use super::output::{Client, Server, Session, Summary};
use analysis::tls::{ALERT_LEVEL_FATAL, ALERT_LEVEL_WARNING};

pub(super) struct State {
    retained: Retained<Session>,
    selected: u64,
}

impl State {
    pub(super) const fn new(max_sessions: usize) -> Self {
        Self {
            retained: Retained::new(max_sessions),
            selected: 0,
        }
    }

    pub(super) const fn counts(&self) -> (u64, u64) {
        (self.selected, self.retained.omitted())
    }

    fn select(&mut self) {
        self.selected = self.selected.saturating_add(1);
    }
}

pub(super) fn render_session(
    invocation: &crate::invocation::Invocation,
    format: Format,
    session: analysis::tls::Session,
    state: &mut State,
    stream: &StreamEncoder,
) -> Result<(), CliError> {
    state.select();
    let session = Session::try_from(session).map_err(CliError::classified)?;
    match format {
        Format::Text => write_stdout_line(
            invocation,
            format_args!("{}", session_line_with(&session, stream.presentation())),
        ),
        Format::Json => {
            state.retained.push(|| session);
            Ok(())
        }
        Format::Ndjson => Ok(stream.emit_published(Published::new(
            super::output::Event::from(session),
            Vec::new(),
        ))?),
        other => other.unreachable(),
    }
}

pub(super) fn render_text(
    invocation: &crate::invocation::Invocation,
    state: &State,
    summary: &Summary,
    registry: &core::registry::Registry,
) -> Result<(), CliError> {
    if state.selected == 0 {
        match unmatched_note(summary) {
            Some(note) => write_stdout_line(invocation, format_args!("{note}"))?,
            None => render_empty(invocation, summary, registry)?,
        }
    }
    write_summary(invocation, summary)
}

pub(super) fn render_aggregate(
    invocation: &crate::invocation::Invocation,
    state: State,
    summary: Summary,
    diagnostics: Vec<packetcraftr_core::diagnostic::Diagnostic>,
) -> Result<(), CliError> {
    emit_published(
        invocation,
        output::contract::Command::Tls,
        Published::new(
            super::output::Report::from((state.retained.into_items(), summary)),
            diagnostics,
        ),
    )
}

pub(super) fn render_stream(
    summary: Summary,
    stream: &StreamEncoder,
    diagnostics: Vec<packetcraftr_core::diagnostic::Diagnostic>,
) -> Result<(), CliError> {
    Ok(stream.complete_published(Published::new(
        super::output::Event::from(summary),
        diagnostics,
    ))?)
}

fn unmatched_note(summary: &Summary) -> Option<String> {
    (summary.sessions > 0).then(|| {
        format!(
            "no session matched the selectors ({} assembled)",
            summary.sessions
        )
    })
}

fn render_empty(
    invocation: &crate::invocation::Invocation,
    summary: &Summary,
    registry: &core::registry::Registry,
) -> Result<(), CliError> {
    write_stdout_line(
        invocation,
        format_args!(
            "no TLS sessions assembled: {} frame(s) read, {} matched, {} TCP conversation(s)",
            summary.frames_read, summary.frames_matched, summary.tcp_streams,
        ),
    )?;
    let mut ports: Vec<u16> = registry
        .parent_bindings(BuiltinProtocol::Tls.as_str())
        .into_iter()
        .filter(|(parent, _)| *parent == BuiltinProtocol::Tcp.id())
        .filter_map(|(_, port)| u16::try_from(port.0).ok())
        .collect();
    ports.sort_unstable();
    ports.dedup();
    write_stdout_line(
        invocation,
        format_args!(
            "session assembly reads every TCP stream, so a handshake on any port is found; \
         the per-frame tls layer is bound to ports {} (add --tls-port PORT for another)",
            comma_separated(&ports)
        ),
    )?;
    if summary.udp_443_frames > 0 {
        write_stdout_line(
            invocation,
            format_args!(
                "note: {} UDP frame(s) on port 443 are most likely QUIC, whose handshake this command does not read",
                summary.udp_443_frames
            ),
        )?;
    }
    write_stdout_line(
        invocation,
        format_args!(
            "hint: no ClientHello was assembled, so the capture most likely starts after the handshake or does not carry one"
        ),
    )
}

fn session_line_with(session: &Session, presentation: crate::invocation::Presentation) -> String {
    if presentation.verbose {
        return session_line(session);
    }
    let mut line = format!(
        "session={} stream=tcp:{} client={} server={} status={} sni={} version={}",
        session.session,
        session.tcp_stream,
        session.client_endpoint,
        session.server_endpoint,
        session.status,
        render_optional(
            session
                .client
                .as_ref()
                .and_then(|client| client.sni.as_deref()),
            ToString::to_string
        ),
        render_optional(
            session.server.as_ref().map(version_text).as_deref(),
            ToString::to_string
        )
    );
    if !session.alerts.is_empty() {
        let _ = write!(
            line,
            " alerts={}",
            comma_separated(session.alerts.iter().map(alert_text))
        );
    }
    if session.alerts_dropped > 0 {
        let _ = write!(line, " alerts_dropped={}", session.alerts_dropped);
    }
    if let Some(reason) = &session.reason {
        let _ = write!(line, " reason={reason}");
    }
    line
}

fn session_line(session: &Session) -> String {
    let client = session.client.as_ref();
    let server = session.server.as_ref();
    let mut line = format!(
        "session={} stream=tcp:{} client={} server={} status={} sni={} version={} \
         cipher={} group={} alpn={} selected_alpn={} ja3={} ja4={} frames={}..{} rtt_ms={}",
        session.session,
        session.tcp_stream,
        session.client_endpoint,
        session.server_endpoint,
        session.status,
        render_optional(client.and_then(|client| client.sni.as_deref()), |value| {
            value.to_string()
        }),
        render_optional(server.map(version_text).as_deref(), ToString::to_string),
        render_optional(server.map(cipher_text).as_deref(), ToString::to_string),
        render_optional(server.and_then(group_text).as_deref(), ToString::to_string),
        alpn_text(client),
        render_optional(server.and_then(|server| server.alpn.as_deref()), |value| {
            value.to_string()
        }),
        render_optional(
            client.map(|client| client.ja3.as_str()),
            ToString::to_string
        ),
        render_optional(
            client.map(|client| client.ja4.as_str()),
            ToString::to_string
        ),
        session.first_frame,
        session.last_frame,
        session
            .handshake_rtt_ms
            .map_or_else(|| "none".to_owned(), |value| format!("{value:.3}")),
    );
    let _ = write!(
        line,
        " scope={} interface={} encapsulation={}",
        session.scope.id,
        render_optional(session.scope.interface, |value| value.to_string()),
        crate::commands::offline_analysis::encapsulation_text(&session.scope.encapsulation)
    );
    if session.hello_retry {
        line.push_str(" hello_retry=true");
    }
    if !session.alerts.is_empty() {
        line.push_str(" alerts=");
        line.push_str(&comma_separated(session.alerts.iter().map(alert_text)));
    }
    if session.alerts_dropped > 0 {
        let _ = write!(line, " alerts_dropped={}", session.alerts_dropped);
    }
    // Last, because the free-text reason carries spaces.
    if let Some(reason) = &session.reason {
        line.push_str(" reason=");
        line.push_str(reason);
    }
    line
}

fn write_summary(
    invocation: &crate::invocation::Invocation,
    summary: &Summary,
) -> Result<(), CliError> {
    let counts = summary.by_status;
    write_stdout_line(
        invocation,
        format_args!(
            "tls: sessions={} selected={} omitted={} evicted={}",
            summary.sessions,
            summary.sessions_selected,
            summary.sessions_omitted,
            summary.sessions_evicted,
        ),
    )?;
    write_stdout_line(
        invocation,
        format_args!(
            "  status: complete={} client_only={} retry={} alert={}",
            counts.complete, counts.client_only, counts.retry, counts.alert,
        ),
    )?;
    write_stdout_line(
        invocation,
        format_args!(
            "  issues: malformed={} gap={} truncated={}",
            counts.malformed, counts.gap, counts.truncated,
        ),
    )?;
    write_stdout_line(
        invocation,
        format_args!(
            "  traffic: tcp_streams={} buffer_limit_hits={} udp_443_frames={}",
            summary.tcp_streams, summary.buffer_limit_hits, summary.udp_443_frames,
        ),
    )?;
    write_stdout_line(
        invocation,
        format_args!(
            "  frames: frames_matched={} frames_read={}",
            summary.frames_matched, summary.frames_read,
        ),
    )?;
    write_stdout_line(
        invocation,
        format_args!(
            "  clock: regressions={} max_rollback={} max_forward_step={}",
            summary.clock.regressions,
            duration_text(summary.clock.max_regression),
            duration_text(summary.clock.max_forward_step),
        ),
    )
}

fn version_text(server: &Server) -> String {
    server.selected_version_name.map_or_else(
        || format!("0x{:04x}", server.selected_version),
        |name| name.replace(' ', ""),
    )
}

fn cipher_text(server: &Server) -> String {
    match server.cipher_suite_name {
        Some(name) => format!("0x{:04x}({name})", server.cipher_suite),
        None => format!("0x{:04x}", server.cipher_suite),
    }
}

fn group_text(server: &Server) -> Option<String> {
    let group = server.key_share_group?;
    Some(
        server
            .key_share_group_name
            .map_or_else(|| format!("0x{group:04x}"), ToOwned::to_owned),
    )
}

fn alpn_text(client: Option<&Client>) -> String {
    match client {
        Some(client) if !client.alpn.is_empty() => comma_separated(&client.alpn),
        _ => "none".to_owned(),
    }
}

fn alert_text(alert: &super::output::Alert) -> String {
    let level = match alert.level {
        ALERT_LEVEL_WARNING => "warning".to_owned(),
        ALERT_LEVEL_FATAL => "fatal".to_owned(),
        level => level.to_string(),
    };
    match alert.description_name {
        Some(name) => format!("{level}:{name}"),
        None => format!("{level}:{}", alert.description),
    }
}
