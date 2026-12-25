// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

mod encoder;

pub(crate) use encoder::{Presentation, StreamEncoder};

use crate::{
    errors::CliError,
    output::{contract::Format, envelope::Envelope},
    resources::Diagnostics,
};
use packetcraftr_core::budget::{Cancellation, Cancelled, Deadline, Interrupted};
use std::{
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// One command's stop conditions. Consumers that only read inputs or run
/// bounded work take this without the command's output state.
#[derive(Clone, Debug)]
pub(crate) struct Control {
    pub(crate) deadline: Option<Arc<Deadline>>,
    pub(crate) cancellation: Cancellation,
}

impl Control {
    pub(crate) fn new(duration: Option<Duration>, cancellation: Cancellation) -> Self {
        let deadline = duration.map(|duration| {
            Arc::new(Deadline::new(duration).with_cancellation(Some(cancellation.clone())))
        });
        Self {
            deadline,
            cancellation,
        }
    }

    /// Terminal error cleanup is allowed after the execution/publication ceiling.
    pub(crate) fn terminal() -> Self {
        Self {
            deadline: None,
            cancellation: Cancellation::default(),
        }
    }

    pub(crate) fn io_control(&self) -> Arc<Deadline> {
        self.deadline.clone().unwrap_or_else(|| {
            Arc::new(
                Deadline::new(Duration::MAX).with_cancellation(Some(self.cancellation.clone())),
            )
        })
    }

    pub(crate) fn check_cancelled(&self) -> Result<(), Cancelled> {
        self.cancellation.check()
    }

    pub(crate) fn check_interrupted(&self) -> Result<(), Interrupted> {
        self.check_cancelled()?;
        if let Some(deadline) = &self.deadline {
            deadline.enforce()?;
        }
        Ok(())
    }

    pub(crate) fn check(&self) -> Result<(), CliError> {
        self.check_interrupted().map_err(CliError::classified)
    }

    pub(crate) fn passive_lookup(&self) -> Deadline {
        Deadline::new(packetcraftr::deadline::PASSIVE_LOOKUP_TIMEOUT)
            .with_parent(self.deadline.clone())
            .with_cancellation(Some(self.cancellation.clone()))
    }
}

/// One command's output, stop conditions, and optional resource diagnostics.
/// Clones passed to workers share these bounds and diagnostics, never ambient state.
#[derive(Clone)]
pub(crate) struct Invocation {
    pub(crate) format: Format,
    pub(crate) output: StreamEncoder,
    pub(crate) control: Control,
    pub(crate) diagnostics: Option<Arc<Diagnostics>>,
    json_attempted: Arc<AtomicBool>,
    stdout_batch: Option<Arc<Mutex<Vec<u8>>>>,
}

impl Invocation {
    pub(crate) fn new(
        format: Format,
        output: StreamEncoder,
        duration: Option<Duration>,
        cancellation: Cancellation,
        diagnostics: Option<Arc<Diagnostics>>,
    ) -> Self {
        Self {
            format,
            output,
            control: Control::new(duration, cancellation),
            diagnostics,
            json_attempted: Arc::new(AtomicBool::new(false)),
            stdout_batch: None,
        }
        .configure_output()
    }

    pub(crate) fn with_stdout_batch(&self) -> Self {
        Self {
            stdout_batch: Some(Arc::default()),
            ..self.clone()
        }
    }

    pub(crate) fn stdout_batch(&self) -> Option<MutexGuard<'_, Vec<u8>>> {
        self.stdout_batch
            .as_ref()
            .map(|batch| batch.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn with_output(mut self, output: StreamEncoder) -> Self {
        self.output = output;
        self.configure_output()
    }

    fn configure_output(mut self) -> Self {
        let output = self.output.with_control(self.control.io_control());
        self.output = match &self.diagnostics {
            Some(diagnostics) => {
                let diagnostics = diagnostics.clone();
                output.with_resource_diagnostics(move || diagnostics.snapshot())
            }
            None => output,
        };
        self
    }

    /// Terminal error cleanup is allowed after the execution/publication ceiling.
    pub(crate) fn terminal(&self) -> Self {
        Self {
            control: Control::terminal(),
            output: self.output.clone().terminal(),
            ..self.clone()
        }
    }

    pub(crate) fn check_interrupted(&self) -> Result<(), Interrupted> {
        self.control.check_interrupted()
    }

    pub(crate) fn check(&self) -> Result<(), CliError> {
        self.control.check()
    }

    pub(crate) fn require_text(&self, subject: &str) -> Result<(), CliError> {
        if self.format != Format::Text {
            return Err(CliError::new(
                packetcraftr_core::error::Kind::Usage,
                format!("{subject} prints text only, not --output {}", self.format),
            ));
        }
        Ok(())
    }

    pub(crate) fn json_attempted(&self) -> bool {
        self.json_attempted.load(Ordering::Relaxed)
    }

    /// An aggregate invocation may publish only one JSON document, even after failure.
    pub(crate) fn begin_json(&self) -> Result<(), CliError> {
        if self.json_attempted.swap(true, Ordering::Relaxed) {
            return Err(CliError::new(
                packetcraftr_core::error::Kind::Internal,
                "JSON output publication was already attempted",
            ));
        }
        Ok(())
    }

    pub(crate) fn passive_lookup(&self) -> Deadline {
        self.control.passive_lookup()
    }

    pub(crate) fn decorate<T>(&self, envelope: Envelope<T>) -> Envelope<T> {
        match &self.diagnostics {
            Some(diagnostics) => envelope.with_resources(diagnostics.snapshot()),
            None => envelope,
        }
    }

    pub(crate) fn register_runtime(
        &self,
        name: &'static str,
        runtime: &packetcraftr::runtime::Runtime,
    ) {
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.register_runtime(name, runtime);
        }
    }

    /// A single-worker runtime for this invocation's output writer, reported
    /// in its resource diagnostics.
    pub(crate) fn output_writer_runtime(&self) -> packetcraftr::runtime::Runtime {
        let runtime = packetcraftr::runtime::Runtime::new(1)
            .expect("a capacity of one is within the ceiling");
        self.register_runtime("output_writer", &runtime);
        runtime
    }

    pub(crate) fn stream_index_needed(&self, needed: bool) {
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.stream_index_needed(needed);
        }
    }

    pub(crate) fn apply_scope(&self, scope: &packetcraftr::policy::Scope) {
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.apply_scope(scope.max_packets, scope.max_bytes);
        }
    }
}

impl std::fmt::Debug for Invocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invocation")
            .field("format", &self.format)
            .field("deadline", &self.control.deadline)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::contract::Command;
    use packetcraftr_core::error::Kind;

    fn invocation_with_format(format: Format) -> Invocation {
        Invocation::new(
            format,
            StreamEncoder::new(Command::Build, std::io::sink()),
            None,
            Cancellation::default(),
            None,
        )
    }

    #[test]
    fn require_text_accepts_text_format() {
        let invocation = invocation_with_format(Format::Text);
        assert!(invocation.require_text("topics").is_ok());
    }

    #[test]
    fn require_text_rejects_non_text_formats_with_usage_error() {
        for format in [
            Format::Json,
            Format::Csv,
            Format::Ndjson,
            Format::Hex,
            Format::Raw,
            Format::Pcap,
            Format::PcapNg,
        ] {
            let invocation = invocation_with_format(format);
            let error = invocation
                .require_text("--plan-only")
                .expect_err("non-text format should fail");
            assert_eq!(error.classification.kind, Kind::Usage);
            assert_eq!(error.classification.remediation, None);
            assert_eq!(
                error.message,
                format!("--plan-only prints text only, not --output {format}")
            );
        }
    }
}
