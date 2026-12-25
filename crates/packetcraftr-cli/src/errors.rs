// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::Write as _;

use packetcraftr_core::error::Classification;
use packetcraftr_core::error::Classified;
use packetcraftr_core::error::Coordinate;
use packetcraftr_core::error::Kind;

use crate::output;
use crate::output::envelope::source_causes;

#[derive(Debug)]
pub(crate) struct CliError {
    pub(crate) message: String,
    pub(crate) classification: Classification,
    context: Option<Coordinate>,
    pub(crate) causes: Vec<String>,
    capture: Option<Box<output::capture::Snapshot>>,
    scan: Option<Box<output::scan_failure::Failure>>,
}

impl CliError {
    pub(crate) fn new(kind: Kind, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            classification: Classification::new(fallback_code(kind), kind, None),
            context: None,
            causes: Vec::new(),
            capture: None,
            scan: None,
        }
    }

    pub(crate) fn classified(error: impl Classified + std::fmt::Display) -> Self {
        let classification = error.classification();
        let context = error.context();
        let causes = error.causes();
        Self::from_classification(classification, error.to_string(), causes).with_context(context)
    }

    pub(crate) fn caused(kind: Kind, source: &(impl std::error::Error + ?Sized)) -> Self {
        Self::from_classification(
            Classification::new(fallback_code(kind), kind, None),
            source.to_string(),
            packetcraftr_core::error::source_chain(source),
        )
    }

    /// The message names what failed; the source's text appears only in the causes.
    pub(crate) fn wrapping(
        kind: Kind,
        message: impl Into<String>,
        source: &(impl std::error::Error + ?Sized),
    ) -> Self {
        Self::from_classification(
            Classification::new(fallback_code(kind), kind, None),
            message,
            source_causes(source),
        )
    }

    pub(crate) fn stdout(operation: &str, source: &std::io::Error) -> Self {
        Self::from_classification(
            Classification::new(
                crate::code::IoStdout,
                Kind::Io,
                Some("restore the stdout consumer or choose a writable output destination"),
            ),
            operation,
            source_causes(source),
        )
    }

    pub(crate) fn stream_not_present(message: impl Into<String>) -> Self {
        Self::from_classification(
            Classification::new(
                crate::code::CliStreamNotPresent,
                Kind::Usage,
                Some("run `packetcraftr analyze stats <PATH>` to list available stream indices"),
            ),
            message,
            Vec::new(),
        )
    }

    pub(crate) fn text_stdout(operation: &str, source: &std::io::Error) -> Self {
        if source.kind() == std::io::ErrorKind::BrokenPipe {
            return Self::from_classification(
                Classification::new(crate::code::IoStdoutBrokenPipe, Kind::Io, None),
                operation,
                source_causes(source),
            );
        }
        Self::stdout(operation, source)
    }

    pub(crate) fn is_broken_pipe(&self) -> bool {
        self.classification.code == crate::code::IoStdoutBrokenPipe
    }

    pub(crate) fn from_classification(
        classification: Classification,
        message: impl Into<String>,
        causes: Vec<String>,
    ) -> Self {
        Self {
            message: message.into(),
            classification,
            context: None,
            causes,
            capture: None,
            scan: None,
        }
    }

    pub(crate) const fn exit_code(&self) -> u8 {
        exit_code_for(self.classification.kind)
    }

    pub(crate) fn with_context(mut self, context: Option<Coordinate>) -> Self {
        self.context = context;
        self
    }

    pub(crate) fn context(&self) -> Option<Coordinate> {
        self.context
    }

    /// Adds an input location without replacing the classified failure's details.
    pub(crate) fn with_input(mut self, input: impl std::fmt::Display) -> Self {
        self.message = format!("{input}: {}", self.message);
        self
    }

    pub(crate) fn into_boundary_error(self) -> packetcraftr_core::error::BoundaryError {
        packetcraftr_core::error::BoundaryError::new(self.message, self.classification, self.causes)
            .with_context(self.context)
    }

    pub(crate) fn with_capture(mut self, snapshot: output::capture::Snapshot) -> Self {
        self.capture = Some(Box::new(snapshot));
        self
    }

    pub(crate) fn with_scan(mut self, scan: output::scan_failure::Failure) -> Self {
        self.scan = Some(Box::new(scan));
        self
    }

    pub(crate) fn with_secondary(mut self, phase: &'static str, secondary: Self) -> Self {
        if self.is_broken_pipe() && !secondary.is_broken_pipe() {
            self.classification = secondary.classification;
            if self.context.is_none() {
                self.context = secondary.context;
            }
        }
        let primary = self.message.clone();
        self.message = format!("{primary}; {phase} also failed: {}", secondary.message);
        if self.causes.is_empty() {
            self.causes.push(primary);
        }
        self.causes.push(secondary.message);
        self.causes.extend(secondary.causes);
        self
    }

    pub(crate) fn output_error(&self) -> output::envelope::Error {
        output::envelope::Error::new(
            self.classification,
            self.message.clone(),
            self.causes.clone(),
        )
        .with_context(self.context)
        .with_capture(self.capture.clone())
        .with_scan(self.scan.clone())
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

impl From<output::stream::EncodeError> for CliError {
    fn from(error: output::stream::EncodeError) -> Self {
        Self::classified(error)
    }
}

impl From<output::contract::Error> for CliError {
    fn from(error: output::contract::Error) -> Self {
        Self::classified(error)
    }
}

/// The source's text, then its distinct sources, for errors whose message omits the source.
const fn fallback_code(kind: Kind) -> packetcraftr_core::error::Code {
    match kind {
        Kind::Usage => packetcraftr_core::error::Code::CliError,
        Kind::Packet => crate::code::PacketError,
        Kind::Capability => crate::code::CapabilityUnavailable,
        Kind::Io => crate::code::IoRuntime,
        Kind::Policy => crate::code::PolicyDenied,
        Kind::Internal => packetcraftr_core::error::Code::InternalError,
    }
}

/// Every failure class in exit-code order.
pub(crate) const KINDS: [Kind; 6] = [
    Kind::Usage,
    Kind::Packet,
    Kind::Capability,
    Kind::Io,
    Kind::Policy,
    Kind::Internal,
];

pub(crate) const CANCELLED_EXIT_CODE: u8 = 130;

pub(crate) const fn exit_code_for(kind: Kind) -> u8 {
    match kind {
        Kind::Usage => 2,
        Kind::Packet => 3,
        Kind::Capability => 4,
        Kind::Io => 5,
        Kind::Policy => 6,
        Kind::Internal => 70,
    }
}

pub(crate) const fn exit_code_description(kind: Kind) -> &'static str {
    match kind {
        Kind::Usage => "the invocation or its input was invalid.",
        Kind::Packet => "the packet could not be built, parsed, or dissected.",
        Kind::Capability => "a native feature, backend, or privilege is unavailable.",
        Kind::Io => "a system or network operation failed.",
        Kind::Policy => "the traffic policy denied the operation.",
        Kind::Internal => "an invariant failed; please report it.",
    }
}

/// One line per process exit status, shared by `--help` and `topics exit-codes`.
pub(crate) fn exit_codes_help() -> String {
    let mut help = String::from(
        "  0   Success.\n  1   verdict: forwarding verification failed or was inconclusive, or a security --fail-on/--fail-incomplete threshold was met.\n",
    );
    for kind in KINDS {
        let _ = writeln!(
            help,
            "  {:<3} {}: {}",
            exit_code_for(kind),
            kind.as_str(),
            exit_code_description(kind)
        );
    }
    let _ = writeln!(
        help,
        "  {CANCELLED_EXIT_CODE} cancelled: the operation was interrupted before it completed."
    );
    help
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secondary_failure_preserves_primary_details() {
        let classification =
            Classification::new(crate::code::PacketTest, Kind::Packet, Some("repair input"));
        let capture = output::capture::Snapshot {
            summary: output::capture::Summary {
                requested_interfaces: Vec::new(),
                sources: Vec::new(),
                frames_delivered: 3,
                stop_reason: output::capture::StopReason::Failure,
                capture_statistics_complete: false,
                files: None,
            },
            stats: Default::default(),
        };
        let scan = output::scan_failure::Failure {
            stats: Default::default(),
            pending: Vec::new(),
            failed_probe: None,
            capture_sources: Vec::new(),
        };
        let error = CliError::from_classification(
            classification,
            "invalid packet",
            vec!["root cause".into()],
        )
        .with_context(Some(Coordinate::SourceFrame(3)))
        .with_capture(capture.clone())
        .with_scan(scan.clone())
        .with_input("capture.pcap")
        .with_secondary(
            "error reporting",
            CliError::wrapping(
                Kind::Io,
                "write stdout failed",
                &std::io::Error::new(std::io::ErrorKind::BrokenPipe, "consumer closed"),
            ),
        );
        let published = error.output_error();
        assert_eq!(error.classification, classification);
        assert_eq!(
            published.context,
            Some(output::envelope::ErrorContext::SourceFrame(3))
        );
        assert_eq!(published.capture.as_deref(), Some(&capture));
        assert_eq!(published.scan.as_deref(), Some(&scan));
        assert!(published.message.contains("capture.pcap: invalid packet"));
        assert_eq!(
            published.causes,
            ["root cause", "write stdout failed", "consumer closed"]
        );
    }

    #[test]
    fn text_stdout_broken_pipe_round_trips_through_boundary_error() {
        let broken_pipe = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe closed");
        let other = std::io::Error::other("disk full");

        let text_broken = CliError::text_stdout("write stdout failed", &broken_pipe);
        assert!(text_broken.is_broken_pipe());
        assert_eq!(
            text_broken.classification.code,
            crate::code::IoStdoutBrokenPipe
        );
        assert_eq!(text_broken.exit_code(), 5);

        let text_other = CliError::text_stdout("write stdout failed", &other);
        assert!(!text_other.is_broken_pipe());
        assert_eq!(text_other.classification.code, crate::code::IoStdout);

        let machine_broken = CliError::stdout("write stdout failed", &broken_pipe);
        assert!(!machine_broken.is_broken_pipe());

        let sink_error = packetcraftr_core::analysis::Error::Sink {
            number: 1,
            source: CliError::text_stdout("write stdout failed", &broken_pipe)
                .into_boundary_error(),
        };
        let from_sink = CliError::classified(sink_error);
        assert!(from_sink.is_broken_pipe());

        let collector_error = packetcraftr_core::analysis::Error::Collector(
            CliError::text_stdout("write stdout failed", &broken_pipe).into_boundary_error(),
        );
        let from_collector = CliError::classified(collector_error);
        assert!(from_collector.is_broken_pipe());

        let foreign_sink = packetcraftr_core::analysis::Error::Sink {
            number: 1,
            source: packetcraftr_core::error::BoundaryError::with_source(
                "socket write failed",
                Classification::new(crate::code::IoRuntime, Kind::Io, None),
                Vec::new(),
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "socket closed"),
            ),
        };
        assert!(!CliError::classified(foreign_sink).is_broken_pipe());

        let combined = CliError::text_stdout("write stdout failed", &broken_pipe).with_secondary(
            "output finalization",
            CliError::new(Kind::Io, "capture output finalization was not confirmed")
                .with_context(Some(Coordinate::SourceFrame(4))),
        );
        assert!(!combined.is_broken_pipe());
        assert_eq!(combined.classification.code, crate::code::IoRuntime);
        assert_eq!(combined.context(), Some(Coordinate::SourceFrame(4)));
        assert_eq!(combined.exit_code(), 5);

        let double_broken = CliError::text_stdout("write stdout failed", &broken_pipe)
            .with_secondary(
                "output finalization",
                CliError::text_stdout("flush stdout failed", &broken_pipe),
            );
        assert!(double_broken.is_broken_pipe());
    }
}
