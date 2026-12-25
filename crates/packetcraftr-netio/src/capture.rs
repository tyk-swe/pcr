// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(native_layer2)]
mod activation;
#[cfg(any(native_layer2, test))]
#[cfg_attr(not(native_layer2), allow(dead_code))]
mod filter;
mod group;
mod limits;
#[cfg(native_layer2)]
pub(crate) mod live;
mod record;
mod settings;
mod system;

use packetcraftr_core::clock::{Clock, SystemClock};
use std::sync::Arc;
use std::time::Instant;

use super::Error;
use super::interface::Id as InterfaceId;
use packetcraftr_core::budget::{Deadline, Interrupted};
use packetcraftr_core::frame::LinkType;

#[doc(hidden)]
pub use group::WakeupSignal;
pub use group::{Group, GroupRequest, MAX_SOURCES, Phase, Source};
pub use limits::{
    Limits, MAX_CAPTURE_QUEUE_BYTES, MAX_CAPTURE_QUEUE_FRAMES, MAX_SNAP_LENGTH, OverflowPolicy,
};
pub use record::{Captured, RecordIdentity, Stats};
pub use settings::{
    MAX_NATIVE_BUFFER_SIZE, MAX_TIMESTAMP_TYPES, NativeSettings, Realized, RealizedSettings,
    TimestampPrecision, TimestampSource, TimestampType,
};

/// Independent allowance for an entire cooperative capture cleanup, including groups.
pub const CLEANUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

pub const MAX_FILTER_BYTES: usize = 64 * 1024;

const ARMING: &str = "arming capture";
const DISCOVERING_TIMESTAMP_TYPES: &str = "discovering timestamp types";

/// Owned capture session: arm through [`Provider`] (or compose a [`Group`]),
/// pass [`Session::wait_ready`] before transmission, read records, then call
/// [`Session::shutdown`] to join every backend.
pub trait Session: Send {
    /// A multi-source session reports its first source here.
    fn metadata(&self) -> &Metadata;
    fn source_count(&self) -> usize {
        1
    }
    fn source_metadata(&self, source: usize) -> Option<&Metadata> {
        (source == 0).then(|| self.metadata())
    }
    /// Readiness is an explicit barrier. No exchange frame may be sent first.
    fn wait_ready(&mut self, deadline: &Deadline) -> Result<(), Error>;
    /// Waits until `deadline` for a record. `Ok(None)` means no record was
    /// delivered during this wait, not that none was captured or that the
    /// session ended.
    fn next_captured_frame(&mut self, deadline: &Deadline) -> Result<Option<Captured>, Error>;
    /// Requests stop without waiting for completion. Cooperative implementations
    /// must make this idempotent and return promptly. The legacy default does
    /// nothing; it does not promise that a custom shutdown can be interrupted.
    fn request_stop(&mut self) -> Result<(), Error> {
        Ok(())
    }
    /// Joins stopped capture under a shared, independent cleanup deadline.
    /// Implementations retaining unfinished work must keep its resources charged.
    /// The legacy adapter calls `shutdown` and cannot bound a blocking callback.
    fn shutdown_until(&mut self, _deadline: &Deadline) -> Result<(), Error> {
        self.shutdown()
    }
    /// Whether a previous shutdown returned before the owned backend stopped.
    /// A fresh shutdown deadline can retry unfinished work.
    fn shutdown_pending(&self) -> bool {
        false
    }
    /// Stops and joins capture; errors leave cleanup unconfirmed.
    fn shutdown(&mut self) -> Result<(), Error>;
    fn stats(&self) -> Stats;
    /// Whether the stopped source successfully collected its final counters.
    /// Legacy providers report their final counters through `stats` alone.
    fn final_stats_available(&self) -> bool {
        true
    }
    /// Quality of this source's local acquisition reporting. The default
    /// preserves unknown quality for legacy providers. A zero drop count alone
    /// does not opt a provider into reporting loss, or prove network visibility.
    fn observation_quality(&self) -> ObservationQuality {
        ObservationQuality::Unknown.with_statistics(self.stats())
    }
    #[doc(hidden)]
    fn attach_group_wakeup(&mut self, _signal: Arc<WakeupSignal>) -> bool {
        false
    }
}

/// Local acquisition quality, never a guarantee of end-to-end visibility.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ObservationQuality {
    #[default]
    Unknown,
    /// The provider reports its supported local loss counters and none reports
    /// loss. It must not use this for unsupported or failed statistics queries.
    NoReportedLoss,
    Incomplete,
}

impl ObservationQuality {
    pub fn with_statistics(self, statistics: Stats) -> Self {
        if statistics.evidence_loss_error().is_some() {
            Self::Incomplete
        } else if statistics.validate().is_err() {
            Self::Unknown
        } else {
            self
        }
    }

    pub const fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Incomplete, _) | (_, Self::Incomplete) => Self::Incomplete,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::NoReportedLoss,
        }
    }
}

impl<T: Session + ?Sized> Session for Box<T> {
    fn metadata(&self) -> &Metadata {
        (**self).metadata()
    }

    fn source_count(&self) -> usize {
        (**self).source_count()
    }

    fn source_metadata(&self, source: usize) -> Option<&Metadata> {
        (**self).source_metadata(source)
    }

    fn wait_ready(&mut self, deadline: &Deadline) -> Result<(), Error> {
        (**self).wait_ready(deadline)
    }

    fn next_captured_frame(&mut self, deadline: &Deadline) -> Result<Option<Captured>, Error> {
        (**self).next_captured_frame(deadline)
    }

    fn request_stop(&mut self) -> Result<(), Error> {
        (**self).request_stop()
    }

    fn shutdown_until(&mut self, deadline: &Deadline) -> Result<(), Error> {
        (**self).shutdown_until(deadline)
    }

    fn shutdown(&mut self) -> Result<(), Error> {
        (**self).shutdown()
    }

    fn shutdown_pending(&self) -> bool {
        (**self).shutdown_pending()
    }

    fn stats(&self) -> Stats {
        (**self).stats()
    }

    fn final_stats_available(&self) -> bool {
        (**self).final_stats_available()
    }

    fn observation_quality(&self) -> ObservationQuality {
        (**self).observation_quality()
    }

    fn attach_group_wakeup(&mut self, signal: Arc<WakeupSignal>) -> bool {
        (**self).attach_group_wakeup(signal)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub interface: InterfaceId,
    pub settings: Settings,
}

impl Request {
    pub fn new(interface: InterfaceId, limits: Limits) -> Self {
        Self {
            interface,
            settings: Settings::new(limits),
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        self.settings.validate_filter()?;
        if !self.interface.is_complete() {
            return Err(Error::Device {
                interface: self.interface.name.clone(),
                message: "capture requires a non-empty interface name and nonzero index".to_owned(),
                source: None,
            });
        }
        self.settings.validate_bounds()
    }
}

/// What a capture records and how, for one source or every source of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub limits: Limits,
    pub filter: Option<String>,
    pub promiscuous: bool,
    pub native: NativeSettings,
}

impl Settings {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            filter: None,
            promiscuous: false,
            native: NativeSettings::default(),
        }
    }

    fn validate_filter(&self) -> Result<(), Error> {
        validate_filter_length(self.filter.as_deref())
    }

    fn validate_bounds(&self) -> Result<(), Error> {
        self.limits.validate()?;
        self.native.validate(&self.limits)
    }
}

fn validate_filter_length(filter: Option<&str>) -> Result<(), Error> {
    match filter {
        Some(filter) if filter.contains('\0') => Err(Error::InvalidCaptureFilter {
            interface: String::new(),
            message: "capture filter contains an interior NUL byte".to_owned(),
        }),
        Some(filter) if filter.len() > MAX_FILTER_BYTES => Err(Error::CaptureFilterTooLong {
            length: filter.len(),
            maximum: MAX_FILTER_BYTES,
        }),
        _ => Ok(()),
    }
}

fn admit(deadline: &Deadline, operation: &'static str) -> Result<(), Error> {
    deadline
        .live_remaining()
        .map(drop)
        .map_err(|interrupted| Error::interrupted(interrupted, operation))
}

pub(crate) fn check_readiness_control(deadline: &Deadline) -> Result<(), Error> {
    deadline
        .live_remaining()
        .map(drop)
        .map_err(|interrupted| match interrupted {
            Interrupted::Cancelled(cancelled) => cancelled.into(),
            _ => Error::CaptureReadiness {
                message: "capture readiness deadline expired".to_owned(),
            },
        })
}

pub(crate) fn poll_should_continue(deadline: &Deadline) -> Result<bool, Error> {
    match deadline.live_remaining() {
        Ok(_) => Ok(true),
        Err(Interrupted::Cancelled(cancelled)) => Err(cancelled.into()),
        Err(_) => Ok(false),
    }
}

pub(crate) fn wait_end(deadline: &Deadline) -> Result<Option<Instant>, Error> {
    deadline.check_cancelled()?;
    let Some(timeout) = deadline
        .remaining()
        .ok()
        .filter(|remaining| !remaining.is_zero())
    else {
        return Ok(None);
    };
    if timeout > crate::deadline::MAX_WAIT {
        return Err(Error::InvalidCaptureTimeout {
            timeout,
            maximum: crate::deadline::MAX_WAIT,
        });
    }
    SystemClock
        .now()
        .checked_add(timeout)
        .map(Some)
        .ok_or(Error::InvalidCaptureTimeout {
            timeout,
            maximum: crate::deadline::MAX_WAIT,
        })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub interface: InterfaceId,
    pub link_type: LinkType,
    pub snap_length: usize,
    pub native: RealizedSettings,
}

pub trait Provider: Send + Sync {
    type Capture: Session;

    fn arm_capture(&self, request: &Request, deadline: &Deadline) -> Result<Self::Capture, Error>;

    fn timestamp_types(
        &self,
        _interface: &InterfaceId,
        deadline: &Deadline,
    ) -> Result<Vec<TimestampType>, Error> {
        admit(deadline, DISCOVERING_TIMESTAMP_TYPES)?;
        Err(crate::Unsupported::new(
            crate::NativeCapability::Capture,
            "this capture provider cannot enumerate timestamp types",
        )
        .into())
    }
}

pub type SystemSession = Box<dyn Session>;

/// Target-selected native capture provider; requires `native-layer2`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemProvider;

impl Provider for SystemProvider {
    type Capture = SystemSession;

    fn arm_capture(&self, request: &Request, deadline: &Deadline) -> Result<Self::Capture, Error> {
        system::open(request, deadline)
    }

    fn timestamp_types(
        &self,
        interface: &InterfaceId,
        deadline: &Deadline,
    ) -> Result<Vec<TimestampType>, Error> {
        system::timestamp_types(interface, deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> Request {
        Request::new(
            InterfaceId {
                name: "test0".into(),
                index: 1,
            },
            Limits::default(),
        )
    }
    #[test]
    fn invalid_group_skips_capture_provider() {
        struct RefuseCalls(std::sync::atomic::AtomicUsize);
        impl Provider for RefuseCalls {
            type Capture = Box<dyn Session>;
            fn arm_capture(&self, _: &Request, _: &Deadline) -> Result<Self::Capture, Error> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(Error::Capture {
                    message: "unexpected provider activation".into(),
                    source: None,
                })
            }
        }
        for identity in [
            InterfaceId {
                name: String::new(),
                index: 1,
            },
            InterfaceId {
                name: "test0".into(),
                index: 0,
            },
        ] {
            let provider = RefuseCalls(std::sync::atomic::AtomicUsize::new(0));
            let request = request();
            let group = GroupRequest::new(vec![identity], request.settings.limits);
            let result = Group::new(&group).and_then(|mut group| {
                group.arm(&provider, &Deadline::new(std::time::Duration::from_secs(1)))
            });
            assert!(result.is_err());
            assert_eq!(provider.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }
    #[test]
    fn capture_rejects_incomplete_or_nul_identities() {
        for id in [
            InterfaceId {
                name: String::new(),
                index: 1,
            },
            InterfaceId {
                name: "test0".into(),
                index: 0,
            },
        ] {
            let mut request = request();
            request.interface = id.clone();
            assert!(matches!(request.validate(), Err(Error::Device { .. })));
            let group = GroupRequest::new(vec![id], request.settings.limits);
            assert!(matches!(
                Group::<Box<dyn Session>>::new(&group),
                Err(Error::InvalidCaptureGroup { .. })
            ));
        }
        let mut request = request();
        request.settings.filter = Some("tcp\0 or udp".into());
        assert!(matches!(
            request.validate(),
            Err(Error::InvalidCaptureFilter { .. })
        ));
        let group = GroupRequest {
            interfaces: vec![request.interface],
            settings: request.settings,
        };
        assert!(matches!(
            Group::<Box<dyn Session>>::new(&group),
            Err(Error::InvalidCaptureFilter { .. })
        ));
    }
}
