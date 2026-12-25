// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::mem::size_of;

use crate::Error;
use crate::interface::Id;
use crate::platform::transmit::session::{Preparation, SlotBackend};
use crate::transmit::{Layer2Frame, Outbound, Report};

trait InterfaceVerifier: Send + Sync {
    fn verify_interface(&self, interface: &Id) -> Result<(), Error>;
}

struct NativeVerifier;

impl InterfaceVerifier for NativeVerifier {
    fn verify_interface(&self, interface: &Id) -> Result<(), Error> {
        crate::platform::interface::verify_identity(interface)
    }
}

trait Transport: Send + Sync {
    type Capture: Send;

    fn open(&self, frame: Layer2Frame<'_>) -> Result<Option<Self::Capture>, Error>;
    fn send(&self, capture: &mut Self::Capture, frame: Layer2Frame<'_>) -> Result<Report, Error>;
}

struct NativeTransport;

impl Transport for NativeTransport {
    type Capture = pcap::Capture<pcap::Active>;

    #[expect(
        unsafe_code,
        reason = "the socket address must be checked as a Linux sockaddr_ll"
    )]
    fn open(&self, frame: Layer2Frame<'_>) -> Result<Option<Self::Capture>, Error> {
        let capture = super::open(frame)?;
        let socket = socket2::SockRef::from(&capture);
        let Ok(address) = socket.local_addr() else {
            return Ok(None);
        };
        if address.family() != libc::AF_PACKET as libc::sa_family_t
            || address.len() < size_of::<libc::sockaddr_ll>() as libc::socklen_t
            || socket.r#type().ok() != Some(socket2::Type::RAW)
        {
            return Ok(None);
        }
        let mut storage = address.as_storage();
        // SAFETY: the family and length establish a fully initialized sockaddr_ll.
        let packet = unsafe { storage.view_as::<libc::sockaddr_ll>() };
        if u32::try_from(packet.sll_ifindex).ok() != Some(frame.route().decision.interface.index) {
            return Ok(None);
        }
        Ok(Some(capture))
    }

    fn send(&self, capture: &mut Self::Capture, frame: Layer2Frame<'_>) -> Result<Report, Error> {
        super::submit(capture, frame)
    }
}

struct Backend<V, T> {
    verifier: V,
    transport: T,
}

impl<V: InterfaceVerifier, T: Transport> SlotBackend for Backend<V, T> {
    type Key = Id;
    type Packet<'a> = Layer2Frame<'a>;
    type Resource = T::Capture;

    fn prepare<'a>(
        &self,
        outbound: Outbound<'a>,
    ) -> Result<Preparation<Id, Layer2Frame<'a>>, Error> {
        let Outbound::Layer2(frame) = outbound else {
            return Ok(Preparation::Fallback);
        };
        super::validate_length(frame)?;
        Ok(Preparation::Reusable {
            key: frame.route().decision.interface.clone(),
            packet: frame,
        })
    }

    fn verify_interface(&self, interface: &Id) -> Result<(), Error> {
        self.verifier.verify_interface(interface)
    }

    fn open(&self, frame: &Layer2Frame<'_>) -> Result<Option<Self::Resource>, Error> {
        self.transport.open(*frame)
    }

    fn send(&self, capture: &mut Self::Resource, frame: Layer2Frame<'_>) -> Result<Report, Error> {
        self.transport.send(capture, frame)
    }
}

pub(super) fn backend() -> impl SlotBackend {
    Backend {
        verifier: NativeVerifier,
        transport: NativeTransport,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    };

    use bytes::Bytes;
    use packetcraftr_core::frame::LinkType;

    use super::*;
    use crate::platform::transmit::namespace::{ExecutionContext, tests::thread_root};
    use crate::platform::transmit::session::{DisabledSlot, Unified};
    use crate::{
        link::{Capability, Mode},
        route::{Decision, Scope, SelectionReason},
        transmit::{Provider, Route},
    };

    #[derive(Default)]
    struct Counts {
        opens: AtomicUsize,
        sends: AtomicUsize,
        drops: AtomicUsize,
        fallbacks: AtomicUsize,
        interface_checks: AtomicUsize,
        bad_interface: AtomicBool,
        change_interface_on_open: AtomicBool,
    }

    struct FakeVerifier(Arc<Counts>);

    impl InterfaceVerifier for FakeVerifier {
        fn verify_interface(&self, _interface: &Id) -> Result<(), Error> {
            self.0.interface_checks.fetch_add(1, SeqCst);
            if self.0.bad_interface.load(SeqCst) {
                return Err(Error::Send {
                    message: "interface changed".to_owned(),
                    source: None,
                });
            }
            Ok(())
        }
    }

    struct FakeCapture(Arc<Counts>);

    impl Drop for FakeCapture {
        fn drop(&mut self) {
            self.0.drops.fetch_add(1, SeqCst);
        }
    }

    struct FakeTransport(Arc<Counts>);

    impl Transport for FakeTransport {
        type Capture = FakeCapture;

        fn open(&self, _frame: Layer2Frame<'_>) -> Result<Option<Self::Capture>, Error> {
            self.0.opens.fetch_add(1, SeqCst);
            if self.0.change_interface_on_open.load(SeqCst) {
                self.0.bad_interface.store(true, SeqCst);
            }
            Ok(Some(FakeCapture(self.0.clone())))
        }

        fn send(
            &self,
            _capture: &mut Self::Capture,
            frame: Layer2Frame<'_>,
        ) -> Result<Report, Error> {
            self.0.sends.fetch_add(1, SeqCst);
            let bytes = frame.bytes().clone();
            Ok(Report::committed(bytes.len(), bytes))
        }
    }

    struct FakeFallback(Arc<Counts>);

    impl Provider for FakeFallback {
        fn send(&self, outbound: Outbound<'_>) -> Result<Report, Error> {
            self.0.fallbacks.fetch_add(1, SeqCst);
            let bytes = outbound.bytes().clone();
            Ok(Report::committed(bytes.len(), bytes))
        }
    }

    fn decision(index: u32) -> Decision {
        Decision {
            interface: Id {
                name: format!("test{index}"),
                index,
            },
            source_mac: None,
            selected_source: None,
            preferred_source: None,
            next_hop: None,
            selection_reason: SelectionReason::OnLink,
            destination_scope: Scope::Link,
            mtu: 1500,
            capability: Capability::Layer2AndLayer3,
            link_type: LinkType::ETHERNET,
        }
    }

    fn frame() -> Bytes {
        Bytes::from_static(&[0; 60])
    }

    fn outbound<'a>(bytes: &'a Bytes, decision: &'a Decision) -> Outbound<'a> {
        Outbound::try_new(
            bytes,
            Route {
                decision,
                mode: Mode::Layer2,
                lookup_destination: None,
            },
        )
        .unwrap()
    }

    #[test]
    fn missing_snapshot_selects_one_shot_send() {
        let counts = Arc::new(Counts::default());
        let empty_root = tempfile::tempdir().unwrap();
        let session = Unified::new(
            ExecutionContext::capture_at(empty_root.path()),
            Backend {
                verifier: FakeVerifier(counts.clone()),
                transport: FakeTransport(counts.clone()),
            },
            DisabledSlot,
            FakeFallback(counts.clone()),
        );
        let (bytes, decision) = (frame(), decision(1));
        session
            .send(outbound(&bytes, &decision))
            .unwrap()
            .validate_exact(&bytes)
            .unwrap();
        assert_eq!(counts.fallbacks.load(SeqCst), 1);
        assert_eq!(counts.opens.load(SeqCst), 0);
        assert_eq!(counts.sends.load(SeqCst), 0);
    }

    #[test]
    fn changed_context_rejects_before_any_send() {
        let counts = Arc::new(Counts::default());
        let root = thread_root();
        let session = Unified::new(
            ExecutionContext::capture_at(root.path()),
            Backend {
                verifier: FakeVerifier(counts.clone()),
                transport: FakeTransport(counts.clone()),
            },
            DisabledSlot,
            FakeFallback(counts.clone()),
        );
        std::fs::remove_file(root.path().join("status")).unwrap();
        let (bytes, decision) = (frame(), decision(1));
        assert!(matches!(
            session.send(outbound(&bytes, &decision)),
            Err(Error::Privilege { .. })
        ));
        assert_eq!(counts.opens.load(SeqCst), 0);
        assert_eq!(counts.sends.load(SeqCst), 0);
        assert_eq!(counts.fallbacks.load(SeqCst), 0);
    }

    #[test]
    fn steady_state_sends_revalidate_interface_identity_before_sending() {
        let counts = Arc::new(Counts::default());
        let root = thread_root();
        let session = Unified::new(
            ExecutionContext::capture_at(root.path()),
            Backend {
                verifier: FakeVerifier(counts.clone()),
                transport: FakeTransport(counts.clone()),
            },
            DisabledSlot,
            FakeFallback(counts.clone()),
        );
        let bytes = frame();
        let first = decision(1);
        let other = decision(2);

        for _ in 0..8 {
            session
                .send(outbound(&bytes, &first))
                .unwrap()
                .validate_exact(&bytes)
                .unwrap();
        }
        assert_eq!(counts.opens.load(SeqCst), 1);
        assert_eq!(counts.sends.load(SeqCst), 8);
        assert_eq!(counts.interface_checks.load(SeqCst), 9);

        session
            .send(outbound(&bytes, &other))
            .unwrap()
            .validate_exact(&bytes)
            .unwrap();
        assert_eq!(counts.fallbacks.load(SeqCst), 1);
        assert_eq!(counts.interface_checks.load(SeqCst), 10);

        counts.bad_interface.store(true, SeqCst);
        assert!(session.send(outbound(&bytes, &first)).is_err());
        assert_eq!(counts.sends.load(SeqCst), 8);
        assert_eq!(counts.fallbacks.load(SeqCst), 1);
        assert_eq!(counts.interface_checks.load(SeqCst), 11);

        assert!(session.send(outbound(&bytes, &other)).is_err());
        assert_eq!(counts.fallbacks.load(SeqCst), 1);
        assert_eq!(counts.interface_checks.load(SeqCst), 12);
    }

    #[test]
    fn interface_change_during_open_prevents_transmission() {
        let counts = Arc::new(Counts::default());
        counts.change_interface_on_open.store(true, SeqCst);
        let root = thread_root();
        let session = Unified::new(
            ExecutionContext::capture_at(root.path()),
            Backend {
                verifier: FakeVerifier(counts.clone()),
                transport: FakeTransport(counts.clone()),
            },
            DisabledSlot,
            FakeFallback(counts.clone()),
        );
        let bytes = frame();
        let decision = decision(1);

        assert!(session.send(outbound(&bytes, &decision)).is_err());
        assert_eq!(counts.opens.load(SeqCst), 1);
        assert_eq!(counts.drops.load(SeqCst), 1);
        assert_eq!(counts.sends.load(SeqCst), 0);
        assert_eq!(counts.fallbacks.load(SeqCst), 0);
    }
}
