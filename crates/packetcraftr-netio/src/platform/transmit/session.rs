// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::{Mutex, TryLockError};

use crate::Error;
use crate::transmit::{Outbound, Provider, Report};

pub(super) enum Reuse {
    Verified,
    Unavailable,
}

pub(super) trait Context: Send {
    fn verify(&mut self) -> Result<Reuse, Error>;
}

pub(super) enum Preparation<K, P> {
    Reusable { key: K, packet: P },
    Fallback,
}

pub(super) trait SlotBackend: Send + Sync {
    type Key: Eq + Send;
    type Packet<'a>;
    type Resource: Send;

    fn prepare<'a>(
        &self,
        outbound: Outbound<'a>,
    ) -> Result<Preparation<Self::Key, Self::Packet<'a>>, Error>;
    fn verify_interface(&self, key: &Self::Key) -> Result<(), Error>;
    fn open(&self, packet: &Self::Packet<'_>) -> Result<Option<Self::Resource>, Error>;
    fn send(
        &self,
        resource: &mut Self::Resource,
        packet: Self::Packet<'_>,
    ) -> Result<Report, Error>;
}

#[cfg(any(test, not(all(pcap_backend, native_layer3))))]
pub(super) struct DisabledSlot;

#[cfg(any(test, not(all(pcap_backend, native_layer3))))]
impl SlotBackend for DisabledSlot {
    type Key = ();
    type Packet<'a> = ();
    type Resource = ();

    fn prepare<'a>(
        &self,
        _outbound: Outbound<'a>,
    ) -> Result<Preparation<Self::Key, Self::Packet<'a>>, Error> {
        Ok(Preparation::Fallback)
    }

    fn verify_interface(&self, _key: &Self::Key) -> Result<(), Error> {
        Ok(())
    }

    fn open(&self, _packet: &Self::Packet<'_>) -> Result<Option<Self::Resource>, Error> {
        Ok(None)
    }

    fn send(
        &self,
        _resource: &mut Self::Resource,
        _packet: Self::Packet<'_>,
    ) -> Result<Report, Error> {
        unreachable!("disabled slot never caches a resource")
    }
}

struct Cached<K, R> {
    key: K,
    resource: Result<R, Error>,
}

struct Slot<K, R> {
    cached: Option<Cached<K, R>>,
}

impl<K: Eq, R> Slot<K, R> {
    const fn new() -> Self {
        Self { cached: None }
    }

    fn dispatch<B, F>(
        &mut self,
        backend: &B,
        fallback: &F,
        outbound: Outbound<'_>,
    ) -> Result<Report, Error>
    where
        B: SlotBackend<Key = K, Resource = R>,
        F: Provider,
    {
        let Preparation::Reusable { key, packet } = backend.prepare(outbound)? else {
            return fallback.send(outbound);
        };
        let cached = match &mut self.cached {
            Some(cached) if cached.key != key => {
                backend.verify_interface(&key)?;
                return fallback.send(outbound);
            }
            Some(cached) => cached,
            empty @ None => {
                backend.verify_interface(&key)?;
                let Some(resource) = backend.open(&packet)? else {
                    return fallback.send(outbound);
                };
                if let Err(error) = backend.verify_interface(&key) {
                    drop(resource);
                    return Err(error);
                }
                empty.insert(Cached {
                    key,
                    resource: Ok(resource),
                })
            }
        };
        let resource = cached.resource.as_mut().map_err(|error| error.clone())?;
        let result = backend.send(resource, packet);
        if let Err(error) = &result {
            cached.resource = Err(error.clone());
        }
        result
    }
}

struct State<C, L2: SlotBackend, L3: SlotBackend> {
    context: C,
    layer2: Slot<L2::Key, L2::Resource>,
    layer3: Slot<L3::Key, L3::Resource>,
}

pub(super) struct Unified<C, L2: SlotBackend, L3: SlotBackend, F> {
    layer2: L2,
    layer3: L3,
    fallback: F,
    state: Mutex<State<C, L2, L3>>,
}

impl<C: Context, L2: SlotBackend, L3: SlotBackend, F: Provider> Unified<C, L2, L3, F> {
    pub(super) fn new(context: C, layer2: L2, layer3: L3, fallback: F) -> Self {
        Self {
            layer2,
            layer3,
            fallback,
            state: Mutex::new(State {
                context,
                layer2: Slot::new(),
                layer3: Slot::new(),
            }),
        }
    }
}

impl<C: Context, L2: SlotBackend, L3: SlotBackend, F: Provider> Provider for Unified<C, L2, L3, F> {
    fn send(&self, outbound: Outbound<'_>) -> Result<Report, Error> {
        let mut state = match self.state.try_lock() {
            Ok(state) => state,
            Err(TryLockError::WouldBlock | TryLockError::Poisoned(_)) => {
                return Err(Error::Send {
                    message: "transmission session is unavailable".to_owned(),
                    source: None,
                });
            }
        };
        let Reuse::Verified = state.context.verify()? else {
            return self.fallback.send(outbound);
        };
        match outbound {
            Outbound::Layer2(_) => state
                .layer2
                .dispatch(&self.layer2, &self.fallback, outbound),
            Outbound::Layer3(_) => state
                .layer3
                .dispatch(&self.layer3, &self.fallback, outbound),
        }
    }
}

#[cfg(test)]
mod tests;
