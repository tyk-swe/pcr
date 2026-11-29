// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

mod query;

use std::net::IpAddr;

use packetcraftr_core::budget::Deadline;

use crate::platform::interface::iphelper::adapter_snapshots;
use crate::{
    interface::Id as InterfaceId,
    route::{self, Decision},
};

pub(crate) fn route(
    destination: IpAddr,
    interface_hint: Option<&InterfaceId>,
    preferred_source: Option<IpAddr>,
    deadline: &Deadline,
) -> Result<Decision, route::Error> {
    let interface_hint = interface_hint.cloned();
    crate::platform::common::on_worker(
        deadline,
        "selecting the Windows best route",
        move |deadline| {
            query::route(
                destination,
                interface_hint.as_ref(),
                preferred_source,
                deadline,
            )
        },
    )
}

pub(crate) fn interface_route(
    requested: &InterfaceId,
    deadline: &Deadline,
) -> Result<Decision, route::Error> {
    let requested = requested.clone();
    crate::platform::common::on_worker(deadline, "selecting a Windows interface", move |_| {
        query::interface_route(&adapter_snapshots()?, &requested)
    })
}
