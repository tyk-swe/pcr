// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::{codec::EncodeContext, layer::Id, registry::Discriminator};

pub(super) fn child_discriminators(
    [first, second]: [u16; 2],
) -> impl Iterator<Item = Discriminator> {
    [Some(first), (first != second).then_some(second)]
        .into_iter()
        .flatten()
        .filter(|port| *port != 0)
        .chain([0])
        .map(|port| Discriminator(u64::from(port)))
}

pub(super) fn selected_child(ports: [u16; 2], context: &EncodeContext<'_>) -> Option<(u64, Id)> {
    child_discriminators(ports).find_map(|discriminator| {
        context
            .child_for(discriminator)
            .map(|selected| (discriminator.0, selected))
    })
}
