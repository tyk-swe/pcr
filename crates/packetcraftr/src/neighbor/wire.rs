// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use packetcraftr_core::packet::MacAddress;

mod reply;
mod request;

pub(super) use reply::{ReplyIndexKey, extract_reply_index_key, match_neighbor_response};
pub(crate) use request::build_request_frame;

pub(super) fn is_unicast_mac(address: MacAddress) -> bool {
    address.0 != [0; 6] && address.0[0] & 1 == 0
}
