// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::Write as _;

use super::{FieldLookup, display, joined, pair, unsigned};

pub(super) fn ethernet(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let (source, destination) = pair(fields, "source", "destination")?;
    let mut out = format!("{source} -> {destination}");
    if let Some(ether_type) = unsigned(fields, "ether_type") {
        let _ = write!(out, " ethertype=0x{ether_type:04x}");
    }
    Some(out)
}

pub(super) fn arp(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let operation = unsigned(fields, "operation").map(operation_name);
    let addresses = match (
        display(fields, "sender_protocol"),
        display(fields, "sender_hardware"),
        display(fields, "target_protocol"),
        display(fields, "target_hardware"),
    ) {
        (Some(sp), Some(sh), Some(tp), Some(th)) => Some(format!("{sp} ({sh}) -> {tp} ({th})")),
        (Some(sp), _, Some(tp), _) => Some(format!("{sp} -> {tp}")),
        _ => None,
    };
    joined(operation.into_iter().chain(addresses).collect())
}

pub(super) fn arp_detail(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let operation = unsigned(fields, "operation").map(operation_name);
    let sender = display(fields, "sender_hardware").map(|hardware| format!("sender={hardware}"));
    joined(operation.into_iter().chain(sender).collect())
}

fn operation_name(operation: u64) -> String {
    match operation {
        1 => String::from("request"),
        2 => String::from("reply"),
        other => format!("op={other}"),
    }
}
