// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::Write as _;

use super::{FieldLookup, unsigned};

const TCP_ACK: u64 = 0x010;
const TCP_FLAG_NAMES: &[(u64, &str)] = &[
    (0x001, "FIN"),
    (0x002, "SYN"),
    (0x004, "RST"),
    (0x008, "PSH"),
    (TCP_ACK, "ACK"),
    (0x020, "URG"),
    (0x040, "ECE"),
    (0x080, "CWR"),
    (0x100, "NS"),
];

pub(super) fn tcp(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    Some(format!("{}{}", ports(fields)?, tcp_detail(fields)))
}

/// Flags, sequence numbers, and window, each with a leading space.
pub(super) fn tcp_detail(fields: &(impl FieldLookup + ?Sized)) -> String {
    let mut out = String::new();
    let flags = unsigned(fields, "flags");
    if let Some(bits) = flags {
        let _ = write!(out, " [{}]", tcp_flags(bits));
    }
    if let Some(sequence) = unsigned(fields, "sequence") {
        let _ = write!(out, " seq={sequence}");
    }
    if let Some(acknowledgment) = unsigned(fields, "acknowledgment")
        && (flags.is_some_and(|bits| bits & TCP_ACK != 0) || acknowledgment != 0)
    {
        let _ = write!(out, " ack={acknowledgment}");
    }
    if let Some(window) = unsigned(fields, "window") {
        let _ = write!(out, " win={window}");
    }
    out
}

fn tcp_flags(bits: u64) -> String {
    let names = TCP_FLAG_NAMES
        .iter()
        .filter_map(|&(mask, name)| (bits & mask != 0).then_some(name))
        .collect::<Vec<_>>();
    if names.is_empty() {
        String::from("NONE")
    } else {
        names.join(",")
    }
}

pub(super) fn udp(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let ports = ports(fields)?;
    Some(match unsigned(fields, "length") {
        Some(length) => format!("{ports} len={length}"),
        None => ports,
    })
}

pub(super) fn udp_detail(fields: &(impl FieldLookup + ?Sized)) -> String {
    match unsigned(fields, "length") {
        Some(length) => format!("UDP len={length}"),
        None => String::from("UDP"),
    }
}

pub(super) fn sctp(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let ports = ports(fields)?;
    Some(match unsigned(fields, "verification_tag") {
        Some(tag) => format!("{ports} vtag=0x{tag:08x}"),
        None => ports,
    })
}

pub(super) fn sctp_detail(fields: &(impl FieldLookup + ?Sized)) -> String {
    match unsigned(fields, "verification_tag") {
        Some(tag) => format!("SCTP vtag=0x{tag:08x}"),
        None => String::from("SCTP"),
    }
}

fn ports(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let source = unsigned(fields, "source_port")?;
    let destination = unsigned(fields, "destination_port")?;
    Some(format!("{source} -> {destination}"))
}
