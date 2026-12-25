// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::Write as _;

use super::{FieldLookup, display, pair, unsigned};

pub(super) fn ipv4(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let (source, destination) = pair(fields, "source", "destination")?;
    let mut out = format!("{source} -> {destination}");
    if let Some(ttl) = unsigned(fields, "ttl") {
        let _ = write!(out, " ttl={ttl}");
    }
    if let Some(length) = unsigned(fields, "total_length") {
        let _ = write!(out, " len={length}");
    }
    Some(out)
}

pub(super) fn ipv6(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let (source, destination) = pair(fields, "source", "destination")?;
    let mut out = format!("{source} -> {destination}");
    if let Some(hop_limit) = unsigned(fields, "hop_limit") {
        let _ = write!(out, " hlim={hop_limit}");
    }
    if let Some(length) = unsigned(fields, "payload_length") {
        let _ = write!(out, " len={length}");
    }
    Some(out)
}

pub(super) fn icmpv4(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let (message_type, code, mut out) = icmp_header(fields, icmpv4_type_name)?;
    if matches!(message_type, 0 | 8 | 13 | 14 | 15 | 16) {
        push_identifier_and_sequence(&mut out, fields);
    } else if message_type == 3 && code == 4 {
        if let Some(mtu) = unsigned(fields, "mtu") {
            let _ = write!(out, " mtu={mtu}");
        }
    } else if message_type == 5
        && let Some(gateway) = display(fields, "gateway")
    {
        let _ = write!(out, " gw={gateway}");
    }
    Some(out)
}

pub(super) fn icmpv6(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let (message_type, _, mut out) = icmp_header(fields, icmpv6_type_name)?;
    if matches!(message_type, 128 | 129) {
        push_identifier_and_sequence(&mut out, fields);
    } else if message_type == 2
        && let Some(mtu) = unsigned(fields, "mtu")
    {
        let _ = write!(out, " mtu={mtu}");
    }
    Some(out)
}

fn icmp_header(
    fields: &(impl FieldLookup + ?Sized),
    name: fn(u64) -> Option<&'static str>,
) -> Option<(u64, u64, String)> {
    let message_type = unsigned(fields, "type")?;
    let code = unsigned(fields, "code")?;
    let out = match name(message_type) {
        Some(name) => format!("{name} type={message_type} code={code}"),
        None => format!("type={message_type} code={code}"),
    };
    Some((message_type, code, out))
}

fn push_identifier_and_sequence(out: &mut String, fields: &(impl FieldLookup + ?Sized)) {
    if let Some(identifier) = unsigned(fields, "identifier") {
        let _ = write!(out, " id={identifier}");
    }
    if let Some(sequence) = unsigned(fields, "sequence") {
        let _ = write!(out, " seq={sequence}");
    }
}

const fn icmpv4_type_name(message_type: u64) -> Option<&'static str> {
    match message_type {
        0 => Some("echo-reply"),
        3 => Some("dest-unreach"),
        5 => Some("redirect"),
        8 => Some("echo-request"),
        11 => Some("time-exceeded"),
        12 => Some("param-problem"),
        _ => None,
    }
}

const fn icmpv6_type_name(message_type: u64) -> Option<&'static str> {
    match message_type {
        1 => Some("dest-unreach"),
        2 => Some("packet-too-big"),
        3 => Some("time-exceeded"),
        4 => Some("param-problem"),
        128 => Some("echo-request"),
        129 => Some("echo-reply"),
        133 => Some("router-solicit"),
        134 => Some("router-advert"),
        135 => Some("neighbor-solicit"),
        136 => Some("neighbor-advert"),
        _ => None,
    }
}
