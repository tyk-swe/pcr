// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use packetcraftr_core::field::Value;

use super::{FieldLookup, boolean, joined, text, unsigned};
use crate::terminal::terminal_safe;

pub(super) fn dns(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let response = boolean(fields, "response");
    let kind = response.map(|response| String::from(if response { "response" } else { "query" }));
    let id = unsigned(fields, "id").map(|id| format!("id=0x{id:04x}"));
    let rcode = unsigned(fields, "rcode")
        .filter(|_| response == Some(true))
        .map(|rcode| format!("rcode={rcode}"));
    let question = first_question_name(fields).map(|name| format!("q={}", terminal_safe(&name)));
    let answers = unsigned(fields, "answer_count")
        .filter(|&count| count > 0)
        .map(|count| format!("answers={count}"));
    joined(
        [kind, id, rcode, question, answers]
            .into_iter()
            .flatten()
            .collect(),
    )
}

fn first_question_name(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    if let Some(Value::List(questions)) = fields.get("questions").as_deref()
        && let Some(Value::Object(first)) = questions.first()
        && let Some(name) = first.get("name")
    {
        return Some(name.to_string());
    }
    match fields.get("qname").as_deref() {
        Some(Value::List(names)) => names.first().map(ToString::to_string),
        _ => None,
    }
}

pub(super) fn http(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let version = text(fields, "version").map(|version| terminal_safe(&version));
    if let Some(method) = text(fields, "method") {
        let target = match fields.get("target").as_deref() {
            Some(Value::Text(target)) => Some(terminal_safe(target)),
            Some(Value::Bytes(target)) => Some(terminal_safe(&String::from_utf8_lossy(target))),
            _ => None,
        };
        let parts = std::iter::once(terminal_safe(&method))
            .chain(target)
            .chain(version);
        return joined(parts.collect());
    }
    match (unsigned(fields, "status"), version) {
        (Some(status), Some(version)) => Some(format!("{version} {status}")),
        (Some(status), None) => Some(format!("status={status}")),
        (None, version) => version,
    }
}

/// Labels the negotiated version bare, a ClientHello's offer with `offers=`, and otherwise the
/// legacy record version with `record=`, since TLS 1.3 freezes the record version at TLS 1.2.
pub(super) fn tls(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let message = unsigned(fields, "handshake_type")
        .map(handshake_name)
        .or_else(|| unsigned(fields, "content_type").map(content_type_name));
    let version = unsigned(fields, "selected_version")
        .map(version_name)
        .or_else(|| offered_versions(fields).map(|offered| format!("offers={offered}")))
        .or_else(|| {
            unsigned(fields, "version").map(|version| format!("record={}", version_name(version)))
        });
    let sni = text(fields, "sni").map(|sni| format!("sni={}", terminal_safe(&sni)));
    let alpn = match fields.get("alpn").as_deref() {
        Some(Value::List(protocols)) if !protocols.is_empty() => Some(format!(
            "alpn={}",
            protocols
                .iter()
                .map(|protocol| terminal_safe(&protocol.to_string()))
                .collect::<Vec<_>>()
                .join(",")
        )),
        _ => None,
    };
    let incomplete =
        (boolean(fields, "incomplete") == Some(true)).then(|| String::from("incomplete"));
    joined(
        [message, version, sni, alpn, incomplete]
            .into_iter()
            .flatten()
            .collect(),
    )
}

fn offered_versions(fields: &(impl FieldLookup + ?Sized)) -> Option<String> {
    let supported = fields.get("supported_versions");
    let Some(Value::List(versions)) = supported.as_deref() else {
        return None;
    };
    let names = versions
        .iter()
        .filter_map(Value::as_u64)
        .filter(|&version| !is_grease(version))
        .map(version_name)
        .collect::<Vec<_>>();
    (!names.is_empty()).then(|| names.join(","))
}

/// RFC 8701 reserves `0x?a?a` values with equal bytes so peers ignore them.
const fn is_grease(version: u64) -> bool {
    version & 0x0f0f == 0x0a0a && version >> 8 == version & 0xff
}

fn content_type_name(content_type: u64) -> String {
    match content_type {
        20 => String::from("change-cipher-spec"),
        21 => String::from("alert"),
        22 => String::from("handshake"),
        23 => String::from("application-data"),
        other => format!("type={other}"),
    }
}

fn handshake_name(handshake_type: u64) -> String {
    match handshake_type {
        1 => String::from("ClientHello"),
        2 => String::from("ServerHello"),
        11 => String::from("Certificate"),
        12 => String::from("ServerKeyExchange"),
        14 => String::from("ServerHelloDone"),
        16 => String::from("ClientKeyExchange"),
        20 => String::from("Finished"),
        other => format!("handshake={other}"),
    }
}

fn version_name(version: u64) -> String {
    match version {
        0x0300 => String::from("SSL3.0"),
        0x0301 => String::from("TLS1.0"),
        0x0302 => String::from("TLS1.1"),
        0x0303 => String::from("TLS1.2"),
        0x0304 => String::from("TLS1.3"),
        other => format!("0x{other:04x}"),
    }
}
