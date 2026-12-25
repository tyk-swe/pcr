// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::commands::offline_analysis::output::{
    ScopedFlowKey, StreamIssue, StreamTransport, analysis_complete, sources,
};
use crate::output::contract::Error;
use crate::output::frame::Source;
use crate::output::hex::compact_hex;
use crate::output::published_enum;
use crate::output::stream::StreamRecord;
use packetcraftr_core::{
    analysis::dns,
    field::WireValue,
    protocol::application::dns::{Dns, EdnsOption, Name, Question, Record, RecordValue},
};
use serde::{
    Serialize,
    ser::{SerializeMap, SerializeSeq},
};
use std::fmt::{self, Write as _};

published_enum! {
    pub(crate) enum Status from dns::Status {
        Complete => "complete",
        Malformed => "malformed",
        Incomplete => "incomplete",
        Gap => "gap",
        Conflict => "conflict",
        Reset => "reset",
        Evicted => "evicted",
    }
}

published_enum! {
    pub(crate) enum TransactionStatus from dns::TransactionStatus {
        Matched => "matched",
        Unanswered => "unanswered",
        OrphanResponse => "orphan_response",
        DuplicateResponse => "duplicate_response",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Latency {
    pub nanoseconds: u128,
    pub negative: bool,
}

impl From<dns::Latency> for Latency {
    fn from(value: dns::Latency) -> Self {
        Self {
            nanoseconds: value.nanoseconds,
            negative: value.negative,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Fields(Dns);

impl Fields {
    pub(crate) fn dns(&self) -> &Dns {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn to_map(
        &self,
    ) -> std::collections::BTreeMap<String, packetcraftr_core::field::Value> {
        use packetcraftr_core::layer::Layer;

        self.0
            .schema()
            .fields
            .iter()
            .filter(|field| field.name != "wire")
            .filter_map(|field| {
                self.0
                    .field(field.name)
                    .map(|value| (field.name.to_owned(), value))
            })
            .collect()
    }
}

#[derive(Serialize)]
struct Tagged<T: Serialize> {
    #[serde(rename = "type")]
    kind: &'static str,
    value: T,
}

impl<T: Serialize> Tagged<T> {
    const fn new(kind: &'static str, value: T) -> Self {
        Self { kind, value }
    }
}

struct DisplayText<T>(T);

impl<T: fmt::Display> Serialize for DisplayText<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(&self.0)
    }
}

struct QnameDisplay<'a>(&'a Name);

impl fmt::Display for QnameDisplay<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_root() {
            return formatter.write_str(".");
        }
        for (label_index, label) in self.0.labels().iter().enumerate() {
            if label_index != 0 {
                formatter.write_str(".")?;
            }
            for byte in label {
                if (byte.is_ascii_graphic() || *byte == b' ') && !matches!(*byte, b'.' | b'\\') {
                    formatter.write_char(char::from(*byte))?;
                } else {
                    write!(formatter, "\\{byte:03}")?;
                }
            }
        }
        formatter.write_str(".")
    }
}

struct WireCount<'a>(&'a WireValue<u16>);

impl Serialize for WireCount<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self.0 {
            WireValue::Auto => Tagged::new("text", "auto").serialize(serializer),
            WireValue::Exact(value) => {
                Tagged::new("unsigned", u64::from(*value)).serialize(serializer)
            }
            WireValue::Raw(bytes) => Tagged::new("bytes", bytes.as_ref()).serialize(serializer),
        }
    }
}

struct MappedSeq<'a, T, F> {
    items: &'a [T],
    map: F,
}

impl<'a, T, F> MappedSeq<'a, T, F> {
    const fn new<U>(items: &'a [T], map: F) -> Self
    where
        F: Fn(&'a T) -> U,
    {
        Self { items, map }
    }
}

impl<'a, T, U, F> Serialize for MappedSeq<'a, T, F>
where
    F: Fn(&'a T) -> U,
    U: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.items.len()))?;
        for item in self.items {
            seq.serialize_element(&(self.map)(item))?;
        }
        seq.end()
    }
}

struct QuestionObject<'a>(&'a Question);

impl Serialize for QuestionObject<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut map = serializer.serialize_map(Some(3))?;
        map.serialize_entry("class", &Tagged::new("unsigned", u64::from(self.0.class)))?;
        map.serialize_entry("name", &Tagged::new("text", DisplayText(&self.0.name)))?;
        map.serialize_entry(
            "type",
            &Tagged::new("unsigned", u64::from(self.0.query_type)),
        )?;
        map.end()
    }
}

struct EdnsOptionObject<'a>(&'a EdnsOption);

impl Serialize for EdnsOptionObject<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("code", &Tagged::new("unsigned", u64::from(self.0.code)))?;
        map.serialize_entry("data", &Tagged::new("bytes", self.0.data.as_ref()))?;
        map.end()
    }
}

struct RecordValueObject<'a>(&'a RecordValue);

impl Serialize for RecordValueObject<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self.0 {
            RecordValue::A(address) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("address", &Tagged::new("ipv4", *address))?;
                map.serialize_entry("kind", &Tagged::new("text", "a"))?;
                map.end()
            }
            RecordValue::Aaaa(address6) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("address6", &Tagged::new("ipv6", *address6))?;
                map.serialize_entry("kind", &Tagged::new("text", "aaaa"))?;
                map.end()
            }
            RecordValue::Cname(name) | RecordValue::Ns(name) | RecordValue::Ptr(name) => {
                let kind = match self.0 {
                    RecordValue::Cname(_) => "cname",
                    RecordValue::Ns(_) => "ns",
                    _ => "ptr",
                };
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("kind", &Tagged::new("text", kind))?;
                map.serialize_entry("name", &Tagged::new("text", DisplayText(name)))?;
                map.end()
            }
            RecordValue::Mx {
                preference,
                exchange,
            } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("exchange", &Tagged::new("text", DisplayText(exchange)))?;
                map.serialize_entry("kind", &Tagged::new("text", "mx"))?;
                map.serialize_entry(
                    "preference",
                    &Tagged::new("unsigned", u64::from(*preference)),
                )?;
                map.end()
            }
            RecordValue::Soa {
                primary_name_server,
                responsible_mailbox,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                let mut map = serializer.serialize_map(Some(8))?;
                map.serialize_entry("expire", &Tagged::new("unsigned", u64::from(*expire)))?;
                map.serialize_entry("kind", &Tagged::new("text", "soa"))?;
                map.serialize_entry("minimum", &Tagged::new("unsigned", u64::from(*minimum)))?;
                map.serialize_entry(
                    "primary_name_server",
                    &Tagged::new("text", DisplayText(primary_name_server)),
                )?;
                map.serialize_entry("refresh", &Tagged::new("unsigned", u64::from(*refresh)))?;
                map.serialize_entry(
                    "responsible_mailbox",
                    &Tagged::new("text", DisplayText(responsible_mailbox)),
                )?;
                map.serialize_entry("retry", &Tagged::new("unsigned", u64::from(*retry)))?;
                map.serialize_entry("serial", &Tagged::new("unsigned", u64::from(*serial)))?;
                map.end()
            }
            RecordValue::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                let mut map = serializer.serialize_map(Some(5))?;
                map.serialize_entry("kind", &Tagged::new("text", "srv"))?;
                map.serialize_entry("port", &Tagged::new("unsigned", u64::from(*port)))?;
                map.serialize_entry("priority", &Tagged::new("unsigned", u64::from(*priority)))?;
                map.serialize_entry("target", &Tagged::new("text", DisplayText(target)))?;
                map.serialize_entry("weight", &Tagged::new("unsigned", u64::from(*weight)))?;
                map.end()
            }
            RecordValue::Caa { flags, tag, value } => {
                let mut map = serializer.serialize_map(Some(4))?;
                map.serialize_entry("data", &Tagged::new("bytes", value.as_ref()))?;
                map.serialize_entry("flags", &Tagged::new("unsigned", u64::from(*flags)))?;
                map.serialize_entry("kind", &Tagged::new("text", "caa"))?;
                map.serialize_entry("tag", &Tagged::new("bytes", tag.as_ref()))?;
                map.end()
            }
            RecordValue::Txt(strings) => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("kind", &Tagged::new("text", "txt"))?;
                map.serialize_entry(
                    "strings",
                    &Tagged::new(
                        "list",
                        MappedSeq::new(strings, |string| Tagged::new("bytes", string.as_ref())),
                    ),
                )?;
                map.end()
            }
            RecordValue::Unknown { type_code, rdata } => {
                let mut map = serializer.serialize_map(Some(3))?;
                map.serialize_entry("kind", &Tagged::new("text", "unknown"))?;
                map.serialize_entry("rdata", &Tagged::new("bytes", rdata.as_ref()))?;
                map.serialize_entry("type", &Tagged::new("unsigned", u64::from(*type_code)))?;
                map.end()
            }
            RecordValue::Opt(edns) => {
                let mut map = serializer.serialize_map(Some(7))?;
                map.serialize_entry("dnssec_ok", &Tagged::new("bool", edns.dnssec_ok))?;
                map.serialize_entry(
                    "extended_response_code",
                    &Tagged::new("unsigned", u64::from(edns.extended_response_code)),
                )?;
                map.serialize_entry("flags", &Tagged::new("unsigned", u64::from(edns.flags)))?;
                map.serialize_entry("kind", &Tagged::new("text", "opt"))?;
                map.serialize_entry(
                    "options",
                    &Tagged::new(
                        "list",
                        MappedSeq::new(&edns.options, |option| {
                            Tagged::new("object", EdnsOptionObject(option))
                        }),
                    ),
                )?;
                map.serialize_entry(
                    "udp_payload_size",
                    &Tagged::new("unsigned", u64::from(edns.udp_payload_size)),
                )?;
                map.serialize_entry("version", &Tagged::new("unsigned", u64::from(edns.version)))?;
                map.end()
            }
        }
    }
}

struct RecordObject<'a>(&'a Record);

impl Serialize for RecordObject<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut map = serializer.serialize_map(Some(5))?;
        map.serialize_entry("class", &Tagged::new("unsigned", u64::from(self.0.class)))?;
        map.serialize_entry("owner", &Tagged::new("text", DisplayText(&self.0.owner)))?;
        map.serialize_entry("ttl", &Tagged::new("unsigned", u64::from(self.0.ttl)))?;
        map.serialize_entry(
            "type",
            &Tagged::new("unsigned", u64::from(self.0.value.type_code())),
        )?;
        map.serialize_entry(
            "value",
            &Tagged::new("object", RecordValueObject(&self.0.value)),
        )?;
        map.end()
    }
}

impl Serialize for Fields {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let dns = &self.0;
        let mut map = serializer.serialize_map(Some(22))?;
        map.serialize_entry("additional_count", &WireCount(&dns.additional_count))?;
        map.serialize_entry(
            "additionals",
            &Tagged::new(
                "list",
                MappedSeq::new(&dns.additionals, |record| {
                    Tagged::new("object", RecordObject(record))
                }),
            ),
        )?;
        map.serialize_entry("answer_count", &WireCount(&dns.answer_count))?;
        map.serialize_entry(
            "answers",
            &Tagged::new(
                "list",
                MappedSeq::new(&dns.answers, |record| {
                    Tagged::new("object", RecordObject(record))
                }),
            ),
        )?;
        map.serialize_entry(
            "authenticated_data",
            &Tagged::new("bool", dns.authenticated_data),
        )?;
        map.serialize_entry(
            "authoritative_answer",
            &Tagged::new("bool", dns.authoritative_answer),
        )?;
        map.serialize_entry(
            "authorities",
            &Tagged::new(
                "list",
                MappedSeq::new(&dns.authorities, |record| {
                    Tagged::new("object", RecordObject(record))
                }),
            ),
        )?;
        map.serialize_entry("authority_count", &WireCount(&dns.authority_count))?;
        map.serialize_entry(
            "checking_disabled",
            &Tagged::new("bool", dns.checking_disabled),
        )?;
        map.serialize_entry("id", &Tagged::new("unsigned", u64::from(dns.id)))?;
        map.serialize_entry("opcode", &Tagged::new("unsigned", u64::from(dns.opcode)))?;
        map.serialize_entry(
            "qclass",
            &Tagged::new(
                "list",
                MappedSeq::new(&dns.questions, |question| {
                    Tagged::new("unsigned", u64::from(question.class))
                }),
            ),
        )?;
        map.serialize_entry(
            "qname",
            &Tagged::new(
                "list",
                MappedSeq::new(&dns.questions, |question| {
                    Tagged::new("text", DisplayText(QnameDisplay(&question.name)))
                }),
            ),
        )?;
        map.serialize_entry(
            "qtype",
            &Tagged::new(
                "list",
                MappedSeq::new(&dns.questions, |question| {
                    Tagged::new("unsigned", u64::from(question.query_type))
                }),
            ),
        )?;
        map.serialize_entry("question_count", &WireCount(&dns.question_count))?;
        map.serialize_entry(
            "questions",
            &Tagged::new(
                "list",
                MappedSeq::new(&dns.questions, |question| {
                    Tagged::new("object", QuestionObject(question))
                }),
            ),
        )?;
        map.serialize_entry("rcode", &Tagged::new("unsigned", u64::from(dns.rcode)))?;
        map.serialize_entry(
            "recursion_available",
            &Tagged::new("bool", dns.recursion_available),
        )?;
        map.serialize_entry(
            "recursion_desired",
            &Tagged::new("bool", dns.recursion_desired),
        )?;
        map.serialize_entry("reserved", &Tagged::new("bool", dns.reserved))?;
        map.serialize_entry("response", &Tagged::new("bool", dns.response))?;
        map.serialize_entry("truncated", &Tagged::new("bool", dns.truncated))?;
        map.end()
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Message {
    pub index: u64,
    pub transport: StreamTransport,
    pub stream: u64,
    pub generation: u64,
    pub flow: ScopedFlowKey,
    pub status: Status,
    pub wire_hex: String,
    pub framing_hex: String,
    pub declared_length: Option<u16>,
    pub fields: Option<Fields>,
    pub error: Option<String>,
    pub sources: Vec<Source>,
}
impl TryFrom<dns::Message> for Message {
    type Error = Error;
    fn try_from(message: dns::Message) -> Result<Self, Error> {
        Ok(Self {
            index: message.index,
            transport: message.transport.into(),
            stream: message.stream,
            generation: message.generation,
            flow: message.flow.into(),
            status: message.status.into(),
            wire_hex: compact_hex(&message.wire),
            framing_hex: compact_hex(&message.framing_bytes),
            declared_length: message.declared_length,
            fields: message.dns.map(Fields),
            error: message.error.map(|error| error.to_string()),
            sources: sources(&message.sources)?,
        })
    }
}
impl StreamRecord for Message {
    fn event_name(&self) -> &'static str {
        "dns_message"
    }
}
#[derive(Debug, Serialize)]
pub(crate) struct Transaction {
    pub status: TransactionStatus,
    pub transport: StreamTransport,
    pub stream: u64,
    pub generation: u64,
    pub flow: ScopedFlowKey,
    pub dns_id: u16,
    pub queries: Vec<u64>,
    pub response: Option<u64>,
    pub original_response: Option<u64>,
    pub first_query_latency: Option<Latency>,
    pub latest_query_latency: Option<Latency>,
    pub sources: Vec<Source>,
}
impl TryFrom<dns::Transaction> for Transaction {
    type Error = Error;
    fn try_from(value: dns::Transaction) -> Result<Self, Error> {
        Ok(Self {
            status: value.status.into(),
            transport: value.transport.into(),
            stream: value.stream,
            generation: value.generation,
            flow: value.flow.into(),
            dns_id: value.dns_id,
            queries: value.queries,
            response: value.response,
            original_response: value.original_response,
            first_query_latency: value.first_query_latency.map(Into::into),
            latest_query_latency: value.latest_query_latency.map(Into::into),
            sources: sources(&value.sources)?,
        })
    }
}
impl StreamRecord for Transaction {
    fn event_name(&self) -> &'static str {
        "dns_transaction"
    }
}
pub(crate) type Issue = StreamIssue<Status>;

impl From<dns::StreamIssue> for Issue {
    fn from(value: dns::StreamIssue) -> Self {
        Self {
            number: value.number,
            flow: value.flow.into(),
            stream: value.stream,
            status: value.status.into(),
        }
    }
}
impl StreamRecord for Issue {
    fn event_name(&self) -> &'static str {
        "dns_stream_issue"
    }
}
#[derive(Debug, Serialize)]
pub(crate) struct Summary {
    pub messages: u64,
    pub complete_messages: u64,
    pub transactions: u64,
    pub matched_transactions: u64,
    pub unanswered_transactions: u64,
    pub orphan_responses: u64,
    pub duplicate_responses: u64,
}
impl From<dns::Summary> for Summary {
    fn from(value: dns::Summary) -> Self {
        Self {
            messages: value.messages,
            complete_messages: value.complete_messages,
            transactions: value.transactions,
            matched_transactions: value.matched_transactions,
            unanswered_transactions: value.unanswered_transactions,
            orphan_responses: value.orphan_responses,
            duplicate_responses: value.duplicate_responses,
        }
    }
}
analysis_complete!(dns::Summary);
#[derive(Debug, Serialize)]
pub(crate) struct Report {
    pub messages: Vec<Message>,
    pub transactions: Vec<Transaction>,
    pub issues: Vec<Issue>,
    #[serde(flatten)]
    pub complete: Complete,
}
impl From<(Vec<Message>, Vec<Transaction>, Vec<Issue>, Complete)> for Report {
    fn from(
        (messages, transactions, issues, complete): (
            Vec<Message>,
            Vec<Transaction>,
            Vec<Issue>,
            Complete,
        ),
    ) -> Self {
        Self {
            messages,
            transactions,
            issues,
            complete,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use packetcraftr_core::protocol::application::dns::{Dns, Limits};

    const WIRE: &[u8] = &[
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x03, b'w', b'w',
        b'w', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00,
        0x01, 0x00, 0x01, 0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x02,
        0xC0, 0x10, 0xC0, 0x10, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04, 93,
        184, 216, 34,
    ];

    #[test]
    fn serialization_matches_eager_map() {
        let dns = Dns::from_wire_with_limits(Bytes::from_static(WIRE), Limits::default()).unwrap();
        let map = Fields(dns.clone()).to_map();
        assert!(!map.is_empty());
        assert!(map.contains_key("answers"));
        assert_eq!(
            serde_json::to_string_pretty(&Fields(dns.clone())).unwrap(),
            serde_json::to_string_pretty(&map).unwrap(),
        );
        assert_eq!(
            serde_json::to_string(&Fields(dns)).unwrap(),
            serde_json::to_string(&map).unwrap(),
        );
    }

    #[test]
    fn serialization_matches_eager_map_across_all_variants_and_escaped_qnames() {
        use packetcraftr_core::protocol::application::dns::{
            Edns, EdnsOption, Name, Question, Record, RecordValue,
        };
        use std::net::{Ipv4Addr, Ipv6Addr};

        let escaped_name = Name::from_labels([
            Bytes::from_static(b"hello world"),
            Bytes::from_static(b"a.b"),
            Bytes::from_static(b"a\\032b"),
            Bytes::from_static(b"\x00\x7f\xff"),
            Bytes::from_static(b"example"),
            Bytes::from_static(b"com"),
        ])
        .unwrap();
        let owner = Name::from_labels([Bytes::from_static(b"svc"), Bytes::from_static(b"example")])
            .unwrap();
        let target = Name::from_labels([
            Bytes::from_static(b"target"),
            Bytes::from_static(b"example"),
        ])
        .unwrap();
        let mail = Name::from_labels([Bytes::from_static(b"mail"), Bytes::from_static(b"example")])
            .unwrap();
        let ns = Name::from_labels([Bytes::from_static(b"ns1"), Bytes::from_static(b"example")])
            .unwrap();
        let hostmaster = Name::from_labels([
            Bytes::from_static(b"hostmaster"),
            Bytes::from_static(b"example"),
        ])
        .unwrap();

        let mut dns = Dns::default();
        dns.id = 0xBEEF;
        dns.response = true;
        dns.opcode = 2;
        dns.authoritative_answer = true;
        dns.truncated = true;
        dns.recursion_desired = true;
        dns.recursion_available = true;
        dns.reserved = true;
        dns.authenticated_data = true;
        dns.checking_disabled = true;
        dns.rcode = 5;
        dns.question_count = WireValue::Auto;
        dns.answer_count = WireValue::Exact(7);
        dns.authority_count = WireValue::Raw(Bytes::from_static(&[0x00, 0x02]));
        dns.additional_count = WireValue::Exact(3);
        dns.questions = vec![
            Question {
                name: escaped_name,
                query_type: 16,
                class: 1,
            },
            Question {
                name: Name::root(),
                query_type: 255,
                class: 3,
            },
        ];
        dns.answers = vec![
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 60,
                value: RecordValue::A(Ipv4Addr::new(192, 0, 2, 1)),
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 120,
                value: RecordValue::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 300,
                value: RecordValue::Cname(target.clone()),
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 300,
                value: RecordValue::Ns(ns.clone()),
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 300,
                value: RecordValue::Ptr(target.clone()),
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 300,
                value: RecordValue::Mx {
                    preference: 10,
                    exchange: mail,
                },
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 300,
                value: RecordValue::Txt(vec![
                    Bytes::from_static(b"v=spf1"),
                    Bytes::from_static(b""),
                    Bytes::from_static(&[0x00, 0xfe, 0xff]),
                ]),
            },
        ];
        dns.authorities = vec![
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 900,
                value: RecordValue::Soa {
                    primary_name_server: ns,
                    responsible_mailbox: hostmaster,
                    serial: 2026010101,
                    refresh: 7200,
                    retry: 900,
                    expire: 1209600,
                    minimum: 300,
                },
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 60,
                value: RecordValue::Srv {
                    priority: 10,
                    weight: 20,
                    port: 443,
                    target,
                },
            },
        ];
        dns.additionals = vec![
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 3600,
                value: RecordValue::Caa {
                    flags: 128,
                    tag: Bytes::from_static(b"issue"),
                    value: Bytes::from_static(b"ca.example"),
                },
            },
            Record {
                owner,
                class: 0x8001,
                ttl: 45,
                value: RecordValue::Unknown {
                    type_code: 99,
                    rdata: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
                },
            },
            Record::opt(Edns {
                udp_payload_size: 4096,
                extended_response_code: 1,
                version: 0,
                dnssec_ok: true,
                flags: 0x8000,
                options: vec![
                    EdnsOption {
                        code: 10,
                        data: Bytes::from_static(&[0x01, 0x02, 0x03, 0x04]),
                    },
                    EdnsOption {
                        code: 15,
                        data: Bytes::new(),
                    },
                ],
            }),
        ];

        let map = Fields(dns.clone()).to_map();
        assert_eq!(map.len(), 22);
        assert_eq!(
            serde_json::to_string_pretty(&Fields(dns.clone())).unwrap(),
            serde_json::to_string_pretty(&map).unwrap(),
        );
        assert_eq!(
            serde_json::to_string(&Fields(dns)).unwrap(),
            serde_json::to_string(&map).unwrap(),
        );
    }
}
