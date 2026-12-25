// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::codec::NAME;
use super::{
    Dns, Edns, EdnsOption, Limits, MAX_EDNS_OPTIONS, MAX_QUESTIONS, MAX_RECORDS, Name, Question,
    Record, RecordValue,
};
use crate::field;
use crate::layer::{
    FieldMapSink, FieldSchema, FieldSinkError, FieldValueSink, Id, ReflectiveField, reflect_set,
    reflective_layer,
};
use crate::protocol::common::structured::{Object, list, member, object};
use crate::protocol::common::{out_of_range, read_only, wrong_type};
use bytes::Bytes;
use std::fmt::{self, Write as _};

impl Dns {
    fn assign(&mut self, name: &str, value: field::Value) -> Result<(), field::Error> {
        let mut candidate = self.clone();
        if !candidate.wire.is_empty() {
            candidate.edit(|_| {});
        }
        assign_field(&mut candidate, name, value)?;
        *self = candidate;
        Ok(())
    }
}

reflective_layer! {
    pub(super) fn dns_schema() => { protocol: Id::new(NAME), name: "DNS" }
    impl Dns {
        "id" => { kind: Unsigned, derived: false, required: false, description: "Transaction identifier", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.id)), set |layer, value, name| layer.assign(name, value), layout: (0, 2) },
        "response" => { kind: Bool, derived: false, required: false, description: "Query/response flag", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.response)), set |layer, value, name| layer.assign(name, value), layout: (2, 4) },
        "opcode" => { kind: Unsigned, derived: false, required: false, description: "Operation code", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.opcode)), set |layer, value, name| layer.assign(name, value), layout: (2, 4) },
        "authoritative_answer" => { kind: Bool, derived: false, required: false, description: "Authoritative-answer flag", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.authoritative_answer)), set |layer, value, name| layer.assign(name, value), layout: (2, 4) },
        "truncated" => { kind: Bool, derived: false, required: false, description: "Truncated response flag", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.truncated)), set |layer, value, name| layer.assign(name, value), layout: (2, 4) },
        "recursion_desired" => { kind: Bool, derived: false, required: false, description: "Recursion-desired flag", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.recursion_desired)), set |layer, value, name| layer.assign(name, value), layout: (2, 4) },
        "recursion_available" => { kind: Bool, derived: false, required: false, description: "Recursion-available flag", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.recursion_available)), set |layer, value, name| layer.assign(name, value), layout: (2, 4) },
        "reserved" => { kind: Bool, derived: false, required: false, description: "Reserved header bit", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.reserved)), set |layer, value, name| layer.assign(name, value), layout: (2, 4) },
        "authenticated_data" => { kind: Bool, derived: false, required: false, description: "Authenticated-data flag", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.authenticated_data)), set |layer, value, name| layer.assign(name, value), layout: (2, 4) },
        "checking_disabled" => { kind: Bool, derived: false, required: false, description: "Checking-disabled flag", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.checking_disabled)), set |layer, value, name| layer.assign(name, value), layout: (2, 4) },
        "rcode" => { kind: Unsigned, derived: false, required: false, description: "Response code", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.rcode)), set |layer, value, name| layer.assign(name, value), layout: (2, 4) },
        "question_count" => { kind: Unsigned, derived: true, required: false, description: "Question count", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.question_count)), set |layer, value, name| layer.assign(name, value), layout: (4, 6) },
        "answer_count" => { kind: Unsigned, derived: true, required: false, description: "Answer count", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.answer_count)), set |layer, value, name| layer.assign(name, value), layout: (6, 8) },
        "authority_count" => { kind: Unsigned, derived: true, required: false, description: "Authority-record count", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.authority_count)), set |layer, value, name| layer.assign(name, value), layout: (8, 10) },
        "additional_count" => { kind: Unsigned, derived: true, required: false, description: "Additional-record count", get |layer| Some(crate::layer::ReflectiveField::reflective_value(&layer.additional_count)), set |layer, value, name| layer.assign(name, value), layout: (10, 12) },
        "questions" => { kind: List, derived: false, required: false, description: "Ordered DNS questions", children: QUESTION_FIELDS, get |layer| Some(questions(&layer.questions)), set |layer, value, name| layer.assign(name, value) },
        "answers" => { kind: List, derived: false, required: false, description: "Answer records", children: RECORD_FIELDS, get |layer| Some(records(&layer.answers)), set |layer, value, name| layer.assign(name, value) },
        "authorities" => { kind: List, derived: false, required: false, description: "Authority records", children: RECORD_FIELDS, get |layer| Some(records(&layer.authorities)), set |layer, value, name| layer.assign(name, value) },
        "additionals" => { kind: List, derived: false, required: false, description: "Additional records", children: RECORD_FIELDS, get |layer| Some(records(&layer.additionals)), set |layer, value, name| layer.assign(name, value) },
        "qname" => { kind: List, derived: false, required: false, description: "Question qname values", get |layer| Some(field::Value::List(layer.questions.iter().map(|q| (q.name.to_string().replace("\\032", " ")).into()).collect())), set |_layer, _value, name| read_only(dns_schema(), name) },
        "qtype" => { kind: List, derived: false, required: false, description: "Question qtype values", get |layer| Some(field::Value::List(layer.questions.iter().map(|q| (q.query_type).into()).collect())), set |_layer, _value, name| read_only(dns_schema(), name) },
        "qclass" => { kind: List, derived: false, required: false, description: "Question qclass values", get |layer| Some(field::Value::List(layer.questions.iter().map(|q| (q.class).into()).collect())), set |_layer, _value, name| read_only(dns_schema(), name) },
        "wire" => { kind: Bytes, derived: false, required: false, description: "Retained original message; explicit field edits invalidate it", get |layer| (!layer.wire.is_empty()).then(|| layer.wire.clone().into()), set |_layer, _value, name| read_only(dns_schema(), name) }
    }
    has_any_field |_| true;
    serialize_field serialize_dns_field;
    layout pub(super) fn dns_layout();
}

struct QNameDisplay<'a>(&'a Name);

impl fmt::Display for QNameDisplay<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let labels = self.0.labels();
        if labels.is_empty() {
            return formatter.write_str(".");
        }
        for (label_index, label) in labels.iter().enumerate() {
            if label_index != 0 {
                formatter.write_str(".")?;
            }
            for &byte in label {
                if byte == b' ' || (byte.is_ascii_graphic() && !matches!(byte, b'.' | b'\\')) {
                    formatter.write_char(char::from(byte))?;
                } else {
                    write!(formatter, "\\{byte:03}")?;
                }
            }
        }
        formatter.write_str(".")
    }
}

fn serialize_dns_field(
    layer: &Dns,
    index: usize,
    name: &'static str,
    map: &mut dyn FieldMapSink,
) -> Result<(), FieldSinkError> {
    match index {
        0 => map.entry(name, &mut |sink| sink.unsigned(u64::from(layer.id))),
        1 => map.entry(name, &mut |sink| sink.bool(layer.response)),
        2 => map.entry(name, &mut |sink| sink.unsigned(u64::from(layer.opcode))),
        3 => map.entry(name, &mut |sink| sink.bool(layer.authoritative_answer)),
        4 => map.entry(name, &mut |sink| sink.bool(layer.truncated)),
        5 => map.entry(name, &mut |sink| sink.bool(layer.recursion_desired)),
        6 => map.entry(name, &mut |sink| sink.bool(layer.recursion_available)),
        7 => map.entry(name, &mut |sink| sink.bool(layer.reserved)),
        8 => map.entry(name, &mut |sink| sink.bool(layer.authenticated_data)),
        9 => map.entry(name, &mut |sink| sink.bool(layer.checking_disabled)),
        10 => map.entry(name, &mut |sink| sink.unsigned(u64::from(layer.rcode))),
        11 => map.entry(name, &mut |sink| {
            layer.question_count.serialize_reflective_value(sink)
        }),
        12 => map.entry(name, &mut |sink| {
            layer.answer_count.serialize_reflective_value(sink)
        }),
        13 => map.entry(name, &mut |sink| {
            layer.authority_count.serialize_reflective_value(sink)
        }),
        14 => map.entry(name, &mut |sink| {
            layer.additional_count.serialize_reflective_value(sink)
        }),
        15 => map.entry(name, &mut |sink| {
            serialize_questions(&layer.questions, sink)
        }),
        16 => map.entry(name, &mut |sink| serialize_records(&layer.answers, sink)),
        17 => map.entry(name, &mut |sink| {
            serialize_records(&layer.authorities, sink)
        }),
        18 => map.entry(name, &mut |sink| {
            serialize_records(&layer.additionals, sink)
        }),
        19 => map.entry(name, &mut |sink| {
            sink.list(Some(layer.questions.len()), &mut |seq| {
                for q in &layer.questions {
                    seq.element(&mut |s| s.display_text(&QNameDisplay(&q.name)))?;
                }
                Ok(())
            })
        }),
        20 => map.entry(name, &mut |sink| {
            sink.list(Some(layer.questions.len()), &mut |seq| {
                for q in &layer.questions {
                    seq.element(&mut |s| s.unsigned(u64::from(q.query_type)))?;
                }
                Ok(())
            })
        }),
        21 => map.entry(name, &mut |sink| {
            sink.list(Some(layer.questions.len()), &mut |seq| {
                for q in &layer.questions {
                    seq.element(&mut |s| s.unsigned(u64::from(q.class)))?;
                }
                Ok(())
            })
        }),
        22 => {
            if !layer.wire.is_empty() {
                map.entry(name, &mut |sink| sink.bytes(&layer.wire))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn serialize_questions(
    values: &[Question],
    sink: &mut dyn FieldValueSink,
) -> Result<(), FieldSinkError> {
    sink.list(Some(values.len()), &mut |seq| {
        for q in values {
            seq.element(&mut |s| {
                s.object(Some(3), &mut |obj| {
                    obj.entry("class", &mut |v| v.unsigned(u64::from(q.class)))?;
                    obj.entry("name", &mut |v| v.display_text(&q.name))?;
                    obj.entry("type", &mut |v| v.unsigned(u64::from(q.query_type)))
                })
            })?;
        }
        Ok(())
    })
}

fn serialize_records(
    values: &[Record],
    sink: &mut dyn FieldValueSink,
) -> Result<(), FieldSinkError> {
    sink.list(Some(values.len()), &mut |seq| {
        for record in values {
            seq.element(&mut |s| {
                s.object(Some(5), &mut |obj| {
                    obj.entry("class", &mut |v| v.unsigned(u64::from(record.class)))?;
                    obj.entry("owner", &mut |v| v.display_text(&record.owner))?;
                    obj.entry("ttl", &mut |v| v.unsigned(u64::from(record.ttl)))?;
                    obj.entry("type", &mut |v| {
                        v.unsigned(u64::from(record.value.type_code()))
                    })?;
                    obj.entry("value", &mut |v| serialize_record_value(&record.value, v))
                })
            })?;
        }
        Ok(())
    })
}

fn serialize_record_value(
    value: &RecordValue,
    sink: &mut dyn FieldValueSink,
) -> Result<(), FieldSinkError> {
    match value {
        RecordValue::A(addr) => sink.object(Some(2), &mut |obj| {
            obj.entry("address", &mut |v| v.ipv4(*addr))?;
            obj.entry("kind", &mut |v| v.text("a"))
        }),
        RecordValue::Aaaa(addr) => sink.object(Some(2), &mut |obj| {
            obj.entry("address6", &mut |v| v.ipv6(*addr))?;
            obj.entry("kind", &mut |v| v.text("aaaa"))
        }),
        RecordValue::Cname(name) | RecordValue::Ns(name) | RecordValue::Ptr(name) => {
            let kind = match value {
                RecordValue::Cname(_) => "cname",
                RecordValue::Ns(_) => "ns",
                _ => "ptr",
            };
            sink.object(Some(2), &mut |obj| {
                obj.entry("kind", &mut |v| v.text(kind))?;
                obj.entry("name", &mut |v| v.display_text(name))
            })
        }
        RecordValue::Mx {
            preference,
            exchange,
        } => sink.object(Some(3), &mut |obj| {
            obj.entry("exchange", &mut |v| v.display_text(exchange))?;
            obj.entry("kind", &mut |v| v.text("mx"))?;
            obj.entry("preference", &mut |v| v.unsigned(u64::from(*preference)))
        }),
        RecordValue::Soa {
            primary_name_server,
            responsible_mailbox,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => sink.object(Some(8), &mut |obj| {
            obj.entry("expire", &mut |v| v.unsigned(u64::from(*expire)))?;
            obj.entry("kind", &mut |v| v.text("soa"))?;
            obj.entry("minimum", &mut |v| v.unsigned(u64::from(*minimum)))?;
            obj.entry("primary_name_server", &mut |v| {
                v.display_text(primary_name_server)
            })?;
            obj.entry("refresh", &mut |v| v.unsigned(u64::from(*refresh)))?;
            obj.entry("responsible_mailbox", &mut |v| {
                v.display_text(responsible_mailbox)
            })?;
            obj.entry("retry", &mut |v| v.unsigned(u64::from(*retry)))?;
            obj.entry("serial", &mut |v| v.unsigned(u64::from(*serial)))
        }),
        RecordValue::Srv {
            priority,
            weight,
            port,
            target,
        } => sink.object(Some(5), &mut |obj| {
            obj.entry("kind", &mut |v| v.text("srv"))?;
            obj.entry("port", &mut |v| v.unsigned(u64::from(*port)))?;
            obj.entry("priority", &mut |v| v.unsigned(u64::from(*priority)))?;
            obj.entry("target", &mut |v| v.display_text(target))?;
            obj.entry("weight", &mut |v| v.unsigned(u64::from(*weight)))
        }),
        RecordValue::Caa { flags, tag, value } => sink.object(Some(4), &mut |obj| {
            obj.entry("data", &mut |v| v.bytes(value))?;
            obj.entry("flags", &mut |v| v.unsigned(u64::from(*flags)))?;
            obj.entry("kind", &mut |v| v.text("caa"))?;
            obj.entry("tag", &mut |v| v.bytes(tag))
        }),
        RecordValue::Txt(strings) => sink.object(Some(2), &mut |obj| {
            obj.entry("kind", &mut |v| v.text("txt"))?;
            obj.entry("strings", &mut |v| {
                v.list(Some(strings.len()), &mut |seq| {
                    for s in strings {
                        seq.element(&mut |item| item.bytes(s))?;
                    }
                    Ok(())
                })
            })
        }),
        RecordValue::Unknown { type_code, rdata } => sink.object(Some(3), &mut |obj| {
            obj.entry("kind", &mut |v| v.text("unknown"))?;
            obj.entry("rdata", &mut |v| v.bytes(rdata))?;
            obj.entry("type", &mut |v| v.unsigned(u64::from(*type_code)))
        }),
        RecordValue::Opt(edns) => sink.object(Some(7), &mut |obj| {
            obj.entry("dnssec_ok", &mut |v| v.bool(edns.dnssec_ok))?;
            obj.entry("extended_response_code", &mut |v| {
                v.unsigned(u64::from(edns.extended_response_code))
            })?;
            obj.entry("flags", &mut |v| v.unsigned(u64::from(edns.flags)))?;
            obj.entry("kind", &mut |v| v.text("opt"))?;
            obj.entry("options", &mut |v| {
                v.list(Some(edns.options.len()), &mut |seq| {
                    for opt in &edns.options {
                        seq.element(&mut |item| {
                            item.object(Some(2), &mut |opt_obj| {
                                opt_obj.entry("code", &mut |c| c.unsigned(u64::from(opt.code)))?;
                                opt_obj.entry("data", &mut |d| d.bytes(&opt.data))
                            })
                        })?;
                    }
                    Ok(())
                })
            })?;
            obj.entry("udp_payload_size", &mut |v| {
                v.unsigned(u64::from(edns.udp_payload_size))
            })?;
            obj.entry("version", &mut |v| v.unsigned(u64::from(edns.version)))
        }),
    }
}

const QUESTION_FIELDS: &[FieldSchema] = &[
    member("name", field::Kind::Text, &[]),
    member("type", field::Kind::Unsigned, &[]),
    member("class", field::Kind::Unsigned, &[]),
];
const OPTION_FIELDS: &[FieldSchema] = &[
    member("code", field::Kind::Unsigned, &[]),
    member("data", field::Kind::Bytes, &[]),
];
const VALUE_FIELDS: &[FieldSchema] = &[
    member("kind", field::Kind::Text, &[]),
    member("type", field::Kind::Unsigned, &[]),
    member("address", field::Kind::Ipv4, &[]),
    member("address6", field::Kind::Ipv6, &[]),
    member("name", field::Kind::Text, &[]),
    member("preference", field::Kind::Unsigned, &[]),
    member("exchange", field::Kind::Text, &[]),
    member("primary_name_server", field::Kind::Text, &[]),
    member("responsible_mailbox", field::Kind::Text, &[]),
    member("serial", field::Kind::Unsigned, &[]),
    member("refresh", field::Kind::Unsigned, &[]),
    member("retry", field::Kind::Unsigned, &[]),
    member("expire", field::Kind::Unsigned, &[]),
    member("minimum", field::Kind::Unsigned, &[]),
    member("priority", field::Kind::Unsigned, &[]),
    member("weight", field::Kind::Unsigned, &[]),
    member("port", field::Kind::Unsigned, &[]),
    member("target", field::Kind::Text, &[]),
    member("flags", field::Kind::Unsigned, &[]),
    member("tag", field::Kind::Bytes, &[]),
    member("data", field::Kind::Bytes, &[]),
    member("strings", field::Kind::List, &[]),
    member("rdata", field::Kind::Bytes, &[]),
    member("udp_payload_size", field::Kind::Unsigned, &[]),
    member("extended_response_code", field::Kind::Unsigned, &[]),
    member("version", field::Kind::Unsigned, &[]),
    member("dnssec_ok", field::Kind::Bool, &[]),
    member("options", field::Kind::List, OPTION_FIELDS),
];
const RECORD_FIELDS: &[FieldSchema] = &[
    member("owner", field::Kind::Text, &[]),
    member("type", field::Kind::Unsigned, &[]),
    member("class", field::Kind::Unsigned, &[]),
    member("ttl", field::Kind::Unsigned, &[]),
    member("value", field::Kind::Object, VALUE_FIELDS),
];

fn questions(values: &[Question]) -> field::Value {
    field::Value::List(
        values
            .iter()
            .map(|q| {
                object([
                    ("name", q.name.to_string().into()),
                    ("type", q.query_type.into()),
                    ("class", q.class.into()),
                ])
            })
            .collect(),
    )
}

fn records(values: &[Record]) -> field::Value {
    field::Value::List(
        values
            .iter()
            .map(|record| {
                object([
                    ("owner", record.owner.to_string().into()),
                    ("type", record.value.type_code().into()),
                    ("class", record.class.into()),
                    ("ttl", record.ttl.into()),
                    ("value", record_value(&record.value)),
                ])
            })
            .collect(),
    )
}

fn record_value(value: &RecordValue) -> field::Value {
    match value {
        RecordValue::A(v) => object([("kind", "a".into()), ("address", (*v).into())]),
        RecordValue::Aaaa(v) => object([("kind", "aaaa".into()), ("address6", (*v).into())]),
        RecordValue::Cname(v) | RecordValue::Ns(v) | RecordValue::Ptr(v) => object([
            (
                "kind",
                match value {
                    RecordValue::Cname(_) => "cname",
                    RecordValue::Ns(_) => "ns",
                    _ => "ptr",
                }
                .into(),
            ),
            ("name", v.to_string().into()),
        ]),
        RecordValue::Mx {
            preference,
            exchange,
        } => object([
            ("kind", "mx".into()),
            ("preference", (*preference).into()),
            ("exchange", exchange.to_string().into()),
        ]),
        RecordValue::Soa {
            primary_name_server,
            responsible_mailbox,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => object([
            ("kind", "soa".into()),
            (
                "primary_name_server",
                primary_name_server.to_string().into(),
            ),
            (
                "responsible_mailbox",
                responsible_mailbox.to_string().into(),
            ),
            ("serial", (*serial).into()),
            ("refresh", (*refresh).into()),
            ("retry", (*retry).into()),
            ("expire", (*expire).into()),
            ("minimum", (*minimum).into()),
        ]),
        RecordValue::Srv {
            priority,
            weight,
            port,
            target,
        } => object([
            ("kind", "srv".into()),
            ("priority", (*priority).into()),
            ("weight", (*weight).into()),
            ("port", (*port).into()),
            ("target", target.to_string().into()),
        ]),
        RecordValue::Caa { flags, tag, value } => object([
            ("kind", "caa".into()),
            ("flags", (*flags).into()),
            ("tag", tag.clone().into()),
            ("data", value.clone().into()),
        ]),
        RecordValue::Txt(strings) => object([
            ("kind", "txt".into()),
            (
                "strings",
                field::Value::List(strings.iter().cloned().map(Into::into).collect()),
            ),
        ]),
        RecordValue::Unknown { type_code, rdata } => object([
            ("kind", "unknown".into()),
            ("type", (*type_code).into()),
            ("rdata", rdata.clone().into()),
        ]),
        RecordValue::Opt(edns) => object([
            ("kind", "opt".into()),
            ("udp_payload_size", edns.udp_payload_size.into()),
            ("extended_response_code", edns.extended_response_code.into()),
            ("version", edns.version.into()),
            ("dnssec_ok", edns.dnssec_ok.into()),
            ("flags", edns.flags.into()),
            (
                "options",
                field::Value::List(
                    edns.options
                        .iter()
                        .map(|opt| {
                            object([("code", opt.code.into()), ("data", opt.data.clone().into())])
                        })
                        .collect(),
                ),
            ),
        ]),
    }
}

fn name(object: &mut Object, key: &str) -> Result<Name, field::Error> {
    let field::Value::Text(text) = object.required(key)? else {
        return Err(wrong_type(dns_schema(), key, "DNS name text"));
    };
    text.parse().map_err(|_| out_of_range(dns_schema(), key))
}

fn record(value: field::Value, field: &str) -> Result<Record, field::Error> {
    let mut o = Object::new(value, dns_schema(), field)?;
    let owner = name(&mut o, "owner")?;
    let value = parse_value(o.required("value")?, field)?;
    let (default_class, default_ttl) = match &value {
        RecordValue::Opt(edns) => (edns.udp_payload_size, edns.record_ttl()),
        _ => (1, 0),
    };
    let class = o.value("class", default_class)?;
    let ttl = o.value("ttl", default_ttl)?;
    if matches!(value, RecordValue::Opt(_)) && (class != default_class || ttl != default_ttl) {
        return Err(out_of_range(dns_schema(), field));
    }
    if o.value("type", value.type_code())? != value.type_code() {
        return Err(out_of_range(dns_schema(), field));
    }
    o.finish()?;
    Ok(Record {
        owner,
        class,
        ttl,
        value,
    })
}

fn parse_value(value: field::Value, field: &str) -> Result<RecordValue, field::Error> {
    let mut o = Object::new(value, dns_schema(), field)?;
    let kind = o.value("kind", String::new())?;
    let value = match kind.as_str() {
        "a" => RecordValue::A(o.value("address", std::net::Ipv4Addr::UNSPECIFIED)?),
        "aaaa" => RecordValue::Aaaa(o.value("address6", std::net::Ipv6Addr::UNSPECIFIED)?),
        "cname" => RecordValue::Cname(name(&mut o, "name")?),
        "ns" => RecordValue::Ns(name(&mut o, "name")?),
        "ptr" => RecordValue::Ptr(name(&mut o, "name")?),
        "mx" => RecordValue::Mx {
            preference: o.value("preference", 0u16)?,
            exchange: name(&mut o, "exchange")?,
        },
        "soa" => RecordValue::Soa {
            primary_name_server: name(&mut o, "primary_name_server")?,
            responsible_mailbox: name(&mut o, "responsible_mailbox")?,
            serial: o.value("serial", 0u32)?,
            refresh: o.value("refresh", 0u32)?,
            retry: o.value("retry", 0u32)?,
            expire: o.value("expire", 0u32)?,
            minimum: o.value("minimum", 0u32)?,
        },
        "srv" => RecordValue::Srv {
            priority: o.value("priority", 0u16)?,
            weight: o.value("weight", 0u16)?,
            port: o.value("port", 0u16)?,
            target: name(&mut o, "target")?,
        },
        "caa" => RecordValue::Caa {
            flags: o.value("flags", 0u8)?,
            tag: o.value("tag", Bytes::new())?,
            value: o.value("data", Bytes::new())?,
        },
        "txt" => {
            let mut strings = Vec::new();
            for value in list(
                o.required("strings")?,
                Limits::CEILING.max_txt_strings,
                dns_schema(),
                field,
            )? {
                let mut bytes = Bytes::new();
                reflect_set(&mut bytes, dns_schema(), field, value)?;
                if bytes.len() > 255 {
                    return Err(out_of_range(dns_schema(), field));
                }
                strings.push(bytes);
            }
            RecordValue::Txt(strings)
        }
        "unknown" => RecordValue::Unknown {
            type_code: o.value("type", 0u16)?,
            rdata: o.value("rdata", Bytes::new())?,
        },
        "opt" => {
            let explicit_flags = o.contains("flags");
            let mut flags = o.value("flags", 0u16)?;
            let dnssec_ok = o.value("dnssec_ok", flags & 0x8000 != 0)?;
            if explicit_flags && (flags & 0x8000 != 0) != dnssec_ok {
                return Err(out_of_range(dns_schema(), "dnssec_ok"));
            }
            flags = (flags & !0x8000) | (u16::from(dnssec_ok) << 15);
            let mut options = Vec::new();
            if let Some(value) = o.take("options") {
                for value in list(value, MAX_EDNS_OPTIONS, dns_schema(), field)? {
                    let mut option = Object::new(value, dns_schema(), field)?;
                    options.push(EdnsOption {
                        code: option.value("code", 0u16)?,
                        data: option.value("data", Bytes::new())?,
                    });
                    option.finish()?;
                }
            }
            RecordValue::Opt(Edns {
                udp_payload_size: o.value("udp_payload_size", 1232u16)?,
                extended_response_code: o.value("extended_response_code", 0u8)?,
                version: o.value("version", 0u8)?,
                dnssec_ok,
                flags,
                options,
            })
        }
        _ => {
            return Err(wrong_type(
                dns_schema(),
                field,
                "a supported DNS record kind or unknown",
            ));
        }
    };
    o.finish()?;
    Ok(value)
}

fn assign_field(layer: &mut Dns, field: &str, value: field::Value) -> Result<(), field::Error> {
    macro_rules! scalar { ($($name:ident),* $(,)?) => { match field {
        $(stringify!($name) => return reflect_set(&mut layer.$name, dns_schema(), field, value),)*
        _ => {}
    } }; }
    scalar!(
        id,
        response,
        opcode,
        authoritative_answer,
        truncated,
        recursion_desired,
        recursion_available,
        reserved,
        authenticated_data,
        checking_disabled,
        rcode,
        question_count,
        answer_count,
        authority_count,
        additional_count
    );
    match field {
        "questions" => {
            let mut questions = Vec::new();
            for value in list(value, MAX_QUESTIONS, dns_schema(), field)? {
                let mut q = Object::new(value, dns_schema(), field)?;
                questions.push(Question {
                    name: name(&mut q, "name")?,
                    query_type: q.value("type", 1u16)?,
                    class: q.value("class", 1u16)?,
                });
                q.finish()?;
            }
            layer.questions = questions;
        }
        "answers" | "authorities" | "additionals" => {
            let records = list(value, MAX_RECORDS, dns_schema(), field)?
                .into_iter()
                .map(|value| record(value, field))
                .collect::<Result<Vec<_>, _>>()?;
            match field {
                "answers" => layer.answers = records,
                "authorities" => layer.authorities = records,
                _ => layer.additionals = records,
            }
        }
        _ => {
            return Err(field::Error::UnknownField {
                protocol: dns_schema().protocol,
                field: field.to_owned(),
            });
        }
    }
    Ok(())
}
