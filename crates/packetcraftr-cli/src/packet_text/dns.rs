// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::{self, Display};

use packetcraftr_core::field;
use packetcraftr_core::packet::Packet;
use packetcraftr_core::protocol::application::dns::{Dns, RecordValue};

use crate::errors::CliError;
use crate::terminal::write_stdout_line;

pub(crate) fn render_dns_question(
    invocation: &crate::invocation::Invocation,
    name: impl Display,
    query_type: impl Display,
    class: impl Display,
) -> Result<(), CliError> {
    write_stdout_line(
        invocation,
        format_args!("  dns question: {name} type={query_type} class={class}"),
    )
}

pub(crate) fn render_dns_record(
    invocation: &crate::invocation::Invocation,
    section: impl Display,
    owner: impl Display,
    record_type: impl Display,
    class: impl Display,
    ttl: impl Display,
    data: impl Display,
) -> Result<(), CliError> {
    write_stdout_line(
        invocation,
        format_args!("  dns {section}: {owner} type={record_type} class={class} ttl={ttl} {data}"),
    )
}

pub(crate) fn render_dns_message(
    invocation: &crate::invocation::Invocation,
    dns: &Dns,
) -> Result<(), CliError> {
    for question in &dns.questions {
        render_dns_question(
            invocation,
            &question.name,
            question.query_type,
            question.class,
        )?;
    }
    for (section, records) in [
        ("answer", &dns.answers),
        ("authority", &dns.authorities),
        ("additional", &dns.additionals),
    ] {
        for record in records {
            render_dns_record(
                invocation,
                section,
                &record.owner,
                record.value.type_code(),
                record.class,
                record.ttl,
                DisplayRecordValue(&record.value),
            )?;
        }
    }
    Ok(())
}

struct DisplayRecordValue<'a>(&'a RecordValue);

impl Display for DisplayRecordValue<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        use field::hex::CompactHex;

        match self.0 {
            RecordValue::A(address) => write!(formatter, "{{address={address},kind=a}}"),
            RecordValue::Aaaa(address6) => write!(formatter, "{{address6={address6},kind=aaaa}}"),
            RecordValue::Cname(name) => write!(formatter, "{{kind=cname,name={name}}}"),
            RecordValue::Ns(name) => write!(formatter, "{{kind=ns,name={name}}}"),
            RecordValue::Ptr(name) => write!(formatter, "{{kind=ptr,name={name}}}"),
            RecordValue::Mx {
                preference,
                exchange,
            } => write!(
                formatter,
                "{{exchange={exchange},kind=mx,preference={preference}}}"
            ),
            RecordValue::Soa {
                primary_name_server,
                responsible_mailbox,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => write!(
                formatter,
                "{{expire={expire},kind=soa,minimum={minimum},primary_name_server={primary_name_server},refresh={refresh},responsible_mailbox={responsible_mailbox},retry={retry},serial={serial}}}"
            ),
            RecordValue::Srv {
                priority,
                weight,
                port,
                target,
            } => write!(
                formatter,
                "{{kind=srv,port={port},priority={priority},target={target},weight={weight}}}"
            ),
            RecordValue::Caa { flags, tag, value } => write!(
                formatter,
                "{{data={},flags={flags},kind=caa,tag={}}}",
                CompactHex(value),
                CompactHex(tag),
            ),
            RecordValue::Txt(strings) => {
                formatter.write_str("{kind=txt,strings=")?;
                for (index, string) in strings.iter().enumerate() {
                    if index != 0 {
                        formatter.write_str(",")?;
                    }
                    CompactHex(string).fmt(formatter)?;
                }
                formatter.write_str("}")
            }
            RecordValue::Unknown { type_code, rdata } => write!(
                formatter,
                "{{kind=unknown,rdata={},type={type_code}}}",
                CompactHex(rdata),
            ),
            RecordValue::Opt(edns) => {
                write!(
                    formatter,
                    "{{dnssec_ok={},extended_response_code={},flags={},kind=opt,options=",
                    edns.dnssec_ok, edns.extended_response_code, edns.flags,
                )?;
                for (index, option) in edns.options.iter().enumerate() {
                    if index != 0 {
                        formatter.write_str(",")?;
                    }
                    write!(
                        formatter,
                        "{{code={},data={}}}",
                        option.code,
                        CompactHex(&option.data),
                    )?;
                }
                write!(
                    formatter,
                    ",udp_payload_size={},version={}}}",
                    edns.udp_payload_size, edns.version,
                )
            }
        }
    }
}

pub(super) fn render_dns_records(
    invocation: &crate::invocation::Invocation,
    packet: &Packet,
) -> Result<(), CliError> {
    for dns in packet.iter_of::<Dns>() {
        render_dns_message(invocation, dns)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use bytes::Bytes;
    use packetcraftr_core::budget::Cancellation;
    use packetcraftr_core::document::Packet as DocumentPacket;
    use packetcraftr_core::layer::Layer;
    use packetcraftr_core::protocol::application::dns::{Edns, EdnsOption, Name, Question, Record};

    use super::*;
    use crate::invocation::{Invocation, StreamEncoder};
    use crate::output::contract::Format;

    fn render_dns_fields(
        invocation: &Invocation,
        fields: &BTreeMap<String, field::Value>,
    ) -> Result<(), CliError> {
        if let Some(field::Value::List(questions)) = fields.get("questions") {
            for question in questions {
                let field::Value::Object(parts) = question else {
                    continue;
                };
                if let (Some(name), Some(query_type), Some(class)) =
                    (parts.get("name"), parts.get("type"), parts.get("class"))
                {
                    render_dns_question(invocation, name, query_type, class)?;
                }
            }
        }
        for (field, section) in [
            ("answers", "answer"),
            ("authorities", "authority"),
            ("additionals", "additional"),
        ] {
            let Some(field::Value::List(records)) = fields.get(field) else {
                continue;
            };
            for record in records {
                let field::Value::Object(parts) = record else {
                    continue;
                };
                if let (Some(owner), Some(type_code), Some(class), Some(ttl), Some(data)) = (
                    parts.get("owner"),
                    parts.get("type"),
                    parts.get("class"),
                    parts.get("ttl"),
                    parts.get("value"),
                ) {
                    render_dns_record(invocation, section, owner, type_code, class, ttl, data)?;
                }
            }
        }
        Ok(())
    }

    fn render_with(render: impl FnOnce(&Invocation) -> Result<(), CliError>) -> String {
        let invocation = Invocation::new(
            Format::Text,
            StreamEncoder::unattributed(Vec::<u8>::new()),
            None,
            Cancellation::default(),
            None,
        )
        .with_stdout_batch();
        render(&invocation).unwrap();
        let bytes = invocation.stdout_batch().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn direct_dns_text_rendering_matches_reflective_fields_across_all_variants() {
        let owner = Name::from_labels([Bytes::from_static(b"a b"), Bytes::from_static(b"example")])
            .unwrap();
        let target =
            Name::from_labels([Bytes::from_static(b"t"), Bytes::from_static(b"example")]).unwrap();
        let ns =
            Name::from_labels([Bytes::from_static(b"ns"), Bytes::from_static(b"example")]).unwrap();
        let mail =
            Name::from_labels([Bytes::from_static(b"mx"), Bytes::from_static(b"example")]).unwrap();

        let mut dns = Dns::default();
        dns.questions = vec![
            Question {
                name: owner.clone(),
                query_type: 1,
                class: 1,
            },
            Question {
                name: Name::root(),
                query_type: 16,
                class: 3,
            },
        ];
        dns.answers = vec![
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 60,
                value: RecordValue::A(Ipv4Addr::new(93, 184, 216, 34)),
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 60,
                value: RecordValue::Aaaa(Ipv6Addr::LOCALHOST),
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 120,
                value: RecordValue::Cname(target.clone()),
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 120,
                value: RecordValue::Ns(ns.clone()),
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 120,
                value: RecordValue::Ptr(target.clone()),
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 120,
                value: RecordValue::Mx {
                    preference: 5,
                    exchange: mail.clone(),
                },
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 120,
                value: RecordValue::Txt(vec![
                    Bytes::from_static(b"hello"),
                    Bytes::from_static(&[0x00, 0xff]),
                ]),
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 120,
                value: RecordValue::Txt(Vec::new()),
            },
        ];
        dns.authorities = vec![
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 300,
                value: RecordValue::Soa {
                    primary_name_server: ns,
                    responsible_mailbox: mail,
                    serial: 1,
                    refresh: 2,
                    retry: 3,
                    expire: 4,
                    minimum: 5,
                },
            },
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 300,
                value: RecordValue::Srv {
                    priority: 1,
                    weight: 2,
                    port: 8080,
                    target,
                },
            },
        ];
        dns.additionals = vec![
            Record {
                owner: owner.clone(),
                class: 1,
                ttl: 300,
                value: RecordValue::Caa {
                    flags: 0,
                    tag: Bytes::from_static(b"issue"),
                    value: Bytes::from_static(b"example.net"),
                },
            },
            Record {
                owner,
                class: 1,
                ttl: 300,
                value: RecordValue::Unknown {
                    type_code: 65,
                    rdata: Bytes::from_static(&[0xca, 0xfe]),
                },
            },
            Record::opt(Edns {
                udp_payload_size: 1232,
                extended_response_code: 0,
                version: 0,
                dnssec_ok: true,
                flags: 0x8000,
                options: vec![
                    EdnsOption {
                        code: 8,
                        data: Bytes::from_static(&[0x00, 0x01]),
                    },
                    EdnsOption {
                        code: 10,
                        data: Bytes::from_static(&[0xab, 0xcd]),
                    },
                ],
            }),
            Record::opt(Edns {
                udp_payload_size: 512,
                extended_response_code: 2,
                version: 0,
                dnssec_ok: false,
                flags: 0,
                options: Vec::new(),
            }),
        ];

        let mut packet = Packet::default();
        packet.push(dns.clone());
        let document = DocumentPacket::from_packet(&packet);
        let fields: BTreeMap<String, field::Value> = dns
            .schema()
            .fields
            .iter()
            .filter(|field| field.name != "wire")
            .filter_map(|field| {
                dns.field(field.name)
                    .map(|value| (field.name.to_owned(), value))
            })
            .collect();

        let direct = render_with(|invocation| render_dns_message(invocation, &dns));
        let via_packet = render_with(|invocation| render_dns_records(invocation, &packet));
        let reflective = render_with(|invocation| render_dns_fields(invocation, &fields));
        let via_document =
            render_with(|invocation| render_dns_fields(invocation, &document.layers[0].fields));
        assert!(!direct.is_empty());
        assert_eq!(direct, reflective);
        assert_eq!(via_packet, direct);
        assert_eq!(via_packet, via_document);
    }
}
