// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use bytes::Bytes;
use serde::Serialize;
use std::fmt::{self, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr};

use super::{Error, MAX_LABEL_LEN, MAX_NAME_LEN};
use crate::field::WireValue;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dns {
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    pub authoritative_answer: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub authenticated_data: bool,
    pub checking_disabled: bool,
    pub rcode: u8,
    pub question_count: WireValue<u16>,
    pub answer_count: WireValue<u16>,
    pub authority_count: WireValue<u16>,
    pub additional_count: WireValue<u16>,
    pub questions: Vec<Question>,
    pub reserved: bool,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
    pub(super) wire: Bytes,
    /// Whether the transport identified the message as multicast DNS. The
    /// retained wire re-parses under the same class interpretation, so an
    /// unchanged rebuild keeps its bytes.
    pub(super) mdns: bool,
}

impl Dns {
    pub fn wire(&self) -> &Bytes {
        &self.wire
    }

    pub(crate) fn is_mdns(&self) -> bool {
        self.mdns
    }

    pub fn detach_wire(&self) -> Self {
        let old_wire = self.wire.as_ref();
        let new_wire = if old_wire.is_empty() {
            Bytes::new()
        } else {
            Bytes::copy_from_slice(old_wire)
        };
        Self {
            id: self.id,
            response: self.response,
            opcode: self.opcode,
            authoritative_answer: self.authoritative_answer,
            truncated: self.truncated,
            recursion_desired: self.recursion_desired,
            recursion_available: self.recursion_available,
            authenticated_data: self.authenticated_data,
            checking_disabled: self.checking_disabled,
            rcode: self.rcode,
            question_count: rebase_wire_value(old_wire, &new_wire, &self.question_count),
            answer_count: rebase_wire_value(old_wire, &new_wire, &self.answer_count),
            authority_count: rebase_wire_value(old_wire, &new_wire, &self.authority_count),
            additional_count: rebase_wire_value(old_wire, &new_wire, &self.additional_count),
            questions: self
                .questions
                .iter()
                .map(|question| Question {
                    name: question.name.rebase(old_wire, &new_wire),
                    query_type: question.query_type,
                    class: question.class,
                })
                .collect(),
            reserved: self.reserved,
            answers: rebase_records(old_wire, &new_wire, &self.answers),
            authorities: rebase_records(old_wire, &new_wire, &self.authorities),
            additionals: rebase_records(old_wire, &new_wire, &self.additionals),
            wire: new_wire,
            mdns: self.mdns,
        }
    }

    pub fn edit(&mut self, edit: impl FnOnce(&mut Self)) {
        self.wire = Bytes::new();
        self.mdns = false;
        self.question_count = WireValue::Auto;
        self.answer_count = WireValue::Auto;
        self.authority_count = WireValue::Auto;
        self.additional_count = WireValue::Auto;
        edit(self);
    }
}

fn rebase_bytes(old_wire: &[u8], new_wire: &Bytes, slice: &Bytes) -> Bytes {
    if slice.is_empty() {
        return Bytes::new();
    }
    let old_start = old_wire.as_ptr() as usize;
    let old_end = old_start.saturating_add(old_wire.len());
    let slice_start = slice.as_ptr() as usize;
    let slice_end = slice_start.saturating_add(slice.len());
    if slice_start >= old_start && slice_end <= old_end {
        let offset = slice_start - old_start;
        new_wire.slice(offset..offset + slice.len())
    } else {
        Bytes::copy_from_slice(slice)
    }
}

fn rebase_wire_value<T: Copy>(
    old_wire: &[u8],
    new_wire: &Bytes,
    value: &WireValue<T>,
) -> WireValue<T> {
    match value {
        WireValue::Auto => WireValue::Auto,
        WireValue::Exact(exact) => WireValue::Exact(*exact),
        WireValue::Raw(raw) => WireValue::Raw(rebase_bytes(old_wire, new_wire, raw)),
    }
}

fn rebase_records(old_wire: &[u8], new_wire: &Bytes, records: &[Record]) -> Vec<Record> {
    records
        .iter()
        .map(|record| Record {
            owner: record.owner.rebase(old_wire, new_wire),
            class: record.class,
            ttl: record.ttl,
            value: record.value.rebase(old_wire, new_wire),
        })
        .collect()
}

/// Labels retain their exact octets; DNS semantic equality folds ASCII letters only.
#[derive(Clone, Debug, Eq)]
pub struct Name {
    pub(super) labels: Vec<Bytes>,
}

impl Name {
    pub fn root() -> Self {
        Self { labels: Vec::new() }
    }

    pub fn from_labels<I, B>(labels: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = B>,
        B: Into<Bytes>,
    {
        let mut bounded = Vec::new();
        let mut wire_length = 1usize;
        for label in labels {
            let label = label.into();
            if label.is_empty() || label.len() > MAX_LABEL_LEN {
                return Err(Error::InvalidName {
                    message: format!("wire labels must contain 1..={MAX_LABEL_LEN} octets"),
                });
            }
            wire_length = wire_length
                .checked_add(label.len() + 1)
                .ok_or(Error::NameTooLong)?;
            if wire_length > MAX_NAME_LEN {
                return Err(Error::NameTooLong);
            }
            bounded.push(label);
        }
        Ok(Self { labels: bounded })
    }

    pub fn labels(&self) -> &[Bytes] {
        &self.labels
    }

    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    fn rebase(&self, old_wire: &[u8], new_wire: &Bytes) -> Self {
        Self {
            labels: self
                .labels
                .iter()
                .map(|label| rebase_bytes(old_wire, new_wire, label))
                .collect(),
        }
    }
}

impl std::str::FromStr for Name {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let invalid = || Error::InvalidName {
            message: "invalid DNS presentation name".to_owned(),
        };
        if input == "." {
            return Ok(Self::root());
        }
        if input.is_empty() || input.len() > 1020 {
            return Err(invalid());
        }
        let mut labels = Vec::new();
        let mut label = Vec::new();
        let mut bytes = input.bytes();
        while let Some(byte) = bytes.next() {
            match byte {
                b'.' => {
                    if label.is_empty() {
                        return Err(invalid());
                    }
                    labels.push(Bytes::from(std::mem::take(&mut label)));
                }
                b'\\' => {
                    let next = bytes.next().ok_or_else(invalid)?;
                    if next.is_ascii_digit() {
                        let second = bytes
                            .next()
                            .filter(u8::is_ascii_digit)
                            .ok_or_else(invalid)?;
                        let third = bytes
                            .next()
                            .filter(u8::is_ascii_digit)
                            .ok_or_else(invalid)?;
                        let value = u16::from(next - b'0') * 100
                            + u16::from(second - b'0') * 10
                            + u16::from(third - b'0');
                        label.push(u8::try_from(value).map_err(|_| invalid())?);
                    } else {
                        label.push(next);
                    }
                }
                _ => label.push(byte),
            }
            if label.len() > MAX_LABEL_LEN || labels.len() > 127 {
                return Err(invalid());
            }
        }
        if !label.is_empty() {
            labels.push(Bytes::from(label));
        }
        Self::from_labels(labels)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub query_type: u16,
    pub class: u16,
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.labels.len() == other.labels.len()
            && self
                .labels
                .iter()
                .zip(&other.labels)
                .all(|(left, right)| left.eq_ignore_ascii_case(right))
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.labels.is_empty() {
            return formatter.write_str(".");
        }
        for (label_index, label) in self.labels.iter().enumerate() {
            if label_index != 0 {
                formatter.write_str(".")?;
            }
            for byte in label {
                if byte.is_ascii_graphic() && !matches!(*byte, b'.' | b'\\') {
                    formatter.write_char(char::from(*byte))?;
                } else {
                    write!(formatter, "\\{byte:03}")?;
                }
            }
        }
        formatter.write_str(".")
    }
}

impl Serialize for Name {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Edns {
    pub udp_payload_size: u16,
    pub extended_response_code: u8,
    pub version: u8,
    pub dnssec_ok: bool,
    pub flags: u16,
    pub options: Vec<EdnsOption>,
}

impl Edns {
    pub(super) fn record_ttl(&self) -> u32 {
        u32::from(self.extended_response_code) << 24
            | u32::from(self.version) << 16
            | u32::from(self.flags)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordValue {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Caa {
        flags: u8,
        tag: Bytes,
        value: Bytes,
    },
    Cname(Name),
    Mx {
        preference: u16,
        exchange: Name,
    },
    Ns(Name),
    Ptr(Name),
    Soa {
        primary_name_server: Name,
        responsible_mailbox: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    Txt(Vec<Bytes>),
    Opt(Edns),
    Unknown {
        type_code: u16,
        rdata: Bytes,
    },
}

impl RecordValue {
    pub const fn type_code(&self) -> u16 {
        match self {
            Self::A(_) => 1,
            Self::Ns(_) => 2,
            Self::Cname(_) => 5,
            Self::Soa { .. } => 6,
            Self::Ptr(_) => 12,
            Self::Mx { .. } => 15,
            Self::Txt(_) => 16,
            Self::Aaaa(_) => 28,
            Self::Srv { .. } => 33,
            Self::Caa { .. } => 257,
            Self::Opt(_) => 41,
            Self::Unknown { type_code, .. } => *type_code,
        }
    }

    fn rebase(&self, old_wire: &[u8], new_wire: &Bytes) -> Self {
        match self {
            Self::A(address) => Self::A(*address),
            Self::Aaaa(address) => Self::Aaaa(*address),
            Self::Caa { flags, tag, value } => Self::Caa {
                flags: *flags,
                tag: rebase_bytes(old_wire, new_wire, tag),
                value: rebase_bytes(old_wire, new_wire, value),
            },
            Self::Cname(name) => Self::Cname(name.rebase(old_wire, new_wire)),
            Self::Mx {
                preference,
                exchange,
            } => Self::Mx {
                preference: *preference,
                exchange: exchange.rebase(old_wire, new_wire),
            },
            Self::Ns(name) => Self::Ns(name.rebase(old_wire, new_wire)),
            Self::Ptr(name) => Self::Ptr(name.rebase(old_wire, new_wire)),
            Self::Soa {
                primary_name_server,
                responsible_mailbox,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => Self::Soa {
                primary_name_server: primary_name_server.rebase(old_wire, new_wire),
                responsible_mailbox: responsible_mailbox.rebase(old_wire, new_wire),
                serial: *serial,
                refresh: *refresh,
                retry: *retry,
                expire: *expire,
                minimum: *minimum,
            },
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => Self::Srv {
                priority: *priority,
                weight: *weight,
                port: *port,
                target: target.rebase(old_wire, new_wire),
            },
            Self::Txt(strings) => Self::Txt(
                strings
                    .iter()
                    .map(|string| rebase_bytes(old_wire, new_wire, string))
                    .collect(),
            ),
            Self::Opt(edns) => Self::Opt(Edns {
                udp_payload_size: edns.udp_payload_size,
                extended_response_code: edns.extended_response_code,
                version: edns.version,
                dnssec_ok: edns.dnssec_ok,
                flags: edns.flags,
                options: edns
                    .options
                    .iter()
                    .map(|option| EdnsOption {
                        code: option.code,
                        data: rebase_bytes(old_wire, new_wire, &option.data),
                    })
                    .collect(),
            }),
            Self::Unknown { type_code, rdata } => Self::Unknown {
                type_code: *type_code,
                rdata: rebase_bytes(old_wire, new_wire, rdata),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub owner: Name,
    pub class: u16,
    pub ttl: u32,
    pub value: RecordValue,
}

impl Record {
    pub fn opt(edns: Edns) -> Self {
        Self {
            owner: Name::root(),
            class: edns.udp_payload_size,
            ttl: edns.record_ttl(),
            value: RecordValue::Opt(edns),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::application::dns::Limits;

    #[test]
    fn detach_wire_rebases_slices_and_releases_parent_buffer() {
        let mut frame = vec![0xaa; 1024];
        let mut dns = Dns {
            id: 0x1234,
            response: true,
            questions: vec![Question {
                name: "www.example.com.".parse().unwrap(),
                query_type: 1,
                class: 1,
            }],
            answers: vec![
                Record {
                    owner: "www.example.com.".parse().unwrap(),
                    class: 1,
                    ttl: 60,
                    value: RecordValue::Cname("alias.example.com.".parse().unwrap()),
                },
                Record {
                    owner: "alias.example.com.".parse().unwrap(),
                    class: 1,
                    ttl: 60,
                    value: RecordValue::Txt(vec![Bytes::from_static(b"hello")]),
                },
                Record {
                    owner: "alias.example.com.".parse().unwrap(),
                    class: 1,
                    ttl: 60,
                    value: RecordValue::Caa {
                        flags: 0,
                        tag: Bytes::from_static(b"issue"),
                        value: Bytes::from_static(b"ca.example"),
                    },
                },
                Record {
                    owner: "alias.example.com.".parse().unwrap(),
                    class: 1,
                    ttl: 60,
                    value: RecordValue::Unknown {
                        type_code: 99,
                        rdata: Bytes::from_static(&[1, 2, 3, 4]),
                    },
                },
            ],
            additionals: vec![Record::opt(Edns {
                udp_payload_size: 1232,
                extended_response_code: 0,
                version: 0,
                dnssec_ok: false,
                flags: 0,
                options: vec![EdnsOption {
                    code: 10,
                    data: Bytes::from_static(&[9, 8, 7]),
                }],
            })],
            ..Dns::default()
        };
        let encoded = dns.to_wire().unwrap();
        let offset = 64;
        frame[offset..offset + encoded.len()].copy_from_slice(&encoded);
        let frame_bytes = Bytes::from(frame);
        let decoded = Dns::from_wire_with_limits(
            frame_bytes.slice(offset..offset + encoded.len()),
            Limits::default(),
        )
        .unwrap();

        let detached = decoded.detach_wire();
        drop(decoded);
        assert!(frame_bytes.try_into_mut().is_ok());

        assert_eq!(detached.wire().as_ref(), encoded.as_ref());
        let wire_start = detached.wire().as_ptr() as usize;
        let wire_end = wire_start + detached.wire().len();
        let in_compact_wire = |slice: &Bytes| {
            let start = slice.as_ptr() as usize;
            start >= wire_start && start + slice.len() <= wire_end
        };
        for label in detached.questions[0].name.labels() {
            assert!(in_compact_wire(label));
        }
        for record in &detached.answers {
            for label in record.owner.labels() {
                assert!(in_compact_wire(label));
            }
            match &record.value {
                RecordValue::Cname(name) => {
                    for label in name.labels() {
                        assert!(in_compact_wire(label));
                    }
                }
                RecordValue::Txt(strings) => {
                    for string in strings {
                        assert!(in_compact_wire(string));
                    }
                }
                RecordValue::Caa { tag, value, .. } => {
                    assert!(in_compact_wire(tag));
                    assert!(in_compact_wire(value));
                }
                RecordValue::Unknown { rdata, .. } => assert!(in_compact_wire(rdata)),
                _ => {}
            }
        }
        if let RecordValue::Opt(edns) = &detached.additionals[0].value {
            assert!(in_compact_wire(&edns.options[0].data));
        } else {
            panic!("expected OPT record");
        }
        dns.wire = Bytes::new();
        assert_eq!(detached.questions, dns.questions);
        assert_eq!(detached.answers, dns.answers);
        assert_eq!(detached.additionals, dns.additionals);
    }
}
