// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::RefCell;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::ser::{SerializeMap, SerializeSeq, SerializeStruct};
use serde::{Serialize, Serializer};

use super::types::PACKET_DOCUMENT_SCHEMA_V1;
use crate::field;
use crate::layer::{FieldMapSink, FieldSeqSink, FieldSinkError, FieldValueSink, Layer};

const STACK_FIELD_SORT_CAP: usize = 64;

type ValueWriter<'a> = &'a mut dyn FnMut(&mut dyn FieldValueSink) -> Result<(), FieldSinkError>;
type SeqWriter<'a> = &'a mut dyn FnMut(&mut dyn FieldSeqSink) -> Result<(), FieldSinkError>;
type MapWriter<'a> = &'a mut dyn FnMut(&mut dyn FieldMapSink) -> Result<(), FieldSinkError>;

#[derive(Clone, Copy, Debug)]
pub struct BorrowedPacket<'a>(pub &'a crate::packet::Packet);

impl<'a> BorrowedPacket<'a> {
    #[must_use]
    pub const fn new(packet: &'a crate::packet::Packet) -> Self {
        Self(packet)
    }
}

impl Serialize for BorrowedPacket<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Packet", 2)?;
        state.serialize_field("schema", PACKET_DOCUMENT_SCHEMA_V1)?;
        state.serialize_field("layers", &BorrowedLayers(self.0))?;
        state.end()
    }
}

struct BorrowedLayers<'a>(&'a crate::packet::Packet);

impl Serialize for BorrowedLayers<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for layer in self.0.iter() {
            seq.serialize_element(&BorrowedLayer(layer))?;
        }
        seq.end()
    }
}

struct BorrowedLayer<'a>(&'a dyn Layer);

impl Serialize for BorrowedLayer<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let has_fields = !self.0.schema().fields.is_empty() && self.0.has_any_field();
        let field_count = if has_fields { 2 } else { 1 };
        let mut state = serializer.serialize_struct("Layer", field_count)?;
        state.serialize_field("protocol", self.0.protocol_id().as_str())?;
        if has_fields {
            state.serialize_field("fields", &BorrowedLayerFields(self.0))?;
        }
        state.end()
    }
}

struct BorrowedLayerFields<'a>(&'a dyn Layer);

impl Serialize for BorrowedLayerFields<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fields = self.0.schema().fields;
        let len = fields.len();
        let mut map = serializer.serialize_map(None)?;
        let mut adapter = MapAdapter {
            map: &mut map,
            error: None,
        };
        let mut stack_order = [0usize; STACK_FIELD_SORT_CAP];
        let mut heap_order;
        let order: &mut [usize] = if len <= STACK_FIELD_SORT_CAP {
            for (slot, index) in stack_order[..len].iter_mut().enumerate() {
                *index = slot;
            }
            &mut stack_order[..len]
        } else {
            heap_order = (0..len).collect::<Vec<_>>();
            &mut heap_order
        };
        order.sort_unstable_by_key(|&index| fields[index].name);
        let status = order.iter().try_for_each(|&index| {
            self.0
                .serialize_field_entry(index, fields[index].name, &mut adapter)
        });
        if let Some(error) = adapter.error {
            return Err(error);
        }
        status.map_err(|_| serde::ser::Error::custom("layer field serialization aborted"))?;
        map.end()
    }
}

struct MapAdapter<'a, M: SerializeMap> {
    map: &'a mut M,
    error: Option<M::Error>,
}

impl<M: SerializeMap> FieldMapSink for MapAdapter<'_, M> {
    fn entry(&mut self, key: &str, write: ValueWriter<'_>) -> Result<(), FieldSinkError> {
        let proxy = ValueProxy(RefCell::new(write));
        if let Err(error) = self.map.serialize_entry(key, &proxy) {
            self.error = Some(error);
            return Err(FieldSinkError);
        }
        Ok(())
    }
}

struct SeqAdapter<'a, Q: SerializeSeq> {
    seq: &'a mut Q,
    error: Option<Q::Error>,
}

impl<Q: SerializeSeq> FieldSeqSink for SeqAdapter<'_, Q> {
    fn element(&mut self, write: ValueWriter<'_>) -> Result<(), FieldSinkError> {
        let proxy = ValueProxy(RefCell::new(write));
        if let Err(error) = self.seq.serialize_element(&proxy) {
            self.error = Some(error);
            return Err(FieldSinkError);
        }
        Ok(())
    }
}

struct ValueProxy<'a>(RefCell<ValueWriter<'a>>);

impl Serialize for ValueProxy<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut adapter = ValueAdapter {
            serializer: Some(serializer),
            result: None,
        };
        let status = (self.0.borrow_mut())(&mut adapter);
        match (adapter.result, status) {
            (Some(Err(error)), _) => Err(error),
            (_, Err(FieldSinkError)) => {
                Err(serde::ser::Error::custom("field serialization aborted"))
            }
            (Some(Ok(ok)), Ok(())) => Ok(ok),
            (None, Ok(())) => Err(serde::ser::Error::custom("field value was not written")),
        }
    }
}

struct ListProxy<'a> {
    len: Option<usize>,
    items: RefCell<SeqWriter<'a>>,
}

impl Serialize for ListProxy<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(self.len)?;
        let mut adapter = SeqAdapter {
            seq: &mut seq,
            error: None,
        };
        let status = (self.items.borrow_mut())(&mut adapter);
        if let Some(error) = adapter.error {
            return Err(error);
        }
        status.map_err(|_| serde::ser::Error::custom("list field serialization aborted"))?;
        seq.end()
    }
}

struct ObjectProxy<'a> {
    len: Option<usize>,
    entries: RefCell<MapWriter<'a>>,
}

impl Serialize for ObjectProxy<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(self.len)?;
        let mut adapter = MapAdapter {
            map: &mut map,
            error: None,
        };
        let status = (self.entries.borrow_mut())(&mut adapter);
        if let Some(error) = adapter.error {
            return Err(error);
        }
        status.map_err(|_| serde::ser::Error::custom("object field serialization aborted"))?;
        map.end()
    }
}

struct DisplayText<'a>(&'a dyn fmt::Display);

impl Serialize for DisplayText<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}

struct ValueAdapter<S: Serializer> {
    serializer: Option<S>,
    result: Option<Result<S::Ok, S::Error>>,
}

impl<S: Serializer> ValueAdapter<S> {
    fn emit_tagged<T: Serialize + ?Sized>(
        &mut self,
        kind: &'static str,
        value: &T,
    ) -> Result<(), FieldSinkError> {
        let Some(serializer) = self.serializer.take() else {
            return Err(FieldSinkError);
        };
        let mut state = match serializer.serialize_struct("Value", 2) {
            Ok(state) => state,
            Err(error) => {
                self.result = Some(Err(error));
                return Err(FieldSinkError);
            }
        };
        if let Err(error) = state.serialize_field("type", kind) {
            self.result = Some(Err(error));
            return Err(FieldSinkError);
        }
        if let Err(error) = state.serialize_field("value", value) {
            self.result = Some(Err(error));
            return Err(FieldSinkError);
        }
        match state.end() {
            Ok(ok) => {
                self.result = Some(Ok(ok));
                Ok(())
            }
            Err(error) => {
                self.result = Some(Err(error));
                Err(FieldSinkError)
            }
        }
    }
}

impl<S: Serializer> FieldValueSink for ValueAdapter<S> {
    fn value(&mut self, value: &field::Value) -> Result<(), FieldSinkError> {
        let Some(serializer) = self.serializer.take() else {
            return Err(FieldSinkError);
        };
        match value.serialize(serializer) {
            Ok(ok) => {
                self.result = Some(Ok(ok));
                Ok(())
            }
            Err(error) => {
                self.result = Some(Err(error));
                Err(FieldSinkError)
            }
        }
    }

    fn bool(&mut self, value: bool) -> Result<(), FieldSinkError> {
        self.emit_tagged("bool", &value)
    }

    fn unsigned(&mut self, value: u64) -> Result<(), FieldSinkError> {
        self.emit_tagged("unsigned", &value)
    }

    fn signed(&mut self, value: i64) -> Result<(), FieldSinkError> {
        self.emit_tagged("signed", &value)
    }

    fn text(&mut self, value: &str) -> Result<(), FieldSinkError> {
        self.emit_tagged("text", value)
    }

    fn display_text(&mut self, value: &dyn fmt::Display) -> Result<(), FieldSinkError> {
        self.emit_tagged("text", &DisplayText(value))
    }

    fn bytes(&mut self, value: &[u8]) -> Result<(), FieldSinkError> {
        self.emit_tagged("bytes", value)
    }

    fn ipv4(&mut self, value: Ipv4Addr) -> Result<(), FieldSinkError> {
        self.emit_tagged("ipv4", &value)
    }

    fn ipv6(&mut self, value: Ipv6Addr) -> Result<(), FieldSinkError> {
        self.emit_tagged("ipv6", &value)
    }

    fn mac(&mut self, value: [u8; 6]) -> Result<(), FieldSinkError> {
        self.emit_tagged("mac", &value)
    }

    fn list(&mut self, len: Option<usize>, items: SeqWriter<'_>) -> Result<(), FieldSinkError> {
        let proxy = ListProxy {
            len,
            items: RefCell::new(items),
        };
        self.emit_tagged("list", &proxy)
    }

    fn object(&mut self, len: Option<usize>, entries: MapWriter<'_>) -> Result<(), FieldSinkError> {
        let proxy = ObjectProxy {
            len,
            entries: RefCell::new(entries),
        };
        self.emit_tagged("object", &proxy)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, LazyLock};

    use bytes::Bytes;

    use super::{BorrowedPacket, STACK_FIELD_SORT_CAP};
    use crate::document::Packet as DocumentPacket;
    use crate::field;
    use crate::layer::{
        FieldMapSink, FieldSchema, FieldSinkError, Id, Layer, Schema, reflective_layer,
    };
    use crate::packet::Packet;
    use crate::protocol::application::dns::{
        Dns, Edns, EdnsOption, Name, Question, Record, RecordValue,
    };
    use crate::protocol::application::tls::{Extension, Hello, Tls};
    use crate::protocol::link::Ethernet;
    use crate::protocol::network::Ipv4;
    use crate::protocol::transport::{Tcp, Udp};

    #[derive(Clone, Debug)]
    struct EmptyLayer;

    impl Layer for EmptyLayer {
        fn schema(&self) -> &'static Schema {
            static SCHEMA: Schema = Schema {
                protocol: Id::new("empty_test"),
                name: "EmptyTest",
                fields: &[],
            };
            &SCHEMA
        }

        fn clone_box(&self) -> Box<dyn Layer> {
            Box::new(self.clone())
        }

        fn field_by_index(&self, _index: usize) -> Option<field::Value> {
            None
        }

        fn set_field_by_index(
            &mut self,
            _index: usize,
            _value: field::Value,
        ) -> Result<(), field::Error> {
            Ok(())
        }
    }

    fn assert_matches_document(packet: &Packet) {
        let owned = serde_json::to_string(&DocumentPacket::from_packet(packet)).unwrap();
        let borrowed = serde_json::to_string(&BorrowedPacket::new(packet)).unwrap();
        assert_eq!(borrowed, owned);
    }

    #[test]
    fn borrowed_packet_matches_document_for_all_dns_record_variants() {
        let mut dns = Dns::default();
        dns.id = 0x1234;
        dns.response = true;
        dns.opcode = 0;
        dns.authoritative_answer = true;
        dns.truncated = false;
        dns.recursion_desired = true;
        dns.recursion_available = true;
        dns.authenticated_data = true;
        dns.checking_disabled = false;
        dns.rcode = 0;
        dns.questions = vec![
            Question {
                name: Name::from_labels([&b"my host"[..], &b"example"[..], &b"com"[..]]).unwrap(),
                query_type: 1,
                class: 1,
            },
            Question {
                name: Name::root(),
                query_type: 28,
                class: 1,
            },
        ];
        dns.answers = vec![
            Record {
                owner: "www.example.com.".parse().unwrap(),
                class: 1,
                ttl: 300,
                value: RecordValue::A(Ipv4Addr::new(93, 184, 216, 34)),
            },
            Record {
                owner: "www.example.com.".parse().unwrap(),
                class: 1,
                ttl: 300,
                value: RecordValue::Aaaa(Ipv6Addr::LOCALHOST),
            },
            Record {
                owner: "alias.example.com.".parse().unwrap(),
                class: 1,
                ttl: 60,
                value: RecordValue::Cname("www.example.com.".parse().unwrap()),
            },
            Record {
                owner: "example.com.".parse().unwrap(),
                class: 1,
                ttl: 600,
                value: RecordValue::Mx {
                    preference: 10,
                    exchange: "mail.example.com.".parse().unwrap(),
                },
            },
            Record {
                owner: "example.com.".parse().unwrap(),
                class: 1,
                ttl: 120,
                value: RecordValue::Txt(vec![
                    Bytes::from_static(b"v=spf1"),
                    Bytes::from_static(b"include:example.net"),
                ]),
            },
            Record {
                owner: "_sip._tcp.example.com.".parse().unwrap(),
                class: 1,
                ttl: 90,
                value: RecordValue::Srv {
                    priority: 10,
                    weight: 60,
                    port: 5060,
                    target: "sip.example.com.".parse().unwrap(),
                },
            },
            Record {
                owner: "example.com.".parse().unwrap(),
                class: 1,
                ttl: 3600,
                value: RecordValue::Caa {
                    flags: 0,
                    tag: Bytes::from_static(b"issue"),
                    value: Bytes::from_static(b"letsencrypt.org"),
                },
            },
            Record {
                owner: "1.2.0.192.in-addr.arpa.".parse().unwrap(),
                class: 1,
                ttl: 300,
                value: RecordValue::Ptr("host.example.com.".parse().unwrap()),
            },
            Record {
                owner: "example.com.".parse().unwrap(),
                class: 1,
                ttl: 45,
                value: RecordValue::Unknown {
                    type_code: 999,
                    rdata: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
                },
            },
        ];
        dns.authorities = vec![
            Record {
                owner: "example.com.".parse().unwrap(),
                class: 1,
                ttl: 86400,
                value: RecordValue::Ns("ns1.example.com.".parse().unwrap()),
            },
            Record {
                owner: "example.com.".parse().unwrap(),
                class: 1,
                ttl: 3600,
                value: RecordValue::Soa {
                    primary_name_server: "ns1.example.com.".parse().unwrap(),
                    responsible_mailbox: "hostmaster.example.com.".parse().unwrap(),
                    serial: 2026010101,
                    refresh: 7200,
                    retry: 3600,
                    expire: 1209600,
                    minimum: 300,
                },
            },
        ];
        dns.additionals = vec![Record::opt(Edns {
            udp_payload_size: 1232,
            extended_response_code: 1,
            version: 0,
            dnssec_ok: true,
            flags: 0x8000,
            options: vec![
                EdnsOption {
                    code: 10,
                    data: Bytes::from_static(&[1, 2, 3, 4, 5, 6, 7, 8]),
                },
                EdnsOption {
                    code: 15,
                    data: Bytes::from_static(&[0, 1]),
                },
            ],
        })];
        dns.question_count = field::WireValue::Exact(2);
        let mut packet = Packet::default();
        packet.push(Ethernet::default());
        packet.push(Ipv4::default());
        packet.push(Udp {
            source_port: 53,
            destination_port: 54321,
            ..Udp::default()
        });
        packet.push(dns);
        assert_matches_document(&packet);
    }

    #[test]
    fn borrowed_dns_preserves_canonical_name_escaping_outside_qname() {
        let escaped = Name::from_labels([
            &b"my host"[..],
            &b"a.b"[..],
            &b"a\\032b"[..],
            &b"\x00\x7f\xff"[..],
            &b"example"[..],
            &b"com"[..],
        ])
        .unwrap();
        let canonical = escaped.to_string();
        assert_eq!(
            canonical,
            "my\\032host.a\\046b.a\\092032b.\\000\\127\\255.example.com."
        );

        let mut dns = Dns::default();
        dns.questions = vec![Question {
            name: escaped.clone(),
            query_type: 1,
            class: 1,
        }];
        dns.answers = vec![
            Record {
                owner: escaped.clone(),
                class: 1,
                ttl: 60,
                value: RecordValue::Cname(escaped.clone()),
            },
            Record {
                owner: escaped.clone(),
                class: 1,
                ttl: 60,
                value: RecordValue::Mx {
                    preference: 10,
                    exchange: escaped.clone(),
                },
            },
            Record {
                owner: escaped.clone(),
                class: 1,
                ttl: 60,
                value: RecordValue::Ptr(escaped.clone()),
            },
            Record {
                owner: escaped.clone(),
                class: 1,
                ttl: 60,
                value: RecordValue::Srv {
                    priority: 1,
                    weight: 2,
                    port: 443,
                    target: escaped.clone(),
                },
            },
        ];
        dns.authorities = vec![
            Record {
                owner: escaped.clone(),
                class: 1,
                ttl: 60,
                value: RecordValue::Ns(escaped.clone()),
            },
            Record {
                owner: escaped.clone(),
                class: 1,
                ttl: 60,
                value: RecordValue::Soa {
                    primary_name_server: escaped.clone(),
                    responsible_mailbox: escaped,
                    serial: 1,
                    refresh: 2,
                    retry: 3,
                    expire: 4,
                    minimum: 5,
                },
            },
        ];

        let mut packet = Packet::default();
        packet.push(dns);
        assert_matches_document(&packet);

        let borrowed: serde_json::Value =
            serde_json::to_value(BorrowedPacket::new(&packet)).unwrap();
        let fields = &borrowed["layers"][0]["fields"];
        assert_eq!(
            fields["qname"]["value"][0]["value"],
            "my host.a\\046b.a\\092032b.\\000\\127\\255.example.com."
        );
        assert_eq!(
            fields["questions"]["value"][0]["value"]["name"]["value"],
            canonical
        );
        assert_eq!(
            fields["answers"]["value"][0]["value"]["owner"]["value"],
            canonical
        );
        assert_eq!(
            fields["answers"]["value"][0]["value"]["value"]["value"]["name"]["value"],
            canonical
        );
        assert_eq!(
            fields["answers"]["value"][1]["value"]["value"]["value"]["exchange"]["value"],
            canonical
        );
        assert_eq!(
            fields["answers"]["value"][2]["value"]["value"]["value"]["name"]["value"],
            canonical
        );
        assert_eq!(
            fields["answers"]["value"][3]["value"]["value"]["value"]["target"]["value"],
            canonical
        );
        assert_eq!(
            fields["authorities"]["value"][0]["value"]["owner"]["value"],
            canonical
        );
        assert_eq!(
            fields["authorities"]["value"][0]["value"]["value"]["value"]["name"]["value"],
            canonical
        );
        assert_eq!(
            fields["authorities"]["value"][1]["value"]["value"]["value"]["primary_name_server"]["value"],
            canonical
        );
        assert_eq!(
            fields["authorities"]["value"][1]["value"]["value"]["value"]["responsible_mailbox"]["value"],
            canonical
        );
    }

    #[test]
    fn borrowed_packet_matches_document_for_tcp_and_empty_layers() {
        let mut packet = Packet::default();
        packet.push(Ethernet::default());
        packet.push(Ipv4::default());
        packet.push(Tcp {
            source_port: 443,
            destination_port: 51515,
            ..Tcp::default()
        });
        packet.push(EmptyLayer);
        assert_matches_document(&packet);
        let json = serde_json::to_string(&BorrowedPacket::new(&packet)).unwrap();
        assert!(json.contains(r#"{"protocol":"empty_test"}"#));
    }

    #[test]
    fn borrowed_packet_matches_document_for_tls_with_and_without_hello() {
        let hello = Hello {
            extensions: vec![
                Extension::server_name("example.com").unwrap(),
                Extension::alpn(&[Bytes::from_static(b"h2")]).unwrap(),
            ],
            ..Hello::default()
        };
        let client_hello = Tls::try_from(hello).unwrap();
        assert!(client_hello.hello.is_some());
        assert!(client_hello.has_any_field());

        let app_data = Tls::try_from(&[23, 3, 3, 0, 1, 0xaa][..]).unwrap();
        assert!(app_data.hello.is_none());
        assert!(app_data.has_any_field());

        let mut hello_packet = Packet::default();
        hello_packet.push(Ethernet::default());
        hello_packet.push(Ipv4::default());
        hello_packet.push(Tcp {
            source_port: 51515,
            destination_port: 443,
            ..Tcp::default()
        });
        hello_packet.push(client_hello);
        assert_matches_document(&hello_packet);

        let mut app_packet = Packet::default();
        app_packet.push(app_data);
        assert_matches_document(&app_packet);
    }

    #[derive(Clone, Debug)]
    struct ReflectWithExplicitFirst {
        object_reads: Arc<AtomicUsize>,
        count: u16,
    }

    reflective_layer! {
        fn reflect_with_explicit_first_schema() => {
            protocol: Id::new("reflect_explicit_first_test"),
            name: "ReflectExplicitFirstTest"
        }
        impl ReflectWithExplicitFirst {
            "expensive" => {
                kind: Object,
                derived: false,
                required: false,
                description: "counted object field",
                get |layer| {
                    layer.object_reads.fetch_add(1, Ordering::Relaxed);
                    Some(field::Value::Object(BTreeMap::from([(
                        "ok".to_owned(),
                        field::Value::Bool(true),
                    )])))
                },
                set |_layer, _value, _name| Ok(())
            },
            "count" => {
                kind: Unsigned,
                derived: false,
                required: false,
                description: "reflected scalar",
                reflect: count
            }
        }
    }

    #[derive(Clone, Debug)]
    struct ExplicitWithCustomPresence {
        object_reads: Arc<AtomicUsize>,
        code: u8,
    }

    reflective_layer! {
        fn explicit_with_custom_presence_schema() => {
            protocol: Id::new("explicit_custom_presence_test"),
            name: "ExplicitCustomPresenceTest"
        }
        impl ExplicitWithCustomPresence {
            "expensive" => {
                kind: Object,
                derived: false,
                required: false,
                description: "counted object field",
                get |layer| {
                    layer.object_reads.fetch_add(1, Ordering::Relaxed);
                    Some(field::Value::Object(BTreeMap::from([(
                        "ok".to_owned(),
                        field::Value::Bool(true),
                    )])))
                },
                set |_layer, _value, _name| Ok(())
            },
            "code" => {
                kind: Unsigned,
                derived: false,
                required: false,
                description: "always-present explicit scalar",
                get |layer| Some(field::Value::from(layer.code)),
                set |_layer, _value, _name| Ok(())
            }
        }
        has_any_field |_| true;
    }

    #[derive(Clone, Debug)]
    struct DefaultPresenceLayer {
        object_reads: Arc<AtomicUsize>,
        present: bool,
    }

    impl Layer for DefaultPresenceLayer {
        fn schema(&self) -> &'static Schema {
            static FIELDS: [FieldSchema; 2] = [
                FieldSchema {
                    name: "expensive",
                    aliases: &[],
                    kind: field::Kind::Object,
                    derived: false,
                    required: false,
                    description: "counted object field",
                    children: &[],
                },
                FieldSchema {
                    name: "scalar",
                    aliases: &[],
                    kind: field::Kind::Unsigned,
                    derived: false,
                    required: false,
                    description: "scalar field",
                    children: &[],
                },
            ];
            static SCHEMA: Schema = Schema {
                protocol: Id::new("default_presence_test"),
                name: "DefaultPresenceTest",
                fields: &FIELDS,
            };
            &SCHEMA
        }

        fn clone_box(&self) -> Box<dyn Layer> {
            Box::new(self.clone())
        }

        fn field_by_index(&self, index: usize) -> Option<field::Value> {
            if !self.present {
                return None;
            }
            match index {
                0 => {
                    self.object_reads.fetch_add(1, Ordering::Relaxed);
                    Some(field::Value::Object(BTreeMap::from([(
                        "ok".to_owned(),
                        field::Value::Bool(true),
                    )])))
                }
                1 => Some(field::Value::Unsigned(7)),
                _ => None,
            }
        }

        fn set_field_by_index(
            &mut self,
            _index: usize,
            _value: field::Value,
        ) -> Result<(), field::Error> {
            Ok(())
        }
    }

    #[test]
    fn borrowed_layer_does_not_double_evaluate_object_field_when_detecting_presence() {
        let reflect_reads = Arc::new(AtomicUsize::new(0));
        let reflect_layer = ReflectWithExplicitFirst {
            object_reads: Arc::clone(&reflect_reads),
            count: 3,
        };
        assert!(reflect_layer.has_any_field());
        assert_eq!(reflect_reads.load(Ordering::Relaxed), 0);
        let mut reflect_packet = Packet::default();
        reflect_packet.push(reflect_layer);
        let reflect_borrowed =
            serde_json::to_string(&BorrowedPacket::new(&reflect_packet)).unwrap();
        assert_eq!(reflect_reads.load(Ordering::Relaxed), 1);
        let reflect_owned =
            serde_json::to_string(&DocumentPacket::from_packet(&reflect_packet)).unwrap();
        assert_eq!(reflect_borrowed, reflect_owned);

        let custom_reads = Arc::new(AtomicUsize::new(0));
        let custom_layer = ExplicitWithCustomPresence {
            object_reads: Arc::clone(&custom_reads),
            code: 22,
        };
        assert!(custom_layer.has_any_field());
        assert_eq!(custom_reads.load(Ordering::Relaxed), 0);
        let mut custom_packet = Packet::default();
        custom_packet.push(custom_layer);
        let custom_borrowed = serde_json::to_string(&BorrowedPacket::new(&custom_packet)).unwrap();
        assert_eq!(custom_reads.load(Ordering::Relaxed), 1);
        let custom_owned =
            serde_json::to_string(&DocumentPacket::from_packet(&custom_packet)).unwrap();
        assert_eq!(custom_borrowed, custom_owned);

        let default_reads = Arc::new(AtomicUsize::new(0));
        let default_layer = DefaultPresenceLayer {
            object_reads: Arc::clone(&default_reads),
            present: true,
        };
        assert!(default_layer.has_any_field());
        assert_eq!(default_reads.load(Ordering::Relaxed), 0);
        let mut default_packet = Packet::default();
        default_packet.push(default_layer);
        let default_borrowed =
            serde_json::to_string(&BorrowedPacket::new(&default_packet)).unwrap();
        assert_eq!(default_reads.load(Ordering::Relaxed), 1);
        let default_owned =
            serde_json::to_string(&DocumentPacket::from_packet(&default_packet)).unwrap();
        assert_eq!(default_borrowed, default_owned);

        let absent_layer = DefaultPresenceLayer {
            object_reads: Arc::new(AtomicUsize::new(0)),
            present: false,
        };
        assert!(!absent_layer.has_any_field());
        let mut absent_packet = Packet::default();
        absent_packet.push(absent_layer);
        assert_matches_document(&absent_packet);
        let absent_json = serde_json::to_string(&BorrowedPacket::new(&absent_packet)).unwrap();
        assert!(absent_json.contains(r#"{"protocol":"default_presence_test"}"#));
    }

    #[derive(Clone, Debug)]
    struct FailingFieldLayer {
        schema: &'static Schema,
        fail_at: Option<usize>,
    }

    impl Layer for FailingFieldLayer {
        fn schema(&self) -> &'static Schema {
            self.schema
        }

        fn clone_box(&self) -> Box<dyn Layer> {
            Box::new(self.clone())
        }

        fn field_by_index(&self, index: usize) -> Option<field::Value> {
            (index < self.schema.fields.len()).then_some(field::Value::Unsigned(index as u64))
        }

        fn set_field_by_index(
            &mut self,
            _index: usize,
            _value: field::Value,
        ) -> Result<(), field::Error> {
            Ok(())
        }

        fn serialize_field_entry(
            &self,
            index: usize,
            name: &'static str,
            map: &mut dyn FieldMapSink,
        ) -> Result<(), FieldSinkError> {
            if self.fail_at == Some(index) {
                return Err(FieldSinkError);
            }
            map.entry(name, &mut |sink| sink.unsigned(index as u64))
        }
    }

    struct FailingWriter;

    impl io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "sink failed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn borrowed_layer_propagates_field_sink_error_across_both_sort_paths() {
        static SMALL_FIELDS: [FieldSchema; 2] = [
            FieldSchema {
                name: "b",
                aliases: &[],
                kind: field::Kind::Unsigned,
                derived: false,
                required: false,
                description: "second sorted field",
                children: &[],
            },
            FieldSchema {
                name: "a",
                aliases: &[],
                kind: field::Kind::Unsigned,
                derived: false,
                required: false,
                description: "first sorted field",
                children: &[],
            },
        ];
        static SMALL_SCHEMA: Schema = Schema {
            protocol: Id::new("small_failing_test"),
            name: "SmallFailingTest",
            fields: &SMALL_FIELDS,
        };
        static LARGE_SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
            let count = STACK_FIELD_SORT_CAP + 1;
            let fields: Vec<FieldSchema> = (0..count)
                .map(|index| {
                    let name: &'static str =
                        Box::leak(format!("field_{:03}", count - 1 - index).into_boxed_str());
                    FieldSchema {
                        name,
                        aliases: &[],
                        kind: field::Kind::Unsigned,
                        derived: false,
                        required: false,
                        description: "large schema test field",
                        children: &[],
                    }
                })
                .collect();
            Schema {
                protocol: Id::new("large_failing_test"),
                name: "LargeFailingTest",
                fields: Box::leak(fields.into_boxed_slice()),
            }
        });

        for schema in [&SMALL_SCHEMA, &*LARGE_SCHEMA] {
            let mut ok_packet = Packet::default();
            ok_packet.push(FailingFieldLayer {
                schema,
                fail_at: None,
            });
            assert_matches_document(&ok_packet);

            let io_error =
                serde_json::to_writer(FailingWriter, &BorrowedPacket::new(&ok_packet)).unwrap_err();
            assert!(io_error.is_io());

            let mut failing_packet = Packet::default();
            failing_packet.push(FailingFieldLayer {
                schema,
                fail_at: Some(0),
            });
            let error = serde_json::to_string(&BorrowedPacket::new(&failing_packet)).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("layer field serialization aborted")
            );
        }
    }
}
