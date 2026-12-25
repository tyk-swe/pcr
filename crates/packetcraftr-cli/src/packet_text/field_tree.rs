// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::fmt::Write as _;

use packetcraftr_core::document;
use packetcraftr_core::error::{Classification, Kind};
use packetcraftr_core::field;
use packetcraftr_core::layer::FieldSchema;
use packetcraftr_core::packet::Packet;

use crate::errors::CliError;
use crate::terminal::{push_terminal_safe, write_stdout_block};

/// Registered decoders nest far less; this is the document nesting ceiling.
const MAX_TREE_DEPTH: usize = document::MAX_DOCUMENT_NESTING;

type ChildIndexKey = (usize, usize);
type ChildIndex = HashMap<&'static str, &'static FieldSchema>;

/// Streams each layer's fields as an indented tree while charging every line to a byte budget.
pub(crate) struct FieldTree {
    remaining: usize,
    child_indexes: HashMap<ChildIndexKey, ChildIndex>,
    line_buf: String,
    block_buf: String,
}

/// What the registry schema says about the field being printed.
#[derive(Clone, Copy)]
struct Scope {
    derived: bool,
    children: &'static [FieldSchema],
}

#[derive(Clone, Copy)]
enum Label<'a> {
    Name(&'a str),
    Index(usize),
}

impl FieldTree {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            remaining: max_bytes,
            child_indexes: HashMap::new(),
            line_buf: String::new(),
            block_buf: String::new(),
        }
    }

    /// Prints `header(index, protocol)` and then the layer's fields for every layer.
    ///
    /// `(derived)` marks fields the protocol schema defines as derivable, such as lengths and
    /// checksums; the values shown are always the decoded wire values.
    pub(crate) fn render_layers(
        &mut self,
        invocation: &crate::invocation::Invocation,
        packet: &Packet,
        header: impl Fn(usize, &str) -> String,
    ) -> Result<(), CliError> {
        // One write per packet; lines rendered before a failure are still written.
        self.block_buf.clear();
        let walked = self.walk(packet, &header);
        write_stdout_block(invocation, &self.block_buf)?;
        walked
    }

    fn walk(
        &mut self,
        packet: &Packet,
        header: &dyn Fn(usize, &str) -> String,
    ) -> Result<(), CliError> {
        for (index, layer) in packet.iter().enumerate() {
            self.emit_line(&header(index, layer.protocol_id().as_str()))?;
            for (field_index, field) in layer.schema().fields.iter().enumerate() {
                let Some(value) = layer.field_by_index(field_index) else {
                    continue;
                };
                self.field(Label::Name(field.name), &value, Scope::of(field), 1)?;
            }
        }
        Ok(())
    }

    fn field(
        &mut self,
        label: Label<'_>,
        value: &field::Value,
        scope: Scope,
        depth: usize,
    ) -> Result<(), CliError> {
        if depth > MAX_TREE_DEPTH {
            return Err(limit_error(format!(
                "field tree nests deeper than {MAX_TREE_DEPTH} levels"
            )));
        }
        let marker = if scope.derived { " (derived)" } else { "" };
        match value {
            field::Value::List(items) if !items.is_empty() => {
                self.line_buf.clear();
                push_indent(&mut self.line_buf, depth);
                push_label(&mut self.line_buf, label);
                self.line_buf.push(':');
                self.line_buf.push_str(marker);
                self.emit_buffered_line()?;
                let item_scope = Scope {
                    derived: false,
                    children: scope.children,
                };
                for (index, item) in items.iter().enumerate() {
                    self.field(Label::Index(index), item, item_scope, depth + 1)?;
                }
                Ok(())
            }
            field::Value::Object(members) if !members.is_empty() => {
                self.line_buf.clear();
                push_indent(&mut self.line_buf, depth);
                push_label(&mut self.line_buf, label);
                self.line_buf.push(':');
                self.line_buf.push_str(marker);
                self.emit_buffered_line()?;
                let children = scope.children;
                if children.is_empty() {
                    for (name, member) in members {
                        self.field(Label::Name(name), member, Scope::UNKNOWN, depth + 1)?;
                    }
                } else {
                    let key = schema_key(children);
                    self.ensure_child_index(children);
                    for (name, member) in members {
                        let member_scope = self
                            .child_indexes
                            .get(&key)
                            .and_then(|index| index.get(name.as_str()).copied())
                            .map_or(Scope::UNKNOWN, Scope::of);
                        self.field(Label::Name(name), member, member_scope, depth + 1)?;
                    }
                }
                Ok(())
            }
            scalar => {
                if let field::Value::Bytes(bytes) = scalar {
                    // The hex rendering costs two characters per byte; refuse
                    // before allocating it when the budget cannot carry it.
                    if self.remaining < bytes.len().saturating_mul(2) {
                        return Err(limit_error(
                            "field tree output exceeds --max-tree-bytes".to_owned(),
                        ));
                    }
                }
                self.line_buf.clear();
                push_indent(&mut self.line_buf, depth);
                push_label(&mut self.line_buf, label);
                self.line_buf.push_str(" = ");
                write_scalar(&mut self.line_buf, scalar);
                self.line_buf.push_str(marker);
                self.emit_buffered_line()
            }
        }
    }

    fn ensure_child_index(&mut self, fields: &'static [FieldSchema]) {
        let key = schema_key(fields);
        self.child_indexes.entry(key).or_insert_with(|| {
            let mut index = HashMap::with_capacity(fields.len());
            for field in fields {
                index.entry(field.name).or_insert(field);
            }
            index
        });
    }

    fn emit_line(&mut self, text: &str) -> Result<(), CliError> {
        emit_line_into(&mut self.block_buf, &mut self.remaining, text)
    }

    fn emit_buffered_line(&mut self) -> Result<(), CliError> {
        emit_line_into(&mut self.block_buf, &mut self.remaining, &self.line_buf)
    }
}

fn schema_key(fields: &'static [FieldSchema]) -> ChildIndexKey {
    (fields.as_ptr().addr(), fields.len())
}

/// Sanitizes `text`, charges the escaped line plus its newline, and appends it to `block`.
fn emit_line_into(block: &mut String, remaining: &mut usize, text: &str) -> Result<(), CliError> {
    let start = block.len();
    push_terminal_safe(block, text);
    let safe_len = block.len() - start;
    *remaining = safe_len
        .checked_add(1)
        .and_then(|cost| remaining.checked_sub(cost))
        .ok_or_else(|| {
            block.truncate(start);
            limit_error("field tree output exceeds --max-tree-bytes".to_owned())
        })?;
    block.push('\n');
    Ok(())
}

fn push_indent(buf: &mut String, depth: usize) {
    for _ in 0..depth {
        buf.push_str("  ");
    }
}

fn push_label(buf: &mut String, label: Label<'_>) {
    match label {
        Label::Name(name) => buf.push_str(name),
        Label::Index(index) => {
            let _ = write!(buf, "[{index}]");
        }
    }
}

fn limit_error(message: String) -> CliError {
    CliError::from_classification(
        Classification::new(
            crate::code::PolicyTreeOutputLimit,
            Kind::Policy,
            Some("select fewer frames or deliberately raise --max-tree-bytes"),
        ),
        message,
        Vec::new(),
    )
}

impl Scope {
    const UNKNOWN: Self = Self {
        derived: false,
        children: &[],
    };

    const fn of(field: &'static FieldSchema) -> Self {
        Self {
            derived: field.derived,
            children: field.children,
        }
    }
}

/// Scalars print inline; empty lists and objects print as `[]` and `{}`, bytes with their count.
fn write_scalar(buf: &mut String, value: &field::Value) {
    match value {
        field::Value::Bool(value) => buf.push_str(if *value { "true" } else { "false" }),
        field::Value::Unsigned(value) => {
            let _ = write!(buf, "{value}");
        }
        field::Value::Signed(value) => {
            let _ = write!(buf, "{value}");
        }
        field::Value::Text(value) => {
            let _ = write!(buf, "{value:?}");
        }
        field::Value::Bytes(bytes) => {
            let count = bytes.len();
            let unit = if count == 1 { "byte" } else { "bytes" };
            if count == 0 {
                let _ = write!(buf, "({count} {unit})");
            } else {
                let _ = write!(
                    buf,
                    "{} ({count} {unit})",
                    crate::output::hex::CompactHex(bytes)
                );
            }
        }
        field::Value::Ipv4(address) => {
            let _ = write!(buf, "{address}");
        }
        field::Value::Ipv6(address) => {
            let _ = write!(buf, "{address}");
        }
        field::Value::Mac(mac) => {
            let _ = write!(buf, "{}", packetcraftr_core::packet::MacAddress(*mac));
        }
        field::Value::List(_) => buf.push_str("[]"),
        field::Value::Object(_) => buf.push_str("{}"),
        // `field::Value` is non-exhaustive; a future kind must not print as nothing.
        _ => buf.push_str("<unprintable>"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use packetcraftr_core::field::WireValue;
    use packetcraftr_core::layer::{Id, Layer, Schema};
    use packetcraftr_core::protocol::transport::Udp;

    use super::*;

    #[derive(Clone, Debug)]
    struct TestLayer {
        schema: &'static Schema,
        values: Vec<Option<field::Value>>,
    }

    impl Layer for TestLayer {
        fn schema(&self) -> &'static Schema {
            self.schema
        }

        fn clone_box(&self) -> Box<dyn Layer> {
            Box::new(self.clone())
        }

        fn field_by_index(&self, index: usize) -> Option<field::Value> {
            self.values.get(index).cloned().flatten()
        }

        fn set_field_by_index(
            &mut self,
            _index: usize,
            _value: field::Value,
        ) -> Result<(), field::Error> {
            Ok(())
        }
    }

    const fn field_schema(
        name: &'static str,
        kind: field::Kind,
        derived: bool,
        children: &'static [FieldSchema],
    ) -> FieldSchema {
        FieldSchema {
            name,
            aliases: &[],
            kind,
            derived,
            required: false,
            description: "",
            children,
        }
    }

    fn render_packet(tree: &mut FieldTree, packet: &Packet) -> (String, Result<(), CliError>) {
        tree.block_buf.clear();
        let result = tree.walk(packet, &|index, protocol| format!("{index}: {protocol}"));
        (tree.block_buf.clone(), result)
    }

    fn packet_with_layer(layer: impl Layer + 'static) -> Packet {
        let mut packet = Packet::default();
        packet.push(layer);
        packet
    }

    #[test]
    fn emits_schema_fields_in_wire_order_with_derived_markers_and_skips_absent_fields() {
        static SPARSE_FIELDS: [FieldSchema; 3] = [
            field_schema("first", field::Kind::Unsigned, false, &[]),
            field_schema("omitted", field::Kind::Unsigned, false, &[]),
            field_schema("last", field::Kind::Unsigned, true, &[]),
        ];
        static SPARSE_SCHEMA: Schema = Schema {
            protocol: Id::new("sparse"),
            name: "Sparse",
            fields: &SPARSE_FIELDS,
        };

        let explicit = packet_with_layer(Udp {
            source_port: 53000,
            destination_port: 53,
            length: WireValue::Exact(16),
            checksum: WireValue::Exact(0x1234),
        });
        let sparse = packet_with_layer(TestLayer {
            schema: &SPARSE_SCHEMA,
            values: vec![
                Some(field::Value::Unsigned(1)),
                None,
                Some(field::Value::Unsigned(3)),
            ],
        });

        let mut tree = FieldTree::new(4096);
        let (output, result) = render_packet(&mut tree, &explicit);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            output,
            concat!(
                "0: udp\n",
                "  source_port = 53000\n",
                "  destination_port = 53\n",
                "  length = 16 (derived)\n",
                "  checksum = 4660 (derived)\n",
            )
        );

        let (second_output, second_result) = render_packet(&mut tree, &sparse);
        assert!(second_result.is_ok(), "{second_result:?}");
        assert_eq!(
            second_output,
            concat!("0: sparse\n", "  first = 1\n", "  last = 3 (derived)\n",)
        );
    }

    #[test]
    fn renders_all_scalar_types_and_empty_containers() {
        static FIELDS: [FieldSchema; 11] = [
            field_schema("empty_bytes", field::Kind::Bytes, false, &[]),
            field_schema("empty_list", field::Kind::List, false, &[]),
            field_schema("empty_obj", field::Kind::Object, false, &[]),
            field_schema("first", field::Kind::Bool, false, &[]),
            field_schema("mac", field::Kind::Mac, false, &[]),
            field_schema("one_byte", field::Kind::Bytes, false, &[]),
            field_schema("second", field::Kind::Bool, false, &[]),
            field_schema("signed", field::Kind::Signed, false, &[]),
            field_schema("two_bytes", field::Kind::Bytes, false, &[]),
            field_schema("v4", field::Kind::Ipv4, false, &[]),
            field_schema("v6", field::Kind::Ipv6, false, &[]),
        ];
        static SCHEMA: Schema = Schema {
            protocol: Id::new("scalar-proto"),
            name: "ScalarProto",
            fields: &FIELDS,
        };

        let packet = packet_with_layer(TestLayer {
            schema: &SCHEMA,
            values: vec![
                Some(field::Value::Bytes(Vec::new().into())),
                Some(field::Value::List(Vec::new())),
                Some(field::Value::Object(BTreeMap::new())),
                Some(field::Value::Bool(true)),
                Some(field::Value::Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])),
                Some(field::Value::Bytes(vec![0xab].into())),
                Some(field::Value::Bool(false)),
                Some(field::Value::Signed(-7)),
                Some(field::Value::Bytes(vec![0x01, 0xff].into())),
                Some(field::Value::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
                Some(field::Value::Ipv6(Ipv6Addr::LOCALHOST)),
            ],
        });
        let mut tree = FieldTree::new(4096);
        let (output, result) = render_packet(&mut tree, &packet);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            output,
            concat!(
                "0: scalar-proto\n",
                "  empty_bytes = (0 bytes)\n",
                "  empty_list = []\n",
                "  empty_obj = {}\n",
                "  first = true\n",
                "  mac = 00:11:22:33:44:55\n",
                "  one_byte = ab (1 byte)\n",
                "  second = false\n",
                "  signed = -7\n",
                "  two_bytes = 01ff (2 bytes)\n",
                "  v4 = 192.0.2.1\n",
                "  v6 = ::1\n",
            )
        );
    }

    #[test]
    fn renders_nested_lists_and_objects_with_indexed_child_schemas() {
        static CHILD_FIELDS: [FieldSchema; 2] = [
            field_schema("kind", field::Kind::Unsigned, false, &[]),
            field_schema("length", field::Kind::Unsigned, true, &[]),
        ];
        static FIELDS: [FieldSchema; 1] = [field_schema(
            "options",
            field::Kind::List,
            false,
            &CHILD_FIELDS,
        )];
        static SCHEMA: Schema = Schema {
            protocol: Id::new("nested-proto"),
            name: "NestedProto",
            fields: &FIELDS,
        };

        let mut option = BTreeMap::new();
        option.insert("kind".to_owned(), field::Value::Unsigned(2));
        option.insert("length".to_owned(), field::Value::Unsigned(4));
        option.insert("extra".to_owned(), field::Value::Text("note".to_owned()));

        let packet = packet_with_layer(TestLayer {
            schema: &SCHEMA,
            values: vec![Some(field::Value::List(vec![field::Value::Object(option)]))],
        });
        let mut tree = FieldTree::new(4096);
        let (output, result) = render_packet(&mut tree, &packet);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            output,
            concat!(
                "0: nested-proto\n",
                "  options:\n",
                "    [0]:\n",
                "      extra = \"note\"\n",
                "      kind = 2\n",
                "      length = 4 (derived)\n",
            )
        );
    }

    #[test]
    fn escapes_control_and_bidi_characters_once() {
        static FIELDS: [FieldSchema; 1] = [field_schema(
            "bad\nkey\u{1b}",
            field::Kind::Text,
            false,
            &[],
        )];
        static SCHEMA: Schema = Schema {
            protocol: Id::new("proto\t\r"),
            name: "ControlProto",
            fields: &FIELDS,
        };

        let packet = packet_with_layer(TestLayer {
            schema: &SCHEMA,
            values: vec![Some(field::Value::Text("val\u{202e}x".to_owned()))],
        });
        let mut tree = FieldTree::new(4096);
        let (output, result) = render_packet(&mut tree, &packet);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            output,
            "0: proto\\t\\r\n  bad\\nkey\\u{1b} = \"val\\u{202e}x\"\n"
        );
    }

    #[test]
    fn enforces_max_tree_depth_and_preserves_prior_lines() {
        static FIELDS: [FieldSchema; 1] = [field_schema("root", field::Kind::Object, false, &[])];
        static SCHEMA: Schema = Schema {
            protocol: Id::new("custom"),
            name: "Custom",
            fields: &FIELDS,
        };

        let mut value = field::Value::Unsigned(1);
        for _ in 0..MAX_TREE_DEPTH {
            let mut map = BTreeMap::new();
            map.insert("n".to_owned(), value);
            value = field::Value::Object(map);
        }
        let packet = packet_with_layer(TestLayer {
            schema: &SCHEMA,
            values: vec![Some(value)],
        });
        let mut tree = FieldTree::new(16_384);
        let (output, result) = render_packet(&mut tree, &packet);
        let error = result.expect_err("nesting beyond MAX_TREE_DEPTH must fail");
        assert_eq!(
            error.classification.code,
            crate::code::PolicyTreeOutputLimit
        );
        assert!(output.starts_with("0: custom\n  root:\n"));
    }

    #[test]
    fn enforces_max_tree_bytes_and_flushes_lines_before_limit() {
        static PAYLOAD_FIELDS: [FieldSchema; 1] =
            [field_schema("payload", field::Kind::Bytes, false, &[])];
        static PAYLOAD_SCHEMA: Schema = Schema {
            protocol: Id::new("custom"),
            name: "Custom",
            fields: &PAYLOAD_FIELDS,
        };

        let packet = packet_with_layer(Udp {
            source_port: 53000,
            destination_port: 53,
            length: WireValue::Auto,
            checksum: WireValue::Auto,
        });

        // "0: udp\n" (7 bytes) + "  source_port = 53000\n" (22 bytes) = 29 bytes.
        // Next line "  destination_port = 53\n" (24 bytes) would exceed 29 bytes.
        let mut tree = FieldTree::new(29);
        let (output, result) = render_packet(&mut tree, &packet);
        let error = result.expect_err("third line must exceed byte budget");
        assert_eq!(
            error.classification.code,
            crate::code::PolicyTreeOutputLimit
        );
        assert_eq!(output, "0: udp\n  source_port = 53000\n");

        // Large byte payload is rejected before formatting when remaining < 2 * len.
        let big_packet = packet_with_layer(TestLayer {
            schema: &PAYLOAD_SCHEMA,
            values: vec![Some(field::Value::Bytes(vec![0u8; 32].into()))],
        });
        let mut small_tree = FieldTree::new(20);
        let (big_output, big_result) = render_packet(&mut small_tree, &big_packet);
        let big_error = big_result.expect_err("large bytes must fail budget pre-check");
        assert_eq!(
            big_error.classification.code,
            crate::code::PolicyTreeOutputLimit
        );
        assert_eq!(big_output, "0: custom\n");
    }
}
