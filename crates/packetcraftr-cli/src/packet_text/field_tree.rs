// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use packetcraftr_core::document;
use packetcraftr_core::error::{Classification, Kind};
use packetcraftr_core::field;
use packetcraftr_core::layer::FieldSchema;
use packetcraftr_core::registry::Registry;

use crate::errors::CliError;

use crate::terminal::{push_terminal_safe, write_stdout_block};

/// Registered decoders nest far less; this is the document nesting ceiling.
const MAX_TREE_DEPTH: usize = document::MAX_DOCUMENT_NESTING;

type ChildIndexKey = (usize, usize);
type ChildIndex = HashMap<&'static str, &'static FieldSchema>;

/// Streams each layer's fields as an indented tree while charging every line to a byte budget.
pub(crate) struct FieldTree {
    registry: Arc<Registry>,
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
    pub(crate) fn new(registry: Arc<Registry>, max_bytes: usize) -> Self {
        Self {
            registry,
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
        packet: &document::Packet,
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
        packet: &document::Packet,
        header: &dyn Fn(usize, &str) -> String,
    ) -> Result<(), CliError> {
        for (index, layer) in packet.layers.iter().enumerate() {
            self.emit_line(&header(index, &layer.protocol))?;
            let schema = self
                .registry
                .schema(&layer.protocol)
                .map_or(&[][..], |schema| schema.fields);
            // Schema order is the protocol's wire order; the document's map is alphabetical.
            let mut rendered = 0usize;
            for field in schema {
                if let Some(value) = layer.fields.get(field.name) {
                    rendered += 1;
                    self.field(Label::Name(field.name), value, Scope::of(field), 1)?;
                }
            }
            if rendered < layer.fields.len() {
                if schema.is_empty() {
                    for (name, value) in &layer.fields {
                        self.field(Label::Name(name), value, Scope::UNKNOWN, 1)?;
                    }
                } else {
                    let key = schema_key(schema);
                    self.ensure_child_index(schema);
                    for (name, value) in &layer.fields {
                        let known = self
                            .child_indexes
                            .get(&key)
                            .is_some_and(|index| index.contains_key(name.as_str()));
                        if !known {
                            self.field(Label::Name(name), value, Scope::UNKNOWN, 1)?;
                        }
                    }
                }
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

    use super::*;

    fn render_packet(
        tree: &mut FieldTree,
        packet: &document::Packet,
    ) -> (String, Result<(), CliError>) {
        tree.block_buf.clear();
        let result = tree.walk(packet, &|index, protocol| format!("{index}: {protocol}"));
        (tree.block_buf.clone(), result)
    }

    fn packet_with_layers(layers: Vec<document::Layer>) -> document::Packet {
        document::Packet {
            schema: document::PACKET_DOCUMENT_SCHEMA_V1.to_owned(),
            layers,
        }
    }

    fn builtin_tree(max_bytes: usize) -> FieldTree {
        FieldTree::new(packetcraftr_core::protocol::builtin::registry(), max_bytes)
    }

    #[test]
    fn emits_schema_fields_in_wire_order_with_derived_markers_and_trailing_unknown_fields() {
        let mut fields = BTreeMap::new();
        // Deliberately insert out of wire order plus two non-schema keys.
        fields.insert("zeta".to_owned(), field::Value::Unsigned(2));
        fields.insert("alpha".to_owned(), field::Value::Unsigned(1));
        fields.insert("checksum".to_owned(), field::Value::Unsigned(0x1234));
        fields.insert("length".to_owned(), field::Value::Unsigned(16));
        fields.insert("destination_port".to_owned(), field::Value::Unsigned(53));
        fields.insert("source_port".to_owned(), field::Value::Unsigned(53000));

        let packet = packet_with_layers(vec![document::Layer {
            protocol: "udp".to_owned(),
            fields,
        }]);
        let mut tree = builtin_tree(4096);
        let (output, result) = render_packet(&mut tree, &packet);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            output,
            concat!(
                "0: udp\n",
                "  source_port = 53000\n",
                "  destination_port = 53\n",
                "  length = 16 (derived)\n",
                "  checksum = 4660 (derived)\n",
                "  alpha = 1\n",
                "  zeta = 2\n",
            )
        );
    }

    #[test]
    fn emits_unregistered_protocol_fields_alphabetically() {
        let mut fields = BTreeMap::new();
        fields.insert("second".to_owned(), field::Value::Bool(false));
        fields.insert("first".to_owned(), field::Value::Bool(true));
        fields.insert("empty_list".to_owned(), field::Value::List(Vec::new()));
        fields.insert(
            "empty_obj".to_owned(),
            field::Value::Object(BTreeMap::new()),
        );
        fields.insert(
            "empty_bytes".to_owned(),
            field::Value::Bytes(Vec::new().into()),
        );
        fields.insert(
            "one_byte".to_owned(),
            field::Value::Bytes(vec![0xab].into()),
        );
        fields.insert(
            "two_bytes".to_owned(),
            field::Value::Bytes(vec![0x01, 0xff].into()),
        );
        fields.insert(
            "v4".to_owned(),
            field::Value::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        );
        fields.insert("v6".to_owned(), field::Value::Ipv6(Ipv6Addr::LOCALHOST));
        fields.insert(
            "mac".to_owned(),
            field::Value::Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        );
        fields.insert("signed".to_owned(), field::Value::Signed(-7));

        let packet = packet_with_layers(vec![document::Layer {
            protocol: "unregistered-proto".to_owned(),
            fields,
        }]);
        let mut tree = builtin_tree(4096);
        let (output, result) = render_packet(&mut tree, &packet);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            output,
            concat!(
                "0: unregistered-proto\n",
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
        let mut option = BTreeMap::new();
        option.insert("kind".to_owned(), field::Value::Unsigned(2));
        option.insert("mss".to_owned(), field::Value::Unsigned(1460));
        option.insert("extra".to_owned(), field::Value::Text("note".to_owned()));

        let mut fields = BTreeMap::new();
        fields.insert(
            "options".to_owned(),
            field::Value::List(vec![field::Value::Object(option)]),
        );

        let packet = packet_with_layers(vec![document::Layer {
            protocol: "tcp".to_owned(),
            fields,
        }]);
        let mut tree = builtin_tree(4096);
        let (output, result) = render_packet(&mut tree, &packet);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            output,
            concat!(
                "0: tcp\n",
                "  options:\n",
                "    [0]:\n",
                "      extra = \"note\"\n",
                "      kind = 2\n",
                "      mss = 1460\n",
            )
        );
    }

    #[test]
    fn escapes_control_and_bidi_characters_once() {
        let mut fields = BTreeMap::new();
        fields.insert(
            "bad\nkey\u{1b}".to_owned(),
            field::Value::Text("val\u{202e}x".to_owned()),
        );
        let packet = packet_with_layers(vec![document::Layer {
            protocol: "proto\t\r".to_owned(),
            fields,
        }]);
        let mut tree = builtin_tree(4096);
        let (output, result) = render_packet(&mut tree, &packet);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            output,
            "0: proto\\t\\r\n  bad\\nkey\\u{1b} = \"val\\u{202e}x\"\n"
        );
    }

    #[test]
    fn enforces_max_tree_depth_and_preserves_prior_lines() {
        let mut value = field::Value::Unsigned(1);
        for _ in 0..MAX_TREE_DEPTH {
            let mut map = BTreeMap::new();
            map.insert("n".to_owned(), value);
            value = field::Value::Object(map);
        }
        let mut fields = BTreeMap::new();
        fields.insert("root".to_owned(), value);
        let packet = packet_with_layers(vec![document::Layer {
            protocol: "custom".to_owned(),
            fields,
        }]);
        let mut tree = builtin_tree(16_384);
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
        let mut fields = BTreeMap::new();
        fields.insert("source_port".to_owned(), field::Value::Unsigned(53000));
        fields.insert("destination_port".to_owned(), field::Value::Unsigned(53));
        let packet = packet_with_layers(vec![document::Layer {
            protocol: "udp".to_owned(),
            fields,
        }]);

        // "0: udp\n" (7 bytes) + "  source_port = 53000\n" (22 bytes) = 29 bytes.
        // Next line "  destination_port = 53\n" (24 bytes) would exceed 29 bytes.
        let mut tree = builtin_tree(29);
        let (output, result) = render_packet(&mut tree, &packet);
        let error = result.expect_err("third line must exceed byte budget");
        assert_eq!(
            error.classification.code,
            crate::code::PolicyTreeOutputLimit
        );
        assert_eq!(output, "0: udp\n  source_port = 53000\n");

        // Large byte payload is rejected before formatting when remaining < 2 * len.
        let mut big_fields = BTreeMap::new();
        big_fields.insert(
            "payload".to_owned(),
            field::Value::Bytes(vec![0u8; 32].into()),
        );
        let big_packet = packet_with_layers(vec![document::Layer {
            protocol: "custom".to_owned(),
            fields: big_fields,
        }]);
        let mut small_tree = builtin_tree(20);
        let (big_output, big_result) = render_packet(&mut small_tree, &big_packet);
        let big_error = big_result.expect_err("large bytes must fail budget pre-check");
        assert_eq!(
            big_error.classification.code,
            crate::code::PolicyTreeOutputLimit
        );
        assert_eq!(big_output, "0: custom\n");
    }
}
