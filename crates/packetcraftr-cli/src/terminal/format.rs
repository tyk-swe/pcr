// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

mod node;

use std::borrow::Cow;
use std::fmt::Write as _;

use serde_json::Value;

pub(crate) use node::Node;

use super::sanitize::terminal_safe;

pub(super) const HEX_DUMP_ROW_BYTES: usize = 16;
const HEX_DUMP_HALF_ROW: usize = 8;
const INLINE_HEX_MAX_BYTES: usize = 16;
const INLINE_ARRAY_MAX_WIDTH: usize = 80;
const INDENT_STEP: usize = 2;

pub(super) fn write_hex_dump_row(out: &mut String, offset: usize, chunk: &[u8], indent: &str) {
    let _ = write!(out, "{indent}{offset:04x}  ");
    for i in 0..HEX_DUMP_ROW_BYTES {
        if i > 0 {
            out.push(' ');
        }
        if i == HEX_DUMP_HALF_ROW {
            out.push(' ');
        }
        match chunk.get(i) {
            Some(byte) => {
                let _ = write!(out, "{byte:02x}");
            }
            None => out.push_str("  "),
        }
    }
    out.push_str("  |");
    out.extend(chunk.iter().map(|&byte| {
        if matches!(byte, 0x20..=0x7e) {
            char::from(byte)
        } else {
            '.'
        }
    }));
    out.push('|');
}

#[cfg(test)]
pub(super) fn format_hex_dump(bytes: &[u8], indent: &str) -> String {
    let rows = bytes.len().div_ceil(HEX_DUMP_ROW_BYTES);
    let mut out = String::with_capacity(rows * (indent.len() + 75));
    for (row_index, chunk) in bytes.chunks(HEX_DUMP_ROW_BYTES).enumerate() {
        if row_index > 0 {
            out.push('\n');
        }
        write_hex_dump_row(&mut out, row_index * HEX_DUMP_ROW_BYTES, chunk, indent);
    }
    out
}

/// Renders a serialized value as indented `key: value` lines.
///
/// Integer arrays render as hex only as the `value` of a `{"type": "bytes" | "mac"}` field, and
/// strings that could read as another value, such as `"false"` or `"a, b"`, keep JSON quotes.
pub(crate) fn format_value(value: &Node, indent: usize) -> String {
    let mut out = String::new();
    match value {
        Node::Map(entries) if !entries.is_empty() => {
            write_entries(&mut out, entries, indent, false);
        }
        Node::List(_) | Node::Bytes(_) if !is_empty(value) => {
            match format_inline_array(value, indent * INDENT_STEP) {
                Some(inline) => {
                    write_indent(&mut out, indent);
                    out.push_str(&inline);
                }
                None => write_items(&mut out, value, indent),
            }
        }
        scalar => {
            write_indent(&mut out, indent);
            write_scalar(&mut out, scalar);
        }
    }
    out
}

pub(crate) fn format_labeled_value(key: &str, value: &Node, indent: usize) -> String {
    let mut out = String::new();
    write_indent(&mut out, indent);
    write_entry(&mut out, key, value, indent, false);
    out
}

/// With `first_inline`, the first entry continues a `- ` list marker already on the line.
fn write_entries(out: &mut String, entries: &[(String, Node)], indent: usize, first_inline: bool) {
    let typed_bytes = entries.iter().any(|(key, value)| {
        key == "type"
            && matches!(value, Node::Scalar(Value::String(kind)) if kind == "bytes" || kind == "mac")
    });
    for (index, (key, value)) in entries.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        if index > 0 || !first_inline {
            write_indent(out, indent);
        }
        write_entry(out, key, value, indent, typed_bytes && key == "value");
    }
}

fn write_entry(out: &mut String, key: &str, value: &Node, indent: usize, bytes: bool) {
    let safe_key = terminal_safe(key);
    out.push_str(&safe_key);
    out.push(':');
    match value {
        Node::Map(entries) if !entries.is_empty() => {
            out.push('\n');
            write_entries(out, entries, indent + 1, false);
        }
        Node::Bytes(data) if bytes => {
            out.push(' ');
            write_bytes(out, data, indent);
        }
        Node::List(_) | Node::Bytes(_) if !is_empty(value) => {
            let prefix_width = indent * INDENT_STEP + safe_key.len() + 2;
            match format_inline_array(value, prefix_width) {
                Some(inline) => {
                    out.push(' ');
                    out.push_str(&inline);
                }
                None => {
                    out.push('\n');
                    write_items(out, value, indent + 1);
                }
            }
        }
        scalar => {
            out.push(' ');
            write_scalar(out, scalar);
        }
    }
}

fn write_items(out: &mut String, list: &Node, indent: usize) {
    for (index, item) in items(list).enumerate() {
        if index > 0 {
            out.push('\n');
        }
        write_indent(out, indent);
        out.push_str("- ");
        match &*item {
            Node::Map(entries) if !entries.is_empty() => {
                write_entries(out, entries, indent + 1, true);
            }
            nested @ (Node::List(_) | Node::Bytes(_)) if !is_empty(nested) => {
                match format_inline_array(nested, (indent + 1) * INDENT_STEP) {
                    Some(inline) => out.push_str(&inline),
                    None => {
                        out.push('\n');
                        write_items(out, nested, indent + 1);
                    }
                }
            }
            scalar => write_scalar(out, scalar),
        }
    }
}

fn items(list: &Node) -> Box<dyn Iterator<Item = Cow<'_, Node>> + '_> {
    match list {
        Node::List(items) => Box::new(items.iter().map(Cow::Borrowed)),
        Node::Bytes(bytes) => Box::new(
            bytes
                .iter()
                .map(|&byte| Cow::Owned(Node::Scalar(Value::from(byte)))),
        ),
        Node::Scalar(_) | Node::Map(_) => Box::new(std::iter::empty()),
    }
}

fn is_empty(list: &Node) -> bool {
    match list {
        Node::List(items) => items.is_empty(),
        Node::Bytes(bytes) => bytes.is_empty(),
        Node::Map(entries) => entries.is_empty(),
        Node::Scalar(_) => false,
    }
}

fn write_bytes(out: &mut String, bytes: &[u8], indent: usize) {
    let unit = if bytes.len() == 1 { "byte" } else { "bytes" };
    if bytes.len() <= INLINE_HEX_MAX_BYTES {
        write_hex(out, bytes);
        let _ = write!(out, " ({} {unit})", bytes.len());
        return;
    }
    let _ = write!(out, "({} {unit})", bytes.len());
    for chunk in bytes.chunks(INLINE_HEX_MAX_BYTES) {
        out.push('\n');
        write_indent(out, indent + 1);
        write_hex(out, chunk);
    }
}

fn write_hex(out: &mut String, bytes: &[u8]) {
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
}

fn format_inline_array(list: &Node, prefix_width: usize) -> Option<String> {
    let mut inline = String::from("[");
    for (index, item) in items(list).enumerate() {
        if matches!(&*item, Node::List(_) | Node::Bytes(_) | Node::Map(_)) {
            return None;
        }
        if index > 0 {
            inline.push_str(", ");
        }
        write_scalar(&mut inline, &item);
        if prefix_width + inline.len() >= INLINE_ARRAY_MAX_WIDTH {
            return None;
        }
    }
    inline.push(']');
    (prefix_width + inline.len() <= INLINE_ARRAY_MAX_WIDTH).then_some(inline)
}

fn write_scalar(out: &mut String, value: &Node) {
    match value {
        Node::Scalar(Value::Null) => out.push_str("null"),
        Node::Scalar(Value::Bool(flag)) => {
            let _ = write!(out, "{flag}");
        }
        Node::Scalar(Value::Number(number)) => {
            let _ = write!(out, "{number}");
        }
        Node::Scalar(Value::String(text)) if is_plain(text) => out.push_str(text),
        Node::Scalar(text @ Value::String(_)) => out.push_str(&terminal_safe(&text.to_string())),
        Node::Scalar(Value::Array(_)) | Node::List(_) | Node::Bytes(_) => out.push_str("[]"),
        Node::Scalar(Value::Object(_)) | Node::Map(_) => out.push_str("{}"),
    }
}

/// Whether a string can print bare without reading as a number, keyword, list, or byte count.
fn is_plain(text: &str) -> bool {
    !text.is_empty()
        && !matches!(text, "null" | "true" | "false")
        && text.parse::<f64>().is_err()
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'/' | b':' | b'@' | b'+' | b'-')
        })
}

fn write_indent(out: &mut String, indent: usize) {
    out.extend(std::iter::repeat_n(' ', indent * INDENT_STEP));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node(value: &Value) -> Node {
        Node::of(value).unwrap()
    }

    #[test]
    fn hex_dump_formats_full_and_partial_rows_with_offsets_and_ascii() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"Hello, world!\x00\x7f\xff");
        bytes.extend_from_slice(&[0x41, 0x0a, 0x42]);
        let dump = format_hex_dump(&bytes, "  ");
        let lines: Vec<&str> = dump.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            "  0000  48 65 6c 6c 6f 2c 20 77  6f 72 6c 64 21 00 7f ff  |Hello, world!...|"
        );
        assert_eq!(
            lines[1],
            "  0010  41 0a 42                                          |A.B|"
        );
        assert!(lines.iter().all(|line| line.len() <= 80));
        assert_eq!(lines[0].find('|'), lines[1].find('|'));
    }

    #[test]
    fn hex_dump_returns_empty_string_for_empty_slice() {
        assert_eq!(format_hex_dump(&[], "  "), "");
    }

    #[test]
    fn value_formatter_renders_nested_objects_compact_arrays_and_byte_payloads() {
        let value = json!({
            "schema": "packetcraftr.packet/v1",
            "layers": [
                {
                    "protocol": "ethernet",
                    "fields": {
                        "destination": {
                            "type": "mac",
                            "value": [69, 0, 0, 28, 0, 1]
                        },
                        "ether_type": {
                            "type": "unsigned",
                            "value": 49152
                        }
                    }
                },
                {
                    "protocol": "raw",
                    "fields": {
                        "bytes": {
                            "type": "bytes",
                            "value": [65, 66]
                        }
                    }
                }
            ],
            "ports": [53, 443],
            "empty_list": [],
            "empty_map": {}
        });
        assert_eq!(
            format_value(&node(&value), 1),
            [
                "  empty_list: []",
                "  empty_map: {}",
                "  layers:",
                "    - fields:",
                "        destination:",
                "          type: mac",
                "          value: 4500001c0001 (6 bytes)",
                "        ether_type:",
                "          type: unsigned",
                "          value: 49152",
                "      protocol: ethernet",
                "    - fields:",
                "        bytes:",
                "          type: bytes",
                "          value: 4142 (2 bytes)",
                "      protocol: raw",
                "  ports: [53, 443]",
                "  schema: packetcraftr.packet/v1",
            ]
            .join("\n")
        );
    }

    #[test]
    fn value_formatter_wraps_large_byte_fields_and_sanitizes_control_chars() {
        let payload: Vec<u8> = (0u8..32u8).collect();
        let value = json!({
            "payload": {"type": "bytes", "value": payload},
            "note": "line1\nline2\u{1b}[31m\u{202e}"
        });
        assert_eq!(
            format_value(&node(&value), 1),
            [
                "  note: \"line1\\nline2\\u001b[31m\\u{202e}\"",
                "  payload:",
                "    type: bytes",
                "    value: (32 bytes)",
                "      000102030405060708090a0b0c0d0e0f",
                "      101112131415161718191a1b1c1d1e1f",
            ]
            .join("\n")
        );
    }

    #[test]
    fn value_formatter_keeps_unmarked_numeric_arrays_as_numbers() {
        let value = json!({
            "frames": [1, 2, 3, 4],
            "bytes": [1, 2, 3, 4],
            "nested": [[1, 2, 3, 4]],
            "value": [1, 2, 3, 4],
            "wrong_type": {"type": "unsigned", "value": [1, 2, 3, 4]},
            "out_of_range": {"type": "bytes", "value": [1, 256]}
        });
        assert_eq!(
            format_value(&node(&value), 0),
            [
                "bytes: [1, 2, 3, 4]",
                "frames: [1, 2, 3, 4]",
                "nested:",
                "  - [1, 2, 3, 4]",
                "out_of_range:",
                "  type: bytes",
                "  value: [1, 256]",
                "value: [1, 2, 3, 4]",
                "wrong_type:",
                "  type: unsigned",
                "  value: [1, 2, 3, 4]",
            ]
            .join("\n")
        );
        assert_eq!(format_value(&node(&json!([1, 2, 3, 4])), 0), "[1, 2, 3, 4]");
    }

    #[test]
    fn value_formatter_quotes_strings_that_would_read_as_other_values() {
        let value = json!({
            "flag": false,
            "flag_text": "false",
            "count": 7,
            "count_text": "7",
            "none": null,
            "none_text": "null",
            "empty": "",
            "padded": " x",
            "list": ["a, b", "c"],
            "bytes_text": "4142 (2 bytes)",
            "object_text": "{}",
            "plain": "api.example.test:443"
        });
        assert_eq!(
            format_value(&node(&value), 0),
            [
                "bytes_text: \"4142 (2 bytes)\"",
                "count: 7",
                "count_text: \"7\"",
                "empty: \"\"",
                "flag: false",
                "flag_text: \"false\"",
                "list: [\"a, b\", c]",
                "none: null",
                "none_text: \"null\"",
                "object_text: \"{}\"",
                "padded: \" x\"",
                "plain: api.example.test:443",
            ]
            .join("\n")
        );
    }

    #[test]
    fn value_formatter_breaks_wide_arrays_into_items() {
        let names: Vec<String> = (0..12)
            .map(|index| format!("host{index:02}.test"))
            .collect();
        let value = json!({ "names": names, "rows": [{"a": 1, "b": [true]}] });
        let rendered = format_value(&node(&value), 0);
        assert!(
            rendered.starts_with("names:\n  - host00.test\n  - host01.test\n"),
            "{rendered}"
        );
        assert!(
            rendered.ends_with("rows:\n  - a: 1\n    b: [true]"),
            "{rendered}"
        );
    }

    #[test]
    fn labeled_value_renders_nested_thresholds_without_json_braces() {
        let thresholds = json!({
            "max_cv": 0.1,
            "min_attempts": 6,
            "min_interval_seconds": 1.0
        });
        let rendered = format_labeled_value("thresholds", &node(&thresholds), 1);
        assert_eq!(
            rendered,
            "  thresholds:\n    max_cv: 0.1\n    min_attempts: 6\n    min_interval_seconds: 1.0"
        );
    }
}
