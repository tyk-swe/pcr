// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::Write as _;

use serde_json::{Map, Value};

use super::sanitize::terminal_safe;

const HEX_DUMP_ROW_BYTES: usize = 16;
const HEX_DUMP_HALF_ROW: usize = 8;
const INLINE_HEX_MAX_BYTES: usize = 16;
const BYTE_ARRAY_MIN_LEN: usize = 4;
const INLINE_ARRAY_MAX_WIDTH: usize = 80;
const INDENT_STEP: usize = 2;

pub(crate) fn format_hex_dump(bytes: &[u8], indent: &str) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let rows = bytes.len().div_ceil(HEX_DUMP_ROW_BYTES);
    let mut out = String::with_capacity(rows * (indent.len() + 75));
    for (row_index, chunk) in bytes.chunks(HEX_DUMP_ROW_BYTES).enumerate() {
        if row_index > 0 {
            out.push('\n');
        }
        let offset = row_index * HEX_DUMP_ROW_BYTES;
        let _ = write!(out, "{indent}{offset:04x}  ");
        for i in 0..HEX_DUMP_ROW_BYTES {
            if i > 0 {
                out.push(' ');
            }
            if i == HEX_DUMP_HALF_ROW {
                out.push(' ');
            }
            if let Some(&byte) = chunk.get(i) {
                let _ = write!(out, "{byte:02x}");
            } else {
                out.push_str("  ");
            }
        }
        out.push_str("  |");
        for &byte in chunk {
            let ch = if matches!(byte, 0x20..=0x7e) {
                char::from(byte)
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push('|');
    }
    out
}

pub(crate) fn format_value(value: &Value, indent: usize) -> String {
    let mut out = String::new();
    write_root_value(&mut out, value, indent);
    out
}

pub(crate) fn format_labeled_value(key: &str, value: &Value, indent: usize) -> String {
    let mut out = String::new();
    write_key_value(&mut out, key, value, indent, is_byte_key(key));
    out
}

fn write_root_value(out: &mut String, value: &Value, indent: usize) {
    match value {
        Value::Object(map) if !map.is_empty() => write_object_entries(out, map, indent),
        Value::Array(items) if !items.is_empty() => {
            if let Some(bytes) = as_byte_array(items, false) {
                write_indent(out, indent);
                write_byte_array(out, &bytes, indent);
            } else if let Some(inline) = format_inline_scalar_array(items, indent * INDENT_STEP) {
                write_indent(out, indent);
                out.push_str(&inline);
            } else {
                write_array_items(out, items, indent);
            }
        }
        _ => {
            write_indent(out, indent);
            out.push_str(&format_scalar(value));
        }
    }
}

fn write_object_entries(out: &mut String, map: &Map<String, Value>, indent: usize) {
    let typed_bytes = map
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| matches!(kind, "bytes" | "mac"));
    for (index, (key, value)) in map.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let byte_hint = (typed_bytes && key == "value") || is_byte_key(key);
        write_key_value(out, key, value, indent, byte_hint);
    }
}

fn write_key_value(out: &mut String, key: &str, value: &Value, indent: usize, byte_hint: bool) {
    let safe_key = terminal_safe(key);
    write_indent(out, indent);
    out.push_str(&safe_key);
    out.push(':');
    let prefix_width = indent * INDENT_STEP + safe_key.len() + 2;
    write_value_after_colon(out, value, indent, prefix_width, byte_hint);
}

fn write_value_after_colon(
    out: &mut String,
    value: &Value,
    indent: usize,
    prefix_width: usize,
    byte_hint: bool,
) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            out.push('\n');
            write_object_entries(out, map, indent + 1);
        }
        Value::Array(items) if !items.is_empty() => {
            if let Some(bytes) = as_byte_array(items, byte_hint) {
                out.push(' ');
                write_byte_array(out, &bytes, indent);
            } else if let Some(inline) = format_inline_scalar_array(items, prefix_width) {
                out.push(' ');
                out.push_str(&inline);
            } else {
                out.push('\n');
                write_array_items(out, items, indent + 1);
            }
        }
        _ => {
            out.push(' ');
            out.push_str(&format_scalar(value));
        }
    }
}

fn write_array_items(out: &mut String, items: &[Value], indent: usize) {
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        write_indent(out, indent);
        out.push_str("- ");
        match item {
            Value::Object(map) if !map.is_empty() => {
                let typed_bytes = map
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| matches!(kind, "bytes" | "mac"));
                for (entry_index, (key, value)) in map.iter().enumerate() {
                    let byte_hint = (typed_bytes && key == "value") || is_byte_key(key);
                    if entry_index == 0 {
                        let safe_key = terminal_safe(key);
                        out.push_str(&safe_key);
                        out.push(':');
                        let prefix_width = (indent + 1) * INDENT_STEP + safe_key.len() + 2;
                        write_value_after_colon(out, value, indent + 1, prefix_width, byte_hint);
                    } else {
                        out.push('\n');
                        write_key_value(out, key, value, indent + 1, byte_hint);
                    }
                }
            }
            Value::Array(nested) if !nested.is_empty() => {
                if let Some(bytes) = as_byte_array(nested, false) {
                    write_byte_array(out, &bytes, indent + 1);
                } else if let Some(inline) =
                    format_inline_scalar_array(nested, (indent + 1) * INDENT_STEP)
                {
                    out.push_str(&inline);
                } else {
                    out.push('\n');
                    write_array_items(out, nested, indent + 1);
                }
            }
            _ => out.push_str(&format_scalar(item)),
        }
    }
}

fn write_byte_array(out: &mut String, bytes: &[u8], indent: usize) {
    let unit = if bytes.len() == 1 { "byte" } else { "bytes" };
    if bytes.len() <= INLINE_HEX_MAX_BYTES {
        for &byte in bytes {
            let _ = write!(out, "{byte:02x}");
        }
        let _ = write!(out, " ({} {unit})", bytes.len());
        return;
    }
    let _ = write!(out, "({} {unit})", bytes.len());
    for chunk in bytes.chunks(INLINE_HEX_MAX_BYTES) {
        out.push('\n');
        write_indent(out, indent + 1);
        for &byte in chunk {
            let _ = write!(out, "{byte:02x}");
        }
    }
}

fn as_byte_array(items: &[Value], byte_hint: bool) -> Option<Vec<u8>> {
    if items.is_empty() || (!byte_hint && items.len() < BYTE_ARRAY_MIN_LEN) {
        return None;
    }
    items
        .iter()
        .map(|item| item.as_u64().and_then(|number| u8::try_from(number).ok()))
        .collect()
}

fn format_inline_scalar_array(items: &[Value], prefix_width: usize) -> Option<String> {
    if !items.iter().all(is_scalar) {
        return None;
    }
    let rendered = items
        .iter()
        .map(format_scalar)
        .collect::<Vec<_>>()
        .join(", ");
    let inline = format!("[{rendered}]");
    (prefix_width + inline.len() <= INLINE_ARRAY_MAX_WIDTH).then_some(inline)
}

const fn is_scalar(value: &Value) -> bool {
    matches!(
        value,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
    )
}

fn format_scalar(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) if text.is_empty() => "\"\"".to_owned(),
        Value::String(text) => terminal_safe(text),
        Value::Array(items) if items.is_empty() => "[]".to_owned(),
        Value::Object(map) if map.is_empty() => "{}".to_owned(),
        Value::Array(_) | Value::Object(_) => String::new(),
    }
}

fn is_byte_key(key: &str) -> bool {
    matches!(key, "bytes" | "payload" | "raw")
}

fn write_indent(out: &mut String, indent: usize) {
    for _ in 0..indent * INDENT_STEP {
        out.push(' ');
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
        let rendered = format_value(&value, 1);
        assert!(rendered.contains("  schema: packetcraftr.packet/v1"));
        assert!(rendered.contains("    - fields:"));
        assert!(rendered.contains("      protocol: ethernet"));
        assert!(rendered.contains("          value: 4500001c0001 (6 bytes)"));
        assert!(rendered.contains("          value: 4142 (2 bytes)"));
        assert!(rendered.contains("  ports: [53, 443]"));
        assert!(rendered.contains("  empty_list: []"));
        assert!(rendered.contains("  empty_map: {}"));
        assert!(!rendered.contains("{\n"));
    }

    #[test]
    fn value_formatter_wraps_large_byte_arrays_and_sanitizes_control_chars() {
        let payload: Vec<u8> = (0u8..32u8).collect();
        let value = json!({
            "payload": payload,
            "note": "line1\nline2\u{1b}[31m"
        });
        let rendered = format_value(&value, 1);
        assert!(rendered.contains("  payload: (32 bytes)\n"));
        assert!(rendered.contains("    000102030405060708090a0b0c0d0e0f\n"));
        assert!(rendered.contains("    101112131415161718191a1b1c1d1e1f"));
        assert!(rendered.contains("  note: line1\\nline2\\u{1b}[31m"));
        assert!(rendered.lines().all(|line| line.len() <= 80));
    }

    #[test]
    fn labeled_value_renders_nested_thresholds_without_json_braces() {
        let thresholds = json!({
            "max_cv": 0.1,
            "min_attempts": 6,
            "min_interval_seconds": 1.0
        });
        let rendered = format_labeled_value("thresholds", &thresholds, 1);
        assert_eq!(
            rendered,
            "  thresholds:\n    max_cv: 0.1\n    min_attempts: 6\n    min_interval_seconds: 1.0"
        );
    }
}
