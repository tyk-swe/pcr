// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::time::Duration;

use super::output::{FileEntry, ScanMode};
use crate::errors::CliError;

fn format_duration(value: Duration) -> String {
    format!("{}.{:09}", value.as_secs(), value.subsec_nanos())
}

fn encode_record(fields: &[String]) -> String {
    let mut record = String::new();
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            record.push(',');
        }
        if field.contains([',', '"', '\r', '\n']) {
            record.push('"');
            record.push_str(&field.replace('"', "\"\""));
            record.push('"');
        } else {
            record.push_str(field);
        }
    }
    record.push_str("\r\n");
    record
}

fn write_row(fields: &[String]) -> Result<(), CliError> {
    crate::publication::write_raw(encode_record(fields).as_bytes())
}

pub(super) fn write_header(mode: ScanMode) -> Result<(), CliError> {
    let columns: &[&str] = match mode {
        ScanMode::Full => &[
            "path",
            "status",
            "format",
            "endianness",
            "compression",
            "file_size",
            "sha256",
            "packets",
            "captured_bytes",
            "original_bytes",
            "first_timestamp",
            "last_timestamp",
            "duration",
            "average_packet_size",
            "packets_per_second",
            "bytes_per_second",
            "strict_time_order",
            "declares_fcs",
            "packet_comments",
            "sections",
            "interfaces",
            "comments",
            "error",
        ],
        ScanMode::HeaderOnly => &[
            "path",
            "status",
            "format",
            "endianness",
            "compression",
            "file_size",
            "declares_fcs",
            "sections",
            "interfaces",
            "comments",
            "error",
        ],
    };
    let owned: Vec<String> = columns.iter().map(|col| (*col).to_owned()).collect();
    write_row(&owned)
}

pub(super) fn write_entry(mode: ScanMode, entry: &FileEntry) -> Result<(), CliError> {
    let comments = entry.all_comments().join(" | ");
    let error = entry
        .error
        .as_ref()
        .map(|err| err.message.clone())
        .unwrap_or_default();
    let format = entry
        .format
        .map(|f| f.as_str().to_owned())
        .unwrap_or_default();
    let endianness = entry
        .endianness
        .map(|e| e.as_str().to_owned())
        .unwrap_or_default();
    let compression = entry
        .compression
        .map(|c| c.as_str().to_owned())
        .unwrap_or_default();
    let file_size = entry.file_size.map(|n| n.to_string()).unwrap_or_default();
    let declares_fcs = entry
        .declares_fcs
        .map(|b| b.to_string())
        .unwrap_or_default();
    let sections = entry.sections.len().to_string();
    let interfaces = entry.interfaces.len().to_string();

    match mode {
        ScanMode::HeaderOnly => write_row(&[
            entry.path.clone(),
            entry.status.as_str().to_owned(),
            format,
            endianness,
            compression,
            file_size,
            declares_fcs,
            sections,
            interfaces,
            comments,
            error,
        ]),
        ScanMode::Full => write_row(&[
            entry.path.clone(),
            entry.status.as_str().to_owned(),
            format,
            endianness,
            compression,
            file_size,
            entry.sha256.clone().unwrap_or_default(),
            entry.packets.map(|n| n.to_string()).unwrap_or_default(),
            entry
                .captured_bytes
                .map(|n| n.to_string())
                .unwrap_or_default(),
            entry
                .original_bytes
                .map(|n| n.to_string())
                .unwrap_or_default(),
            entry
                .first_timestamp
                .map(|ts| ts.to_string())
                .unwrap_or_default(),
            entry
                .last_timestamp
                .map(|ts| ts.to_string())
                .unwrap_or_default(),
            entry.duration.map(format_duration).unwrap_or_default(),
            entry
                .average_packet_size
                .map(|v| format!("{v:.6}"))
                .unwrap_or_default(),
            entry
                .packets_per_second
                .map(|v| format!("{v:.6}"))
                .unwrap_or_default(),
            entry
                .bytes_per_second
                .map(|v| format!("{v:.6}"))
                .unwrap_or_default(),
            entry
                .strict_time_order
                .map(|b| b.to_string())
                .unwrap_or_default(),
            declares_fcs,
            entry
                .packet_comments
                .map(|n| n.to_string())
                .unwrap_or_default(),
            sections,
            interfaces,
            comments,
            error,
        ]),
    }
}
