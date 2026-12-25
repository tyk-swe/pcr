// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use serde::Serialize;

use packetcraftr_core::capture_file::DedupReport;

#[derive(Debug, Serialize)]
pub(crate) struct Report {
    pub path: String,
    pub frames_read: u64,
    pub frames_kept: u64,
    pub frames_removed: u64,
    pub captured_bytes_read: u64,
    pub captured_bytes_written: u64,
    pub captured_bytes_removed: u64,
    pub interfaces: usize,
    pub source_metadata_records: u64,
}

impl From<(String, DedupReport)> for Report {
    fn from((path, report): (String, DedupReport)) -> Self {
        Self {
            path,
            frames_read: report.frames_read,
            frames_kept: report.frames_kept,
            frames_removed: report.frames_removed,
            captured_bytes_read: report.captured_bytes_read,
            captured_bytes_written: report.captured_bytes_written,
            captured_bytes_removed: report.captured_bytes_removed,
            interfaces: report.interfaces,
            source_metadata_records: report.source_metadata_records,
        }
    }
}
