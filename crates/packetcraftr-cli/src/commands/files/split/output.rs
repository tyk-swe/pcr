// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use serde::Serialize;

use packetcraftr_core::capture_file::{SplitChunk, SplitReport};

#[derive(Debug, Serialize)]
pub(crate) struct FileEntry {
    pub path: String,
    pub index: u64,
    pub frames: u64,
    pub capture_bytes: u64,
    pub encoded_bytes: Option<u64>,
    pub first_source_frame: u64,
    pub last_source_frame: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct Report {
    pub frames_read: u64,
    pub frames_written: u64,
    pub captured_bytes_read: u64,
    pub captured_bytes_written: u64,
    pub interfaces: usize,
    pub files: Vec<FileEntry>,
}

impl Report {
    pub(crate) fn from_split(report: SplitReport, paths: Vec<String>) -> Self {
        let files = report
            .chunks
            .into_iter()
            .zip(paths)
            .map(|(chunk, path)| FileEntry::from((path, chunk)))
            .collect();
        Self {
            frames_read: report.frames_read,
            frames_written: report.frames_written,
            captured_bytes_read: report.captured_bytes_read,
            captured_bytes_written: report.captured_bytes_written,
            interfaces: report.interfaces,
            files,
        }
    }
}

impl From<(String, SplitChunk)> for FileEntry {
    fn from((path, chunk): (String, SplitChunk)) -> Self {
        Self {
            path,
            index: chunk.index,
            frames: chunk.frames,
            capture_bytes: chunk.capture_bytes,
            encoded_bytes: chunk.encoded_bytes,
            first_source_frame: chunk.first_source_frame,
            last_source_frame: chunk.last_source_frame,
        }
    }
}
