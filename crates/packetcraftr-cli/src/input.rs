// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

mod bounded;
mod capture;
mod fingerprint;
pub(crate) mod manifest;
mod recipe;
mod source;

pub(crate) use bounded::{
    InputKind, hex_text_limit, missing_input_error, open_regular_file, read_bounded_file,
    read_bounded_file_allow_empty, read_bounded_json_document, read_document,
    read_document_allow_empty, read_scope, read_stdin_bounded,
};
pub(crate) use capture::{
    CaptureInfoInput, emit_truncation_warning_stderr, labeled_truncation_diagnostic, open_capture,
    open_capture_file, open_capture_for_info, open_capture_hashed, reopen_capture_snapshot,
    snapshot_capture, truncation_diagnostic, truncation_diagnostics,
};
pub(crate) use recipe::{apply_overrides, read_recipe};
pub(crate) use source::{is_stdin_argument, is_stdin_path};
