// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use packetcraftr_core::error::Kind;
use serde::Serialize;
use serde_json::ser::{CompactFormatter, PrettyFormatter};

use crate::errors::CliError;
use crate::invocation::Invocation;
use crate::output::contract::Format;
use crate::publication::{bounded_json_len, bounded_pretty_field_len, write_pretty_json_buffered};
use crate::staged_output::StagedFile;

const MAX_EXPORTED_OBJECTS: usize = 4096;
const MAX_BASENAME_LEN: usize = 64;
const WRITE_BUFFER_SIZE: usize = 64 * 1024;
const FALLBACK_BASENAME: &str = "object.bin";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    Http1,
    Http2,
}

impl Protocol {
    fn manifest_name(self) -> &'static str {
        match self {
            Self::Http1 => "http-objects.json",
            Self::Http2 => "http2-objects.json",
        }
    }

    fn manifest_schema(self) -> &'static str {
        match self {
            Self::Http1 => "packetcraftr.http-objects/v1",
            Self::Http2 => "packetcraftr.http2-objects/v1",
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Self::Http1 => "http",
            Self::Http2 => "http2",
        }
    }
}

pub(crate) struct ChunkMeta<'a> {
    pub(crate) message_index: u64,
    pub(crate) stream: u64,
    pub(crate) http2_stream_id: Option<u32>,
    pub(crate) request_method: Option<&'a [u8]>,
    pub(crate) request_target: Option<&'a [u8]>,
    pub(crate) content_disposition: Option<&'a [u8]>,
}

pub(crate) struct MessageMeta {
    pub(crate) message_index: u64,
    pub(crate) stream: u64,
    pub(crate) http2_stream_id: Option<u32>,
    pub(crate) method: Option<String>,
    pub(crate) status: Option<u16>,
    pub(crate) uri: Option<String>,
    pub(crate) content_type: Option<String>,
    pub(crate) complete: bool,
    pub(crate) message_status: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ExportedObjects {
    pub(crate) manifest: String,
    pub(crate) count: usize,
    pub(crate) bytes: u64,
    pub(crate) paths: Vec<String>,
}

#[derive(Serialize)]
struct ExportedObjectsField<'a> {
    exported_objects: &'a ExportedObjects,
}

#[derive(Serialize)]
struct Manifest {
    schema: &'static str,
    objects: Vec<ManifestObject>,
}

#[derive(Serialize)]
struct ManifestObject {
    path: String,
    file_name: String,
    message_index: u64,
    stream: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    http2_stream_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_type: Option<String>,
    bytes: u64,
    complete: bool,
    message_status: String,
}

struct ActiveObject {
    path: String,
    file_name: String,
    stream: u64,
    http2_stream_id: Option<u32>,
    request_method: Option<String>,
    request_uri: Option<String>,
    file: StagedFile,
    bytes: u64,
    pending: Vec<u8>,
}

impl ActiveObject {
    fn flush(&mut self) -> Result<(), CliError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        self.file
            .as_file_mut()
            .write_all(&self.pending)
            .map_err(|source| {
                CliError::wrapping(Kind::Io, "write exported HTTP object", &source)
            })?;
        self.pending.clear();
        Ok(())
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), CliError> {
        if self.pending.len() + bytes.len() > WRITE_BUFFER_SIZE {
            self.flush()?;
        }
        if bytes.len() >= WRITE_BUFFER_SIZE {
            self.file.as_file_mut().write_all(bytes).map_err(|source| {
                CliError::wrapping(Kind::Io, "write exported HTTP object", &source)
            })?;
        } else {
            self.pending.extend_from_slice(bytes);
        }
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }
}

struct FinishedObject {
    entry: ManifestObject,
    file: StagedFile,
}

pub(crate) struct ObjectExporter {
    protocol: Protocol,
    format: Format,
    directory: PathBuf,
    manifest: StagedFile,
    budget: Rc<Cell<usize>>,
    active: BTreeMap<u64, ActiveObject>,
    finished: Vec<FinishedObject>,
    total_bytes: u64,
}

impl ObjectExporter {
    pub(crate) fn new(
        invocation: &Invocation,
        directory: &Path,
        protocol: Protocol,
        budget: Rc<Cell<usize>>,
    ) -> Result<Self, CliError> {
        if !directory.is_dir() {
            return Err(CliError::new(
                Kind::Usage,
                "HTTP object export requires an existing directory",
            ));
        }
        let manifest_path = directory.join(protocol.manifest_name());
        let manifest = StagedFile::stage(invocation, &manifest_path)?;
        Ok(Self {
            protocol,
            format: invocation.format,
            directory: directory.to_owned(),
            manifest,
            budget,
            active: BTreeMap::new(),
            finished: Vec::new(),
            total_bytes: 0,
        })
    }

    pub(crate) fn write_chunk(
        &mut self,
        meta: ChunkMeta<'_>,
        bytes: &[u8],
    ) -> Result<(), CliError> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.charge(bytes.len())?;
        if !self.active.contains_key(&meta.message_index) {
            if self.active.len() + self.finished.len() >= MAX_EXPORTED_OBJECTS {
                return Err(CliError::new(
                    Kind::Policy,
                    format!("HTTP object export exceeded {MAX_EXPORTED_OBJECTS} files"),
                ));
            }
            let file_name = build_filename(self.protocol, &meta);
            let file = self.manifest.stage_sibling(OsStr::new(&file_name))?;
            let path = self.directory.join(&file_name).display().to_string();
            let request_method = meta
                .request_method
                .map(|value| String::from_utf8_lossy(value).into_owned());
            let request_uri = meta
                .request_target
                .map(|value| String::from_utf8_lossy(value).into_owned());
            self.active.insert(
                meta.message_index,
                ActiveObject {
                    path,
                    file_name,
                    stream: meta.stream,
                    http2_stream_id: meta.http2_stream_id,
                    request_method,
                    request_uri,
                    file,
                    bytes: 0,
                    pending: Vec::new(),
                },
            );
        }
        let active = self
            .active
            .get_mut(&meta.message_index)
            .expect("staged active object");
        active.write_bytes(bytes)?;
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    pub(crate) fn record_message(&mut self, meta: MessageMeta) -> Result<Option<String>, CliError> {
        let Some(mut active) = self.active.remove(&meta.message_index) else {
            return Ok(None);
        };
        active.flush()?;
        let path = active.path.clone();
        self.finished.push(FinishedObject {
            entry: ManifestObject {
                path: active.path,
                file_name: active.file_name,
                message_index: meta.message_index,
                stream: meta.stream,
                http2_stream_id: meta.http2_stream_id,
                method: meta.method.or(active.request_method),
                status: meta.status,
                uri: meta.uri.or(active.request_uri),
                content_type: meta.content_type,
                bytes: active.bytes,
                complete: meta.complete,
                message_status: meta.message_status,
            },
            file: active.file,
        });
        Ok(Some(path))
    }

    pub(crate) fn publish(mut self) -> Result<ExportedObjects, CliError> {
        let remaining = std::mem::take(&mut self.active);
        for (message_index, mut active) in remaining {
            active.flush()?;
            self.finished.push(FinishedObject {
                entry: ManifestObject {
                    path: active.path,
                    file_name: active.file_name,
                    message_index,
                    stream: active.stream,
                    http2_stream_id: active.http2_stream_id,
                    method: active.request_method,
                    status: None,
                    uri: active.request_uri,
                    content_type: None,
                    bytes: active.bytes,
                    complete: false,
                    message_status: "incomplete".to_owned(),
                },
                file: active.file,
            });
        }
        self.finished.sort_by_key(|item| item.entry.message_index);

        let mut objects = Vec::with_capacity(self.finished.len());
        let mut paths = Vec::with_capacity(self.finished.len());
        let mut staged = Vec::with_capacity(self.finished.len() + 1);
        for item in self.finished {
            paths.push(item.entry.path.clone());
            objects.push(item.entry);
            staged.push(((), item.file));
        }

        let manifest_path = self
            .directory
            .join(self.protocol.manifest_name())
            .display()
            .to_string();
        let exported = ExportedObjects {
            manifest: manifest_path,
            count: paths.len(),
            bytes: self.total_bytes,
            paths,
        };

        let manifest_body = Manifest {
            schema: self.protocol.manifest_schema(),
            objects,
        };
        let available = self
            .budget
            .get()
            .checked_sub(1)
            .ok_or_else(manifest_limit_error)?;
        let json_len = bounded_json_len(&manifest_body, available, PrettyFormatter::new())
            .map_err(|error| error.into_cli_error(manifest_limit_error))?;
        let remaining = available - json_len;
        let report_len = match self.format {
            Format::Json => bounded_pretty_field_len(
                &ExportedObjectsField {
                    exported_objects: &exported,
                },
                remaining,
            )
            .map_err(|error| error.into_cli_error(output_limit_error))?,
            Format::Ndjson => bounded_json_len(
                &ExportedObjectsField {
                    exported_objects: &exported,
                },
                remaining,
                CompactFormatter,
            )
            .map_err(|error| error.into_cli_error(output_limit_error))?,
            Format::Text => 0,
            other => other.unreachable(),
        };
        self.budget.set(remaining - report_len);

        let mut manifest_file = self.manifest;
        write_pretty_json_buffered(manifest_file.as_file_mut(), &manifest_body)
            .map_err(|error| CliError::caused(Kind::Io, &error))?;
        staged.push(((), manifest_file));

        crate::staged_output::publish_staged(
            staged,
            |(), _| (),
            |mut error, published| {
                if !published.is_empty() {
                    error.causes.push(format!(
                        "already published HTTP object files remain at {}",
                        published.join(", ")
                    ));
                }
                error
            },
        )?;

        Ok(exported)
    }

    fn charge(&self, bytes: usize) -> Result<(), CliError> {
        let next = self
            .budget
            .get()
            .checked_sub(bytes)
            .ok_or_else(output_limit_error)?;
        self.budget.set(next);
        Ok(())
    }
}

fn output_limit_error() -> CliError {
    CliError::new(
        Kind::Policy,
        "HTTP object export exceeds --max-application-output-bytes",
    )
}

fn manifest_limit_error() -> CliError {
    CliError::new(
        Kind::Policy,
        "HTTP object export manifest exceeds --max-application-output-bytes",
    )
}

pub(crate) fn build_filename(protocol: Protocol, meta: &ChunkMeta<'_>) -> String {
    let raw = meta
        .content_disposition
        .and_then(extract_content_disposition_filename)
        .or_else(|| meta.request_target.and_then(extract_target_basename));
    let sanitized = raw
        .as_deref()
        .map(sanitize_basename)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| FALLBACK_BASENAME.to_owned());
    match meta.http2_stream_id {
        Some(h2_stream) => format!(
            "{}-tcp{}-s{}-msg{}-{}",
            protocol.prefix(),
            meta.stream,
            h2_stream,
            meta.message_index,
            sanitized,
        ),
        None => format!(
            "{}-tcp{}-msg{}-{}",
            protocol.prefix(),
            meta.stream,
            meta.message_index,
            sanitized,
        ),
    }
}

fn extract_content_disposition_filename(header: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(header);
    let mut fallback = None;
    for part in split_disposition_params(&text).into_iter().skip(1) {
        let Some((raw_key, raw_value)) = part.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        if key.eq_ignore_ascii_case("filename*") {
            let encoded = value
                .splitn(3, '\'')
                .nth(2)
                .unwrap_or(value)
                .trim_matches('"');
            let decoded = percent_decode(encoded.as_bytes());
            if !decoded.is_empty() {
                return Some(String::from_utf8_lossy(&decoded).into_owned());
            }
        } else if key.eq_ignore_ascii_case("filename") && fallback.is_none() {
            let unquoted = unquote_disposition_value(value);
            if !unquoted.is_empty() {
                fallback = Some(unquoted);
            }
        }
    }
    fallback
}

fn split_disposition_params(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, ch) in text.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ';' {
            parts.push(&text[start..index]);
            start = index + 1;
        }
    }
    parts.push(&text[start..]);
    parts
}

fn unquote_disposition_value(value: &str) -> String {
    if let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    value.to_owned()
}

fn extract_target_basename(target: &[u8]) -> Option<String> {
    let end = target
        .iter()
        .position(|b| matches!(*b, b'?' | b'#'))
        .unwrap_or(target.len());
    let mut path = &target[..end];
    if let Some(scheme_pos) = path.windows(3).position(|w| w == b"://") {
        let after_scheme = &path[scheme_pos + 3..];
        let slash = after_scheme.iter().position(|b| *b == b'/')?;
        path = &after_scheme[slash..];
    }
    let decoded = percent_decode(path);
    let text = String::from_utf8_lossy(&decoded);
    text.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty() && *segment != "." && *segment != "..")
        .map(str::to_owned)
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index] == b'%'
            && index + 2 < input.len()
            && let (Some(hi), Some(lo)) = (hex_val(input[index + 1]), hex_val(input[index + 2]))
        {
            out.push((hi << 4) | lo);
            index += 3;
            continue;
        }
        out.push(input[index]);
        index += 1;
    }
    out
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn sanitize_basename(candidate: &str) -> String {
    let component = candidate
        .rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty() && *segment != "." && *segment != "..")
        .unwrap_or("");
    let mut cleaned = String::with_capacity(component.len().min(MAX_BASENAME_LEN));
    let mut prev_underscore = false;
    for byte in component.bytes() {
        let safe = byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_');
        if safe {
            cleaned.push(char::from(byte));
            prev_underscore = byte == b'_';
        } else if !prev_underscore && !cleaned.is_empty() {
            cleaned.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '_' || c == '-');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return String::new();
    }
    if trimmed.len() <= MAX_BASENAME_LEN {
        return trimmed.to_owned();
    }
    if let Some(dot) = trimmed.rfind('.') {
        let ext = &trimmed[dot..];
        if ext.len() > 1 && ext.len() <= 12 {
            let stem_len = MAX_BASENAME_LEN - ext.len();
            let stem = trimmed[..stem_len].trim_end_matches(['.', '_', '-']);
            if !stem.is_empty() {
                return format!("{stem}{ext}");
            }
        }
    }
    trimmed[..MAX_BASENAME_LEN]
        .trim_end_matches(['.', '_', '-'])
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_for(
        protocol: Protocol,
        h2: Option<u32>,
        target: Option<&[u8]>,
        disposition: Option<&[u8]>,
    ) -> String {
        build_filename(
            protocol,
            &ChunkMeta {
                message_index: 2,
                stream: 1,
                http2_stream_id: h2,
                request_method: None,
                request_target: target,
                content_disposition: disposition,
            },
        )
    }

    #[test]
    fn prefers_content_disposition_over_target() {
        let name = name_for(
            Protocol::Http1,
            None,
            Some(b"/download?id=42"),
            Some(br#"attachment; filename="report-2026.pdf""#),
        );
        assert_eq!(name, "http-tcp1-msg2-report-2026.pdf");
    }

    #[test]
    fn decodes_rfc5987_filename_star() {
        let name = name_for(
            Protocol::Http2,
            Some(3),
            Some(b"/api/file"),
            Some(b"attachment; filename=\"fallback.bin\"; filename*=UTF-8''invoice%20final.csv"),
        );
        assert_eq!(name, "http2-tcp1-s3-msg2-invoice_final.csv");
    }

    #[test]
    fn preserves_quoted_filenames_containing_semicolons_and_escapes() {
        assert_eq!(
            name_for(
                Protocol::Http1,
                None,
                Some(b"/fallback.bin"),
                Some(br#"attachment; filename="report;final.txt""#),
            ),
            "http-tcp1-msg2-report_final.txt"
        );
        assert_eq!(
            name_for(
                Protocol::Http1,
                None,
                Some(b"/fallback.bin"),
                Some(br#"attachment; note="a;b"; filename="part1\";part2.csv""#),
            ),
            "http-tcp1-msg2-part1_part2.csv"
        );
        assert_eq!(
            name_for(
                Protocol::Http1,
                None,
                Some(b"/fallback.bin"),
                Some(br#"attachment; filename="a\\"; filename*=UTF-8''real%3Bname.pdf"#),
            ),
            "http-tcp1-msg2-real_name.pdf"
        );
    }

    #[test]
    fn neutralizes_traversal_separators_nulls_and_controls() {
        for malicious in [
            b"../../../etc/passwd".as_slice(),
            b"..\\..\\windows\\system32\\cmd.exe".as_slice(),
            b"/%2e%2e/%2e%2e/secret\x00.txt".as_slice(),
            b"/dir/\x01\x1f\x7f..".as_slice(),
            b"/..".as_slice(),
            b"/".as_slice(),
        ] {
            let name = name_for(Protocol::Http1, None, Some(malicious), None);
            assert!(!name.contains('/'), "{name}");
            assert!(!name.contains('\\'), "{name}");
            assert!(!name.contains(".."), "{name}");
            assert!(!name.contains('\0'), "{name}");
            assert!(name.bytes().all(|b| b.is_ascii_graphic()), "{name}");
            assert!(name.starts_with("http-tcp1-msg2-"), "{name}");
        }
    }
}
