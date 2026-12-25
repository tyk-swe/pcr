// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;
use std::io::{self, Write};

use packetcraftr_core::budget::Interrupted;
use packetcraftr_core::error::Kind;

use super::format::{
    HEX_DUMP_ROW_BYTES, Node, format_labeled_value, format_value, write_hex_dump_row,
};
use super::sanitize::{terminal_document, terminal_safe};
use super::style::{style_document, style_summary_line, style_warning_line};
use crate::errors::CliError;
use crate::invocation::{Invocation, Presentation};
use crate::output::stream::BATCH_BYTES;

#[derive(Debug)]
pub(crate) enum WriteError {
    Interrupted(Interrupted),
    Write(io::Error),
}

impl From<WriteError> for CliError {
    fn from(error: WriteError) -> Self {
        match error {
            WriteError::Interrupted(interrupted) => Self::classified(interrupted),
            WriteError::Write(source) => Self::text_stdout("write stdout failed", &source),
        }
    }
}

pub(crate) fn write_stdout_line(
    invocation: &Invocation,
    arguments: fmt::Arguments<'_>,
) -> Result<(), CliError> {
    Ok(try_write_stdout_line(invocation, arguments)?)
}

pub(crate) fn try_write_stdout_line(
    invocation: &Invocation,
    arguments: fmt::Arguments<'_>,
) -> Result<(), WriteError> {
    write_rendered(invocation, &terminal_safe(&arguments.to_string()))
}

pub(crate) fn push_stdout_line(block: &mut String, line: &str) {
    block.push_str(&terminal_safe(line));
    block.push('\n');
}

/// Writes lines from [`push_stdout_line`] with one interruption check and flush.
pub(crate) fn write_stdout_block(invocation: &Invocation, block: &str) -> Result<(), CliError> {
    if block.is_empty() {
        return Ok(());
    }
    Ok(write_rendered(invocation, block)?)
}

pub(crate) fn write_warning(
    invocation: &Invocation,
    arguments: fmt::Arguments<'_>,
) -> Result<(), CliError> {
    Ok(write_rendered(
        invocation,
        &style_warning_line(&terminal_safe(&arguments.to_string())),
    )?)
}

pub(crate) fn write_summary_line(
    invocation: &Invocation,
    arguments: fmt::Arguments<'_>,
) -> Result<(), CliError> {
    Ok(write_rendered(
        invocation,
        &style_summary_line(&terminal_safe(&arguments.to_string())),
    )?)
}

pub(crate) fn emit_stdout_document(invocation: &Invocation, message: &str) -> Result<(), CliError> {
    Ok(write_rendered(
        invocation,
        &style_document(&terminal_document(message)),
    )?)
}

pub(crate) fn write_hex_dump(
    invocation: &Invocation,
    bytes: &[u8],
    indent: &str,
) -> Result<(), CliError> {
    Ok(try_write_hex_dump(invocation, bytes, indent)?)
}

pub(crate) fn try_write_hex_dump(
    invocation: &Invocation,
    bytes: &[u8],
    indent: &str,
) -> Result<(), WriteError> {
    write_hex_dump_with(bytes, indent, |chunk| write_rendered(invocation, chunk))
}

fn write_hex_dump_with<E>(
    bytes: &[u8],
    indent: &str,
    mut write_chunk: impl FnMut(&str) -> Result<(), E>,
) -> Result<(), E> {
    if bytes.is_empty() {
        return Ok(());
    }
    let safe_indent = terminal_safe(indent);
    let row_width = safe_indent.len() + 80;
    let estimated = bytes
        .len()
        .div_ceil(HEX_DUMP_ROW_BYTES)
        .saturating_mul(row_width);
    let mut chunk = String::with_capacity(estimated.min(BATCH_BYTES + row_width));
    for (row_index, row) in bytes.chunks(HEX_DUMP_ROW_BYTES).enumerate() {
        write_hex_dump_row(
            &mut chunk,
            row_index * HEX_DUMP_ROW_BYTES,
            row,
            &safe_indent,
        );
        chunk.push('\n');
        if chunk.len() >= BATCH_BYTES {
            write_chunk(&chunk)?;
            chunk.clear();
        }
    }
    if !chunk.is_empty() {
        write_chunk(&chunk)?;
    }
    Ok(())
}

pub(crate) fn write_labeled_value(
    invocation: &Invocation,
    key: &str,
    value: &serde_json::Value,
    indent: usize,
) -> Result<(), CliError> {
    let text = Node::of(value)
        .map(|value| format_labeled_value(key, &value, indent))
        .map_err(|error| CliError::new(Kind::Internal, format!("cannot render {key}: {error}")))?;
    emit_stdout_document(invocation, &text)
}

pub(crate) fn write_details(
    invocation: &Invocation,
    presentation: Presentation,
    label: &str,
    value: &impl serde::Serialize,
) -> Result<(), CliError> {
    if !presentation.verbose {
        return Ok(());
    }
    let text = Node::of(value)
        .map(|value| format_value(&value, 1))
        .map_err(|error| {
            CliError::new(Kind::Internal, format!("cannot render {label}: {error}"))
        })?;
    write_stdout_line(invocation, format_args!("{label}:"))?;
    emit_stdout_document(invocation, &text)
}

/// Holds the human lines `run` writes and sends them to stdout a batch at a
/// time, flushing what is left even when `run` fails.
pub(crate) fn batched<T>(
    invocation: &Invocation,
    run: impl FnOnce(&Invocation) -> Result<T, CliError>,
) -> Result<T, CliError> {
    batch(invocation, run, buffered_styled_stdout)
}

pub(crate) fn batched_raw<T>(
    invocation: &Invocation,
    run: impl FnOnce(&Invocation) -> Result<T, CliError>,
) -> Result<T, CliError> {
    batch(invocation, run, || io::stdout().lock())
}

fn batch<T, W: Write>(
    invocation: &Invocation,
    run: impl FnOnce(&Invocation) -> Result<T, CliError>,
    stdout: impl FnOnce() -> W,
) -> Result<T, CliError> {
    let invocation = invocation.with_stdout_batch();
    let result = run(&invocation);
    let mut pending = invocation.stdout_batch().expect("batch installed");
    let flushed = write_batch(&mut pending, stdout());
    let value = result?;
    flushed.map_err(|source| CliError::text_stdout("write stdout failed", &source))?;
    Ok(value)
}

pub(crate) fn write_raw_line(invocation: &Invocation, bytes: &[u8]) -> Result<(), CliError> {
    write_raw_line_to(invocation, bytes, || io::stdout().lock())
}

fn write_raw_line_to<W: Write>(
    invocation: &Invocation,
    bytes: &[u8],
    stdout: impl FnOnce() -> W,
) -> Result<(), CliError> {
    let Some(mut pending) = invocation.stdout_batch() else {
        let mut stdout = stdout();
        return stdout
            .write_all(bytes)
            .and_then(|()| stdout.flush())
            .map_err(|source| CliError::text_stdout("write stdout failed", &source));
    };
    pending.extend_from_slice(bytes);
    if pending.len() >= BATCH_BYTES {
        write_batch(&mut pending, stdout())
            .map_err(|source| CliError::text_stdout("write stdout failed", &source))?;
    }
    Ok(())
}

pub(super) fn write_rendered(invocation: &Invocation, rendered: &str) -> Result<(), WriteError> {
    invocation
        .check_interrupted()
        .map_err(WriteError::Interrupted)?;
    let written = match invocation.stdout_batch() {
        None => write_terminated(&mut styled_stdout(), rendered),
        Some(mut pending) => hold_line(&mut pending, rendered, buffered_styled_stdout),
    };
    written.map_err(WriteError::Write)
}

fn hold_line<W: Write>(
    pending: &mut Vec<u8>,
    rendered: &str,
    stdout: impl FnOnce() -> W,
) -> io::Result<()> {
    write_terminated(pending, rendered)?;
    if pending.len() < BATCH_BYTES {
        return Ok(());
    }
    write_batch(pending, stdout())
}

fn write_batch(pending: &mut Vec<u8>, mut stdout: impl Write) -> io::Result<()> {
    let written = stdout.write_all(pending).and_then(|()| stdout.flush());
    pending.clear();
    written
}

fn stdout_color_choice() -> anstream::ColorChoice {
    static CHOICE: std::sync::LazyLock<anstream::ColorChoice> =
        std::sync::LazyLock::new(|| anstream::stdout().current_choice());
    *CHOICE
}

fn styled_stdout() -> anstream::AutoStream<io::StdoutLock<'static>> {
    anstream::AutoStream::new(io::stdout(), stdout_color_choice()).lock()
}

fn buffered_styled_stdout() -> anstream::AutoStream<Box<dyn Write>> {
    let choice = anstream::AutoStream::new(io::stdout(), stdout_color_choice()).current_choice();
    let writer: Box<dyn Write> = Box::new(io::BufWriter::with_capacity(
        BATCH_BYTES * 2,
        io::stdout().lock(),
    ));
    anstream::AutoStream::new(writer, choice)
}

pub(super) fn write_terminated(writer: &mut impl Write, rendered: &str) -> io::Result<()> {
    writer.write_all(rendered.as_bytes())?;
    if !rendered.ends_with('\n') {
        writer.write_all(b"\n")?;
    }
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_lines_reach_stdout_in_order_once_a_batch_fills() {
        let line = "x".repeat(99);
        let lines = BATCH_BYTES / 100;
        let mut pending = Vec::new();
        let mut written = Vec::new();
        for _ in 0..lines - 1 {
            hold_line(&mut pending, &line, || &mut written).unwrap();
        }
        assert!(written.is_empty());
        for _ in 0..lines {
            hold_line(&mut pending, &line, || &mut written).unwrap();
        }
        assert!(written.len() >= BATCH_BYTES);
        assert!(pending.len() < BATCH_BYTES);
        written.extend_from_slice(&pending);
        assert_eq!(
            written,
            format!("{line}\n").repeat(2 * lines - 1).into_bytes()
        );

        let mut pending = Vec::new();
        let mut written = Vec::new();
        let exactly_full = "x".repeat(BATCH_BYTES - 1);
        hold_line(&mut pending, &exactly_full, || &mut written).unwrap();
        assert_eq!(written.len(), BATCH_BYTES);
        assert!(pending.is_empty());
    }

    #[test]
    fn hex_dump_streams_in_bounded_chunks_matching_full_format() {
        let payload: Vec<u8> = (0..65_536usize).map(|index| (index % 256) as u8).collect();
        let mut pending = Vec::new();
        let mut written = Vec::new();
        let mut chunks = 0usize;
        let mut max_chunk = 0usize;
        let mut max_pending_capacity = 0usize;

        write_hex_dump_with(&payload, "  ", |chunk| -> io::Result<()> {
            chunks += 1;
            max_chunk = max_chunk.max(chunk.len());
            hold_line(&mut pending, chunk, || &mut written)?;
            max_pending_capacity = max_pending_capacity.max(pending.capacity());
            Ok(())
        })
        .unwrap();
        write_batch(&mut pending, &mut written).unwrap();

        assert!(chunks > 1, "expected multi-chunk streaming, got {chunks}");
        assert!(
            max_chunk < BATCH_BYTES + 256,
            "chunk size {max_chunk} exceeded streaming bound"
        );
        assert!(
            max_pending_capacity < 4 * BATCH_BYTES,
            "batch buffer grew to {max_pending_capacity} bytes"
        );
        let expected = format!(
            "{}\n",
            super::super::format::format_hex_dump(&payload, "  ")
        );
        assert_eq!(String::from_utf8(written).unwrap(), expected);
    }

    #[test]
    fn hex_dump_escapes_indent_and_skips_empty_payload() {
        let mut calls = 0usize;
        write_hex_dump_with(&[], "  ", |_| -> io::Result<()> {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 0);

        let mut output = String::new();
        write_hex_dump_with(b"Hi", "  \n\u{1b}[31m", |chunk| -> io::Result<()> {
            output.push_str(chunk);
            Ok(())
        })
        .unwrap();
        assert_eq!(output.lines().count(), 1);
        assert!(output.starts_with("  \\n\\u{1b}[31m0000  48 69"));
    }

    struct FailingWriter(io::ErrorKind);

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "injected write error"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(self.0, "injected flush error"))
        }
    }

    fn text_invocation() -> Invocation {
        Invocation::new(
            crate::output::contract::Format::Text,
            crate::invocation::StreamEncoder::unattributed(io::sink()),
            None,
            Default::default(),
            None,
        )
    }

    #[test]
    fn stdout_write_errors_distinguish_broken_pipe_from_other_io() {
        for (kind, expect_broken_pipe, expected_code) in [
            (
                io::ErrorKind::BrokenPipe,
                true,
                crate::code::IoStdoutBrokenPipe,
            ),
            (io::ErrorKind::Other, false, crate::code::IoStdout),
        ] {
            let direct = CliError::from(WriteError::Write(io::Error::new(kind, "write failed")));
            assert_eq!(direct.is_broken_pipe(), expect_broken_pipe);
            assert_eq!(direct.classification.code, expected_code);

            let invocation = text_invocation();
            let batched = batch(
                &invocation,
                |batched| write_stdout_line(batched, format_args!("hello")),
                || FailingWriter(kind),
            )
            .unwrap_err();
            assert_eq!(batched.is_broken_pipe(), expect_broken_pipe);
            assert_eq!(batched.classification.code, expected_code);

            let raw_unbatched =
                write_raw_line_to(&invocation, b"row\n", || FailingWriter(kind)).unwrap_err();
            assert_eq!(raw_unbatched.is_broken_pipe(), expect_broken_pipe);

            let raw_batched_invocation = invocation.with_stdout_batch();
            let full_row = vec![b'a'; BATCH_BYTES];
            let raw_batched =
                write_raw_line_to(&raw_batched_invocation, &full_row, || FailingWriter(kind))
                    .unwrap_err();
            assert_eq!(raw_batched.is_broken_pipe(), expect_broken_pipe);
        }
    }
}
