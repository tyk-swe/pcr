// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Write as _;

use crate::output::envelope::Published;
use crate::output::{
    self,
    contract::{Command, Format},
    projection::{Cell, Row},
};
use crate::{
    errors::CliError,
    invocation::Invocation,
    publication::{BoundedJsonError, Limited, bounded_json_len, emit_published},
};
use packetcraftr_core::{
    self as core,
    filter::{Context, FrameEvaluation, Projection, Requirements},
};

pub(crate) const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_BYTES_HELP: &str =
    "Maximum encoded projection data bytes across all rows (excluding envelopes)";

pub(crate) struct Projector {
    projection: Projection,
    command: Command,
    sink: Sink,
    budget: Budget,
    count: u64,
}

enum Sink {
    Text { header_written: bool },
    Csv { header_written: bool },
    Json { rows: Vec<Row> },
    Ndjson,
}

struct Budget {
    remaining: usize,
    maximum: usize,
}

impl Budget {
    fn limit(&self) -> CliError {
        CliError::classified(core::filter::Error::ProjectionLimit {
            field: "projection_bytes",
            limit: self.maximum,
        })
    }

    fn error(&self, error: BoundedJsonError) -> CliError {
        error.into_cli_error(|| self.limit())
    }

    fn write_text_row(&mut self, invocation: &Invocation, row: &Row) -> Result<(), CliError> {
        let mut line = Limited::buffer(self.remaining);
        row.values
            .iter()
            .enumerate()
            .try_for_each(|(index, value)| {
                if index != 0 {
                    line.push(b"\t")?;
                }
                line.push_json(&value.as_ref().map(Cell))
            })
            .and_then(|()| line.push(b"\n"))
            .map_err(|error| self.error(error))?;
        let (bytes, remaining) = line.finish();
        self.remaining = remaining;
        crate::terminal::write_raw_line(invocation, &bytes)
    }

    fn write_csv_row(&mut self, invocation: &Invocation, row: &Row) -> Result<(), CliError> {
        let mut line = Limited::buffer(self.remaining);
        row.values
            .iter()
            .enumerate()
            .try_for_each(|(index, value)| {
                if index != 0 {
                    line.push(b",")?;
                }
                write_csv_cell(&mut line, value.as_ref())
            })
            .and_then(|()| line.push(b"\r\n"))
            .map_err(|error| self.error(error))?;
        let (bytes, remaining) = line.finish();
        self.remaining = remaining;
        crate::terminal::write_raw_line(invocation, &bytes)
    }
}

fn write_csv_cell(
    line: &mut Limited<Vec<u8>>,
    value: Option<&core::field::Value>,
) -> Result<(), BoundedJsonError> {
    let Some(value) = value else {
        return Ok(());
    };
    match value {
        core::field::Value::Bool(_)
        | core::field::Value::Unsigned(_)
        | core::field::Value::Signed(_)
        | core::field::Value::Bytes(_)
        | core::field::Value::Ipv4(_)
        | core::field::Value::Ipv6(_)
        | core::field::Value::Mac(_) => {
            write!(line, "{value}").map_err(|_| BoundedJsonError::Limit)
        }
        core::field::Value::Text(text) => {
            crate::publication::csv::write_field(line, text).map_err(|_| BoundedJsonError::Limit)
        }
        core::field::Value::List(_) | core::field::Value::Object(_) => {
            let mut json = Limited::buffer(line.remaining());
            json.push_json(&Cell(value))?;
            let (bytes, _) = json.finish();
            let text = std::str::from_utf8(&bytes).expect("serde_json emits UTF-8");
            crate::publication::csv::write_field(line, text).map_err(|_| BoundedJsonError::Limit)
        }
        _ => Err(BoundedJsonError::Serialize(serde::ser::Error::custom(
            "unsupported projected value type",
        ))),
    }
}

fn write_header(
    invocation: &Invocation,
    header_written: &mut bool,
    projection: &Projection,
) -> Result<(), CliError> {
    if !*header_written {
        let line = format!("{}\n", projection.columns().join("\t"));
        crate::terminal::write_raw_line(invocation, line.as_bytes())?;
        *header_written = true;
    }
    Ok(())
}

fn write_csv_header(
    invocation: &Invocation,
    header_written: &mut bool,
    projection: &Projection,
) -> Result<(), CliError> {
    if !*header_written {
        let line = crate::publication::csv::record(projection.columns());
        crate::terminal::write_raw_line(invocation, &line)?;
        *header_written = true;
    }
    Ok(())
}

impl Projector {
    pub(crate) fn prepare(
        columns: &[String],
        maximum: usize,
        registry: &core::registry::Registry,
        command: Command,
        format: Format,
    ) -> Result<Option<Self>, CliError> {
        if columns.is_empty() {
            return Ok(None);
        }
        let sink = match format {
            Format::Text => Sink::Text {
                header_written: false,
            },
            Format::Csv => Sink::Csv {
                header_written: false,
            },
            Format::Json => Sink::Json { rows: Vec::new() },
            Format::Ndjson => Sink::Ndjson,
            Format::Hex | Format::Raw | Format::Pcap | Format::PcapNg => {
                return Err(CliError::new(
                    core::error::Kind::Usage,
                    "--field requires text, JSON, CSV, or NDJSON output",
                ));
            }
        };
        let projection = Projection::compile(columns.iter().map(String::as_str), registry)
            .map_err(CliError::classified)?;
        Ok(Some(Self {
            projection,
            command,
            sink,
            budget: Budget {
                remaining: maximum,
                maximum,
            },
            count: 0,
        }))
    }

    pub(crate) fn requirements(&self) -> Requirements {
        self.projection.requirements()
    }

    pub(crate) fn emit(
        &mut self,
        source_frame: u64,
        context: &Context<'_>,
        invocation: &Invocation,
    ) -> Result<(), CliError> {
        let values = self
            .projection
            .values(context, self.budget.remaining)
            .map_err(CliError::classified)?;
        self.emit_values(source_frame, values, invocation)
    }

    pub(crate) fn emit_frame(
        &mut self,
        source_frame: u64,
        evaluation: &FrameEvaluation<'_>,
        invocation: &Invocation,
    ) -> Result<(), CliError> {
        let values = evaluation
            .values(&self.projection, self.budget.remaining)
            .map_err(|error| crate::filtering::frame_error(source_frame, error))?;
        self.emit_values(source_frame, values, invocation)
    }

    fn emit_values(
        &mut self,
        source_frame: u64,
        values: Vec<Option<core::field::Value>>,
        invocation: &Invocation,
    ) -> Result<(), CliError> {
        let row = Row::try_from((source_frame, values)).map_err(CliError::classified)?;
        match &mut self.sink {
            Sink::Text { header_written } => {
                write_header(invocation, header_written, &self.projection)?;
                self.budget.write_text_row(invocation, &row)?;
            }
            Sink::Csv { header_written } => {
                write_csv_header(invocation, header_written, &self.projection)?;
                self.budget.write_csv_row(invocation, &row)?;
            }
            Sink::Json { rows } => {
                let bytes = bounded_json_len(
                    &row,
                    self.budget.remaining,
                    serde_json::ser::CompactFormatter,
                )
                .map_err(|error| self.budget.error(error))?;
                self.budget.remaining -= bytes;
                rows.push(row);
            }
            Sink::Ndjson => {
                let event = || output::projection::RowEvent::from((&self.projection, &row));
                invocation
                    .output
                    .emit_data_counted(event(), Vec::new(), &mut self.budget.remaining)
                    .map_err(|error| match error {
                        output::stream::MeteredError::Encode(
                            error @ output::stream::EncodeError::RecordLimit { .. },
                        ) => {
                            // Preserve projection-limit precedence when both byte ceilings are exceeded
                            match bounded_json_len(
                                &event(),
                                self.budget.remaining,
                                serde_json::ser::CompactFormatter,
                            ) {
                                Ok(_) => CliError::from(error),
                                Err(error) => self.budget.error(error),
                            }
                        }
                        other => crate::publication::metered_error(other, || self.budget.limit()),
                    })?;
            }
        }
        self.count = self
            .count
            .checked_add(1)
            .ok_or_else(|| self.budget.limit())?;
        Ok(())
    }

    pub(crate) fn finish(
        self,
        invocation: &Invocation,
        frames_read: u64,
        captured_bytes_read: u64,
    ) -> Result<(), CliError> {
        let summary = output::projection::Complete::from((
            &self.projection,
            self.count,
            frames_read,
            captured_bytes_read,
        ));
        match self.sink {
            Sink::Text { mut header_written } => {
                write_header(invocation, &mut header_written, &self.projection)
            }
            Sink::Csv { mut header_written } => {
                write_csv_header(invocation, &mut header_written, &self.projection)
            }
            Sink::Json { rows } => emit_published(
                invocation,
                self.command,
                Published::new(
                    output::projection::Report::from((summary, rows)),
                    Vec::new(),
                ),
            ),
            Sink::Ndjson => invocation
                .output
                .complete_published(Published::new(summary, Vec::new()))
                .map_err(Into::into),
        }
    }
}

pub(crate) fn missing_fields_error() -> CliError {
    CliError::new(
        core::error::Kind::Usage,
        "this output format requires --field selections",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::invocation::StreamEncoder;
    use std::io;

    #[test]
    fn formats_without_a_row_shape_are_refused_before_any_frame_is_read() {
        let registry = core::protocol::builtin::registry();
        let prepare = |columns: &[String], format| {
            Projector::prepare(columns, 1024, &registry, Command::Dissect, format)
        };
        let columns = ["raw.bytes".to_owned()];
        for format in [Format::Text, Format::Json, Format::Csv, Format::Ndjson] {
            assert!(prepare(&columns, format).unwrap().is_some());
        }
        for format in [Format::Hex, Format::Raw, Format::Pcap, Format::PcapNg] {
            let error = prepare(&columns, format).err().unwrap();
            assert_eq!(error.classification.kind, core::error::Kind::Usage);
            assert!(prepare(&[], format).unwrap().is_none());
        }
    }

    fn parse_rfc4180_record(bytes: &[u8]) -> Vec<String> {
        let text = std::str::from_utf8(bytes).expect("valid UTF-8 CSV");
        let body = text.strip_suffix("\r\n").expect("CRLF record terminator");
        let mut cells = Vec::new();
        let mut chars = body.chars().peekable();
        loop {
            let mut cell = String::new();
            if chars.peek() == Some(&'"') {
                chars.next();
                loop {
                    match chars.next().expect("closing quote") {
                        '"' if chars.peek() == Some(&'"') => {
                            chars.next();
                            cell.push('"');
                        }
                        '"' => break,
                        other => cell.push(other),
                    }
                }
                cells.push(cell);
                match chars.next() {
                    Some(',') => continue,
                    None => break,
                    Some(other) => panic!("unexpected character after quoted field: {other:?}"),
                }
            } else {
                while let Some(&ch) = chars.peek() {
                    if ch == ',' {
                        break;
                    }
                    assert!(
                        !matches!(ch, '"' | '\r' | '\n'),
                        "unquoted special char {ch:?}"
                    );
                    cell.push(ch);
                    chars.next();
                }
                cells.push(cell);
                match chars.next() {
                    Some(',') => continue,
                    None => break,
                    Some(other) => panic!("unexpected delimiter: {other:?}"),
                }
            }
        }
        cells
    }

    #[test]
    fn csv_row_encoding_handles_missing_scalar_escaped_and_composite_values() {
        use std::collections::BTreeMap;
        use std::net::{Ipv4Addr, Ipv6Addr};

        let mut object = BTreeMap::new();
        object.insert("k".to_owned(), core::field::Value::from("v\"1"));
        object.insert("n".to_owned(), core::field::Value::Unsigned(2));
        let row = Row::try_from((
            1,
            vec![
                None,
                Some(core::field::Value::Bool(true)),
                Some(core::field::Value::Unsigned(42)),
                Some(core::field::Value::Signed(-7)),
                Some(core::field::Value::from("plain")),
                Some(core::field::Value::from("a,b\"c\r\nd")),
                Some(core::field::Value::from(vec![0xde, 0xad, 0x0b, 0xef])),
                Some(core::field::Value::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
                Some(core::field::Value::Ipv6(Ipv6Addr::new(
                    0x2001, 0x0db8, 0, 0, 0, 0, 0, 1,
                ))),
                Some(core::field::Value::Mac([
                    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                ])),
                Some(core::field::Value::List(vec![
                    core::field::Value::from("a,b"),
                    core::field::Value::Unsigned(1),
                    core::field::Value::from(vec![0xab]),
                ])),
                Some(core::field::Value::Object(object)),
            ],
        ))
        .unwrap();

        let invocation = Invocation::new(
            Format::Csv,
            StreamEncoder::new(Command::Read, io::sink()),
            None,
            Default::default(),
            None,
        )
        .with_stdout_batch();
        let mut budget = Budget {
            remaining: 4096,
            maximum: 4096,
        };
        budget.write_csv_row(&invocation, &row).unwrap();
        let bytes = invocation.stdout_batch().unwrap().clone();
        assert_eq!(4096 - budget.remaining, bytes.len());
        assert_eq!(
            parse_rfc4180_record(&bytes),
            vec![
                "",
                "true",
                "42",
                "-7",
                "plain",
                "a,b\"c\r\nd",
                "dead0bef",
                "192.0.2.1",
                "2001:db8::1",
                "00:11:22:33:44:55",
                r#"["a,b",1,"ab"]"#,
                r#"{"k":"v\"1","n":2}"#,
            ]
        );
    }

    #[test]
    fn csv_budget_enforces_exact_encoded_byte_limit_including_quoting() {
        let row = Row::try_from((
            1,
            vec![
                Some(core::field::Value::from("a,b")),
                Some(core::field::Value::List(vec![
                    core::field::Value::from("x"),
                    core::field::Value::Unsigned(1),
                ])),
            ],
        ))
        .unwrap();
        // Encoded row: `"a,b","[""x"",1]"\r\n` = 19 bytes.
        let expected = b"\"a,b\",\"[\"\"x\"\",1]\"\r\n";
        let exact = expected.len();

        let invocation = Invocation::new(
            Format::Csv,
            StreamEncoder::new(Command::Read, io::sink()),
            None,
            Default::default(),
            None,
        )
        .with_stdout_batch();
        let mut budget = Budget {
            remaining: exact,
            maximum: exact,
        };
        budget.write_csv_row(&invocation, &row).unwrap();
        assert_eq!(budget.remaining, 0);
        assert_eq!(invocation.stdout_batch().unwrap().as_slice(), expected);

        let mut tight = Budget {
            remaining: exact - 1,
            maximum: exact - 1,
        };
        let error = tight.write_csv_row(&invocation, &row).unwrap_err();
        assert_eq!(
            error.classification.code,
            core::error::Code::PolicyProjectionLimit
        );
    }

    #[test]
    fn csv_projector_emits_header_only_when_zero_frames_match() {
        let registry = core::protocol::builtin::registry();
        let projector = Projector::prepare(
            &["frame.number".to_owned(), "raw.bytes".to_owned()],
            1,
            &registry,
            Command::Read,
            Format::Csv,
        )
        .unwrap()
        .unwrap();
        let invocation = Invocation::new(
            Format::Csv,
            StreamEncoder::new(Command::Read, io::sink()),
            None,
            Default::default(),
            None,
        )
        .with_stdout_batch();
        projector.finish(&invocation, 0, 0).unwrap();
        assert_eq!(
            invocation.stdout_batch().unwrap().as_slice(),
            b"frame.number,raw.bytes\r\n"
        );
    }

    #[test]
    fn projection_limit_precedes_record_limit_only_when_the_payload_exceeds_both() {
        let record_limit = output::stream::MAX_RECORD_BYTES;
        let registry = core::protocol::builtin::registry();
        let frame = core::frame::Frame::new(
            None,
            core::frame::LinkType(147),
            vec![0; record_limit / 2 - 1],
        )
        .unwrap();
        let decoder =
            core::filter::FrameDecoder::new(registry.clone(), None, record_limit).unwrap();
        let decoded = decoder.decode(&frame).unwrap();
        let context = Context::frame(&decoded, 1);
        for (maximum, expected) in [
            (record_limit, core::error::Code::PolicyProjectionLimit),
            (record_limit * 2, crate::code::IoOutputRecordLimit),
        ] {
            let mut projector = Projector::prepare(
                &["raw.bytes".to_owned()],
                maximum,
                &registry,
                Command::Dissect,
                Format::Ndjson,
            )
            .unwrap()
            .unwrap();
            let invocation = Invocation::new(
                Format::Ndjson,
                StreamEncoder::new(Command::Dissect, io::sink()),
                None,
                Default::default(),
                None,
            );
            let error = projector.emit(1, &context, &invocation).unwrap_err();
            assert_eq!(error.classification.code, expected);
        }
    }
}
