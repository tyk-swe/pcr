// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::{
    Context, DEFAULT_MAX_FILTER_BYTES, Error, Limits, Requirements,
    ast::{Op, Predicate},
    eval::{self, Evaluation},
    parser,
    path::{FieldRef, FieldSource, FrameField, LayerRead, Occurrence},
};
use crate::{field, registry::Registry};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellMeter {
    Json,
    Csv,
}

#[derive(Clone, Debug)]
pub struct Projection {
    columns: Vec<String>,
    fields: Vec<FieldRef>,
    requirements: Requirements,
}
fn invalid_field(source: Error) -> Error {
    Error::ProjectionField {
        source: Box::new(source),
    }
}

impl Projection {
    /// Compiles 1..=256 ordered columns under the shared 64 KiB path budget.
    pub fn compile<'a>(
        columns: impl IntoIterator<Item = &'a str>,
        registry: &Registry,
    ) -> Result<Self, Error> {
        let mut projection = Self {
            columns: Vec::new(),
            fields: Vec::new(),
            requirements: Requirements::default(),
        };
        let mut bytes = 0usize;
        for column in columns {
            if projection.fields.len() >= 256 {
                return Err(Error::ProjectionLimit {
                    field: "columns",
                    limit: 256,
                });
            }
            bytes = bytes
                .checked_add(column.len())
                .filter(|bytes| *bytes <= DEFAULT_MAX_FILTER_BYTES)
                .ok_or(Error::ProjectionLimit {
                    field: "field_path_bytes",
                    limit: DEFAULT_MAX_FILTER_BYTES,
                })?;
            let compiled = parser::compile(
                column,
                registry,
                &Limits {
                    max_terms: 1,
                    ..Default::default()
                },
            )
            .map_err(invalid_field)?;
            let not_one_field = || {
                invalid_field(Error::Syntax {
                    offset: 0,
                    message: "projection requires one field path per column".to_owned(),
                })
            };
            let [Op::Leaf(predicate)] = compiled.program.as_slice() else {
                return Err(not_one_field());
            };
            let Predicate::Bare { field, .. } = &**predicate else {
                return Err(not_one_field());
            };
            projection.columns.push(field.path.clone());
            projection.fields.push(field.clone());
            projection.requirements = projection.requirements.union(compiled.requirements);
        }
        if projection.fields.is_empty() {
            return Err(invalid_field(Error::Empty));
        }
        Ok(projection)
    }
    pub fn columns(&self) -> &[String] {
        &self.columns
    }
    pub fn requirements(&self) -> Requirements {
        self.requirements
    }

    pub(crate) fn selects_single_values(&self) -> impl Iterator<Item = bool> + '_ {
        self.fields.iter().map(|field| match &field.source {
            // Decoded facts: a cut-off capture decodes fewer layers, so the value read is a prefix.
            FieldSource::Frame(FrameField::Protocols | FrameField::LayerCount) => false,
            FieldSource::Frame(_) | FieldSource::Stream(_) => true,
            // A list selector or `#last` picks from what was decoded, so a cut-off capture may hide the real choice.
            FieldSource::Layer { read, .. } => match read {
                LayerRead::Selected { .. } => false,
                LayerRead::Nested { occurrence, .. } => {
                    matches!(occurrence, Some(Occurrence::Nth(_)))
                }
                LayerRead::Fields {
                    binding,
                    occurrence,
                    ..
                } => matches!(occurrence, Some(Occurrence::Nth(_))) && binding.fields().len() == 1,
            },
        })
    }

    pub(crate) fn single_columns(&self) -> Vec<Self> {
        self.columns
            .iter()
            .zip(&self.fields)
            .map(|(column, field)| Self {
                columns: vec![column.clone()],
                fields: vec![field.clone()],
                requirements: self.requirements,
            })
            .collect()
    }

    /// The ceiling counts compact JSON cell bytes (byte values encoded as hex).
    pub fn values(
        &self,
        context: &Context<'_>,
        max_bytes: usize,
    ) -> Result<Vec<Option<field::Value>>, Error> {
        self.values_metered(context, max_bytes, CellMeter::Json)
    }

    pub fn values_metered(
        &self,
        context: &Context<'_>,
        max_bytes: usize,
        meter: CellMeter,
    ) -> Result<Vec<Option<field::Value>>, Error> {
        let mut remaining = max_bytes;
        self.evaluate(&Evaluation::from(context), &mut remaining, meter)
    }

    pub(crate) fn values_with_budget(
        &self,
        context: &Context<'_>,
        remaining: &mut usize,
    ) -> Result<Vec<Option<field::Value>>, Error> {
        self.evaluate(&Evaluation::from(context), remaining, CellMeter::Json)
    }

    pub(super) fn evaluate(
        &self,
        context: &Evaluation<'_>,
        remaining: &mut usize,
        meter: CellMeter,
    ) -> Result<Vec<Option<field::Value>>, Error> {
        let max_bytes = *remaining;
        let limit = || Error::ProjectionLimit {
            field: "cell_bytes",
            limit: max_bytes,
        };
        let mut row = Vec::new();
        for field in &self.fields {
            let mut values = Vec::new();
            let mut exceeded = false;
            eval::each_value(context, field, |value| {
                let bytes = match meter {
                    CellMeter::Csv if values.is_empty() && !field.selects_all() => {
                        measure_csv(&value, *remaining)
                    }
                    CellMeter::Csv | CellMeter::Json => measure(&value, *remaining, 0),
                };
                let Some(bytes) = bytes else {
                    exceeded = true;
                    return true;
                };
                *remaining -= bytes;
                let mut value = value.into_owned();
                detach_bytes(&mut value);
                values.push(value);
                false
            });
            if exceeded {
                return Err(limit());
            }
            row.push(match values.len() {
                0 => {
                    // `[*]` reports the selected list itself, so a list that
                    // exists but is empty projects `[]`; only a field or layer
                    // that is absent reads as null.
                    if field.selects_all() && eval::selected_list_present(context, field) {
                        *remaining = remaining.checked_sub(2).ok_or_else(limit)?;
                        Some(field::Value::List(values))
                    } else {
                        let missing_bytes = match meter {
                            CellMeter::Json => 4,
                            CellMeter::Csv => 0,
                        };
                        *remaining = remaining.checked_sub(missing_bytes).ok_or_else(limit)?;
                        None
                    }
                }
                // `[*]` always reports a list, so a one-element list does not read as a bare value.
                1 if !field.selects_all() => values.pop(),
                _ => {
                    *remaining = remaining.checked_sub(values.len() + 1).ok_or_else(limit)?;
                    Some(field::Value::List(values))
                }
            });
        }
        Ok(row)
    }
}

// A small decoded slice must not keep an entire source frame alive.
fn detach_bytes(value: &mut field::Value) {
    match value {
        field::Value::Bytes(bytes) => *bytes = bytes::Bytes::copy_from_slice(bytes),
        field::Value::List(values) => values.iter_mut().for_each(detach_bytes),
        field::Value::Object(values) => values.values_mut().for_each(detach_bytes),
        _ => {}
    }
}

fn string_size(value: &str) -> Option<usize> {
    value.bytes().try_fold(2usize, |total, byte| {
        total.checked_add(match byte {
            b'"' | b'\\' | 8 | 9 | 10 | 12 | 13 => 2,
            0..=31 => 6,
            _ => 1,
        })
    })
}

fn unsigned_len(value: u64) -> usize {
    value
        .checked_ilog10()
        .map_or(1, |digits| digits as usize + 1)
}

fn display_len(value: impl std::fmt::Display) -> usize {
    use std::fmt::Write;

    struct Counter(usize);
    impl std::fmt::Write for Counter {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            self.0 += text.len();
            Ok(())
        }
    }
    let mut counter = Counter(0);
    // A byte-counting sink cannot fail.
    let _ = write!(counter, "{value}");
    counter.0
}

fn csv_text_size(value: &str) -> Option<usize> {
    let mut needs_quotes = false;
    let mut quotes = 0usize;
    for byte in value.bytes() {
        match byte {
            b'"' => {
                needs_quotes = true;
                quotes += 1;
            }
            b',' | b'\r' | b'\n' => needs_quotes = true,
            _ => {}
        }
    }
    if needs_quotes {
        value.len().checked_add(2)?.checked_add(quotes)
    } else {
        Some(value.len())
    }
}

fn measure_csv(value: &field::Value, maximum: usize) -> Option<usize> {
    let bytes = match value {
        field::Value::Bool(value) => {
            if *value {
                4
            } else {
                5
            }
        }
        field::Value::Unsigned(value) => unsigned_len(*value),
        field::Value::Signed(value) => {
            unsigned_len(value.unsigned_abs()) + usize::from(value.is_negative())
        }
        field::Value::Ipv4(_) | field::Value::Ipv6(_) | field::Value::Mac(_) => display_len(value),
        field::Value::Text(value) => csv_text_size(value)?,
        field::Value::Bytes(value) => value.len().checked_mul(2)?,
        field::Value::List(_) | field::Value::Object(_) => return measure(value, maximum, 0),
    };
    (bytes <= maximum).then_some(bytes)
}

fn measure(value: &field::Value, maximum: usize, depth: usize) -> Option<usize> {
    if depth > 64 {
        return None;
    }
    let bytes = match value {
        field::Value::Bool(value) => {
            if *value {
                4
            } else {
                5
            }
        }
        field::Value::Unsigned(value) => unsigned_len(*value),
        field::Value::Signed(value) => {
            unsigned_len(value.unsigned_abs()) + usize::from(value.is_negative())
        }
        field::Value::Ipv4(_) | field::Value::Ipv6(_) | field::Value::Mac(_) => {
            display_len(value) + 2
        }
        field::Value::Text(value) => string_size(value)?,
        field::Value::Bytes(value) => value.len().checked_mul(2)?.checked_add(2)?,
        field::Value::List(values) => {
            let mut size = 2usize.checked_add(values.len().saturating_sub(1))?;
            for value in values {
                size = size.checked_add(measure(value, maximum.checked_sub(size)?, depth + 1)?)?;
            }
            size
        }
        field::Value::Object(values) => {
            let mut size = 2usize.checked_add(values.len().saturating_sub(1))?;
            for (key, value) in values {
                size = size.checked_add(string_size(key)?)?.checked_add(1)?;
                size = size.checked_add(measure(value, maximum.checked_sub(size)?, depth + 1)?)?;
            }
            size
        }
    };
    (bytes <= maximum).then_some(bytes)
}
