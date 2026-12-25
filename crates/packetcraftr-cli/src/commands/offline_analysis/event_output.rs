// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::output::{contract::Format, stream::StreamRecord};
use crate::{
    errors::CliError,
    publication::{bounded_json_len, bounded_pretty_item_len},
    terminal::write_stdout_block,
};
use packetcraftr_core::error::Kind;
use serde::Serialize;
use std::cell::Cell;
use std::rc::Rc;

pub(crate) struct EventOutput<'a> {
    invocation: &'a crate::invocation::Invocation,
    remaining: Rc<Cell<usize>>,
}

impl<'a> EventOutput<'a> {
    pub(crate) fn new(invocation: &'a crate::invocation::Invocation, maximum: usize) -> Self {
        Self::with_budget(invocation, Rc::new(Cell::new(maximum)))
    }

    pub(crate) fn with_budget(
        invocation: &'a crate::invocation::Invocation,
        remaining: Rc<Cell<usize>>,
    ) -> Self {
        Self {
            invocation,
            remaining,
        }
    }

    pub(crate) fn emit<T: StreamRecord>(
        &mut self,
        value: T,
        retained: &mut Vec<T>,
        render_text: impl FnOnce(&crate::invocation::Invocation, &T) -> Result<(), CliError>,
    ) -> Result<(), CliError> {
        if self.format() == Format::Ndjson {
            return self.emit_ndjson(value);
        }
        let available = self.remaining.get();
        let bytes = bounded_json_len(&value, available, serde_json::ser::CompactFormatter)
            .map_err(|error| error.into_cli_error(limit_error))?;
        self.remaining.set(available - bytes);
        match self.format() {
            Format::Json => retained.push(value),
            Format::Ndjson => {
                unreachable!("NDJSON is emitted and charged in one serialization above")
            }
            Format::Text => render_text(self.invocation, &value)?,
            other => other.unreachable(),
        }
        Ok(())
    }

    pub(crate) fn format(&self) -> Format {
        self.invocation.format
    }

    pub(crate) fn emit_ndjson(&mut self, value: impl StreamRecord) -> Result<(), CliError> {
        let mut available = self.remaining.get();
        let result = self
            .invocation
            .output
            .emit_data_counted(value, Vec::new(), &mut available)
            .map_err(|error| crate::publication::metered_error(error, limit_error));
        self.remaining.set(available);
        result
    }

    pub(crate) fn retain_pretty_item<T: Serialize>(
        &mut self,
        value: T,
        retained: &mut Vec<T>,
        depth: usize,
    ) -> Result<(), CliError> {
        let available = self.remaining.get();
        let bytes = bounded_pretty_item_len(&value, available, depth, retained.is_empty())
            .map_err(|error| error.into_cli_error(limit_error))?;
        self.remaining.set(available - bytes);
        retained.push(value);
        Ok(())
    }

    pub(crate) fn emit_text(&mut self, block: &str) -> Result<(), CliError> {
        let next = self
            .remaining
            .get()
            .checked_sub(block.len())
            .ok_or_else(limit_error)?;
        self.remaining.set(next);
        write_stdout_block(self.invocation, block)
    }
}

fn limit_error() -> CliError {
    CliError::new(
        Kind::Policy,
        "application output exceeds --max-application-output-bytes",
    )
}

#[cfg(test)]
mod tests;
