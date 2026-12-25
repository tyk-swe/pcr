// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io;

pub(crate) fn write_field<W: io::Write>(writer: &mut W, value: &str) -> io::Result<()> {
    if value.contains([',', '"', '\r', '\n']) {
        writer.write_all(b"\"")?;
        for (index, part) in value.split('"').enumerate() {
            if index != 0 {
                writer.write_all(b"\"\"")?;
            }
            writer.write_all(part.as_bytes())?;
        }
        writer.write_all(b"\"")?;
    } else {
        writer.write_all(value.as_bytes())?;
    }
    Ok(())
}

pub(crate) fn write_record<W: io::Write, S: AsRef<str>>(
    writer: &mut W,
    fields: &[S],
) -> io::Result<()> {
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            writer.write_all(b",")?;
        }
        write_field(writer, field.as_ref())?;
    }
    writer.write_all(b"\r\n")
}

pub(crate) fn record<S: AsRef<str>>(fields: &[S]) -> Vec<u8> {
    let mut buffer = Vec::new();
    write_record(&mut buffer, fields).expect("writing to Vec cannot fail");
    buffer
}
