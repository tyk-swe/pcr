// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::io;

pub(crate) fn write_field<W: io::Write>(writer: &mut W, value: &str) -> io::Result<()> {
    if !value.contains([',', '"', '\r', '\n']) {
        return writer.write_all(value.as_bytes());
    }
    writer.write_all(b"\"")?;
    writer.write_all(value.replace('"', "\"\"").as_bytes())?;
    writer.write_all(b"\"")
}

pub(crate) fn record<S: AsRef<str>>(fields: &[S]) -> Vec<u8> {
    let mut buffer = Vec::new();
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            buffer.push(b',');
        }
        write_field(&mut buffer, field.as_ref()).expect("writing to a Vec cannot fail");
    }
    buffer.extend_from_slice(b"\r\n");
    buffer
}
