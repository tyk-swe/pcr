// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

//! Shared OSPF header layout, framing, checksum, neighbor, LSA, and opaque body
//! helpers for versions 2 and 3.

use crate::codec::{EncodeContext, Error};
use crate::protocol::common::structured::member;
use crate::protocol::common::{invalid, unsupported};
use crate::protocol::message::{
    MAX_RECORDS, Reader, Records, Writer, checksum_value, data, number, record,
};
use bytes::Bytes;

use crate::field;
use crate::layout::{ByteRange, FieldLayout};

pub(crate) const NEIGHBORS: &[crate::layer::FieldSchema] =
    &[member("router_id", field::Kind::Unsigned, &[])];
pub(crate) const LSAS: &[crate::layer::FieldSchema] = &[
    member("header", field::Kind::Bytes, &[]),
    member("body", field::Kind::Bytes, &[]),
];

pub(crate) struct Header<'a> {
    pub(crate) version: u8,
    pub(crate) packet_type: u8,
    pub(crate) len: usize,
    pub(crate) router_id: u32,
    pub(crate) area_id: u32,
    pub(crate) checksum: &'a field::WireValue<u16>,
}

pub(crate) struct ParsedHeader {
    pub(crate) packet_type: u8,
    pub(crate) len: usize,
    pub(crate) router_id: u32,
    pub(crate) area_id: u32,
    pub(crate) checksum: field::WireValue<u16>,
}

#[derive(Default)]
pub(crate) struct ParsedBody {
    pub(crate) neighbors: Records,
    pub(crate) lsas: Records,
    pub(crate) data: Bytes,
}

pub(crate) fn header_layout(b: &[u8]) -> Vec<FieldLayout> {
    let mut fields = Vec::new();
    if 2 <= b.len() {
        fields.push(FieldLayout {
            index: 0,
            range: ByteRange::new(1, 2),
        });
    }
    if 8 <= b.len() {
        fields.push(FieldLayout {
            index: 1,
            range: ByteRange::new(4, 8),
        });
    }
    if 12 <= b.len() {
        fields.push(FieldLayout {
            index: 2,
            range: ByteRange::new(8, 12),
        });
    }
    if 14 <= b.len() {
        fields.push(FieldLayout {
            index: 3,
            range: ByteRange::new(12, 14),
        });
    }
    fields
}

pub(crate) fn encode_body(
    name: &'static str,
    c: &EncodeContext<'_>,
    packet_type: u8,
    neighbors: &Records,
    lsas: &Records,
    data: &[u8],
    encode_hello: impl FnOnce(&mut Writer) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    let mut p = Writer::new(name, c.remaining_packet_bytes);
    match packet_type {
        1 => {
            encode_hello(&mut p)?;
            encode_neighbors(&mut p, neighbors, name)?;
        }
        4 | 5 => encode_lsas(&mut p, lsas, packet_type, name)?,
        2 | 3 => p.put(data)?,
        _ => return Err(unsupported(name, "unknown packet type")),
    }
    Ok(p.bytes)
}

pub(crate) fn encode_packet(
    name: &'static str,
    header: &Header<'_>,
    body: &[u8],
    c: &EncodeContext<'_>,
    encode_tail: impl FnOnce(&mut Writer) -> Result<(), Error>,
    expected_checksum: impl FnOnce(&[u8]) -> Result<u16, Error>,
) -> Result<Writer, Error> {
    let mut w = Writer::new(name, c.remaining_packet_bytes);
    w.u8(header.version)?;
    w.u8(header.packet_type)?;
    w.u16(u16::try_from(header.len).map_err(|_| invalid(name, "packet too long"))?)?;
    w.u32(header.router_id)?;
    w.u32(header.area_id)?;
    w.u16(0)?;
    encode_tail(&mut w)?;
    w.put(body)?;
    let expected = expected_checksum(&w.bytes)?;
    let sum = checksum_value(name, header.checksum, expected, c)?;
    w.bytes[12..14].copy_from_slice(&sum.to_be_bytes());
    Ok(w)
}

pub(crate) fn parse_header(
    r: &mut Reader<'_>,
    version: u8,
    valid_len: impl FnOnce(usize) -> bool,
) -> Result<ParsedHeader, Error> {
    if r.u8()? != version {
        return Err(unsupported(r.name, "wrong OSPF version"));
    }
    let packet_type = r.u8()?;
    let len = usize::from(r.u16()?);
    if !valid_len(len) {
        return Err(invalid(r.name, "packet length mismatch"));
    }
    Ok(ParsedHeader {
        packet_type,
        len,
        router_id: r.u32()?,
        area_id: r.u32()?,
        checksum: field::WireValue::Exact(r.u16()?),
    })
}

pub(crate) fn verify_checksum(valid: bool, name: &'static str) -> Result<(), Error> {
    if valid {
        Ok(())
    } else {
        Err(invalid(name, "OSPF checksum mismatch"))
    }
}

pub(crate) fn parse_body(
    r: &mut Reader<'_>,
    packet_type: u8,
    dd_minimum: usize,
    parse_hello: impl FnOnce(&mut Reader<'_>) -> Result<(), Error>,
) -> Result<ParsedBody, Error> {
    let mut body = ParsedBody::default();
    match packet_type {
        1 => {
            parse_hello(r)?;
            body.neighbors = parse_neighbors(r)?;
        }
        4 | 5 => body.lsas = parse_lsas(r, packet_type)?,
        2 | 3 => body.data = parse_opaque_body(r, packet_type, dd_minimum)?,
        _ => return Err(unsupported(r.name, "unsupported packet type")),
    }
    r.finish()?;
    Ok(body)
}

fn encode_neighbors(p: &mut Writer, neighbors: &Records, name: &'static str) -> Result<(), Error> {
    for r in &neighbors.0 {
        p.u32(
            u32::try_from(number(r, "router_id", name)?)
                .map_err(|_| invalid(name, "router ID overflow"))?,
        )?;
    }
    Ok(())
}

fn parse_neighbors(r: &mut Reader<'_>) -> Result<Records, Error> {
    let mut neighbors = Records::default();
    while r.left() > 0 {
        if neighbors.0.len() == MAX_RECORDS {
            return Err(invalid(r.name, "too many neighbors"));
        }
        neighbors.0.push(record([("router_id", r.u32()?.into())]));
    }
    Ok(neighbors)
}

fn encode_lsas(
    p: &mut Writer,
    lsas: &Records,
    packet_type: u8,
    name: &'static str,
) -> Result<(), Error> {
    if packet_type == 4 {
        p.u32(u32::try_from(lsas.0.len()).map_err(|_| invalid(name, "too many LSAs"))?)?;
    }
    for r in &lsas.0 {
        let h = data(r, "header", name)?;
        let b = data(r, "body", name)?;
        if h.len() != 20
            || packet_type == 5 && !b.is_empty()
            || packet_type == 4 && usize::from(u16::from_be_bytes([h[18], h[19]])) != 20 + b.len()
        {
            return Err(invalid(name, "invalid LSA envelope"));
        }
        p.put(h)?;
        p.put(b)?;
    }
    Ok(())
}

fn parse_lsas(r: &mut Reader<'_>, packet_type: u8) -> Result<Records, Error> {
    let count = if packet_type == 4 {
        r.u32()? as usize
    } else {
        r.left() / 20
    };
    if count > MAX_RECORDS {
        return Err(invalid(r.name, "too many LSAs"));
    }
    let mut lsas = Records::default();
    for _ in 0..count {
        let h = r.take(20)?;
        let len = usize::from(u16::from_be_bytes([h[18], h[19]]));
        if len < 20 {
            return Err(invalid(r.name, "short LSA"));
        }
        let body = if packet_type == 4 {
            r.take(len - 20)?
        } else {
            &[]
        };
        lsas.0.push(record([
            ("header", Bytes::copy_from_slice(h).into()),
            ("body", Bytes::copy_from_slice(body).into()),
        ]));
    }
    Ok(lsas)
}

fn parse_opaque_body(
    r: &mut Reader<'_>,
    packet_type: u8,
    dd_minimum: usize,
) -> Result<Bytes, Error> {
    match packet_type {
        2 if r.left() < dd_minimum || !(r.left() - dd_minimum).is_multiple_of(20) => {
            return Err(invalid(r.name, "invalid database description"));
        }
        3 if !r.left().is_multiple_of(12) => {
            return Err(invalid(r.name, "invalid link-state request"));
        }
        _ => {}
    }
    Ok(Bytes::copy_from_slice(r.rest()))
}
