// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use crate::protocol::common::{invalid, truncated, typed_layer};
use bytes::Bytes;

use crate::{
    codec::{Codec, DecodeContext, Decoded, EncodeContext, Encoded},
    field::WireValue,
    layer::{Id, Layer, reflective_layer},
};

use super::ether_type::{link_payload_selection, resolve_ether_type};

use crate::protocol::BuiltinProtocol;

const VLAN_NAME: &str = BuiltinProtocol::Vlan.as_str();
const SERVICE_NAME: &str = BuiltinProtocol::Vlan8021ad.as_str();

const VLAN_LEN: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vlan {
    pub priority: u8,
    pub drop_eligible: bool,
    pub vlan_id: u16,
    pub ether_type: WireValue<u16>,
}

impl Default for Vlan {
    fn default() -> Self {
        Self {
            priority: 0,
            drop_eligible: false,
            vlan_id: 1,
            ether_type: WireValue::Auto,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vlan8021ad {
    pub priority: u8,
    pub drop_eligible: bool,
    pub vlan_id: u16,
    pub ether_type: WireValue<u16>,
}

impl Default for Vlan8021ad {
    fn default() -> Self {
        Self {
            priority: 0,
            drop_eligible: false,
            vlan_id: 1,
            ether_type: WireValue::Auto,
        }
    }
}

macro_rules! declare_vlan_layer {
    ($ty:ty, $schema:ident, $protocol:expr, $name:literal, $layout:ident) => {
        reflective_layer! {
            fn $schema() => { protocol: Id::new($protocol), name: $name }
            impl $ty {
                "priority" | "pcp" => { kind: Unsigned, derived: false, required: false, description: "IEEE 802.1 priority code point", reflect_bounded: priority, 7_u64, layout: (0, 2) },
                "drop_eligible" | "dei" => { kind: Bool, derived: false, required: false, description: "Drop eligible indicator", reflect: drop_eligible, layout: (0, 2) },
                "vlan_id" | "vid" => { kind: Unsigned, derived: false, required: true, description: "VLAN identifier", reflect_bounded: vlan_id, 4095_u64, layout: (0, 2) },
                "ether_type" => { kind: Unsigned, derived: true, required: false, description: "Encapsulated EtherType", reflect: ether_type, layout: (2, 4) },
            }
            layout pub(crate) fn $layout();
        }
    };
}

declare_vlan_layer!(
    Vlan,
    vlan_schema,
    VLAN_NAME,
    "IEEE 802.1Q VLAN",
    vlan_layout
);
declare_vlan_layer!(
    Vlan8021ad,
    vlan_ad_schema,
    SERVICE_NAME,
    "IEEE 802.1ad Service VLAN",
    vlan_ad_layout
);

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VlanCodec;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Vlan8021adCodec;

struct VlanEncodeFields<'a> {
    priority: u8,
    drop_eligible: bool,
    vlan_id: u16,
    ether_type: &'a WireValue<u16>,
}

fn encode_vlan<L>(
    name: &'static str,
    fields: VlanEncodeFields<'_>,
    payload: &[u8],
    context: &EncodeContext<'_>,
    layout: fn() -> Vec<crate::layout::FieldLayout>,
    materialize: impl FnOnce(WireValue<u16>) -> L,
) -> Result<Encoded, crate::codec::Error>
where
    L: Layer + Clone + 'static,
{
    if fields.priority > 7 || fields.vlan_id > 4095 {
        return Err(invalid(
            name,
            "VLAN priority or identifier is outside its wire range",
        ));
    }
    let (ether_type, materialized_type, diagnostics) =
        resolve_ether_type(name, fields.ether_type, payload, context)?;
    let tci = (u16::from(fields.priority) << 13)
        | (if fields.drop_eligible { 1 << 12 } else { 0 })
        | (fields.vlan_id & 0x0fff);
    let mut prefix = Vec::with_capacity(VLAN_LEN);
    prefix.extend_from_slice(&tci.to_be_bytes());
    prefix.extend_from_slice(&ether_type.to_be_bytes());
    Ok(
        Encoded::header(prefix, Box::new(materialize(materialized_type)))
            .with_fields(layout())
            .with_diagnostics(diagnostics),
    )
}

fn decode_vlan(
    name: &'static str,
    input: &[u8],
    missing_tail: usize,
    layout: fn() -> Vec<crate::layout::FieldLayout>,
    layer: impl FnOnce(u8, bool, u16, WireValue<u16>) -> Box<dyn Layer>,
) -> Result<Decoded, crate::codec::Error> {
    let Some(header) = input.first_chunk::<VLAN_LEN>() else {
        return Err(truncated(name, VLAN_LEN, input.len()));
    };
    let tci = u16::from_be_bytes([header[0], header[1]]);
    let tag = crate::packet::VlanTag::from_tci(crate::packet::VlanKind::Ieee8021Q, tci);
    let ether_type = u16::from_be_bytes([header[2], header[3]]);
    let (payload_len, next) = link_payload_selection(
        name,
        ether_type,
        input.len().saturating_sub(VLAN_LEN),
        VLAN_LEN,
        missing_tail,
    )?;
    Ok(Decoded {
        layer: layer(
            tag.priority,
            tag.drop_eligible,
            tag.vlan_id,
            WireValue::Exact(ether_type),
        ),
        consumed: VLAN_LEN,
        payload_len,
        next,
        fields: layout(),
        diagnostics: Vec::new(),
        stop: payload_len == 0,
        network: None,
    })
}

impl Codec for VlanCodec {
    fn protocol_id(&self) -> &'static crate::layer::Id {
        &vlan_schema().protocol
    }

    fn encode(
        &self,
        layer: &dyn Layer,
        payload: &[u8],
        context: &EncodeContext<'_>,
    ) -> Result<Encoded, crate::codec::Error> {
        let layer = typed_layer::<Vlan>(VLAN_NAME, layer)?;
        encode_vlan(
            VLAN_NAME,
            VlanEncodeFields {
                priority: layer.priority,
                drop_eligible: layer.drop_eligible,
                vlan_id: layer.vlan_id,
                ether_type: &layer.ether_type,
            },
            payload,
            context,
            vlan_layout,
            |ether_type| Vlan {
                ether_type,
                ..layer.clone()
            },
        )
    }

    fn decode(
        &self,
        input: Bytes,
        context: &DecodeContext<'_>,
    ) -> Result<Decoded, crate::codec::Error> {
        self.decode_capture_prefix(input, context, 0)
    }

    fn decode_capture_prefix(
        &self,
        input: Bytes,
        _context: &DecodeContext<'_>,
        missing_tail: usize,
    ) -> Result<Decoded, crate::codec::Error> {
        decode_vlan(
            VLAN_NAME,
            &input,
            missing_tail,
            vlan_layout,
            |priority, drop_eligible, vlan_id, ether_type| {
                Box::new(Vlan {
                    priority,
                    drop_eligible,
                    vlan_id,
                    ether_type,
                })
            },
        )
    }

    fn schema(&self) -> Option<&'static crate::layer::Schema> {
        Some(vlan_schema())
    }

    fn new_layer(&self) -> Result<Box<dyn Layer>, crate::codec::Error> {
        Ok(Box::new(Vlan::default()))
    }
}

impl Codec for Vlan8021adCodec {
    fn protocol_id(&self) -> &'static crate::layer::Id {
        &vlan_ad_schema().protocol
    }

    fn encode(
        &self,
        layer: &dyn Layer,
        payload: &[u8],
        context: &EncodeContext<'_>,
    ) -> Result<Encoded, crate::codec::Error> {
        let layer = typed_layer::<Vlan8021ad>(SERVICE_NAME, layer)?;
        encode_vlan(
            SERVICE_NAME,
            VlanEncodeFields {
                priority: layer.priority,
                drop_eligible: layer.drop_eligible,
                vlan_id: layer.vlan_id,
                ether_type: &layer.ether_type,
            },
            payload,
            context,
            vlan_ad_layout,
            |ether_type| Vlan8021ad {
                ether_type,
                ..layer.clone()
            },
        )
    }

    fn decode(
        &self,
        input: Bytes,
        context: &DecodeContext<'_>,
    ) -> Result<Decoded, crate::codec::Error> {
        self.decode_capture_prefix(input, context, 0)
    }

    fn decode_capture_prefix(
        &self,
        input: Bytes,
        _context: &DecodeContext<'_>,
        missing_tail: usize,
    ) -> Result<Decoded, crate::codec::Error> {
        decode_vlan(
            SERVICE_NAME,
            &input,
            missing_tail,
            vlan_ad_layout,
            |priority, drop_eligible, vlan_id, ether_type| {
                Box::new(Vlan8021ad {
                    priority,
                    drop_eligible,
                    vlan_id,
                    ether_type,
                })
            },
        )
    }

    fn schema(&self) -> Option<&'static crate::layer::Schema> {
        Some(vlan_ad_schema())
    }

    fn new_layer(&self) -> Result<Box<dyn Layer>, crate::codec::Error> {
        Ok(Box::new(Vlan8021ad::default()))
    }
}
