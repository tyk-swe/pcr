// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use bytes::Bytes;

use super::{FieldSinkError, FieldValueSink, Schema};
use crate::field::{self, WireValue, parse_mac};

/// Declares a layer's reflective schema, its [`Layer`](crate::layer::Layer)
/// implementation, and, when the `layout fn` clause is present, a function
/// returning its static field layout. The
/// schema is a `static`, so the `protocol` expression must be a constant
/// expression (`Id::new("name")`, a `const` item, or a `const fn` call). Field
/// metadata, including each `children` value, is constant as well.
macro_rules! reflective_layer {
    (
        $schema_vis:vis fn $schema:ident() => {
            protocol: $protocol:expr_2021,
            name: $layer_name:literal
        }
        impl $ty:ty {
            $(
                $field:literal $(| $alias:literal)* => {
                    kind: $kind:ident,
                    derived: $derived:literal,
                    required: $required:literal,
                    description: $description:literal,
                    $(children: $children:expr_2021,)?
                    $(reflect: $member:ident)?
                    $(reflect_bounded: $bounded_member:ident, $maximum:tt)?
                    $(
                        get |$getter:ident| $get:expr_2021,
                        set |$setter:ident, $value:ident, $field_name:ident| $set:expr_2021
                    )?
                    $(, layout: ($start:expr_2021, $end:expr_2021))?
                }
            ),* $(,)?
        }
        $(has_any_field |$has_layer:pat_param| $has_any_field:expr_2021 ;)?
        $(serialize_field $serialize_field:ident ;)?
        $(layout $vis:vis fn $layout:ident($($layout_arg:ident: $layout_ty:ty),* $(,)?) ;)?
    ) => {
        $schema_vis fn $schema() -> &'static $crate::layer::Schema {
            static SCHEMA: $crate::layer::Schema = $crate::layer::Schema {
                protocol: $protocol,
                name: $layer_name,
                fields: &[
                    $(
                        $crate::layer::FieldSchema {
                            name: $field,
                            aliases: &[$($alias),*],
                            kind: $crate::field::Kind::$kind,
                            derived: $derived,
                            required: $required,
                            description: $description,
                            children: $crate::layer::reflective_layer!(@children $($children)?),
                        }
                    ),*
                ],
            };
            &SCHEMA
        }

        impl $crate::layer::Layer for $ty {
            fn schema(&self) -> &'static $crate::layer::Schema {
                $schema()
            }

            fn clone_box(&self) -> Box<dyn $crate::layer::Layer> {
                Box::new(self.clone())
            }

            fn field_by_index(&self, index: usize) -> Option<$crate::field::Value> {
                type Getter = fn(&$ty) -> Option<$crate::field::Value>;
                const GETTERS: &[Getter] = &[
                    $(
                        |layer| $crate::layer::reflective_layer!(
                            @get layer;
                            $(reflect $member)?
                            $(reflect_bounded $bounded_member)?
                            $(explicit $getter => $get)?
                        )
                    ),*
                ];
                GETTERS.get(index).and_then(|get| get(self))
            }

            fn set_field_by_index(
                &mut self,
                index: usize,
                value: $crate::field::Value,
            ) -> Result<(), $crate::field::Error> {
                type Setter = fn(&mut $ty, $crate::field::Value) -> Result<(), $crate::field::Error>;
                const SETTERS: &[Setter] = &[
                    $(
                        |layer, value| $crate::layer::reflective_layer!(
                            @set layer, value, $field, $schema;
                            $(reflect $member)?
                            $(reflect_bounded $bounded_member, $maximum)?
                            $(explicit $setter, $value, $field_name => $set)?
                        )
                    ),*
                ];
                match SETTERS.get(index) {
                    Some(set) => set(self, value),
                    None => Err($crate::field::Error::UnknownField {
                        protocol: $schema().protocol,
                        field: index.to_string(),
                    }),
                }
            }

            $crate::layer::reflective_layer!(
                @has_any_field_impl
                [$(( $(reflect $member)? $(reflect_bounded $bounded_member)? $(explicit $getter => $get)? ))*]
                $(, custom $has_layer => $has_any_field)?
            );

            $crate::layer::reflective_layer!(
                @serialize_field_impl $ty,
                [$(($field, $(reflect $member)? $(reflect_bounded $bounded_member)? $(explicit $getter => $get)?)),*]
                $(, custom $serialize_field)?
            );
        }

        $crate::layer::reflective_layer!(@fields_layout
            [$(($field $(, $start, $end)?)),*]
            $(layout $vis fn $layout($($layout_arg: $layout_ty),*);)?
        );
    };
    (@fields_layout [$($entry:tt),* $(,)?]) => {};
    (@fields_layout
        [$(($field:literal $(, $start:expr_2021, $end:expr_2021)?)),* $(,)?]
        layout $vis:vis fn $layout:ident($($layout_arg:ident: $layout_ty:ty),* $(,)?) ;
    ) => {
        $vis fn $layout($($layout_arg: $layout_ty),*)
            -> Vec<$crate::layout::FieldLayout>
        {
            let candidates: [Option<$crate::layout::ByteRange>; _] = [
                $(
                    $crate::layer::reflective_layer!(@layout $field $(, $start, $end)?)
                ),*
            ];
            let mut fields = Vec::with_capacity(candidates.len());
            fields.extend(candidates.into_iter().enumerate().filter_map(
                |(index, range)| {
                    range.map(|range| $crate::layout::FieldLayout { index, range })
                },
            ));
            // Stable sorting preserves the declaration order of fields sharing the same bytes.
            if !fields.is_sorted_by_key(|field| field.range.start) {
                fields.sort_by_key(|field| field.range.start);
            }
            fields
        }
    };
    (@has_any_field_impl [$($entry:tt)*], custom $has_layer:pat_param => $has_any_field:expr_2021) => {
        fn has_any_field(&self) -> bool {
            let $has_layer = self;
            $has_any_field
        }
    };
    (@has_any_field_impl []) => {};
    (@has_any_field_impl [(reflect $member:ident) $($rest:tt)*]) => {
        fn has_any_field(&self) -> bool {
            true
        }
    };
    (@has_any_field_impl [(reflect_bounded $member:ident) $($rest:tt)*]) => {
        fn has_any_field(&self) -> bool {
            true
        }
    };
    (@has_any_field_impl [(explicit $getter:ident => $get:expr_2021) $($rest:tt)*]) => {
        $crate::layer::reflective_layer!(@has_any_field_impl [$($rest)*]);
    };
    (@serialize_field_impl $ty:ty, [$($entry:tt),* $(,)?], custom $serialize_field:ident) => {
        fn serialize_field_entry(
            &self,
            index: usize,
            name: &'static str,
            map: &mut dyn $crate::layer::FieldMapSink,
        ) -> Result<(), $crate::layer::FieldSinkError> {
            $serialize_field(self, index, name, map)
        }
    };
    (@serialize_field_impl $ty:ty, [$(($field:literal, $($kind:tt)*)),* $(,)?]) => {
        fn serialize_field_entry(
            &self,
            index: usize,
            name: &'static str,
            map: &mut dyn $crate::layer::FieldMapSink,
        ) -> Result<(), $crate::layer::FieldSinkError> {
            type Serializer = fn(
                &$ty,
                &'static str,
                &mut dyn $crate::layer::FieldMapSink,
            ) -> Result<(), $crate::layer::FieldSinkError>;
            const SERIALIZERS: &[Serializer] = &[
                $(
                    |layer, name, map| $crate::layer::reflective_layer!(
                        @serialize_one layer, name, map; $($kind)*
                    )
                ),*
            ];
            match SERIALIZERS.get(index) {
                Some(serialize) => serialize(self, name, map),
                None => Ok(()),
            }
        }
    };
    (@serialize_one $layer:expr, $name:expr, $map:expr; reflect $member:ident) => {
        $map.entry($name, &mut |sink| {
            $crate::layer::ReflectiveField::serialize_reflective_value(&$layer.$member, sink)
        })
    };
    (@serialize_one $layer:expr, $name:expr, $map:expr; reflect_bounded $member:ident) => {
        $map.entry($name, &mut |sink| {
            $crate::layer::ReflectiveField::serialize_reflective_value(&$layer.$member, sink)
        })
    };
    (@serialize_one $layer:expr, $name:expr, $map:expr; explicit $getter:ident => $get:expr_2021) => {{
        let $getter = $layer;
        if let Some(value) = $get {
            $map.entry($name, &mut |sink| sink.value(&value))?;
        }
        Ok(())
    }};
    (@children) => { &[] };
    (@children $children:expr) => { $children };
    (@layout $field:literal) => {
        None
    };
    (@layout $field:literal, $start:expr, $end:expr) => {
        Some($crate::layout::ByteRange::new($start, $end))
    };
    (@get $layer:expr; reflect $member:ident) => {
        Some($crate::layer::ReflectiveField::reflective_value(&$layer.$member))
    };
    (@get $layer:expr; reflect_bounded $member:ident) => {
        Some($crate::layer::ReflectiveField::reflective_value(&$layer.$member))
    };
    (@get $layer:expr; explicit $getter:ident => $get:expr_2021) => {{
        let $getter = $layer;
        $get
    }};
    (@set $layer:expr, $value:expr, $name:expr, $schema:ident; reflect $member:ident) => {
        $crate::layer::reflect_set(&mut $layer.$member, $schema(), $name, $value)
    };
    (@set $layer:expr, $value:expr, $name:expr, $schema:ident;
        reflect_bounded $member:ident, $maximum:tt
    ) => {
        $crate::layer::reflect_set_bounded(
            &mut $layer.$member,
            $schema(),
            $name,
            $value,
            u64::from($maximum),
        )
    };
    (@set $layer:expr, $input:expr, $name:expr, $schema:ident;
        explicit $setter:ident, $value:ident, $field_name:ident => $set:expr_2021
    ) => {{
        let $setter = $layer;
        let $value = $input;
        let $field_name = $name;
        $set
    }};
}

pub(crate) use reflective_layer;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    WrongType(&'static str),
    OutOfRange,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongType(expected) => write!(formatter, "value is not {expected}"),
            Self::OutOfRange => formatter.write_str("value is outside the field's range"),
        }
    }
}

pub trait ReflectiveField: Sized {
    fn reflective_value(&self) -> field::Value;
    fn set_reflective_value(&mut self, value: field::Value) -> Result<(), Refusal>;
    fn serialize_reflective_value(
        &self,
        sink: &mut dyn FieldValueSink,
    ) -> Result<(), FieldSinkError> {
        sink.value(&self.reflective_value())
    }
}

pub fn reflect_set<T: ReflectiveField>(
    target: &mut T,
    schema: &'static Schema,
    field: &str,
    value: field::Value,
) -> Result<(), field::Error> {
    target
        .set_reflective_value(value)
        .map_err(|error| match error {
            Refusal::WrongType(expected) => field::Error::WrongType {
                protocol: schema.protocol,
                field: field.to_owned(),
                expected,
            },
            Refusal::OutOfRange => field::Error::OutOfRange {
                protocol: schema.protocol,
                field: field.to_owned(),
            },
        })
}

pub fn reflect_set_bounded<T: ReflectiveField>(
    target: &mut T,
    schema: &'static Schema,
    field: &str,
    value: field::Value,
    maximum: u64,
) -> Result<(), field::Error> {
    if let field::Value::Unsigned(value) = value
        && value > maximum
    {
        return Err(field::Error::OutOfRange {
            protocol: schema.protocol,
            field: field.to_owned(),
        });
    }
    reflect_set(target, schema, field, value)
}

macro_rules! unsigned_reflective_field {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl ReflectiveField for $ty {
                fn reflective_value(&self) -> field::Value {
                    (*self).into()
                }

                fn serialize_reflective_value(
                    &self,
                    sink: &mut dyn FieldValueSink,
                ) -> Result<(), FieldSinkError> {
                    sink.unsigned(*self as u64)
                }

                fn set_reflective_value(
                    &mut self,
                    value: field::Value,
                ) -> Result<(), Refusal> {
                    let field::Value::Unsigned(value) = value else {
                        return Err(Refusal::WrongType("unsigned"));
                    };
                    *self = <$ty>::try_from(value)
                        .map_err(|_| Refusal::OutOfRange)?;
                    Ok(())
                }
            }
        )+
    };
}

unsigned_reflective_field!(u8, u16, u32, u64, usize);

impl ReflectiveField for i8 {
    fn reflective_value(&self) -> field::Value {
        field::Value::Signed(i64::from(*self))
    }

    fn serialize_reflective_value(
        &self,
        sink: &mut dyn FieldValueSink,
    ) -> Result<(), FieldSinkError> {
        sink.signed(i64::from(*self))
    }

    fn set_reflective_value(&mut self, value: field::Value) -> Result<(), Refusal> {
        let value = match value {
            field::Value::Signed(value) => value,
            field::Value::Unsigned(value) => {
                i64::try_from(value).map_err(|_| Refusal::OutOfRange)?
            }
            _ => return Err(Refusal::WrongType("signed")),
        };
        *self = Self::try_from(value).map_err(|_| Refusal::OutOfRange)?;
        Ok(())
    }
}
impl ReflectiveField for i32 {
    fn reflective_value(&self) -> field::Value {
        field::Value::Signed(i64::from(*self))
    }

    fn serialize_reflective_value(
        &self,
        sink: &mut dyn FieldValueSink,
    ) -> Result<(), FieldSinkError> {
        sink.signed(i64::from(*self))
    }

    fn set_reflective_value(&mut self, value: field::Value) -> Result<(), Refusal> {
        let value = match value {
            field::Value::Signed(value) => value,
            field::Value::Unsigned(value) => {
                i64::try_from(value).map_err(|_| Refusal::OutOfRange)?
            }
            _ => return Err(Refusal::WrongType("signed")),
        };
        *self = Self::try_from(value).map_err(|_| Refusal::OutOfRange)?;
        Ok(())
    }
}

impl ReflectiveField for i64 {
    fn reflective_value(&self) -> field::Value {
        field::Value::Signed(*self)
    }

    fn serialize_reflective_value(
        &self,
        sink: &mut dyn FieldValueSink,
    ) -> Result<(), FieldSinkError> {
        sink.signed(*self)
    }

    fn set_reflective_value(&mut self, value: field::Value) -> Result<(), Refusal> {
        let value = match value {
            field::Value::Signed(value) => value,
            field::Value::Unsigned(value) => {
                Self::try_from(value).map_err(|_| Refusal::OutOfRange)?
            }
            _ => return Err(Refusal::WrongType("signed")),
        };
        *self = value;
        Ok(())
    }
}

impl ReflectiveField for bool {
    fn reflective_value(&self) -> field::Value {
        (*self).into()
    }

    fn serialize_reflective_value(
        &self,
        sink: &mut dyn FieldValueSink,
    ) -> Result<(), FieldSinkError> {
        sink.bool(*self)
    }

    fn set_reflective_value(&mut self, value: field::Value) -> Result<(), Refusal> {
        let field::Value::Bool(value) = value else {
            return Err(Refusal::WrongType("bool"));
        };
        *self = value;
        Ok(())
    }
}

impl ReflectiveField for String {
    fn reflective_value(&self) -> field::Value {
        self.clone().into()
    }

    fn serialize_reflective_value(
        &self,
        sink: &mut dyn FieldValueSink,
    ) -> Result<(), FieldSinkError> {
        sink.text(self)
    }

    fn set_reflective_value(&mut self, value: field::Value) -> Result<(), Refusal> {
        let field::Value::Text(value) = value else {
            return Err(Refusal::WrongType("text"));
        };
        *self = value;
        Ok(())
    }
}

impl ReflectiveField for Bytes {
    fn reflective_value(&self) -> field::Value {
        self.clone().into()
    }

    fn serialize_reflective_value(
        &self,
        sink: &mut dyn FieldValueSink,
    ) -> Result<(), FieldSinkError> {
        sink.bytes(self)
    }

    fn set_reflective_value(&mut self, value: field::Value) -> Result<(), Refusal> {
        let field::Value::Bytes(value) = value else {
            return Err(Refusal::WrongType("bytes"));
        };
        *self = value;
        Ok(())
    }
}

macro_rules! ip_reflective_field {
    ($ty:ty, $variant:ident, $sink_method:ident, $expected:literal) => {
        impl ReflectiveField for $ty {
            fn reflective_value(&self) -> field::Value {
                (*self).into()
            }

            fn serialize_reflective_value(
                &self,
                sink: &mut dyn FieldValueSink,
            ) -> Result<(), FieldSinkError> {
                sink.$sink_method(*self)
            }

            fn set_reflective_value(&mut self, value: field::Value) -> Result<(), Refusal> {
                *self = match value {
                    field::Value::$variant(value) => value,
                    field::Value::Text(value) => {
                        value.parse().map_err(|_| Refusal::WrongType($expected))?
                    }
                    _ => return Err(Refusal::WrongType($expected)),
                };
                Ok(())
            }
        }
    };
}

ip_reflective_field!(std::net::Ipv4Addr, Ipv4, ipv4, "ipv4");
ip_reflective_field!(std::net::Ipv6Addr, Ipv6, ipv6, "ipv6");

impl ReflectiveField for [u8; 6] {
    fn reflective_value(&self) -> field::Value {
        field::Value::Mac(*self)
    }

    fn serialize_reflective_value(
        &self,
        sink: &mut dyn FieldValueSink,
    ) -> Result<(), FieldSinkError> {
        sink.mac(*self)
    }

    fn set_reflective_value(&mut self, value: field::Value) -> Result<(), Refusal> {
        let value = match value {
            field::Value::Mac(value) => value,
            field::Value::Text(value) => {
                parse_mac(&value).ok_or(Refusal::WrongType("mac address"))?
            }
            _ => return Err(Refusal::WrongType("mac address")),
        };
        *self = value;
        Ok(())
    }
}

impl ReflectiveField for [u8; 8] {
    fn reflective_value(&self) -> field::Value {
        field::Value::Bytes(Bytes::copy_from_slice(self))
    }

    fn serialize_reflective_value(
        &self,
        sink: &mut dyn FieldValueSink,
    ) -> Result<(), FieldSinkError> {
        sink.bytes(self)
    }

    fn set_reflective_value(&mut self, value: field::Value) -> Result<(), Refusal> {
        let field::Value::Bytes(value) = value else {
            return Err(Refusal::WrongType("eight bytes"));
        };
        if value.len() != self.len() {
            return Err(Refusal::WrongType("eight bytes"));
        }
        self.copy_from_slice(&value);
        Ok(())
    }
}

macro_rules! wire_reflective_field {
    ($ty:ty) => {
        impl ReflectiveField for WireValue<$ty> {
            fn reflective_value(&self) -> field::Value {
                match self {
                    WireValue::Auto => field::Value::Text("auto".to_owned()),
                    WireValue::Exact(value) => field::Value::Unsigned(u64::from(*value)),
                    WireValue::Raw(value) => field::Value::Bytes(value.clone()),
                }
            }

            fn serialize_reflective_value(
                &self,
                sink: &mut dyn FieldValueSink,
            ) -> Result<(), FieldSinkError> {
                match self {
                    WireValue::Auto => sink.text("auto"),
                    WireValue::Exact(value) => sink.unsigned(u64::from(*value)),
                    WireValue::Raw(value) => sink.bytes(value),
                }
            }

            fn set_reflective_value(&mut self, value: field::Value) -> Result<(), Refusal> {
                *self = match value {
                    field::Value::Text(value) if value.eq_ignore_ascii_case("auto") => {
                        WireValue::Auto
                    }
                    field::Value::Unsigned(value) => {
                        WireValue::Exact(<$ty>::try_from(value).map_err(|_| Refusal::OutOfRange)?)
                    }
                    field::Value::Bytes(value) => WireValue::Raw(value),
                    _ => {
                        return Err(Refusal::WrongType("unsigned, bytes, or 'auto'"));
                    }
                };
                Ok(())
            }
        }
    };
}

wire_reflective_field!(u8);
wire_reflective_field!(u16);
wire_reflective_field!(u32);
