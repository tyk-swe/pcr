// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use std::any::Any;
use std::borrow::Borrow;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::field::{self, Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSinkError;

pub trait FieldValueSink {
    fn value(&mut self, value: &field::Value) -> Result<(), FieldSinkError>;
    fn bool(&mut self, value: bool) -> Result<(), FieldSinkError>;
    fn unsigned(&mut self, value: u64) -> Result<(), FieldSinkError>;
    fn signed(&mut self, value: i64) -> Result<(), FieldSinkError>;
    fn text(&mut self, value: &str) -> Result<(), FieldSinkError>;
    fn display_text(&mut self, value: &dyn fmt::Display) -> Result<(), FieldSinkError>;
    fn bytes(&mut self, value: &[u8]) -> Result<(), FieldSinkError>;
    fn ipv4(&mut self, value: Ipv4Addr) -> Result<(), FieldSinkError>;
    fn ipv6(&mut self, value: Ipv6Addr) -> Result<(), FieldSinkError>;
    fn mac(&mut self, value: [u8; 6]) -> Result<(), FieldSinkError>;
    fn list(
        &mut self,
        len: Option<usize>,
        items: &mut dyn FnMut(&mut dyn FieldSeqSink) -> Result<(), FieldSinkError>,
    ) -> Result<(), FieldSinkError>;
    fn object(
        &mut self,
        len: Option<usize>,
        entries: &mut dyn FnMut(&mut dyn FieldMapSink) -> Result<(), FieldSinkError>,
    ) -> Result<(), FieldSinkError>;
}

pub trait FieldSeqSink {
    fn element(
        &mut self,
        write: &mut dyn FnMut(&mut dyn FieldValueSink) -> Result<(), FieldSinkError>,
    ) -> Result<(), FieldSinkError>;
}

pub trait FieldMapSink {
    fn entry(
        &mut self,
        key: &str,
        write: &mut dyn FnMut(&mut dyn FieldValueSink) -> Result<(), FieldSinkError>,
    ) -> Result<(), FieldSinkError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Id(&'static str);

impl Id {
    pub const fn new(value: &'static str) -> Self {
        Self(value)
    }

    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl AsRef<str> for Id {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for Id {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl From<&'static str> for Id {
    fn from(value: &'static str) -> Self {
        Self::new(value)
    }
}

display_via_as_str!(Id);

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FieldSchema {
    pub name: &'static str,
    /// Aliases are conveniences, never a second name in the published contract.
    pub aliases: &'static [&'static str],
    pub kind: field::Kind,
    pub derived: bool,
    pub required: bool,
    pub description: &'static str,
    #[serde(skip_serializing_if = "<[FieldSchema]>::is_empty")]
    pub children: &'static [Self],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Schema {
    pub protocol: Id,
    pub name: &'static str,
    pub fields: &'static [FieldSchema],
}

impl Schema {
    pub fn field_index(&self, name: &str) -> Option<usize> {
        self.fields
            .iter()
            .position(|declared| declared.name == name || declared.aliases.contains(&name))
    }
}

pub trait Layer: Any + Send + Sync + fmt::Debug {
    fn schema(&self) -> &'static Schema;
    fn clone_box(&self) -> Box<dyn Layer>;

    fn field_by_index(&self, index: usize) -> Option<field::Value>;

    fn set_field_by_index(&mut self, index: usize, value: field::Value)
    -> Result<(), field::Error>;

    fn field(&self, name: &str) -> Option<field::Value> {
        self.field_by_index(self.schema().field_index(name)?)
    }

    fn set_field(&mut self, name: &str, value: field::Value) -> Result<(), field::Error> {
        let Some(index) = self.schema().field_index(name) else {
            return Err(field::Error::UnknownField {
                protocol: *self.protocol_id(),
                field: name.to_owned(),
            });
        };
        self.set_field_by_index(index, value)
            .map_err(|error| error.with_field_name(name))
    }

    fn field_path(&self, path: &Path) -> Option<field::Value> {
        if !path.is_nested() {
            return self.field(path.root());
        }
        path.schema(self.schema())?;
        path.get(&self.field(path.root())?).cloned()
    }

    fn set_field_path(&mut self, path: &Path, value: field::Value) -> Result<(), field::Error> {
        let unknown = || field::Error::UnknownField {
            protocol: *self.protocol_id(),
            field: path.to_string(),
        };
        path.schema(self.schema()).ok_or_else(unknown)?;
        if !path.is_nested() {
            return self.set_field(path.root(), value);
        }
        let mut root = self.field(path.root()).ok_or_else(unknown)?;
        if !path.replace(&mut root, value) {
            return Err(unknown());
        }
        self.set_field(path.root(), root)
    }

    fn validate_required_fields(&self) -> Result<(), field::Error> {
        for field in self.schema().fields.iter().filter(|field| field.required) {
            if self.field(field.name).is_none() {
                return Err(field::Error::MissingRequired {
                    protocol: *self.protocol_id(),
                    field: field.name.to_owned(),
                });
            }
        }
        Ok(())
    }

    fn protocol_id(&self) -> &Id {
        &self.schema().protocol
    }

    fn has_any_field(&self) -> bool {
        let fields = self.schema().fields;
        let is_scalar = |kind: field::Kind| {
            matches!(
                kind,
                field::Kind::Bool
                    | field::Kind::Unsigned
                    | field::Kind::Signed
                    | field::Kind::Ipv4
                    | field::Kind::Ipv6
                    | field::Kind::Mac
            )
        };
        fields
            .iter()
            .enumerate()
            .any(|(index, field)| is_scalar(field.kind) && self.field_by_index(index).is_some())
            || fields.iter().enumerate().any(|(index, field)| {
                !is_scalar(field.kind) && self.field_by_index(index).is_some()
            })
    }

    fn serialize_field_entry(
        &self,
        index: usize,
        name: &'static str,
        map: &mut dyn FieldMapSink,
    ) -> Result<(), FieldSinkError> {
        if let Some(value) = self.field_by_index(index) {
            map.entry(name, &mut |sink| sink.value(&value))?;
        }
        Ok(())
    }
}

impl dyn Layer {
    pub fn is<T: Layer>(&self) -> bool {
        (self as &dyn Any).is::<T>()
    }

    pub fn downcast_ref<T: Layer>(&self) -> Option<&T> {
        (self as &dyn Any).downcast_ref()
    }

    pub fn downcast_mut<T: Layer>(&mut self) -> Option<&mut T> {
        (self as &mut dyn Any).downcast_mut()
    }
}

impl Clone for Box<dyn Layer> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}
