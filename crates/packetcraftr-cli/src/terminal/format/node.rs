// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use serde::Serialize;
use serde::ser::{self, Error as _};
use serde_json::{Error, Value};

/// A serialized value whose integer sequences in `0..=255` stay one byte per item, so a
/// multi-megabyte byte field costs its own size rather than a JSON node per byte.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Node {
    Scalar(Value),
    Bytes(Vec<u8>),
    List(Vec<Self>),
    Map(Vec<(String, Self)>),
}

impl Node {
    pub(crate) fn of(value: &(impl Serialize + ?Sized)) -> Result<Self, Error> {
        value.serialize(Serializer)
    }
}

struct Serializer;

macro_rules! scalars {
    ($($method:ident($type:ty)),* $(,)?) => {
        $(fn $method(self, value: $type) -> Result<Node, Error> {
            serde_json::value::Serializer.$method(value).map(Node::Scalar)
        })*
    };
}

impl ser::Serializer for Serializer {
    type Ok = Node;
    type Error = Error;
    type SerializeSeq = Seq;
    type SerializeTuple = Seq;
    type SerializeTupleStruct = Seq;
    type SerializeTupleVariant = Variant<Seq>;
    type SerializeMap = Entries;
    type SerializeStruct = Entries;
    type SerializeStructVariant = Variant<Entries>;

    scalars! {
        serialize_bool(bool), serialize_i8(i8), serialize_i16(i16), serialize_i32(i32),
        serialize_i64(i64), serialize_i128(i128), serialize_u8(u8), serialize_u16(u16),
        serialize_u32(u32), serialize_u64(u64), serialize_u128(u128), serialize_f32(f32),
        serialize_f64(f64), serialize_char(char), serialize_str(&str),
    }

    fn serialize_bytes(self, value: &[u8]) -> Result<Node, Error> {
        Ok(Seq::from_bytes(value.to_vec()).finish())
    }

    fn serialize_none(self) -> Result<Node, Error> {
        Ok(Node::Scalar(Value::Null))
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Node, Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Node, Error> {
        Ok(Node::Scalar(Value::Null))
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Node, Error> {
        self.serialize_unit()
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<Node, Error> {
        self.serialize_str(variant)
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Node, Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Node, Error> {
        Ok(Node::Map(vec![(variant.to_owned(), Node::of(value)?)]))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Seq, Error> {
        Ok(Seq::with_capacity(len.unwrap_or(0)))
    }

    fn serialize_tuple(self, len: usize) -> Result<Seq, Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(self, _name: &'static str, len: usize) -> Result<Seq, Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Variant<Seq>, Error> {
        Ok(Variant(variant, Seq::with_capacity(len)))
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Entries, Error> {
        Ok(Entries::with_capacity(len.unwrap_or(0)))
    }

    fn serialize_struct(self, _name: &'static str, len: usize) -> Result<Entries, Error> {
        Ok(Entries::with_capacity(len))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Variant<Entries>, Error> {
        Ok(Variant(variant, Entries::with_capacity(len)))
    }
}

/// Collects items as bytes until one is not an integer in `0..=255`.
struct Seq {
    bytes: Vec<u8>,
    items: Vec<Node>,
}

impl Seq {
    fn with_capacity(len: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(len),
            items: Vec::new(),
        }
    }

    fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            items: Vec::new(),
        }
    }

    fn push(&mut self, item: Node) {
        if self.items.is_empty() {
            if let Some(byte) = as_byte(&item) {
                self.bytes.push(byte);
                return;
            }
            self.items = std::mem::take(&mut self.bytes)
                .into_iter()
                .map(|byte| Node::Scalar(Value::from(byte)))
                .collect();
        }
        self.items.push(item);
    }

    fn finish(self) -> Node {
        if self.bytes.is_empty() {
            Node::List(self.items)
        } else {
            Node::Bytes(self.bytes)
        }
    }
}

fn as_byte(node: &Node) -> Option<u8> {
    match node {
        Node::Scalar(Value::Number(number)) => {
            number.as_u64().and_then(|value| u8::try_from(value).ok())
        }
        _ => None,
    }
}

impl ser::SerializeSeq for Seq {
    type Ok = Node;
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.push(Node::of(value)?);
        Ok(())
    }

    fn end(self) -> Result<Node, Error> {
        Ok(self.finish())
    }
}

impl ser::SerializeTuple for Seq {
    type Ok = Node;
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Node, Error> {
        Ok(self.finish())
    }
}

impl ser::SerializeTupleStruct for Seq {
    type Ok = Node;
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        ser::SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Node, Error> {
        Ok(self.finish())
    }
}

struct Entries {
    entries: Vec<(String, Node)>,
    key: Option<String>,
}

impl Entries {
    fn with_capacity(len: usize) -> Self {
        Self {
            entries: Vec::with_capacity(len),
            key: None,
        }
    }
}

impl ser::SerializeMap for Entries {
    type Ok = Node;
    type Error = Error;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Error> {
        self.key = Some(match Node::of(key)? {
            Node::Scalar(Value::String(key)) => key,
            Node::Scalar(key @ (Value::Bool(_) | Value::Number(_))) => key.to_string(),
            _ => {
                return Err(Error::custom(
                    "map keys must be strings, numbers, or booleans",
                ));
            }
        });
        Ok(())
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        let key = self
            .key
            .take()
            .ok_or_else(|| Error::custom("map value serialized before its key"))?;
        self.entries.push((key, Node::of(value)?));
        Ok(())
    }

    fn end(self) -> Result<Node, Error> {
        Ok(Node::Map(self.entries))
    }
}

impl ser::SerializeStruct for Entries {
    type Ok = Node;
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.entries.push((key.to_owned(), Node::of(value)?));
        Ok(())
    }

    fn end(self) -> Result<Node, Error> {
        Ok(Node::Map(self.entries))
    }
}

struct Variant<T>(&'static str, T);

impl ser::SerializeTupleVariant for Variant<Seq> {
    type Ok = Node;
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        ser::SerializeSeq::serialize_element(&mut self.1, value)
    }

    fn end(self) -> Result<Node, Error> {
        Ok(Node::Map(vec![(self.0.to_owned(), self.1.finish())]))
    }
}

impl ser::SerializeStructVariant for Variant<Entries> {
    type Ok = Node;
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        ser::SerializeStruct::serialize_field(&mut self.1, key, value)
    }

    fn end(self) -> Result<Node, Error> {
        Ok(Node::Map(vec![(
            self.0.to_owned(),
            Node::Map(self.1.entries),
        )]))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;

    #[derive(Serialize)]
    enum Shape {
        Unit,
        Newtype(u8),
        Tuple(u8, &'static str),
        Struct { side: u16 },
    }

    #[test]
    fn byte_sequences_stay_compact_until_an_item_is_not_a_byte() {
        let bytes: &[u8] = &[0, 255];
        assert_eq!(Node::of(bytes).unwrap(), Node::Bytes(vec![0, 255]));
        assert_eq!(
            Node::of(&[1_u16, 256]).unwrap(),
            Node::List(vec![Node::Scalar(json!(1)), Node::Scalar(json!(256))])
        );
        assert_eq!(
            Node::of(&json!([7, "x"])).unwrap(),
            Node::List(vec![Node::Scalar(json!(7)), Node::Scalar(json!("x"))])
        );
        assert_eq!(
            Node::of(&json!([-1])).unwrap(),
            Node::List(vec![Node::Scalar(json!(-1))])
        );
        assert_eq!(Node::of(&Vec::<u8>::new()).unwrap(), Node::List(Vec::new()));
    }

    #[test]
    fn structs_keep_field_order_and_variants_match_serde_json() {
        #[derive(Serialize)]
        struct Record {
            zeta: Option<u8>,
            alpha: Shape,
            shapes: Vec<Shape>,
        }
        let record = Record {
            zeta: None,
            alpha: Shape::Unit,
            shapes: vec![
                Shape::Newtype(1),
                Shape::Tuple(2, "two"),
                Shape::Struct { side: 3 },
            ],
        };
        assert_eq!(
            Node::of(&record).unwrap(),
            Node::Map(vec![
                ("zeta".to_owned(), Node::Scalar(Value::Null)),
                ("alpha".to_owned(), Node::Scalar(json!("Unit"))),
                (
                    "shapes".to_owned(),
                    Node::List(vec![
                        Node::Map(vec![("Newtype".to_owned(), Node::Scalar(json!(1)))]),
                        Node::Map(vec![(
                            "Tuple".to_owned(),
                            Node::List(vec![Node::Scalar(json!(2)), Node::Scalar(json!("two"))])
                        )]),
                        Node::Map(vec![(
                            "Struct".to_owned(),
                            Node::Map(vec![("side".to_owned(), Node::Scalar(json!(3)))])
                        )]),
                    ])
                ),
            ])
        );
    }

    #[test]
    fn map_keys_become_strings_like_serde_json() {
        let numbered = BTreeMap::from([(2_u8, true)]);
        assert_eq!(
            Node::of(&numbered).unwrap(),
            Node::Map(vec![("2".to_owned(), Node::Scalar(json!(true)))])
        );
        let nested = BTreeMap::from([(vec![1_u8], true)]);
        assert!(Node::of(&nested).is_err());
    }
}
