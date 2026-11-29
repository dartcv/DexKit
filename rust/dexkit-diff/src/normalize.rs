// DexKit - An high-performance runtime parsing library for dex
// implemented in Rust.
// Copyright (C) 2022-2023 LuckyPray
// https://github.com/LuckyPray/DexKit
//
// This program is free software: you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation, either
// version 3 of the License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see
// <https://www.gnu.org/licenses/>.

//! Decodes the raw result of an operation into a generic [`Value`] tree, so that two backends
//! can be compared without caring about FlatBuffers layout (padding, vtable sharing, offsets).
//!
//! Decoding rules:
//! - a FlatBuffers result is verified with `flatbuffers::root` first; a buffer that does not
//!   verify is an error, never a panic or undefined behavior;
//! - an absent vector reads as an empty list (the wire format cannot tell them apart for any
//!   reader), but an absent string or table is `Value::Null`, as a reader sees it;
//! - lists keep their order; `compare` decides which lists are unordered;
//! - floats are rendered with their exact bits, so `NaN` payloads and `-0.0` compare exactly;
//! - a null result (an empty byte string) decodes to `Value::Null`.

use std::collections::BTreeMap;
use std::fmt;

use dexkit_core::schema as fbs;
use flatbuffers::{ForwardsUOffset, Vector};

use crate::backend::Op;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    Table(BTreeMap<String, Value>),
    List(Vec<Value>),
    Scalar(String),
    Null,
}

impl Value {
    fn scalar(v: impl fmt::Display) -> Value {
        Value::Scalar(v.to_string())
    }

    fn debug(v: impl fmt::Debug) -> Value {
        Value::Scalar(format!("{v:?}"))
    }

    fn string(v: Option<&str>) -> Value {
        v.map_or(Value::Null, Value::scalar)
    }

    fn table<const N: usize>(fields: [(&str, Value); N]) -> Value {
        Value::Table(
            fields
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        )
    }

    fn list<T>(items: impl IntoIterator<Item = T>, f: impl FnMut(T) -> Value) -> Value {
        Value::List(items.into_iter().map(f).collect())
    }

    /// Renders the tree as indented text for failure messages.
    pub fn pretty(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    fn write_pretty(&self, out: &mut String, depth: usize) {
        let pad = "  ".repeat(depth);
        match self {
            Value::Scalar(s) => out.push_str(&format!("{s:?}")),
            Value::Null => out.push_str("null"),
            Value::List(items) if items.is_empty() => out.push_str("[]"),
            Value::List(items) => {
                out.push_str("[\n");
                for item in items {
                    out.push_str(&pad);
                    out.push_str("  ");
                    item.write_pretty(out, depth + 1);
                    out.push_str(",\n");
                }
                out.push_str(&pad);
                out.push(']');
            }
            Value::Table(fields) => {
                out.push_str("{\n");
                for (name, value) in fields {
                    out.push_str(&format!("{pad}  {name}: "));
                    value.write_pretty(out, depth + 1);
                    out.push_str(",\n");
                }
                out.push_str(&pad);
                out.push('}');
            }
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.pretty())
    }
}

/// A result that cannot be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub String);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DecodeError {}

/// The shape of an operation's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultKind {
    ClassMeta,
    MethodMeta,
    FieldMeta,
    ClassHolder,
    MethodHolder,
    FieldHolder,
    AnnotationHolder,
    ParameterAnnotations,
    BatchClassHolder,
    BatchMethodHolder,
    UsingNumbers,
    UsingFields,
    /// Length-prefixed records, see `cpp/shim.h`.
    ParameterNames,
    OpCodes,
    UsingStrings,
}

impl Op {
    pub fn result_kind(self) -> ResultKind {
        use Op::*;
        match self {
            BatchFindClassUsingStrings => ResultKind::BatchClassHolder,
            BatchFindMethodUsingStrings => ResultKind::BatchMethodHolder,
            FindClass | GetClassByIds => ResultKind::ClassHolder,
            FindMethod | GetMethodByIds | GetCallMethods | GetInvokeMethods | FieldGetMethods
            | FieldPutMethods => ResultKind::MethodHolder,
            FindField | GetFieldByIds => ResultKind::FieldHolder,
            GetClassData => ResultKind::ClassMeta,
            GetMethodData => ResultKind::MethodMeta,
            GetFieldData => ResultKind::FieldMeta,
            GetClassAnnotations | GetFieldAnnotations | GetMethodAnnotations => {
                ResultKind::AnnotationHolder
            }
            GetParameterAnnotations => ResultKind::ParameterAnnotations,
            GetMethodUsingNumbers => ResultKind::UsingNumbers,
            GetMethodUsingFields => ResultKind::UsingFields,
            GetParameterNames => ResultKind::ParameterNames,
            GetMethodOpCodes => ResultKind::OpCodes,
            GetMethodUsingStrings => ResultKind::UsingStrings,
        }
    }
}

/// Decodes the result `bytes` of `op`. Empty bytes are a null result.
pub fn decode(op: Op, bytes: &[u8]) -> Result<Value, DecodeError> {
    if bytes.is_empty() {
        return Ok(Value::Null);
    }
    let root = |e: flatbuffers::InvalidFlatbuffer| {
        DecodeError(format!("{} result does not verify: {e}", op.name()))
    };
    Ok(match op.result_kind() {
        ResultKind::ClassMeta => {
            class_meta(flatbuffers::root::<fbs::ClassMeta>(bytes).map_err(root)?)
        }
        ResultKind::MethodMeta => {
            method_meta(flatbuffers::root::<fbs::MethodMeta>(bytes).map_err(root)?)
        }
        ResultKind::FieldMeta => {
            field_meta(flatbuffers::root::<fbs::FieldMeta>(bytes).map_err(root)?)
        }
        ResultKind::ClassHolder => {
            let holder = flatbuffers::root::<fbs::ClassMetaArrayHolder>(bytes).map_err(root)?;
            Value::table([("classes", classes(holder.classes()))])
        }
        ResultKind::MethodHolder => {
            let holder = flatbuffers::root::<fbs::MethodMetaArrayHolder>(bytes).map_err(root)?;
            Value::table([("methods", methods(holder.methods()))])
        }
        ResultKind::FieldHolder => {
            let holder = flatbuffers::root::<fbs::FieldMetaArrayHolder>(bytes).map_err(root)?;
            Value::table([("fields", fields(holder.fields()))])
        }
        ResultKind::AnnotationHolder => {
            let holder =
                flatbuffers::root::<fbs::AnnotationMetaArrayHolder>(bytes).map_err(root)?;
            Value::table([("annotations", annotations(holder.annotations()))])
        }
        ResultKind::ParameterAnnotations => {
            let holder = flatbuffers::root::<fbs::ParametersAnnotationMetaArrayHoler>(bytes)
                .map_err(root)?;
            Value::table([(
                "annotations_array",
                Value::list(holder.annotations_array().into_iter().flatten(), |one| {
                    Value::table([("annotations", annotations(one.annotations()))])
                }),
            )])
        }
        ResultKind::BatchClassHolder => {
            let holder =
                flatbuffers::root::<fbs::BatchClassMetaArrayHolder>(bytes).map_err(root)?;
            Value::table([(
                "items",
                Value::list(holder.items().into_iter().flatten(), |item| {
                    Value::table([
                        ("union_key", Value::string(item.union_key())),
                        ("classes", classes(item.classes())),
                    ])
                }),
            )])
        }
        ResultKind::BatchMethodHolder => {
            let holder =
                flatbuffers::root::<fbs::BatchMethodMetaArrayHolder>(bytes).map_err(root)?;
            Value::table([(
                "items",
                Value::list(holder.items().into_iter().flatten(), |item| {
                    Value::table([
                        ("union_key", Value::string(item.union_key())),
                        ("methods", methods(item.methods())),
                    ])
                }),
            )])
        }
        ResultKind::UsingNumbers => {
            let holder =
                flatbuffers::root::<fbs::UsingNumberMetaArrayHolder>(bytes).map_err(root)?;
            Value::table([(
                "items",
                Value::list(holder.items().into_iter().flatten(), |n| {
                    Value::table([
                        ("raw_bits", Value::scalar(n.raw_bits())),
                        ("op_code", Value::scalar(n.op_code())),
                    ])
                }),
            )])
        }
        ResultKind::UsingFields => {
            let holder =
                flatbuffers::root::<fbs::UsingFieldMetaArrayHolder>(bytes).map_err(root)?;
            Value::table([(
                "items",
                Value::list(holder.items().into_iter().flatten(), |item| {
                    Value::table([
                        ("field", item.field().map_or(Value::Null, field_meta)),
                        ("using_type", Value::debug(item.using_type())),
                    ])
                }),
            )])
        }
        ResultKind::ParameterNames => parameter_names(bytes)?,
        ResultKind::OpCodes => op_codes(bytes)?,
        ResultKind::UsingStrings => using_strings(bytes)?,
    })
}

fn ids(v: Option<Vector<'_, i32>>) -> Value {
    Value::list(v.into_iter().flatten(), Value::scalar)
}

fn classes(v: Option<Vector<'_, ForwardsUOffset<fbs::ClassMeta<'_>>>>) -> Value {
    Value::list(v.into_iter().flatten(), class_meta)
}

fn methods(v: Option<Vector<'_, ForwardsUOffset<fbs::MethodMeta<'_>>>>) -> Value {
    Value::list(v.into_iter().flatten(), method_meta)
}

fn fields(v: Option<Vector<'_, ForwardsUOffset<fbs::FieldMeta<'_>>>>) -> Value {
    Value::list(v.into_iter().flatten(), field_meta)
}

fn annotations(v: Option<Vector<'_, ForwardsUOffset<fbs::AnnotationMeta<'_>>>>) -> Value {
    Value::list(v.into_iter().flatten(), annotation_meta)
}

fn class_meta(c: fbs::ClassMeta<'_>) -> Value {
    Value::table([
        ("id", Value::scalar(c.id())),
        ("dex_id", Value::scalar(c.dex_id())),
        ("source_file", Value::string(c.source_file())),
        ("modifiers", Value::scalar(c.modifiers())),
        ("access_flags", Value::scalar(c.access_flags())),
        ("dex_descriptor", Value::string(c.dex_descriptor())),
        ("super_class", Value::scalar(c.super_class())),
        ("interfaces", ids(c.interfaces())),
        ("methods", ids(c.methods())),
        ("fields", ids(c.fields())),
    ])
}

fn method_meta(m: fbs::MethodMeta<'_>) -> Value {
    Value::table([
        ("id", Value::scalar(m.id())),
        ("dex_id", Value::scalar(m.dex_id())),
        ("class_id", Value::scalar(m.class_id())),
        ("modifiers", Value::scalar(m.modifiers())),
        ("access_flags", Value::scalar(m.access_flags())),
        ("dex_descriptor", Value::string(m.dex_descriptor())),
        ("return_type", Value::scalar(m.return_type())),
        ("parameter_types", ids(m.parameter_types())),
    ])
}

fn field_meta(f: fbs::FieldMeta<'_>) -> Value {
    Value::table([
        ("id", Value::scalar(f.id())),
        ("dex_id", Value::scalar(f.dex_id())),
        ("class_id", Value::scalar(f.class_id())),
        ("modifiers", Value::scalar(f.modifiers())),
        ("access_flags", Value::scalar(f.access_flags())),
        ("dex_descriptor", Value::string(f.dex_descriptor())),
        ("type_id", Value::scalar(f.type_id())),
    ])
}

fn annotation_meta(a: fbs::AnnotationMeta<'_>) -> Value {
    Value::table([
        ("dex_id", Value::scalar(a.dex_id())),
        ("type_id", Value::scalar(a.type_id())),
        ("type_descriptor", Value::string(a.type_descriptor())),
        ("visibility", Value::debug(a.visibility())),
        (
            "elements",
            Value::list(a.elements().into_iter().flatten(), |e| {
                Value::table([
                    ("name", Value::string(e.name())),
                    ("value", e.value().map_or(Value::Null, encode_value_meta)),
                ])
            }),
        ),
    ])
}

fn float_bits32(v: f32) -> Value {
    Value::Scalar(format!("{v:?} [{:#010x}]", v.to_bits()))
}

fn float_bits64(v: f64) -> Value {
    Value::Scalar(format!("{v:?} [{:#018x}]", v.to_bits()))
}

fn encode_value_meta(m: fbs::AnnotationEncodeValueMeta<'_>) -> Value {
    use fbs::AnnotationEncodeValue as U;
    let tag = m.value_type();
    let value = match tag {
        U::EncodeValueByte => m
            .value_as_encode_value_byte()
            .map(|v| Value::scalar(v.value())),
        U::EncodeValueShort => m
            .value_as_encode_value_short()
            .map(|v| Value::scalar(v.value())),
        U::EncodeValueChar => m
            .value_as_encode_value_char()
            .map(|v| Value::scalar(v.value())),
        U::EncodeValueInt => m
            .value_as_encode_value_int()
            .map(|v| Value::scalar(v.value())),
        U::EncodeValueLong => m
            .value_as_encode_value_long()
            .map(|v| Value::scalar(v.value())),
        U::EncodeValueFloat => m
            .value_as_encode_value_float()
            .map(|v| float_bits32(v.value())),
        U::EncodeValueDouble => m
            .value_as_encode_value_double()
            .map(|v| float_bits64(v.value())),
        U::EncodeValueString => m
            .value_as_encode_value_string()
            .map(|v| Value::string(v.value())),
        U::ClassMeta => m.value_as_class_meta().map(class_meta),
        U::MethodMeta => m.value_as_method_meta().map(method_meta),
        U::FieldMeta => m.value_as_field_meta().map(field_meta),
        U::AnnotationEncodeArray => m.value_as_annotation_encode_array().map(|a| {
            Value::table([(
                "values",
                Value::list(a.values().into_iter().flatten(), encode_value_meta),
            )])
        }),
        U::AnnotationMeta => m.value_as_annotation_meta().map(annotation_meta),
        U::EncodeValueNull => m
            .value_as_encode_value_null()
            .map(|v| Value::scalar(v.value())),
        U::EncodeValueBoolean => m
            .value_as_encode_value_boolean()
            .map(|v| Value::scalar(v.value())),
        _ => None,
    };
    Value::table([
        ("type", Value::debug(m.type_())),
        ("value_type", Value::debug(tag)),
        ("value", value.unwrap_or(Value::Null)),
    ])
}

/// A cursor over the length-prefixed records of the non-FlatBuffers getters.
struct Records<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Records<'a> {
    fn u32(&mut self) -> Result<u32, DecodeError> {
        let end = self.pos + 4;
        let chunk = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| DecodeError("record data is truncated".to_owned()))?;
        self.pos = end;
        Ok(u32::from_le_bytes(chunk.try_into().expect("4 bytes")))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let chunk = self
            .bytes
            .get(self.pos..self.pos.saturating_add(len))
            .ok_or_else(|| DecodeError("record data is truncated".to_owned()))?;
        self.pos += len;
        Ok(chunk)
    }

    fn finish(self) -> Result<(), DecodeError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(DecodeError(format!(
                "{} trailing bytes after the last record",
                self.bytes.len() - self.pos
            )))
        }
    }
}

/// Dex strings are modified UTF-8; bytes that are not valid UTF-8 are kept exactly, as hex.
fn text(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(s) => Value::scalar(s),
        Err(_) => {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            Value::Scalar(format!("<non-utf8 {hex}>"))
        }
    }
}

const NULL_LEN: u32 = u32::MAX;

fn parameter_names(bytes: &[u8]) -> Result<Value, DecodeError> {
    let mut r = Records { bytes, pos: 0 };
    let count = r.u32()?;
    let mut names = Vec::new();
    for _ in 0..count {
        let len = r.u32()?;
        names.push(if len == NULL_LEN {
            Value::Null
        } else {
            text(r.take(len as usize)?)
        });
    }
    r.finish()?;
    Ok(Value::List(names))
}

fn op_codes(bytes: &[u8]) -> Result<Value, DecodeError> {
    let mut r = Records { bytes, pos: 0 };
    let count = r.u32()?;
    let mut codes = Vec::new();
    for _ in 0..count {
        codes.push(Value::scalar(r.u32()?));
    }
    r.finish()?;
    Ok(Value::List(codes))
}

fn using_strings(bytes: &[u8]) -> Result<Value, DecodeError> {
    let mut r = Records { bytes, pos: 0 };
    let count = r.u32()?;
    let mut strings = Vec::new();
    for _ in 0..count {
        let len = r.u32()? as usize;
        strings.push(text(r.take(len)?));
    }
    r.finish()?;
    Ok(Value::List(strings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_decoding() {
        // ["a", null, "bc"]
        let mut bytes = Vec::new();
        bytes.extend(3u32.to_le_bytes());
        bytes.extend(1u32.to_le_bytes());
        bytes.push(b'a');
        bytes.extend(NULL_LEN.to_le_bytes());
        bytes.extend(2u32.to_le_bytes());
        bytes.extend(b"bc");
        assert_eq!(
            decode(Op::GetParameterNames, &bytes).unwrap(),
            Value::List(vec![
                Value::Scalar("a".into()),
                Value::Null,
                Value::Scalar("bc".into())
            ])
        );
        bytes.push(0);
        assert!(decode(Op::GetParameterNames, &bytes).is_err());
        assert!(decode(Op::GetMethodOpCodes, &[1, 0, 0, 0]).is_err());
    }

    #[test]
    fn non_utf8_strings_are_kept_exactly() {
        let mut bytes = Vec::new();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(2u32.to_le_bytes());
        bytes.extend([0xc0, 0x80]); // modified UTF-8 NUL
        assert_eq!(
            decode(Op::GetMethodUsingStrings, &bytes).unwrap(),
            Value::List(vec![Value::Scalar("<non-utf8 c080>".into())])
        );
    }

    #[test]
    fn null_result_and_garbage() {
        assert_eq!(decode(Op::FindClass, &[]).unwrap(), Value::Null);
        assert!(decode(Op::FindClass, &[1, 2, 3]).is_err());
    }
}
