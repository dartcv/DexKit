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
//! - a FlatBuffers result is verified with `flatbuffers::root_with_opts` (raised limits) first; a buffer that does not
//!   verify is an error, never a panic or undefined behavior. The one exception is a string that
//!   is not valid UTF-8 (dex strings are modified UTF-8): its raw bytes are kept and rendered
//!   losslessly, see `Strings` and `text`;
//! - an absent vector reads as an empty list (the wire format cannot tell them apart for any
//!   reader), but an absent string or table is `Value::Null`, as a reader sees it;
//! - lists keep their order; `compare` decides which lists are unordered;
//! - floats are rendered with their exact bits, so `NaN` payloads and `-0.0` compare exactly;
//! - a null result (an empty byte string) decodes to `Value::Null`.

use std::collections::{BTreeMap, HashMap};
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

/// Where the strings of a verified buffer really are. Dex strings are modified UTF-8, which the
/// core writes into FlatBuffers strings as raw bytes, but the FlatBuffers verifier rejects
/// strings that are not UTF-8. `prepare` therefore verifies a private copy in which every such
/// string is overwritten with `?` (same length, same offset), and remembers the original bytes
/// here by offset. Strings are read through [`Strings::value`], which maps a `&str` borrowed
/// from the copy back to its original bytes.
struct Strings {
    base: usize,
    original: HashMap<usize, Vec<u8>>,
}

impl Strings {
    fn value(&self, s: Option<&str>) -> Value {
        let Some(s) = s else {
            return Value::Null;
        };
        let offset = (s.as_ptr() as usize).wrapping_sub(self.base);
        match self.original.get(&offset) {
            Some(bytes) if !s.is_empty() => text(bytes),
            _ => text(s.as_bytes()),
        }
    }
}

/// Verifier limits for whole-APK results: every limit of the stock options is raised far
/// beyond what a large APK produces (the defaults allow 1M tables and a depth of 64).
fn verifier_options() -> flatbuffers::VerifierOptions {
    flatbuffers::VerifierOptions {
        max_tables: 1 << 28,
        max_depth: 256,
        max_apparent_size: 1 << 31,
        ..Default::default()
    }
}

/// Verifies `bytes` with `check` (a `flatbuffers::root_with_opts::<T>` call), tolerating strings that are
/// not UTF-8. Returns the copy to read from and its [`Strings`].
fn prepare(
    op: Op,
    bytes: &[u8],
    check: fn(&[u8]) -> Result<(), flatbuffers::InvalidFlatbuffer>,
) -> Result<(Vec<u8>, Strings), DecodeError> {
    let mut buf = bytes.to_vec();
    let mut original = HashMap::new();
    loop {
        match check(&buf) {
            Ok(()) => break,
            Err(flatbuffers::InvalidFlatbuffer::Utf8Error { range, .. })
                if !original.contains_key(&range.start) =>
            {
                original.insert(range.start, buf[range.clone()].to_vec());
                buf[range].fill(b'?');
            }
            Err(e) => return Err(invalid(op, e)),
        }
    }
    let base = buf.as_ptr() as usize;
    Ok((buf, Strings { base, original }))
}

fn invalid(op: Op, e: flatbuffers::InvalidFlatbuffer) -> DecodeError {
    DecodeError(format!("{} result does not verify: {e}", op.name()))
}

/// Verifies `$bytes` as a `$t` root and runs `$body` with its reader bound to `$r` and the
/// string table bound to `$cx`.
macro_rules! rooted {
    ($op:expr, $bytes:expr, $t:ty, |$cx:ident, $r:ident| $body:expr) => {{
        let (buf, $cx) = prepare($op, $bytes, |b| {
            flatbuffers::root_with_opts::<$t>(&verifier_options(), b).map(|_| ())
        })?;
        let $r = flatbuffers::root_with_opts::<$t>(&verifier_options(), &buf)
            .map_err(|e| invalid($op, e))?;
        $body
    }};
}

/// Decodes the result `bytes` of `op`. Empty bytes are a null result.
pub fn decode(op: Op, bytes: &[u8]) -> Result<Value, DecodeError> {
    if bytes.is_empty() {
        return Ok(Value::Null);
    }
    Ok(match op.result_kind() {
        ResultKind::ClassMeta => {
            rooted!(op, bytes, fbs::ClassMeta, |cx, r| class_meta(&cx, r))
        }
        ResultKind::MethodMeta => {
            rooted!(op, bytes, fbs::MethodMeta, |cx, r| method_meta(&cx, r))
        }
        ResultKind::FieldMeta => {
            rooted!(op, bytes, fbs::FieldMeta, |cx, r| field_meta(&cx, r))
        }
        ResultKind::ClassHolder => {
            rooted!(op, bytes, fbs::ClassMetaArrayHolder, |cx, r| Value::table(
                [("classes", classes(&cx, r.classes()))]
            ))
        }
        ResultKind::MethodHolder => {
            rooted!(op, bytes, fbs::MethodMetaArrayHolder, |cx, r| Value::table(
                [("methods", methods(&cx, r.methods()))]
            ))
        }
        ResultKind::FieldHolder => {
            rooted!(op, bytes, fbs::FieldMetaArrayHolder, |cx, r| Value::table(
                [("fields", fields(&cx, r.fields()))]
            ))
        }
        ResultKind::AnnotationHolder => {
            rooted!(op, bytes, fbs::AnnotationMetaArrayHolder, |cx, r| {
                Value::table([("annotations", annotations(&cx, r.annotations()))])
            })
        }
        ResultKind::ParameterAnnotations => {
            rooted!(
                op,
                bytes,
                fbs::ParametersAnnotationMetaArrayHoler,
                |cx, r| Value::table([(
                    "annotations_array",
                    Value::list(r.annotations_array().into_iter().flatten(), |one| {
                        Value::table([("annotations", annotations(&cx, one.annotations()))])
                    }),
                )])
            )
        }
        ResultKind::BatchClassHolder => {
            rooted!(op, bytes, fbs::BatchClassMetaArrayHolder, |cx, r| {
                Value::table([(
                    "items",
                    Value::list(r.items().into_iter().flatten(), |item| {
                        Value::table([
                            ("union_key", cx.value(item.union_key())),
                            ("classes", classes(&cx, item.classes())),
                        ])
                    }),
                )])
            })
        }
        ResultKind::BatchMethodHolder => {
            rooted!(op, bytes, fbs::BatchMethodMetaArrayHolder, |cx, r| {
                Value::table([(
                    "items",
                    Value::list(r.items().into_iter().flatten(), |item| {
                        Value::table([
                            ("union_key", cx.value(item.union_key())),
                            ("methods", methods(&cx, item.methods())),
                        ])
                    }),
                )])
            })
        }
        ResultKind::UsingNumbers => {
            rooted!(op, bytes, fbs::UsingNumberMetaArrayHolder, |_cx, r| {
                Value::table([(
                    "items",
                    Value::list(r.items().into_iter().flatten(), |n| {
                        Value::table([
                            ("raw_bits", Value::scalar(n.raw_bits())),
                            ("op_code", Value::scalar(n.op_code())),
                        ])
                    }),
                )])
            })
        }
        ResultKind::UsingFields => {
            rooted!(op, bytes, fbs::UsingFieldMetaArrayHolder, |cx, r| {
                Value::table([(
                    "items",
                    Value::list(r.items().into_iter().flatten(), |item| {
                        Value::table([
                            (
                                "field",
                                item.field().map_or(Value::Null, |f| field_meta(&cx, f)),
                            ),
                            ("using_type", Value::debug(item.using_type())),
                        ])
                    }),
                )])
            })
        }
        ResultKind::ParameterNames => parameter_names(bytes)?,
        ResultKind::OpCodes => op_codes(bytes)?,
        ResultKind::UsingStrings => using_strings(bytes)?,
    })
}

fn ids(v: Option<Vector<'_, i32>>) -> Value {
    Value::list(v.into_iter().flatten(), Value::scalar)
}

fn classes(cx: &Strings, v: Option<Vector<'_, ForwardsUOffset<fbs::ClassMeta<'_>>>>) -> Value {
    Value::list(v.into_iter().flatten(), |c| class_meta(cx, c))
}

fn methods(cx: &Strings, v: Option<Vector<'_, ForwardsUOffset<fbs::MethodMeta<'_>>>>) -> Value {
    Value::list(v.into_iter().flatten(), |m| method_meta(cx, m))
}

fn fields(cx: &Strings, v: Option<Vector<'_, ForwardsUOffset<fbs::FieldMeta<'_>>>>) -> Value {
    Value::list(v.into_iter().flatten(), |f| field_meta(cx, f))
}

fn annotations(
    cx: &Strings,
    v: Option<Vector<'_, ForwardsUOffset<fbs::AnnotationMeta<'_>>>>,
) -> Value {
    Value::list(v.into_iter().flatten(), |a| annotation_meta(cx, a))
}

fn class_meta(cx: &Strings, c: fbs::ClassMeta<'_>) -> Value {
    Value::table([
        ("id", Value::scalar(c.id())),
        ("dex_id", Value::scalar(c.dex_id())),
        ("source_file", cx.value(c.source_file())),
        ("modifiers", Value::scalar(c.modifiers())),
        ("access_flags", Value::scalar(c.access_flags())),
        ("dex_descriptor", cx.value(c.dex_descriptor())),
        ("super_class", Value::scalar(c.super_class())),
        ("interfaces", ids(c.interfaces())),
        ("methods", ids(c.methods())),
        ("fields", ids(c.fields())),
    ])
}

fn method_meta(cx: &Strings, m: fbs::MethodMeta<'_>) -> Value {
    Value::table([
        ("id", Value::scalar(m.id())),
        ("dex_id", Value::scalar(m.dex_id())),
        ("class_id", Value::scalar(m.class_id())),
        ("modifiers", Value::scalar(m.modifiers())),
        ("access_flags", Value::scalar(m.access_flags())),
        ("dex_descriptor", cx.value(m.dex_descriptor())),
        ("return_type", Value::scalar(m.return_type())),
        ("parameter_types", ids(m.parameter_types())),
    ])
}

fn field_meta(cx: &Strings, f: fbs::FieldMeta<'_>) -> Value {
    Value::table([
        ("id", Value::scalar(f.id())),
        ("dex_id", Value::scalar(f.dex_id())),
        ("class_id", Value::scalar(f.class_id())),
        ("modifiers", Value::scalar(f.modifiers())),
        ("access_flags", Value::scalar(f.access_flags())),
        ("dex_descriptor", cx.value(f.dex_descriptor())),
        ("type_id", Value::scalar(f.type_id())),
    ])
}

fn annotation_meta(cx: &Strings, a: fbs::AnnotationMeta<'_>) -> Value {
    Value::table([
        ("dex_id", Value::scalar(a.dex_id())),
        ("type_id", Value::scalar(a.type_id())),
        ("type_descriptor", cx.value(a.type_descriptor())),
        ("visibility", Value::debug(a.visibility())),
        (
            "elements",
            Value::list(a.elements().into_iter().flatten(), |e| {
                Value::table([
                    ("name", cx.value(e.name())),
                    (
                        "value",
                        e.value().map_or(Value::Null, |v| encode_value_meta(cx, v)),
                    ),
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

fn encode_value_meta(cx: &Strings, m: fbs::AnnotationEncodeValueMeta<'_>) -> Value {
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
            .map(|v| cx.value(v.value())),
        U::ClassMeta => m.value_as_class_meta().map(|v| class_meta(cx, v)),
        U::MethodMeta => m.value_as_method_meta().map(|v| method_meta(cx, v)),
        U::FieldMeta => m.value_as_field_meta().map(|v| field_meta(cx, v)),
        U::AnnotationEncodeArray => m.value_as_annotation_encode_array().map(|a| {
            Value::table([(
                "values",
                Value::list(a.values().into_iter().flatten(), |v| {
                    encode_value_meta(cx, v)
                }),
            )])
        }),
        U::AnnotationMeta => m.value_as_annotation_meta().map(|v| annotation_meta(cx, v)),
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

/// Renders raw string bytes as lossless text: valid UTF-8 as is, every other byte as `\xNN`, and
/// the backslash itself as `\x5c`. Reading the text back (`\xNN` is one byte, anything else is
/// its UTF-8 bytes) recovers the bytes exactly, so equal byte strings give equal values and
/// different ones never do. Dex strings are modified UTF-8 and are often not valid UTF-8.
fn text(bytes: &[u8]) -> Value {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                out.push_str("\\x5c");
            } else {
                out.push(c);
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    Value::Scalar(out)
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
            Value::List(vec![Value::Scalar("\\xc0\\x80".into())])
        );
    }

    use flatbuffers::{FlatBufferBuilder, WIPOffset};

    /// A `ClassMeta` buffer whose descriptor is exactly `descriptor`, bytes and all.
    fn class_meta_with(descriptor: &[u8]) -> Vec<u8> {
        let mut fbb = FlatBufferBuilder::new();
        let raw = fbb.create_byte_string(descriptor);
        let meta = fbs::ClassMeta::create(
            &mut fbb,
            &fbs::ClassMetaArgs {
                dex_descriptor: Some(WIPOffset::new(raw.value())),
                ..Default::default()
            },
        );
        fbb.finish(meta, None);
        fbb.finished_data().to_vec()
    }

    fn descriptor_of(value: &Value) -> &Value {
        let Value::Table(fields) = value else {
            panic!("a table: {value:?}")
        };
        &fields["dex_descriptor"]
    }

    #[test]
    fn normalize_preserves_non_utf8_strings() {
        // Modified-UTF-8 NUL (C0 80) and a lone surrogate (ED A0 80), as dex files spell them.
        let raw: &[u8] = b"La/\xC0\x80/\xED\xA0\x80;";
        let bytes = class_meta_with(raw);
        assert!(
            flatbuffers::root::<fbs::ClassMeta>(&bytes).is_err(),
            "the stock verifier rejects it, which is the point"
        );

        let value = decode(Op::GetClassData, &bytes).expect("non-UTF-8 strings must decode");
        assert_eq!(
            descriptor_of(&value),
            &Value::Scalar("La/\\xc0\\x80/\\xed\\xa0\\x80;".into())
        );
        // Identical to itself.
        assert_eq!(value, decode(Op::GetClassData, &bytes).unwrap());
        // Distinct from the same string with bytes changed.
        for changed in [
            &b"La/\xC0\x81/\xED\xA0\x80;"[..],
            b"La/\xC0\x80/\xED\xA0\x81;",
            b"La/\xC0\x80/\xED\xA0;",
        ] {
            let other = decode(Op::GetClassData, &class_meta_with(changed)).unwrap();
            assert_ne!(value, other, "{changed:x?}");
        }
        // Distinct from valid text that merely looks like the escapes.
        let lookalike = decode(
            Op::GetClassData,
            &class_meta_with(br"La/\xc0\x80/\xed\xa0\x80;"),
        )
        .unwrap();
        assert_ne!(value, lookalike);
        // Valid strings are unaffected.
        let plain = decode(Op::GetClassData, &class_meta_with("Lé/α;".as_bytes())).unwrap();
        assert_eq!(descriptor_of(&plain), &Value::Scalar("Lé/α;".into()));
    }

    #[test]
    fn non_utf8_strings_in_a_list_keep_their_own_bytes() {
        let mut fbb = FlatBufferBuilder::new();
        let descriptors: [&[u8]; 4] = [b"Lok;", b"L\xC0\x80;", b"L\xFF;", b"L\xC0\x80;"];
        let metas: Vec<_> = descriptors
            .iter()
            .map(|d| {
                let raw = fbb.create_byte_string(d);
                fbs::ClassMeta::create(
                    &mut fbb,
                    &fbs::ClassMetaArgs {
                        dex_descriptor: Some(WIPOffset::new(raw.value())),
                        ..Default::default()
                    },
                )
            })
            .collect();
        let classes = fbb.create_vector(&metas);
        let holder = fbs::ClassMetaArrayHolder::create(
            &mut fbb,
            &fbs::ClassMetaArrayHolderArgs {
                classes: Some(classes),
            },
        );
        fbb.finish(holder, None);
        let Value::Table(fields) = decode(Op::FindClass, fbb.finished_data()).unwrap() else {
            panic!("a table")
        };
        let Value::List(rows) = &fields["classes"] else {
            panic!("a list")
        };
        let seen: Vec<&Value> = rows.iter().map(descriptor_of).collect();
        let text = |s: &str| Value::Scalar(s.to_owned());
        assert_eq!(
            seen,
            [
                &text("Lok;"),
                &text("L\\xc0\\x80;"),
                &text("L\\xff;"),
                &text("L\\xc0\\x80;")
            ]
        );
    }

    #[test]
    fn large_results_verify_under_raised_limits() {
        // More tables than the stock verifier accepts (1,000,000).
        let mut fbb = FlatBufferBuilder::new();
        let metas: Vec<_> = (0..1_000_100)
            .map(|id| {
                fbs::FieldMeta::create(
                    &mut fbb,
                    &fbs::FieldMetaArgs {
                        id,
                        ..Default::default()
                    },
                )
            })
            .collect();
        let fields = fbb.create_vector(&metas);
        let holder = fbs::FieldMetaArrayHolder::create(
            &mut fbb,
            &fbs::FieldMetaArrayHolderArgs {
                fields: Some(fields),
            },
        );
        fbb.finish(holder, None);
        let bytes = fbb.finished_data();
        assert!(
            flatbuffers::root::<fbs::FieldMetaArrayHolder>(bytes).is_err(),
            "the stock limits reject it, which is the point"
        );
        let Value::Table(table) = decode(Op::FindField, bytes).expect("raised limits") else {
            panic!("a table")
        };
        let Value::List(rows) = &table["fields"] else {
            panic!("a list")
        };
        assert_eq!(rows.len(), 1_000_100);
    }

    #[test]
    fn null_result_and_garbage() {
        assert_eq!(decode(Op::FindClass, &[]).unwrap(), Value::Null);
        assert!(decode(Op::FindClass, &[1, 2, 3]).is_err());
    }
}
