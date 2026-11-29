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
// <https://github.com/LuckyPray/DexKit/blob/master/LICENSE>.

//! Checked access to the two vectors of unions in the schema.
//!
//! flatc 23.5.26 cannot generate Rust for `[Union]` fields, so the Rust schema models
//! `AnnotationEncodeArrayMatcher.values` and `MethodMatcher.using_numbers` as the wire-level
//! pair `<name>_type: [ubyte]` + `<name>: [UnionVectorElement]`. `UnionVectorElement` is an
//! empty placeholder table: `flatbuffers::root` only verifies that each element is a
//! well-formed table header, NOT that its fields match the concrete type named by the tag.
//!
//! The raw generated accessors (`values_type`/`values`, `using_numbers_type`/`using_numbers`)
//! must therefore never be used to read these fields. The ONLY safe way is
//! [`AnnotationEncodeArrayMatcher::checked_values`] and [`MethodMatcher::checked_using_numbers`].
//! They check that both vectors have the same length, that every tag is a known non-NONE
//! variant, and that each element verifies as its concrete table type against the original
//! buffer (the `Table` handle carries the whole buffer the matcher was read from).
//!
//! The matcher must come from a buffer verified with `flatbuffers::root`. Elements returned
//! here are verified one level deep: the nested matcher variants have their own union vectors,
//! which are in turn only readable through the same checked accessors. Callers that recurse
//! through nested matchers must bound the recursion depth themselves.

use flatbuffers::{InvalidFlatbuffer, Table, Vector, Verifiable, Verifier, VerifierOptions};
use thiserror::Error;

use super::schema_generated::dexkit::schema::{
    AnnotationEncodeArrayMatcher, AnnotationEncodeValueMatcher, AnnotationMatcher, ClassMatcher,
    EncodeValueBoolean, EncodeValueByte, EncodeValueChar, EncodeValueDouble, EncodeValueFloat,
    EncodeValueInt, EncodeValueLong, EncodeValueNull, EncodeValueShort, FieldMatcher,
    MethodMatcher, Number, StringMatcher, UnionVectorElement,
};

/// Failure while reading a vector of unions through a checked accessor.
#[derive(Debug, Error)]
pub enum InvalidUnionVector {
    /// Exactly one of the type vector and the value vector is present.
    #[error("union vector is missing its {missing} vector")]
    MissingVector { missing: &'static str },
    /// The type vector and the value vector differ in length.
    #[error("union vector has {types} type tags but {values} values")]
    LengthMismatch { types: usize, values: usize },
    /// A tag is NONE or is not a variant of the union.
    #[error("union vector element {index} has invalid tag {tag}")]
    UnknownTag { index: usize, tag: u8 },
    /// An element does not verify as the concrete table named by its tag.
    #[error("union vector element {index} is malformed: {source}")]
    Element {
        index: usize,
        #[source]
        source: InvalidFlatbuffer,
    },
}

/// One verified element of `AnnotationEncodeArrayMatcher.values`
/// (union `AnnotationEncodeValueMatcher`).
#[derive(Debug, Clone, Copy)]
pub enum MatcherValue<'a> {
    Byte(EncodeValueByte<'a>),
    Short(EncodeValueShort<'a>),
    Char(EncodeValueChar<'a>),
    Int(EncodeValueInt<'a>),
    Long(EncodeValueLong<'a>),
    Float(EncodeValueFloat<'a>),
    Double(EncodeValueDouble<'a>),
    String(StringMatcher<'a>),
    Class(ClassMatcher<'a>),
    Method(MethodMatcher<'a>),
    Field(FieldMatcher<'a>),
    Array(AnnotationEncodeArrayMatcher<'a>),
    Annotation(AnnotationMatcher<'a>),
    Null(EncodeValueNull<'a>),
    Boolean(EncodeValueBoolean<'a>),
}

/// One verified element of `MethodMatcher.using_numbers` (union `Number`).
#[derive(Debug, Clone, Copy)]
pub enum NumberValue<'a> {
    Byte(EncodeValueByte<'a>),
    Short(EncodeValueShort<'a>),
    Int(EncodeValueInt<'a>),
    Long(EncodeValueLong<'a>),
    Float(EncodeValueFloat<'a>),
    Double(EncodeValueDouble<'a>),
}

fn verified<'a, T: Verifiable>(
    verifier: &mut Verifier,
    table: Table<'a>,
    index: usize,
) -> Result<Table<'a>, InvalidUnionVector> {
    T::run_verifier(verifier, table.loc())
        .map_err(|source| InvalidUnionVector::Element { index, source })?;
    Ok(table)
}

/// Pairs up the two vectors and calls `convert(verifier, index, tag, table)` per element.
fn read_union_vector<'a, V>(
    types: Option<Vector<'a, u8>>,
    values: Option<Vector<'a, flatbuffers::ForwardsUOffset<UnionVectorElement<'a>>>>,
    mut convert: impl FnMut(&mut Verifier, usize, u8, Table<'a>) -> Result<V, InvalidUnionVector>,
) -> Result<Vec<V>, InvalidUnionVector> {
    let (types, values) = match (types, values) {
        (None, None) => return Ok(Vec::new()),
        (Some(_), None) => return Err(InvalidUnionVector::MissingVector { missing: "value" }),
        (None, Some(_)) => return Err(InvalidUnionVector::MissingVector { missing: "type" }),
        (Some(types), Some(values)) => (types, values),
    };
    if types.len() != values.len() {
        return Err(InvalidUnionVector::LengthMismatch {
            types: types.len(),
            values: values.len(),
        });
    }
    let mut out = Vec::with_capacity(values.len());
    let mut verifier: Option<Verifier> = None;
    let options = VerifierOptions::default();
    for index in 0..values.len() {
        let tag = types.get(index);
        let table = values.get(index)._tab;
        let verifier = verifier.get_or_insert_with(|| Verifier::new(&options, table.buf()));
        out.push(convert(verifier, index, tag, table)?);
    }
    Ok(out)
}

impl<'a> AnnotationEncodeArrayMatcher<'a> {
    /// Reads `values` with full verification. See the module docs; this is the only safe way
    /// to read this field.
    pub fn checked_values(&self) -> Result<Vec<MatcherValue<'a>>, InvalidUnionVector> {
        read_union_vector(self.values_type(), self.values(), |v, index, tag, table| {
            macro_rules! variant {
                ($variant:ident, $ty:ident) => {
                    MatcherValue::$variant($ty {
                        _tab: verified::<$ty>(v, table, index)?,
                    })
                };
            }
            Ok(match AnnotationEncodeValueMatcher(tag) {
                AnnotationEncodeValueMatcher::EncodeValueByte => variant!(Byte, EncodeValueByte),
                AnnotationEncodeValueMatcher::EncodeValueShort => {
                    variant!(Short, EncodeValueShort)
                }
                AnnotationEncodeValueMatcher::EncodeValueChar => variant!(Char, EncodeValueChar),
                AnnotationEncodeValueMatcher::EncodeValueInt => variant!(Int, EncodeValueInt),
                AnnotationEncodeValueMatcher::EncodeValueLong => variant!(Long, EncodeValueLong),
                AnnotationEncodeValueMatcher::EncodeValueFloat => {
                    variant!(Float, EncodeValueFloat)
                }
                AnnotationEncodeValueMatcher::EncodeValueDouble => {
                    variant!(Double, EncodeValueDouble)
                }
                AnnotationEncodeValueMatcher::StringMatcher => variant!(String, StringMatcher),
                AnnotationEncodeValueMatcher::ClassMatcher => variant!(Class, ClassMatcher),
                AnnotationEncodeValueMatcher::MethodMatcher => variant!(Method, MethodMatcher),
                AnnotationEncodeValueMatcher::FieldMatcher => variant!(Field, FieldMatcher),
                AnnotationEncodeValueMatcher::AnnotationEncodeArrayMatcher => {
                    variant!(Array, AnnotationEncodeArrayMatcher)
                }
                AnnotationEncodeValueMatcher::AnnotationMatcher => {
                    variant!(Annotation, AnnotationMatcher)
                }
                AnnotationEncodeValueMatcher::EncodeValueNull => variant!(Null, EncodeValueNull),
                AnnotationEncodeValueMatcher::EncodeValueBoolean => {
                    variant!(Boolean, EncodeValueBoolean)
                }
                _ => return Err(InvalidUnionVector::UnknownTag { index, tag }),
            })
        })
    }
}

impl<'a> MethodMatcher<'a> {
    /// Reads `using_numbers` with full verification. See the module docs; this is the only
    /// safe way to read this field.
    pub fn checked_using_numbers(&self) -> Result<Vec<NumberValue<'a>>, InvalidUnionVector> {
        read_union_vector(
            self.using_numbers_type(),
            self.using_numbers(),
            |v, index, tag, table| {
                macro_rules! variant {
                    ($variant:ident, $ty:ident) => {
                        NumberValue::$variant($ty {
                            _tab: verified::<$ty>(v, table, index)?,
                        })
                    };
                }
                Ok(match Number(tag) {
                    Number::EncodeValueByte => variant!(Byte, EncodeValueByte),
                    Number::EncodeValueShort => variant!(Short, EncodeValueShort),
                    Number::EncodeValueInt => variant!(Int, EncodeValueInt),
                    Number::EncodeValueLong => variant!(Long, EncodeValueLong),
                    Number::EncodeValueFloat => variant!(Float, EncodeValueFloat),
                    Number::EncodeValueDouble => variant!(Double, EncodeValueDouble),
                    _ => return Err(InvalidUnionVector::UnknownTag { index, tag }),
                })
            },
        )
    }
}
