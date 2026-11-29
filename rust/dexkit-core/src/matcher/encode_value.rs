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

//! `AnnotationEncodeValueTypeCvt`, `DexItem::IsAnnotationEncodeValueMatched`,
//! `IsAnnotationEncodeArrayMatcher`, `IsAnnotationElementMatched` and
//! `IsAnnotationElementsMatched`, in C++ order.
//!
//! A value matches a matcher of its own type only, with exact equality for the scalars (no
//! int/long or float/double coercion here, unlike the number matchers; NaN matches nothing):
//!
//! | matcher | dex value |
//! |---|---|
//! | `EncodeValueByte` .. `EncodeValueDouble`, `EncodeValueBoolean` | the same scalar type, `==` |
//! | `EncodeValueChar` (`short`) | `char` (`u16`), compared as `int`: a negative matcher matches nothing |
//! | `StringMatcher` | `string` |
//! | `ClassMatcher` | `type` |
//! | `MethodMatcher` | `method` |
//! | `FieldMatcher` | `enum` (not `field`) |
//! | `AnnotationEncodeArrayMatcher` | `array` |
//! | `AnnotationMatcher` | `annotation` |
//! | `EncodeValueNull` | `null` |
//!
//! `field`, `method_type` and `method_handle` values match no matcher. Type, method and enum
//! values that name a class or member of another dex resolve through `class_matches` /
//! `method_matches` / `field_matches` like any other reference.

use super::annotation::annotation_matches;
use super::class::class_matches;
use super::field::field_matches;
use super::method::method_matches;
use super::{hungarian, in_count_range, MatchCtx, MatchResult};
use crate::dex::{AnnotationElement, EncodedAnnotation, EncodedArray, EncodedValue};
use crate::schema::{
    AnnotationElementMatcher, AnnotationElementsMatcher, AnnotationEncodeArrayMatcher, MatchType,
    MatcherValue,
};
use crate::string_match::{string_matches, string_matches_opt};

/// `AnnotationEncodeValueTypeCvt`: the `kEncoded*` value type a matcher variant matches.
fn annotation_encode_value_type_cvt(m: &MatcherValue<'_>) -> u8 {
    match m {
        MatcherValue::Byte(_) => 0x00,
        MatcherValue::Short(_) => 0x02,
        MatcherValue::Char(_) => 0x03,
        MatcherValue::Int(_) => 0x04,
        MatcherValue::Long(_) => 0x06,
        MatcherValue::Float(_) => 0x10,
        MatcherValue::Double(_) => 0x11,
        MatcherValue::String(_) => 0x17,
        MatcherValue::Class(_) => 0x18,
        MatcherValue::Method(_) => 0x1a,
        MatcherValue::Field(_) => 0x1b,
        MatcherValue::Array(_) => 0x1c,
        MatcherValue::Annotation(_) => 0x1d,
        MatcherValue::Null(_) => 0x1e,
        MatcherValue::Boolean(_) => 0x1f,
    }
}

/// The `kEncoded*` type of a value.
fn value_type(v: &EncodedValue<'_>) -> u8 {
    match v {
        EncodedValue::Byte(_) => 0x00,
        EncodedValue::Short(_) => 0x02,
        EncodedValue::Char(_) => 0x03,
        EncodedValue::Int(_) => 0x04,
        EncodedValue::Long(_) => 0x06,
        EncodedValue::Float(_) => 0x10,
        EncodedValue::Double(_) => 0x11,
        EncodedValue::MethodType(_) => 0x15,
        EncodedValue::MethodHandle(_) => 0x16,
        EncodedValue::String(_) => 0x17,
        EncodedValue::Type(_) => 0x18,
        EncodedValue::Field(_) => 0x19,
        EncodedValue::Method(_) => 0x1a,
        EncodedValue::Enum(_) => 0x1b,
        EncodedValue::Array(_) => 0x1c,
        EncodedValue::Annotation(_) => 0x1d,
        EncodedValue::Null => 0x1e,
        EncodedValue::Boolean(_) => 0x1f,
    }
}

/// `IsAnnotationEncodeValueMatched`.
pub fn encode_value_matches(
    ctx: &MatchCtx<'_>,
    encoded_value: &EncodedValue<'_>,
    m: MatcherValue<'_>,
) -> MatchResult {
    if value_type(encoded_value) != annotation_encode_value_type_cvt(&m) {
        return Ok(false);
    }
    Ok(match (encoded_value, m) {
        (EncodedValue::Byte(v), MatcherValue::Byte(m)) => *v == m.value(),
        (EncodedValue::Short(v), MatcherValue::Short(m)) => *v == m.value(),
        (EncodedValue::Char(v), MatcherValue::Char(m)) => i32::from(*v) == i32::from(m.value()),
        (EncodedValue::Int(v), MatcherValue::Int(m)) => *v == m.value(),
        (EncodedValue::Long(v), MatcherValue::Long(m)) => *v == m.value(),
        (EncodedValue::Float(v), MatcherValue::Float(m)) => *v == m.value(),
        (EncodedValue::Double(v), MatcherValue::Double(m)) => *v == m.value(),
        (EncodedValue::String(idx), MatcherValue::String(m)) => {
            string_matches(ctx.item.string(*idx), &m)
        }
        (EncodedValue::Type(idx), MatcherValue::Class(m)) => class_matches(ctx, *idx, Some(m))?,
        (EncodedValue::Method(idx), MatcherValue::Method(m)) => method_matches(ctx, *idx, Some(m))?,
        (EncodedValue::Enum(idx), MatcherValue::Field(m)) => field_matches(ctx, *idx, Some(m))?,
        (EncodedValue::Array(values), MatcherValue::Array(m)) => {
            encode_array_matches(ctx, values, Some(m))?
        }
        (EncodedValue::Annotation(a), MatcherValue::Annotation(m)) => {
            annotation_matches(ctx, a, Some(m))?
        }
        (EncodedValue::Null, MatcherValue::Null(_)) => true,
        (EncodedValue::Boolean(v), MatcherValue::Boolean(m)) => *v == m.value(),
        // Same type code, so unreachable.
        _ => false,
    })
}

/// `IsAnnotationEncodeArrayMatcher`: the array size must be in `value_count`, and every
/// value matcher needs a distinct value it accepts (all of them for `Equal`).
pub fn encode_array_matches(
    ctx: &MatchCtx<'_>,
    encoded_values: &EncodedArray<'_>,
    m: Option<AnnotationEncodeArrayMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let ctx = ctx.nested()?;
    let size = encoded_values.len();
    if !in_count_range(size, m.value_count()) {
        return Ok(false);
    }
    if let Some(values) = m.checked_values_opt()? {
        if values.len() > size {
            return Ok(false);
        }
        let encoded: Vec<EncodedValue<'_>> = encoded_values.iter().collect();
        let count = hungarian(encoded.len(), values.len(), |j, i| {
            encode_value_matches(&ctx, &encoded[j], values[i])
        })?;
        if count != values.len() {
            return Ok(false);
        }
        if m.match_type() == MatchType::Equal && count != size {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `IsAnnotationElementMatched`: the element name, then its value if the matcher has one.
pub fn annotation_element_matches(
    ctx: &MatchCtx<'_>,
    element: &AnnotationElement<'_>,
    m: Option<AnnotationElementMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    if !string_matches_opt(ctx.item.string(element.name_idx), m.name().as_ref()) {
        return Ok(false);
    }
    if let Some(value) = m.checked_value()? {
        if !encode_value_matches(ctx, &element.value, value)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `IsAnnotationElementsMatched`: the element count must be in `element_count`, and every
/// element matcher needs a distinct element it accepts (all of them for `Equal`).
pub fn annotation_elements_match(
    ctx: &MatchCtx<'_>,
    annotation: &EncodedAnnotation<'_>,
    m: Option<AnnotationElementsMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let elements: Vec<AnnotationElement<'_>> = annotation.elements().collect();
    if !in_count_range(elements.len(), m.element_count()) {
        return Ok(false);
    }
    if let Some(matchers) = m.elements() {
        let count = hungarian(elements.len(), matchers.len(), |j, i| {
            annotation_element_matches(ctx, &elements[j], Some(matchers.get(i)))
        })?;
        if count != matchers.len() {
            return Ok(false);
        }
        if m.match_type() == MatchType::Equal && count != elements.len() {
            return Ok(false);
        }
    }
    Ok(true)
}
