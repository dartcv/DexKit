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

//! Number matching: `IsUsingNumbersMatched` and its `IsNumberMatched` lambda,
//! `TryGetConstantFloatingValue` (`dex_item_matcher.cpp`) and `GetLongValue` /
//! `GetDoubleValue` (`common.h`).
//!
//! The numbers of a method are the literal operands of its instructions ([`EncodeNumber`]:
//! the bits and the opcode). Whether a literal reads as an integer or a float is decided here,
//! by the kind of the query number:
//!
//! * an integer query number (byte, short, int or long) matches a literal with the same
//!   sign-extended 64-bit value, whatever the widths of the two (int <-> long coercion);
//! * a float or double query number, widened to `double`, matches a literal of a
//!   `const/4` .. `const/high16` (its 32 bits read as a `float`, widened) or of a
//!   `const-wide/16` .. `const-wide/high16` (its 64 bits read as a `double`) when the two
//!   are equal or differ by less than [`EPS`] (float <-> double coercion). Equality makes
//!   same-sign infinities match; NaN matches nothing. The literal operands of
//!   `binop/lit8` / `binop/lit16` are integers and never match a float.
//!
//! Annotation values are not compared here: `IsAnnotationEncodeValueMatched` compares them
//! by exact type and exact value (see `encode_value`).

use std::borrow::Cow;

use super::cache::{table_key, CacheScope};
use super::{hungarian, MatchCtx, MatchResult};
use crate::index::{EncodeNumber, NumberLiteral};
use crate::schema::{MethodMatcher, NumberValue};

/// `EPS` of `common.h`.
pub const EPS: f64 = 1e-6;

const OP_CONST_4: u8 = 0x12;
const OP_CONST_HIGH16: u8 = 0x15;
const OP_CONST_WIDE_16: u8 = 0x16;
const OP_CONST_WIDE_HIGH16: u8 = 0x19;

/// A query number (`EncodeNumber` built from the `Number` union, without an opcode).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum QueryNumber {
    Byte(i8),
    Short(i16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
}

impl From<NumberValue<'_>> for QueryNumber {
    fn from(v: NumberValue<'_>) -> Self {
        match v {
            NumberValue::Byte(v) => QueryNumber::Byte(v.value()),
            NumberValue::Short(v) => QueryNumber::Short(v.value()),
            NumberValue::Int(v) => QueryNumber::Int(v.value()),
            NumberValue::Long(v) => QueryNumber::Long(v.value()),
            NumberValue::Float(v) => QueryNumber::Float(v.value()),
            NumberValue::Double(v) => QueryNumber::Double(v.value()),
        }
    }
}

/// `GetLongValue` of a cached literal.
fn literal_long_value(number: &EncodeNumber) -> i64 {
    match number.value {
        NumberLiteral::Byte(v) => i64::from(v),
        NumberLiteral::Short(v) => i64::from(v),
        NumberLiteral::Int(v) => i64::from(v),
        NumberLiteral::Long(v) => v,
    }
}

/// `TryGetConstantFloatingValue`: the literal of a `const` / `const-wide` instruction read
/// as a floating-point value. C++ only `DEXKIT_CHECK`s the literal width against the opcode;
/// the cache always pairs them (`encode_number`), and an unpaired one is not a float here.
fn try_get_constant_floating_value(number: &EncodeNumber) -> Option<f64> {
    match (number.op, number.value) {
        (OP_CONST_4..=OP_CONST_HIGH16, NumberLiteral::Int(bits)) => {
            Some(f64::from(f32::from_bits(bits as u32)))
        }
        (OP_CONST_WIDE_16..=OP_CONST_WIDE_HIGH16, NumberLiteral::Long(bits)) => {
            Some(f64::from_bits(bits as u64))
        }
        _ => None,
    }
}

/// The `IsNumberMatched` lambda of `IsUsingNumbersMatched`.
pub fn number_matches(number: &EncodeNumber, m: QueryNumber) -> bool {
    let expected = match m {
        QueryNumber::Float(v) => f64::from(v),
        QueryNumber::Double(v) => v,
        QueryNumber::Byte(v) => return literal_long_value(number) == i64::from(v),
        QueryNumber::Short(v) => return literal_long_value(number) == i64::from(v),
        QueryNumber::Int(v) => return literal_long_value(number) == i64::from(v),
        QueryNumber::Long(v) => return literal_long_value(number) == v,
    };
    let Some(value) = try_get_constant_floating_value(number) else {
        return false;
    };
    value == expected || (value - expected).abs() < EPS
}

/// `IsUsingNumbersMatched`: every query number needs a distinct literal of method
/// `method_idx` of `ctx.item` that it matches.
pub fn using_numbers_match(
    ctx: &MatchCtx<'_>,
    method_idx: u32,
    m: &MethodMatcher<'_>,
) -> MatchResult {
    // C++ returns true for an absent vector, and for an empty one too (no matcher to place).
    if m.using_numbers().is_none() && m.using_numbers_type().is_none() {
        return Ok(true);
    }
    let numbers =
        ctx.cache
            .get_or_try_insert(CacheScope::UsingNumbers, table_key(&m._tab), || {
                m.checked_using_numbers()
                    .map(|v| v.into_iter().map(QueryNumber::from).collect::<Vec<_>>())
            })?;
    if numbers.is_empty() {
        return Ok(true);
    }
    let item = ctx.item;
    let using_numbers: Cow<'_, [EncodeNumber]> = match item.method_using_numbers() {
        Some(table) => Cow::Borrowed(table.get(method_idx as usize)),
        None => Cow::Owned(item.method_using_number_list(method_idx)),
    };
    numbers_match(&using_numbers, &numbers)
}

/// Whether every one of `numbers` has a literal of its own that it matches.
fn numbers_match(literals: &[EncodeNumber], numbers: &[QueryNumber]) -> MatchResult {
    if numbers.len() > literals.len() {
        return Ok(false);
    }
    // Nearly every method ends here: it has no literal at all for some query number.
    let has = |m: QueryNumber| literals.iter().any(|n| number_matches(n, m));
    if !numbers.iter().all(|&m| has(m)) {
        return Ok(false);
    }
    let count = hungarian(literals.len(), numbers.len(), |j, i| {
        Ok(number_matches(&literals[j], numbers[i]))
    })?;
    Ok(count == numbers.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_number_needs_a_literal_of_its_own() {
        let literals = |values: &[i32]| -> Vec<EncodeNumber> {
            let number = |&v: &i32| EncodeNumber {
                op: 0x14, // const
                value: NumberLiteral::Int(v),
            };
            values.iter().map(number).collect()
        };
        let matches = |values: &[i32], numbers: &[i32]| {
            let numbers: Vec<_> = numbers.iter().map(|&n| QueryNumber::Int(n)).collect();
            numbers_match(&literals(values), &numbers).unwrap()
        };
        assert!(matches(&[5, 7], &[7]));
        assert!(matches(&[5, 7], &[7, 5]));
        assert!(!matches(&[5, 7], &[5, 5]));
        assert!(matches(&[5, 7, 5], &[5, 5]));
        assert!(!matches(&[5, 7], &[5, 8]));
        assert!(!matches(&[5], &[5, 5]));
        assert!(!matches(&[], &[5]));
    }
}
