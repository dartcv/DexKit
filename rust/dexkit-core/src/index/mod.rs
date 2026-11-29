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

//! Index structures behind the per-dex tables of `DexItem`, and the
//! encoded ids the Kotlin API passes around.

pub mod class_decl;
pub mod compact_id;
pub mod compact_method;
pub mod inverted_string;
pub mod keyword_trie;
pub mod member_view;
pub mod negative_memo;
pub mod package_trie;
pub mod string_pool;

pub use class_decl::{ClassDeclMap, DescTable};
pub use compact_id::CompactIdIndex;
pub use compact_method::{CompactMethodIndex, MethodReference};
pub use member_view::{
    parse_field_descriptor, parse_method_descriptor, FieldDescriptorView, MemberIdRange,
    MethodDescriptorView,
};

/// `ClassDefIndex`: position in `class_defs`, narrowed to 16 bits like C++.
pub type ClassDefIndex = u16;
/// `InvokeOperandId`: the 16-bit method operand of `invoke-*`.
pub type InvokeOperandId = u16;
/// `FieldUse`: a 16-bit field operand of `iget`/`iput`/`sget`/`sput`
/// packed with its read bit.
pub type FieldUse = u32;

/// `EncodeFieldUse`.
#[inline]
pub const fn encode_field_use(field_idx: u16, is_getter: bool) -> FieldUse {
    ((field_idx as u32) << 1) | is_getter as u32
}

/// `DecodeFieldUse`: `(field_idx, is_getter)`.
#[inline]
pub const fn decode_field_use(use_: FieldUse) -> (u32, bool) {
    (use_ >> 1, use_ & 1 != 0)
}

/// The id of a class, method or field across all dex files of a `DexKit`.
///
/// Same layout as Kotlin `BaseData.getEncodeId`
/// (`(dexId.toLong() shl 32) or id.toLong()`), which the C++ core splits with
/// `encode_id >> 32` and `encode_id & UINT32_MAX` (`DexKit::GetClassByIds`,
/// the `in_classes`/`in_methods`/`in_fields` filters in `dexkit.cpp`).
#[inline]
pub const fn encode_id(dex_id: u16, idx: u32) -> i64 {
    ((dex_id as i64) << 32) | idx as i64
}

/// Splits an id from [`encode_id`]. Like C++, bits above the 16-bit dex id
/// are not checked; they are dropped here. Use [`try_decode_id`] for ids
/// from untrusted callers.
#[inline]
pub const fn decode_id(id: i64) -> (u16, u32) {
    ((id >> 32) as u16, id as u32)
}

/// [`decode_id`], or `None` when `id` is not the encoding of any
/// `(u16, u32)` pair (negative, or a dex id above `u16::MAX`).
#[inline]
pub const fn try_decode_id(id: i64) -> Option<(u16, u32)> {
    let dex = id >> 32;
    if dex < 0 || dex > u16::MAX as i64 {
        None
    } else {
        Some((dex as u16, id as u32))
    }
}

/// The bit pattern of a numeric literal operand, typed by its register
/// width (`NumberType` + `NumberValue` of `EncodeNumber` in `common.h`).
/// Whether it is read as an integer or a float is the matcher's decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberLiteral {
    Byte(i8),
    Short(i16),
    Int(i32),
    Long(i64),
}

/// `EncodeNumber` of a cached literal: its value and source opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeNumber {
    pub op: u8,
    pub value: NumberLiteral,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_use_packs_like_cpp() {
        assert_eq!(encode_field_use(5, true), 11);
        assert_eq!(encode_field_use(5, false), 10);
        assert_eq!(
            decode_field_use(encode_field_use(0xffff, true)),
            (0xffff, true)
        );
    }
}
