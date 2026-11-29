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

//! Lookup in the sorted string pool of a dex (`Core/dexkit/include/string_pool_lookup.h`) and
//! the candidate ids of a `StringMatcher`.
//!
//! A dex orders its strings by UTF-16 code unit, which is not the order of the MUTF-8 bytes
//! once a string holds a surrogate pair (`ED A0..`) or an overlong NUL (`C0 80`). The lookup
//! therefore decodes code units as it probes and only ever plans for non-empty ASCII
//! patterns, whose order is the same in both. A probe that meets a malformed unit abandons the
//! plan ([`IdRange::valid`] is false) and the caller scans instead, as C++ does.

use crate::dex_item::DexItem;
use crate::schema::{StringMatchType, StringMatcher};
use crate::string_match::{normalize_similar_regex, string_matches};

/// A table of strings by id (`strings` of `FindIds`).
pub trait StringTable {
    fn len(&self) -> usize;
    fn get(&self, id: usize) -> &[u8];

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<S: AsRef<[u8]>> StringTable for [S] {
    fn len(&self) -> usize {
        <[S]>::len(self)
    }

    fn get(&self, id: usize) -> &[u8] {
        self[id].as_ref()
    }
}

/// `IsNonemptyAscii`: non-empty, no NUL and no byte above 0x7f.
pub fn is_nonempty_ascii(value: &[u8]) -> bool {
    !value.is_empty() && value.iter().all(|&b| b != 0 && b <= 0x7f)
}

/// `ReadMutf8Unit`: the UTF-16 code unit at `*offset`, advancing past it; `None` on a
/// truncated or malformed sequence (bounded reads only).
fn read_mutf8_unit(value: &[u8], offset: &mut usize) -> Option<u16> {
    let first = *value.get(*offset)?;
    *offset += 1;
    match first {
        0x01..=0x7f => Some(u16::from(first)),
        0xc0..=0xdf => {
            let second = *value.get(*offset)?;
            *offset += 1;
            if second & 0xc0 != 0x80 {
                return None;
            }
            let unit = (u16::from(first & 0x1f) << 6) | u16::from(second & 0x3f);
            if unit < 0x80 && !(first == 0xc0 && second == 0x80) {
                return None;
            }
            Some(unit)
        }
        0xe0..=0xef => {
            let second = *value.get(*offset)?;
            let third = *value.get(*offset + 1)?;
            *offset += 2;
            if second & 0xc0 != 0x80 || third & 0xc0 != 0x80 {
                return None;
            }
            let unit = (u16::from(first & 0xf) << 12)
                | (u16::from(second & 0x3f) << 6)
                | u16::from(third & 0x3f);
            (unit >= 0x800).then_some(unit)
        }
        _ => None,
    }
}

/// `ComparePrefix`: how the first code units of `value` order against `ascii` (-1 less or
/// `value` too short, 0 `ascii` is a prefix, 1 greater); `None` on a malformed unit.
fn compare_prefix(value: &[u8], ascii: &[u8]) -> Option<i32> {
    let mut offset = 0;
    for &expected in ascii {
        if offset == value.len() {
            return Some(-1);
        }
        let unit = read_mutf8_unit(value, &mut offset)?;
        if unit != u16::from(expected) {
            return Some(if unit < u16::from(expected) { -1 } else { 1 });
        }
    }
    Some(0)
}

/// `IdRange`: the string ids `begin..end` a pattern selects, when `valid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IdRange {
    pub begin: usize,
    pub end: usize,
    pub valid: bool,
}

/// `FindIds`: the ids of the strings equal to `ascii` (or, with `prefix`, starting with it)
/// in a pool that follows the DEX ordering contract. Not valid for an empty or non-ASCII
/// pattern, nor when a probe meets a malformed string.
pub fn find_ids<T: StringTable + ?Sized>(strings: &T, ascii: &[u8], prefix: bool) -> IdRange {
    if !is_nonempty_ascii(ascii) {
        return IdRange::default();
    }
    let bound = |upper: bool| -> Option<usize> {
        let (mut left, mut right) = (0, strings.len());
        while left < right {
            let middle = left + (right - left) / 2;
            let comparison = compare_prefix(strings.get(middle), ascii)?;
            if comparison < 0 || (upper && comparison == 0) {
                left = middle + 1;
            } else {
                right = middle;
            }
        }
        Some(left)
    };
    let Some(begin) = bound(false) else {
        return IdRange::default();
    };
    if !prefix {
        if begin == strings.len() || strings.get(begin) != ascii {
            return IdRange {
                begin: 0,
                end: 0,
                valid: true,
            };
        }
        return IdRange {
            begin,
            end: begin + 1,
            valid: true,
        };
    }
    let Some(end) = bound(true) else {
        return IdRange::default();
    };
    IdRange {
        begin,
        end,
        valid: true,
    }
}

/// The string pool of one dex.
#[derive(Clone, Copy)]
pub struct StringPool<'a> {
    item: &'a DexItem,
}

impl StringTable for StringPool<'_> {
    fn len(&self) -> usize {
        self.item.string_count()
    }

    fn get(&self, id: usize) -> &[u8] {
        self.item.string(id as u32)
    }
}

impl<'a> StringPool<'a> {
    pub(crate) fn new(item: &'a DexItem) -> Self {
        StringPool { item }
    }

    /// Number of strings.
    pub fn len(&self) -> usize {
        self.item.string_count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The string `id`.
    pub fn get(&self, id: u32) -> &'a [u8] {
        self.item.string(id)
    }

    /// The ids `pattern` selects through the sorted pool, when it can be planned
    /// ([`find_ids`]).
    pub fn find_ids(&self, pattern: &[u8], prefix: bool) -> IdRange {
        find_ids(self, pattern, prefix)
    }

    /// The id of the string equal to `value`. A non-empty ASCII value is looked up in the
    /// sorted pool; anything else (the empty string, NUL, non-ASCII) is found by a scan, as
    /// the byte order of those is not the pool order.
    pub fn find_equal(&self, value: &[u8]) -> Option<u32> {
        let range = self.find_ids(value, false);
        if range.valid {
            return (range.end > range.begin).then_some(range.begin as u32);
        }
        (0..self.len() as u32).find(|&id| self.get(id) == value)
    }

    /// The ids of every string `m` matches, in increasing order. `Equal` and `StartWith`
    /// without `ignore_case` on an ASCII pattern (after `SimilarRegex` is resolved) select a
    /// range of the sorted pool without looking at the other strings; every other matcher
    /// scans the pool. A matcher without a value matches every string.
    pub fn candidates(&self, m: &StringMatcher<'_>) -> Vec<u32> {
        if let Some(value) = m.value() {
            let (pattern, ty) = normalize_similar_regex(value.as_bytes(), m.match_type());
            if !m.ignore_case()
                && (ty == StringMatchType::Equal || ty == StringMatchType::StartWith)
            {
                let range = self.find_ids(pattern, ty == StringMatchType::StartWith);
                if range.valid {
                    return (range.begin as u32..range.end as u32).collect();
                }
            }
        }
        (0..self.len() as u32)
            .filter(|&id| string_matches(self.get(id), m))
            .collect()
    }
}
