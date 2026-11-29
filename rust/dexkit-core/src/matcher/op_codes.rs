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

//! `DexItem::IsOpCodesMatched` and the wildcard `kmp::FindIndex` it runs.

use std::borrow::Cow;

use super::cache::{table_key, CacheScope};
use super::{in_count_range, MatchCtx};
use crate::schema::{OpCodeMatchType, OpCodesMatcher};

/// The op code pattern of an `OpCodesMatcher` (the `OpCodeMatchers` cache): `None` for a
/// negative entry, the low byte of any other (`optional<uint8_t>` from `int16`), and the KMP
/// failure table of `kmp::FindNext`.
pub(crate) struct OpCodePattern {
    ops: Vec<Option<u8>>,
    next: Vec<i32>,
}

impl OpCodePattern {
    pub(crate) fn new(m: &OpCodesMatcher<'_>) -> Self {
        let ops: Vec<Option<u8>> = m
            .op_codes()
            .into_iter()
            .flatten()
            .map(|op| (op >= 0).then_some(op as u8))
            .collect();
        let next = find_next(&ops);
        OpCodePattern { ops, next }
    }
}

/// `kmp::FindNext` for a pattern with wildcards, as C++ computes it: an empty `optional`
/// at `k` lets the prefix grow.
fn find_next(find: &[Option<u8>]) -> Vec<i32> {
    let mut next = vec![0i32; find.len() + 1];
    let len = find.len();
    let mut i = 0usize;
    let mut k: i32 = -1;
    next[0] = -1;
    while i < len {
        if k == -1 || find[k as usize].is_none() || find[i] == find[k as usize] {
            i += 1;
            k += 1;
            next[i] = k;
        } else {
            k = next[k as usize];
        }
    }
    next
}

/// `kmp::FindIndex(data, find)`: the first index at which the search ends on a full match,
/// or -1. `data[i] == find[j]` compares a byte with an `optional<uint8_t>`, which is false
/// for an empty one: a pattern with a wildcard never matches.
fn find_index(data: &[u8], find: &[Option<u8>], next: &[i32]) -> i64 {
    let (mut i, mut j) = (0usize, 0i32);
    let find_len = find.len() as i32;
    while i < data.len() && j < find_len {
        if j == -1 || find[j as usize] == Some(data[i]) {
            i += 1;
            j += 1;
        } else {
            j = next[j as usize];
        }
    }
    if j == find_len {
        i as i64 - i64::from(j)
    } else {
        -1
    }
}

/// `IsOpCodesMatched` on the op code sequence `ops` of a method: the size must be in
/// `op_code_count`, and a non-empty pattern must be found under `match_type`.
pub fn op_codes_match(ops: &[u8], m: &OpCodesMatcher<'_>) -> bool {
    op_codes_match_with(ops, m, &OpCodePattern::new(m))
}

fn op_codes_match_with(ops: &[u8], m: &OpCodesMatcher<'_>, pattern: &OpCodePattern) -> bool {
    let op_code_size = ops.len();
    if !in_count_range(op_code_size, m.op_code_count()) {
        return false;
    }
    if m.op_codes().is_some() {
        let find = &pattern.ops;
        if find.len() > op_code_size {
            return false;
        }
        if !find.is_empty() {
            let condition = if m.match_type() == OpCodeMatchType::EndWith {
                // C++ compares the tail directly (the first occurrence need not be it).
                find.iter()
                    .zip(&ops[op_code_size - find.len()..])
                    .all(|(f, &op)| *f == Some(op))
            } else {
                let index = find_index(ops, find, &pattern.next);
                match m.match_type() {
                    OpCodeMatchType::Equal => index == 0 && find.len() == op_code_size,
                    OpCodeMatchType::StartWith => index == 0,
                    OpCodeMatchType::Contains => index != -1,
                    _ => false,
                }
            };
            if !condition {
                return false;
            }
        }
    }
    true
}

/// [`op_codes_match`] on method `method_idx` of `ctx.item` (`method_opcode_seq`, or the code
/// itself without the `kOpSequence` table), with the pattern from the worker cache.
pub fn method_op_codes_match(
    ctx: &MatchCtx<'_>,
    method_idx: u32,
    m: Option<OpCodesMatcher<'_>>,
) -> bool {
    let Some(m) = m else {
        return true;
    };
    let item = ctx.item;
    let ops: Cow<'_, [u8]> = match item.method_op_seqs() {
        Some(table) => Cow::Borrowed(table.get(method_idx as usize)),
        None => Cow::Owned(item.method_op_codes(method_idx)),
    };
    let pattern = ctx
        .cache
        .get_or_insert(CacheScope::OpCodes, table_key(&m._tab), || {
            OpCodePattern::new(&m)
        });
    op_codes_match_with(&ops, &m, &pattern)
}

#[cfg(test)]
mod tests {
    use crate::matcher::test_support::*;
    use crate::schema::*;

    fn op_codes_query(
        ops: &[i16],
        match_type: OpCodeMatchType,
        count: Option<(i32, i32)>,
    ) -> Vec<u8> {
        let ops = ops.to_vec();
        method_query(move |b| {
            let op_codes = Some(b.create_vector(&ops));
            let op_code_count = count.map(|(min, max)| range(b, min, max));
            let op_codes = Some(OpCodesMatcher::create(
                b,
                &OpCodesMatcherArgs {
                    op_codes,
                    match_type,
                    op_code_count,
                },
            ));
            MethodMatcher::create(
                b,
                &MethodMatcherArgs {
                    op_codes,
                    ..Default::default()
                },
            )
        })
    }

    #[test]
    fn kmp_like_cpp() {
        use super::{find_index, find_next};
        let idx = |data: &[u8], find: &[Option<u8>]| find_index(data, find, &find_next(find));
        assert_eq!(idx(&[1, 2, 1, 2, 3], &[Some(1), Some(2), Some(3)]), 2);
        assert_eq!(idx(&[1, 1, 1, 2], &[Some(1), Some(1), Some(2)]), 1);
        assert_eq!(idx(&[1, 2], &[Some(2), Some(1)]), -1);
        assert_eq!(idx(&[1, 2, 3], &[Some(1), None, Some(3)]), -1);
        assert_eq!(idx(&[], &[]), 0);
    }

    #[test]
    fn op_codes_start_with() {
        let kit = demo();
        let (item, idx) = method_in(kit, "Lorg/luckypray/dexkit/demo/PlayActivity;", "onCreate");
        let ops: Vec<i16> = item
            .method_op_codes(idx)
            .into_iter()
            .map(i16::from)
            .collect();
        // `super.onCreate(savedInstanceState)` comes first: invoke-super.
        assert_eq!(ops[0], 0x6f);
        assert_ne!(ops[..3], ops[1..4]);
        let n = ops.len() as i32;
        let hit = |q: &[i16], t, c| method_hit(kit, &item, idx, &op_codes_query(q, t, c));
        use OpCodeMatchType as T;
        assert!(hit(&ops[..3], T::StartWith, None));
        assert!(!hit(&ops[1..4], T::StartWith, None));
        assert!(hit(&ops[1..4], T::Contains, None));
        assert!(!hit(&ops[..3], T::Equal, None));
        assert!(hit(&ops, T::Equal, None));
        assert!(hit(&ops[ops.len() - 3..], T::EndWith, None));
        assert!(!hit(&ops[..3], T::EndWith, None));
        assert!(hit(&ops[..3], T::StartWith, Some((n, n))));
        assert!(!hit(&ops[..3], T::StartWith, Some((n + 1, n + 9))));
        // A pattern longer than the code never matches.
        let longer: Vec<i16> = ops.iter().copied().chain([0]).collect();
        assert!(!hit(&longer, T::Contains, None));
        // No pattern: only the count range applies, whatever the match type.
        assert!(hit(&[], T::Equal, None));
        // C++ compares a code unit with an empty `optional`, which is never equal: a wildcard
        // (negative) op code matches nothing.
        assert!(!hit(&[ops[0], -1], T::StartWith, None));
        assert!(!hit(&[-1], T::Contains, None));
        // Values past 0xFF wrap like the C++ `optional<uint8_t>` conversion.
        assert!(hit(&[ops[0] + 0x100], T::StartWith, None));
    }
}
