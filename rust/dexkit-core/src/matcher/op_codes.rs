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

//! `DexItem::IsOpCodesMatched`.

use std::borrow::Cow;
use std::rc::Rc;

use flatbuffers::Vector;
use memchr::memmem;

use super::cache::{table_key, CacheScope};
use super::{in_count_range, MatchCtx};
use crate::schema::{OpCodeMatchType, OpCodesMatcher};

/// The pattern of an `OpCodesMatcher`: `None` for a negative entry, the low byte of any other
/// (`optional<uint8_t>` from `int16`). C++ compares an op code with it by `==`, which is false
/// for an empty `optional`: a pattern with a wildcard never matches.
fn pattern_op(op: i16) -> Option<u8> {
    (op >= 0).then_some(op as u8)
}

/// Whether `ops`, as long as the pattern, is the pattern.
fn same_ops(ops: &[u8], find: Vector<'_, i16>) -> bool {
    find.len() == ops.len()
        && find
            .iter()
            .zip(ops)
            .all(|(f, &op)| pattern_op(f) == Some(op))
}

/// What `kmp::FindIndex` finds the pattern with, for `Contains` (the `OpCodeMatchers` cache);
/// `None` if it has a wildcard.
pub(crate) struct OpCodeFinder(Option<memmem::Finder<'static>>);

impl OpCodeFinder {
    fn new(find: Vector<'_, i16>) -> Self {
        let ops: Option<Vec<u8>> = find.iter().map(pattern_op).collect();
        OpCodeFinder(ops.map(|ops| memmem::Finder::new(&ops).into_owned()))
    }

    fn is_in(&self, ops: &[u8]) -> bool {
        self.0.as_ref().is_some_and(|f| f.find(ops).is_some())
    }
}

/// `IsOpCodesMatched` on the op code sequence `ops` of a method: the size must be in
/// `op_code_count`, and a non-empty pattern must be found under `match_type`.
///
/// C++ runs `kmp::FindIndex` over the method for all types but `EndWith`. Its index is 0 if the
/// sequence starts with the pattern, and only the types with another condition look further.
fn op_codes_match(
    ops: &[u8],
    m: &OpCodesMatcher<'_>,
    finder: impl FnOnce(Vector<'_, i16>) -> Rc<OpCodeFinder>,
) -> bool {
    if !in_count_range(ops.len(), m.op_code_count()) {
        return false;
    }
    let Some(find) = m.op_codes() else {
        return true;
    };
    if find.len() > ops.len() {
        return false;
    }
    if find.is_empty() {
        return true;
    }
    match m.match_type() {
        OpCodeMatchType::Equal => same_ops(ops, find),
        OpCodeMatchType::StartWith => same_ops(&ops[..find.len()], find),
        OpCodeMatchType::EndWith => same_ops(&ops[ops.len() - find.len()..], find),
        OpCodeMatchType::Contains => finder(find).is_in(ops),
        _ => false,
    }
}

/// `IsOpCodesMatched` on method `method_idx` of `ctx.item` (`method_opcode_seq`, or the code
/// itself without the `kOpSequence` table).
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
    op_codes_match(&ops, &m, |find| {
        ctx.cache
            .get_or_insert(CacheScope::OpCodes, table_key(&m._tab), || {
                OpCodeFinder::new(find)
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn kmp_like_cpp() {
        let idx = |data: &[u8], find: &[Option<u8>]| find_index(data, find, &find_next(find));
        assert_eq!(idx(&[1, 2, 1, 2, 3], &[Some(1), Some(2), Some(3)]), 2);
        assert_eq!(idx(&[1, 1, 1, 2], &[Some(1), Some(1), Some(2)]), 1);
        assert_eq!(idx(&[1, 2], &[Some(2), Some(1)]), -1);
        assert_eq!(idx(&[1, 2, 3], &[Some(1), None, Some(3)]), -1);
        assert_eq!(idx(&[], &[]), 0);
    }

    /// Every pattern of up to four op codes out of two and a wildcard, on every sequence of up
    /// to six: what C++ makes of `kmp::FindIndex`.
    #[test]
    fn finds_what_kmp_finds() {
        use OpCodeMatchType as T;
        let words = |letters: &[i16], max: usize| {
            let mut all: Vec<Vec<i16>> = vec![vec![]];
            let mut at = 0;
            while at < all.len() {
                if all[at].len() < max {
                    for &letter in letters {
                        let next = [&all[at][..], &[letter]].concat();
                        all.push(next);
                    }
                }
                at += 1;
            }
            all
        };
        let sequences = words(&[7, 9], 6);
        for pattern in words(&[7, 9 + 0x100, -1], 4) {
            for ty in [T::Equal, T::StartWith, T::EndWith, T::Contains, T(99)] {
                let query = op_codes_query(&pattern, ty, None);
                let m = method_of(&query).op_codes().unwrap();
                let find: Vec<_> = pattern.iter().map(|&op| pattern_op(op)).collect();
                for ops in &sequences {
                    let ops: Vec<u8> = ops.iter().map(|&op| op as u8).collect();
                    let index = find_index(&ops, &find, &find_next(&find));
                    let want = find.is_empty()
                        || find.len() <= ops.len()
                            && match ty {
                                T::Equal => index == 0 && find.len() == ops.len(),
                                T::StartWith => index == 0,
                                T::Contains => index != -1,
                                T::EndWith => find
                                    .iter()
                                    .zip(&ops[ops.len() - find.len()..])
                                    .all(|(f, &op)| *f == Some(op)),
                                _ => false,
                            };
                    let got = op_codes_match(&ops, &m, |find| Rc::new(OpCodeFinder::new(find)));
                    assert_eq!(got, want, "{pattern:?} {ty:?} {ops:?}");
                }
            }
        }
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
