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

//! The query matchers: a port of `Core/dexkit/dex_item_matcher.cpp`.
//!
//! Every `DexItem::Is*Matched` of the C++ core is a free function here taking a [`MatchCtx`]
//! (the `this` dex, the engine and the per-worker cache) in place of `this`. The functions
//! keep the C++ names in snake_case and the C++ order within each file, so the two can be read
//! side by side.
//!
//! ## Errors
//!
//! A matcher returns [`MatchResult`] = `Result<bool, MatchError>`. `Ok` is the C++ outcome;
//! `Err` is a malformed query that C++ would read without checks or recurse into without bound:
//!
//! - a union read through the `schema::union_vec` checked accessors that does not verify or
//!   carries an unknown tag ([`MatchError::UnionVector`], [`MatchError::UnknownTag`], ruling
//!   R33);
//! - matchers nested deeper than [`MAX_MATCHER_DEPTH`] ([`MatchError::TooDeep`], ruling R11).
//!   Each recursive matcher (annotation, encode array, class, field, method) takes one level;
//!   a cross-dex redirect takes none. `analyze` takes at least one level for each of these
//!   matcher tables (and more for the lists between them) under the same bound, so a path it
//!   walked never reaches this error here; the bound is the backstop for callers that match
//!   without analysing first.
//!
//! The find entry points map every `MatchError` to `IllegalArgumentException` (a malformed
//! query), like a FlatBuffers verification failure.

pub mod access;
pub mod annotation;
pub mod cache;
pub mod class;
pub mod encode_value;
pub mod field;
pub mod method;
pub mod number;
pub mod op_codes;
pub mod parameters;
pub mod using;

#[cfg(test)]
mod stack_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

pub use cache::{
    detach_worker_cache, next_query_id, with_worker_cache, BoundCache, WorkerCache,
    WorkerCacheGuard,
};
#[cfg(test)]
pub(crate) use cache::{worker_cache_len, CacheScope};

use flatbuffers::{Follow, ForwardsUOffset, Table, VOffsetT, Vector};
use thiserror::Error;

pub use crate::analyze::MAX_MATCHER_DEPTH;
use crate::index::inverted_string::Bits;
use crate::schema::{IntRange, InvalidUnionVector, StringMatcher, UnknownUnionTag};
use crate::{DexItem, Dexes};

/// What a matcher runs against: the dex it is evaluated in (`this` of `DexItem::Is*Matched`),
/// the engine for cross-dex lookups and the worker's cache, bound to the query buffer (see
/// [`cache`](self::cache) for the protocol).
#[derive(Clone, Copy)]
pub struct MatchCtx<'q> {
    pub dexes: &'q Dexes,
    pub item: &'q DexItem,
    pub(crate) cache: BoundCache<'q>,
    /// Nesting level of the matcher being evaluated.
    depth: u32,
    /// The proven root `using_strings` outcome of the find task running, if any.
    root_strings: Option<&'q RootStrings<'q>>,
}

/// `inverted_string::MatchScope` with its `hits`: a find task proved, through the inverted
/// string index, which entities (classes or methods) of one dex satisfy the `using_strings`
/// list of its root matcher. While it is set, that exact list (same dex, entity kind and
/// vector) is answered from `hits` instead of scanning the strings; every other list, nested
/// ones on another dex included, is matched as usual.
#[derive(Clone, Copy)]
pub struct RootStrings<'q> {
    item: &'q DexItem,
    matchers: usize,
    classes: bool,
    hits: &'q Bits,
}

impl<'q> RootStrings<'q> {
    pub fn new(
        item: &'q DexItem,
        matchers: Vec_<'q, StringMatcher<'q>>,
        classes: bool,
        hits: &'q Bits,
    ) -> Self {
        RootStrings {
            item,
            matchers: vector_key(&matchers),
            classes,
            hits,
        }
    }
}

/// The address of a vector: what `MatchScope` compares (`scope->matchers ==
/// matcher->using_strings()`).
fn vector_key<T>(v: &Vector<'_, T>) -> usize {
    v.bytes().as_ptr() as usize
}

impl<'q> MatchCtx<'q> {
    pub fn new(dexes: &'q Dexes, item: &'q DexItem, cache: BoundCache<'q>) -> Self {
        MatchCtx {
            dexes,
            item,
            cache,
            depth: 0,
            root_strings: None,
        }
    }

    /// This context with the root `using_strings` outcome `scope` (a `MatchScope` with hits).
    pub fn with_root_strings(self, scope: &'q RootStrings<'q>) -> Self {
        MatchCtx {
            root_strings: Some(scope),
            ..self
        }
    }

    /// `MatchScope::current` answering the `using_strings` list `matchers` of an entity of
    /// `classes` kind in this context's dex, if it proved that list.
    pub(crate) fn proven_strings(
        &self,
        matchers: &Vec_<'_, StringMatcher<'_>>,
        classes: bool,
    ) -> Option<&'q Bits> {
        let scope = self.root_strings?;
        (std::ptr::eq(scope.item, self.item)
            && scope.classes == classes
            && scope.matchers == vector_key(matchers))
        .then_some(scope.hits)
    }

    /// Nesting level of the matcher being evaluated (0 at the root).
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// The context of a nested matcher: one level deeper, an error past [`MAX_MATCHER_DEPTH`].
    pub(crate) fn nested(&self) -> Result<Self, MatchError> {
        #[cfg(test)]
        stack_probe::record();
        if self.depth >= MAX_MATCHER_DEPTH {
            return Err(MatchError::TooDeep);
        }
        Ok(MatchCtx {
            depth: self.depth + 1,
            ..*self
        })
    }

    /// The same context on another dex (`dexkit->GetDexItem(id)->Is*Matched(...)`).
    pub(crate) fn on<'a>(&self, item: &'a DexItem) -> MatchCtx<'a>
    where
        'q: 'a,
    {
        MatchCtx {
            dexes: self.dexes,
            item,
            cache: self.cache,
            depth: self.depth,
            root_strings: self.root_strings,
        }
    }
}

/// The lowest stack address a nested matcher was entered at, per thread (test builds only):
/// how much stack the deepest matchers take.
#[cfg(test)]
pub(crate) mod stack_probe {
    use std::cell::Cell;

    thread_local! {
        static LOW: Cell<usize> = const { Cell::new(usize::MAX) };
    }

    #[inline(never)]
    pub(crate) fn here() -> usize {
        let probe = 0u8;
        std::hint::black_box(&probe) as *const u8 as usize
    }

    #[inline(never)]
    pub(crate) fn record() {
        let at = here();
        LOW.with(|low| low.set(low.get().min(at)));
    }

    /// Resets the low mark and returns the current stack address.
    pub(crate) fn reset() -> usize {
        LOW.with(|low| low.set(usize::MAX));
        here()
    }

    pub(crate) fn low() -> usize {
        LOW.with(Cell::get)
    }
}

/// A query the matchers cannot evaluate. See the module docs.
#[derive(Debug, Error)]
pub enum MatchError {
    /// The matchers nest deeper than [`MAX_MATCHER_DEPTH`].
    #[error("matchers nest deeper than {MAX_MATCHER_DEPTH}")]
    TooDeep,
    /// A union vector does not verify.
    #[error(transparent)]
    UnionVector(#[from] InvalidUnionVector),
    /// A single union field has a tag that names no variant (ruling R33).
    #[error(transparent)]
    UnknownTag(#[from] UnknownUnionTag),
}

/// The outcome of a matcher.
pub type MatchResult = Result<bool, MatchError>;

pub(crate) type Vec_<'a, T> = Vector<'a, ForwardsUOffset<T>>;

/// `size < range->min() || size > range->max()` negated, with the C++ conversions: the
/// `int32` bounds are compared against a `size_t`, so a negative bound converts to a huge
/// unsigned value (a negative `min` rejects every size, a negative `max` accepts every size
/// that passes `min`). No range accepts every size.
pub(crate) fn in_count_range(size: usize, range: Option<IntRange<'_>>) -> bool {
    let Some(range) = range else {
        return true;
    };
    let size = size as u64;
    // `int` -> `size_t`: sign extension, then reinterpretation.
    let min = i64::from(range.min()) as u64;
    let max = i64::from(range.max()) as u64;
    !(size < min || size > max)
}

/// `Hungarian<T, U>::solve()`: `matchers` if every matcher can be given a distinct target it
/// accepts, else 0. `judge(target, matcher)` is called at most once per pair (the C++ `map`
/// memo) and in the C++ visiting order.
///
/// The C++ augmenting search recurses once per matcher on the path; this one keeps the path
/// on an explicit stack, so a query with many matchers cannot overflow the stack.
pub(crate) fn hungarian(
    targets: usize,
    matchers: usize,
    mut judge: impl FnMut(usize, usize) -> MatchResult,
) -> Result<usize, MatchError> {
    if matchers > targets || matchers == 0 || targets == 0 {
        return Ok(0);
    }
    // The search below for one matcher, which takes the first target it accepts.
    if matchers == 1 {
        for j in 0..targets {
            if judge(j, 0)? {
                return Ok(1);
            }
        }
        return Ok(0);
    }
    let mut memo = Memo::new(matchers, targets);
    // `p[j]`: the matcher holding target `j`.
    let mut owner: Vec<Option<usize>> = vec![None; targets];
    let mut visited = vec![false; targets];
    // The augmenting path: frame `k` is matcher `stack[k].0` scanning targets from
    // `stack[k].1`, and `path[k]` is the target it descended through.
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut path: Vec<usize> = Vec::new();
    for root in 0..matchers {
        visited.fill(false);
        stack.clear();
        path.clear();
        stack.push((root, 0));
        let augmented = loop {
            let Some(&mut (i, ref mut next)) = stack.last_mut() else {
                break false;
            };
            let mut found = None;
            while *next < targets {
                let j = *next;
                *next += 1;
                if visited[j] {
                    continue;
                }
                let accepts = match memo.get(i, j) {
                    Some(accepts) => accepts,
                    None => {
                        let accepts = judge(j, i)?;
                        memo.set(i, j, accepts);
                        accepts
                    }
                };
                if accepts {
                    visited[j] = true;
                    found = Some(j);
                    break;
                }
            }
            match found {
                // `dfs(i)` fails: back to the parent's loop.
                None => {
                    stack.pop();
                    path.pop();
                }
                Some(j) => {
                    path.push(j);
                    match owner[j] {
                        Some(holder) => stack.push((holder, 0)),
                        None => {
                            // `p[j] = i` for every frame, from the innermost out.
                            for (&(i, _), &j) in stack.iter().zip(&path) {
                                owner[j] = Some(i);
                            }
                            break true;
                        }
                    }
                }
            }
        };
        if !augmented {
            return Ok(0);
        }
    }
    Ok(matchers)
}

/// The judged pairs of [`hungarian`]: a dense matrix (the C++ `map`) unless it would be large,
/// then a hash map of the pairs actually judged.
enum Memo {
    /// 0 = not judged yet, 1 = accepts, -1 = rejects.
    Dense {
        cells: Vec<i8>,
        targets: usize,
    },
    Sparse(hashbrown::HashMap<(usize, usize), bool>),
}

impl Memo {
    const DENSE_LIMIT: usize = 1 << 22;

    fn new(matchers: usize, targets: usize) -> Self {
        match matchers.checked_mul(targets) {
            Some(cells) if cells <= Self::DENSE_LIMIT => Memo::Dense {
                cells: vec![0; cells],
                targets,
            },
            _ => Memo::Sparse(hashbrown::HashMap::new()),
        }
    }

    fn get(&self, i: usize, j: usize) -> Option<bool> {
        match self {
            Memo::Dense { cells, targets } => match cells[i * targets + j] {
                0 => None,
                c => Some(c > 0),
            },
            Memo::Sparse(map) => map.get(&(i, j)).copied(),
        }
    }

    fn set(&mut self, i: usize, j: usize, accepts: bool) {
        match self {
            Memo::Dense { cells, targets } => {
                cells[i * *targets + j] = if accepts { 1 } else { -1 }
            }
            Memo::Sparse(map) => {
                map.insert((i, j), accepts);
            }
        }
    }
}

/// The fields a matcher has, read from its vtable in one go. A matcher asks every candidate for
/// each of its many fields, nearly all of which it does not have.
#[derive(Clone, Copy)]
pub(crate) struct Present(u32);

impl Present {
    #[inline]
    pub(crate) fn of(table: &Table<'_>) -> Self {
        let vtable = table.vtable();
        // The sizes of the vtable and of the table, then the place of every field or 0.
        let fields = vtable.as_bytes().get(4..).unwrap_or(&[]);
        let mut set = 0;
        for (field, place) in fields.as_chunks().0.iter().take(32).enumerate() {
            set |= u32::from(u16::from_ne_bytes(*place) != 0) << field;
        }
        Present(set)
    }

    /// Whether the field `vt` (a `VT_*` constant) is there.
    #[inline]
    pub(crate) fn has(self, vt: VOffsetT) -> bool {
        self.0 >> ((vt - 4) / 2) & 1 != 0
    }

    #[inline]
    pub(crate) fn any(self, fields: &[VOffsetT]) -> bool {
        fields.iter().any(|&vt| self.has(vt))
    }
}

/// `HasNonEmptyVector`.
pub(crate) fn has_non_empty<'a, T: Follow<'a> + 'a>(v: Option<Vec_<'a, T>>) -> bool {
    v.is_some_and(|v| !v.is_empty())
}

/// `MatchAllOf`.
pub(crate) fn match_all_of<'a, T: Follow<'a> + 'a>(
    matchers: Option<Vec_<'a, T>>,
    mut f: impl FnMut(T::Inner) -> MatchResult,
) -> MatchResult {
    for m in matchers.into_iter().flatten() {
        if !f(m)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `MatchAnyOf`: true for an absent or empty list.
pub(crate) fn match_any_of<'a, T: Follow<'a> + 'a>(
    matchers: Option<Vec_<'a, T>>,
    mut f: impl FnMut(T::Inner) -> MatchResult,
) -> MatchResult {
    let Some(matchers) = matchers.filter(|v| !v.is_empty()) else {
        return Ok(true);
    };
    for m in matchers {
        if f(m)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `MatchNoneOf`.
pub(crate) fn match_none_of<'a, T: Follow<'a> + 'a>(
    matchers: Option<Vec_<'a, T>>,
    mut f: impl FnMut(T::Inner) -> MatchResult,
) -> MatchResult {
    for m in matchers.into_iter().flatten() {
        if f(m)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod hungarian_tests {
    use super::*;

    fn solve(targets: usize, accepts: &[&[usize]]) -> usize {
        hungarian(targets, accepts.len(), |j, i| Ok(accepts[i].contains(&j))).unwrap()
    }

    #[test]
    fn needs_a_distinct_target_per_matcher() {
        assert_eq!(solve(2, &[&[0, 1], &[0]]), 2);
        assert_eq!(solve(2, &[&[0], &[0]]), 0);
        assert_eq!(solve(3, &[&[0], &[0, 1], &[1, 2]]), 3);
        assert_eq!(solve(1, &[&[0], &[0]]), 0);
        assert_eq!(solve(0, &[]), 0);
        assert_eq!(solve(3, &[]), 0);
    }

    #[test]
    fn long_augmenting_path_does_not_recurse() {
        // Matcher i accepts targets i and i + 1; matcher 0 is added last and only accepts 0,
        // so it pushes everyone one to the right along a path as long as the input. A
        // recursive search would need thousands of frames; the stack here is 64 KiB.
        let n = 3000;
        let count = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || {
                let order: Vec<usize> = (1..n).chain([0]).collect();
                hungarian(n, n, |j, i| {
                    let m = order[i];
                    Ok(if m == 0 { j == 0 } else { j == m - 1 || j == m })
                })
                .unwrap()
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(count, n);
    }

    #[test]
    fn sparse_memo_remembers_pairs() {
        let mut memo = Memo::new(1 << 20, 1 << 20);
        assert!(matches!(memo, Memo::Sparse(_)));
        assert_eq!(memo.get(3, 5), None);
        memo.set(3, 5, true);
        memo.set(5, 3, false);
        assert_eq!(memo.get(3, 5), Some(true));
        assert_eq!(memo.get(5, 3), Some(false));
        let mut dense = Memo::new(4, 4);
        dense.set(3, 2, false);
        assert_eq!(dense.get(3, 2), Some(false));
        assert_eq!(dense.get(2, 3), None);
    }

    /// Every way up to three matchers can accept four targets: a matching is found if there is
    /// one, and no pair is judged twice.
    #[test]
    fn finds_every_matching() {
        fn exists(rows: &[u32], taken: u32) -> bool {
            let Some((row, rest)) = rows.split_first() else {
                return true;
            };
            (0..4).any(|j| (row & !taken) >> j & 1 != 0 && exists(rest, taken | 1 << j))
        }
        for matchers in 1..=3 {
            for bits in 0..1u32 << (4 * matchers) {
                let rows: Vec<u32> = (0..matchers).map(|i| bits >> (4 * i) & 15).collect();
                for targets in [4, 5] {
                    let mut judged = std::collections::HashSet::new();
                    let count = hungarian(targets, matchers, |j, i| {
                        assert!(judged.insert((j, i)), "judged twice");
                        Ok(j < 4 && rows[i] >> j & 1 != 0)
                    });
                    let want = if exists(&rows, 0) { matchers } else { 0 };
                    assert_eq!(count.unwrap(), want, "{rows:?} of {targets}");
                }
            }
        }
    }

    #[test]
    fn judge_errors_propagate() {
        let r = hungarian(2, 1, |_, _| Err(MatchError::TooDeep));
        assert!(matches!(r, Err(MatchError::TooDeep)));
    }

    #[test]
    fn count_range_uses_unsigned_conversions() {
        let mut b = flatbuffers::FlatBufferBuilder::new();
        let mut range = |min, max| {
            b.reset();
            let r = IntRange::create(&mut b, &crate::schema::IntRangeArgs { min, max });
            b.finish(r, None);
            let buf = b.finished_data().to_vec();
            move |size| in_count_range(size, Some(flatbuffers::root::<IntRange>(&buf).unwrap()))
        };
        assert!(range(1, 3)(2));
        assert!(!range(1, 3)(0));
        assert!(!range(1, 3)(4));
        assert!(!range(-1, 3)(2));
        assert!(range(0, -1)(usize::MAX >> 1));
        assert!(in_count_range(7, None));
    }
}
