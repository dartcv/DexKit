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

//! The reverse `const-string` index and its bitmaps (`Core/dexkit/include/
//! inverted_string_index.h`): for every string id, the methods that load it.
//!
//! [`InvertedStringIndex`] is built once per dex from the immutable forward rows
//! (`method_using_string_ids`). Strings used by one method store the method inline, the others
//! keep a run of methods; ids are 16 bits wide while a dex has at most 65536 methods.
//!
//! `inverted_string::MatchScope`, the thread-local that hands a precomputed bitmap to the root
//! `using_strings` predicate, is not ported here: the matcher takes the bitmap explicitly.

use super::compact_id::CompactIdIndex;

/// `kBitmapBudget`: bytes of bitmaps one dex may request.
pub const BITMAP_BUDGET: usize = 16 * 1024 * 1024;

/// `WordCount`: 64-bit words holding `entities` bits.
#[inline]
pub const fn word_count(entities: usize) -> usize {
    entities.div_ceil(64)
}

/// `QueryPlan::Route`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Route {
    #[default]
    Legacy,
    Keywords,
    Range,
    Empty,
}

/// `QueryPlan`: chosen on the submitting thread, before the task granularity changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QueryPlan {
    pub route: Route,
    /// The string ids of a `Range` route.
    pub begin: usize,
    pub end: usize,
    pub index_ready: bool,
    /// A range chosen from one of several conditions is only a necessary seed.
    pub proves_all_strings: bool,
}

impl QueryPlan {
    /// `Admitted`.
    pub fn admitted(&self) -> bool {
        self.route != Route::Legacy
    }
}

/// `BitmapPlanBytes`: the bitmap bytes a plan requests, or `None` when it exceeds the budget.
/// Both construction and consumption are checked: a method batch retains its groups while
/// adding a method union and a differently sized type union.
pub fn bitmap_plan_bytes(
    entities: usize,
    types: usize,
    keywords: usize,
    groups: usize,
) -> Option<usize> {
    let words = word_count(entities);
    let type_words = word_count(types);
    let word_limit = BITMAP_BUDGET / 8;
    if words == 0 || keywords == 0 || groups == 0 || words > word_limit || type_words > word_limit {
        return None;
    }
    let bytes = words * 8;
    let type_bytes = type_words * 8;
    let slots = BITMAP_BUDGET / bytes;
    if keywords > slots || groups > slots - keywords || slots - keywords - groups < 2 {
        return None;
    }
    let consumer_slots = (BITMAP_BUDGET - type_bytes) / bytes;
    if groups >= consumer_slots {
        return None;
    }
    Some(((keywords + groups + 2) * bytes).max((groups + 1) * bytes + type_bytes))
}

/// `Bits`: a fixed-size bitmap over entity ids. Ids past its size are ignored by `set` and
/// absent for `has`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bits {
    words: Vec<u64>,
}

impl Bits {
    pub fn new(count: usize) -> Self {
        Bits {
            words: vec![0; word_count(count)],
        }
    }

    #[inline]
    pub fn set(&mut self, id: usize) {
        if let Some(w) = self.words.get_mut(id / 64) {
            *w |= 1u64 << (id % 64);
        }
    }

    #[inline]
    pub fn has(&self, id: usize) -> bool {
        self.words
            .get(id / 64)
            .is_some_and(|w| w & (1u64 << (id % 64)) != 0)
    }

    /// `Or`; a shorter `other` contributes zeros.
    pub fn or(&mut self, other: &Bits) {
        for (w, o) in self.words.iter_mut().zip(&other.words) {
            *w |= o;
        }
    }

    /// `And`; a shorter `other` contributes zeros.
    pub fn and(&mut self, other: &Bits) {
        for (i, w) in self.words.iter_mut().enumerate() {
            *w &= other.words.get(i).copied().unwrap_or(0);
        }
    }

    /// `Each`: the set ids in increasing order.
    pub fn each(&self, mut visit: impl FnMut(u32)) {
        for (i, &w) in self.words.iter().enumerate() {
            let mut word = w;
            while word != 0 {
                visit((i * 64 + word.trailing_zeros() as usize) as u32);
                word &= word - 1;
            }
        }
    }

    /// Number of set bits.
    pub fn count_ones(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }
}

/// `RankBits`: [`Bits`] with the number of set bits before an id, after `finish`.
#[derive(Debug, Clone, Default)]
struct RankBits {
    bits: Bits,
    prefix: Vec<u32>,
}

impl RankBits {
    fn new(count: usize) -> Self {
        let bits = Bits::new(count);
        let prefix = vec![0; bits.words.len() + 1];
        RankBits { bits, prefix }
    }

    fn finish(&mut self) {
        for (i, w) in self.bits.words.iter().enumerate() {
            self.prefix[i + 1] = self.prefix[i] + w.count_ones();
        }
    }

    /// Set bits below `id`; every set bit for an id past the end.
    #[inline]
    fn rank(&self, id: usize) -> u32 {
        let word = id / 64;
        let Some(&w) = self.bits.words.get(word) else {
            return self.prefix.last().copied().unwrap_or(0);
        };
        let bit = id % 64;
        self.prefix[word]
            + if bit != 0 {
                (w & ((1u64 << bit) - 1)).count_ones()
            } else {
                0
            }
    }
}

/// The forward rows an index is built from: one list of string ids per method.
pub trait ForwardRows {
    fn row(&self, method: usize) -> &[u32];
}

impl ForwardRows for CompactIdIndex<u32> {
    fn row(&self, method: usize) -> &[u32] {
        self.get(method)
    }
}

impl<R: AsRef<[u32]>> ForwardRows for [R] {
    fn row(&self, method: usize) -> &[u32] {
        self[method].as_ref()
    }
}

/// `inverted_string::Index`, immutable once built.
///
/// Built from a ready forward index; no code bytes are decoded here. Each pass visits methods
/// in id order and deduplicates repeated `const-string` instructions of a method. Counts of
/// the first pass are reused as exact row cursors in the second.
#[derive(Debug, Clone)]
pub struct InvertedStringIndex {
    narrow: bool,
    /// Strings that have at least one method.
    presence: RankBits,
    /// Among those, the ones with more than one method.
    multiple: RankBits,
    /// Run boundaries of the `many` rows, one per multi-method string plus the end.
    offsets: Vec<u32>,
    one16: Vec<u16>,
    many16: Vec<u16>,
    one32: Vec<u32>,
    many32: Vec<u32>,
}

impl InvertedStringIndex {
    /// `Build` over `methods` rows of `strings` possible ids. `None` when the sizes exceed
    /// 32 bits (the C++ index then stays not ready and callers scan instead). A forward id
    /// past `strings` is skipped; a valid table has none.
    pub fn build<F: ForwardRows + ?Sized>(
        strings: usize,
        methods: usize,
        forward: &F,
    ) -> Option<Self> {
        if u32::try_from(strings).is_err() || u32::try_from(methods).is_err() {
            return None;
        }
        let mut counts = vec![0u32; strings];
        let mut seen = vec![u32::MAX; strings];
        let mut edges = 0u64;
        for method in 0..methods as u32 {
            for &id in forward.row(method as usize) {
                let Some(slot) = seen.get_mut(id as usize) else {
                    continue;
                };
                if *slot == method {
                    continue;
                }
                *slot = method;
                edges += 1;
                if edges > u64::from(u32::MAX) {
                    return None;
                }
                counts[id as usize] += 1;
            }
        }
        let used = counts.iter().filter(|&&c| c != 0).count();
        let singles = counts.iter().filter(|&&c| c == 1).count();
        let edges = edges as usize;
        let narrow = methods as u64 <= u64::from(u16::MAX) + 1;
        let mut index = InvertedStringIndex {
            narrow,
            presence: RankBits::new(strings),
            multiple: RankBits::new(used),
            offsets: vec![0; used - singles + 1],
            one16: Vec::new(),
            many16: Vec::new(),
            one32: Vec::new(),
            many32: Vec::new(),
        };
        if narrow {
            index.one16 = vec![0; singles];
            index.many16 = vec![0; edges - singles];
        } else {
            index.one32 = vec![0; singles];
            index.many32 = vec![0; edges - singles];
        }
        let (mut row, mut one, mut multi, mut value) = (0usize, 0u32, 0usize, 0u32);
        for (id, slot) in counts.iter_mut().enumerate() {
            let count = *slot;
            if count == 0 {
                continue;
            }
            index.presence.bits.set(id);
            if count == 1 {
                *slot = one;
                one += 1;
            } else {
                index.multiple.bits.set(row);
                index.offsets[multi] = value;
                multi += 1;
                *slot = value;
                value += count;
            }
            row += 1;
        }
        index.offsets[multi] = value;
        index.presence.finish();
        index.multiple.finish();
        seen.fill(u32::MAX);
        for method in 0..methods as u32 {
            for &id in forward.row(method as usize) {
                let Some(slot) = seen.get_mut(id as usize) else {
                    continue;
                };
                if *slot == method {
                    continue;
                }
                *slot = method;
                let position = counts[id as usize] as usize;
                counts[id as usize] += 1;
                let many = index
                    .multiple
                    .bits
                    .has(index.presence.rank(id as usize) as usize);
                match (narrow, many) {
                    (true, true) => index.many16[position] = method as u16,
                    (true, false) => index.one16[position] = method as u16,
                    (false, true) => index.many32[position] = method,
                    (false, false) => index.one32[position] = method,
                }
            }
        }
        Some(index)
    }

    /// `VisitRange`: the methods that use a string of `begin..end`: first the strings with
    /// one method, then those with several, each in string id order (a method shows once per
    /// string it uses).
    pub fn visit_range(&self, begin: usize, end: usize, mut visit: impl FnMut(u32)) {
        if begin >= end {
            return;
        }
        let a = self.presence.rank(begin);
        let b = self.presence.rank(end);
        let ma = self.multiple.rank(a as usize);
        let mb = self.multiple.rank(b as usize);
        let singles = (a - ma) as usize..(b - mb) as usize;
        let runs = self.offsets[ma as usize] as usize..self.offsets[mb as usize] as usize;
        if self.narrow {
            self.one16[singles]
                .iter()
                .for_each(|&m| visit(u32::from(m)));
            self.many16[runs].iter().for_each(|&m| visit(u32::from(m)));
        } else {
            self.one32[singles].iter().for_each(|&m| visit(m));
            self.many32[runs].iter().for_each(|&m| visit(m));
        }
    }

    /// `CountRange`: the distinct (method, string) edges of `begin..end`, not the union of
    /// method ids; two matching strings of one method count twice.
    pub fn count_range(&self, begin: usize, end: usize) -> usize {
        if begin >= end {
            return 0;
        }
        let a = self.presence.rank(begin);
        let b = self.presence.rank(end);
        let ma = self.multiple.rank(a as usize);
        let mb = self.multiple.rank(b as usize);
        (b - a) as usize - (mb - ma) as usize
            + (self.offsets[mb as usize] - self.offsets[ma as usize]) as usize
    }

    /// `EachString`: the string ids that have a method, in increasing order.
    pub fn each_string(&self, visit: impl FnMut(u32)) {
        self.presence.bits.each(visit);
    }

    /// Number of strings that have a method.
    pub fn string_count(&self) -> usize {
        self.presence.prefix.last().copied().unwrap_or(0) as usize
    }
}
