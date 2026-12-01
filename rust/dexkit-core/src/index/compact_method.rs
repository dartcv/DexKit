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

//! `CompactMethodIndex` (`compact_method_index.h`): reverse rows of
//! `(dex, method)` references, built in two phases.
//!
//! 1. Count phase, per dex inside `DexItem::ensure_init`: `begin_counts`,
//!    `count` per local edge, `finish_counts`.
//! 2. Layout phase, run by the cross-ref aggregation (Task 12) on a copy of
//!    the counted index: `begin_layout`, `empty_row` / `add_row_count`,
//!    `allocate`, cursors and `write`, then `finish`. The slots are written through a shared
//!    reference, so the rows of one dex can be filled by the jobs of several.

use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};

/// `MethodReference`: a method of some dex.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct MethodReference {
    pub dex: u16,
    pub idx: u32,
}

/// A `MethodReference` while the payload is written.
#[derive(Debug, Default)]
#[repr(C)]
struct Slot {
    dex: AtomicU16,
    idx: AtomicU32,
}

#[derive(Debug, Default)]
pub struct CompactMethodIndex {
    /// Local counts first, then destination write cursors.
    build: Vec<u32>,
    /// `rows + 1` boundaries once laid out.
    offsets: Vec<u32>,
    /// The payload in the write phase.
    slots: Vec<Slot>,
    /// The payload once finished.
    values: Vec<MethodReference>,
    /// Wide during layout so an overflowing total is caught by `allocate`.
    edges: u64,
}

impl CompactMethodIndex {
    /// `BeginCounts`: `rows` zero counts.
    pub fn begin_counts(rows: usize) -> Self {
        CompactMethodIndex {
            build: vec![0; rows],
            ..Self::default()
        }
    }

    /// An index in the count phase with the given local counts (their sum is the edge
    /// total). For tests that need counts too large to produce by counting.
    #[cfg(test)]
    pub(crate) fn with_local_counts(counts: Vec<u32>) -> Self {
        let edges = counts.iter().map(|&c| u64::from(c)).sum();
        CompactMethodIndex {
            build: counts,
            edges,
            ..Self::default()
        }
    }

    /// `Count`: one more local edge into `row`. Out-of-range rows (a
    /// malformed operand) are not counted; C++ would write out of bounds.
    #[inline]
    pub fn count(&mut self, row: u32) -> bool {
        match self.build.get_mut(row as usize) {
            Some(c) => {
                *c = c.saturating_add(1);
                true
            }
            None => false,
        }
    }

    /// `LocalCount`: edges counted into `row`; 0 outside the index.
    #[inline]
    pub fn local_count(&self, row: u32) -> u32 {
        self.build.get(row as usize).copied().unwrap_or(0)
    }

    /// `FinishCounts`: records the local edge total.
    pub fn finish_counts(&mut self, local_edges: u64) {
        self.edges = local_edges;
    }

    /// Current edge total (local after counting, final after layout).
    pub fn edges(&self) -> u64 {
        self.edges
    }

    /// Rows counted or laid out.
    pub fn rows(&self) -> usize {
        if self.offsets.is_empty() {
            self.build.len()
        } else {
            self.offsets.len() - 1
        }
    }

    /// `BeginLayout` on a copy of a counted index: row sizes start as the local counts.
    pub fn layout_of(counted: &Self) -> Self {
        let mut index = CompactMethodIndex {
            build: counted.build.clone(),
            edges: counted.edges,
            ..Self::default()
        };
        index.begin_layout();
        index
    }

    /// `BeginLayout`: row sizes start as the local counts.
    pub fn begin_layout(&mut self) {
        debug_assert_eq!(
            self.build.iter().map(|&c| u64::from(c)).sum::<u64>(),
            self.edges
        );
        self.offsets = Vec::with_capacity(self.build.len() + 1);
        self.offsets.push(0);
        self.offsets.extend_from_slice(&self.build);
    }

    /// `EmptyRow`: an alias row only exports its local edges.
    pub fn empty_row(&mut self, row: u32) {
        let r = row as usize;
        if let (Some(&local), Some(size)) = (self.build.get(r), self.offsets.get_mut(r + 1)) {
            self.edges = self.edges.saturating_sub(u64::from(local));
            *size = 0;
        }
    }

    /// `AddRowCount`: `count` imported edges for `row`.
    pub fn add_row_count(&mut self, row: u32, count: u32) {
        if let Some(size) = self.offsets.get_mut(row as usize + 1) {
            self.edges = self.edges.saturating_add(u64::from(count));
            *size = size.saturating_add(count);
        }
    }

    /// `Allocate`: prefix sums and the payload. `false` (C++ aborts) when
    /// the total does not fit a `u32` boundary.
    pub fn allocate(&mut self) -> bool {
        if self.edges > u64::from(u32::MAX) {
            return false;
        }
        let mut sum = 0u64;
        for o in self.offsets.iter_mut().skip(1) {
            sum += u64::from(*o);
            *o = sum as u32;
        }
        debug_assert_eq!(sum, self.edges);
        self.slots.resize_with(self.edges as usize, Slot::default);
        true
    }

    pub fn row_begin(&self, row: u32) -> u32 {
        self.offsets.get(row as usize).copied().unwrap_or(0)
    }

    pub fn row_end(&self, row: u32) -> u32 {
        self.offsets.get(row as usize + 1).copied().unwrap_or(0)
    }

    /// Write cursor of `row` during the write phase.
    pub fn cursor(&mut self, row: u32) -> Option<&mut u32> {
        self.build.get_mut(row as usize)
    }

    /// `ReserveLocal`: local edges go first in their row.
    pub fn reserve_local(&mut self, row: u32) {
        let begin = self.row_begin(row);
        if let Some(c) = self.build.get_mut(row as usize) {
            *c = begin.saturating_add(*c);
        }
    }

    /// `SetImportCursor`.
    pub fn set_import_cursor(&mut self, row: u32, begin: u32) {
        if let Some(c) = self.build.get_mut(row as usize) {
            *c = begin;
        }
    }

    /// The cursors of all rows, to be given to the one job that writes the edges of this dex.
    pub fn take_cursors(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.build)
    }

    /// `Write`: stores `(dex, method)` at payload `position`.
    ///
    /// Every edge has a position of its own, and [`finish`](Self::finish) takes the index by a
    /// unique reference, which the threads that write have to be done for: nothing needs an
    /// ordering.
    #[inline]
    pub fn write(&self, position: usize, dex: u16, idx: u32) {
        if let Some(slot) = self.slots.get(position) {
            slot.dex.store(dex, Ordering::Relaxed);
            slot.idx.store(idx, Ordering::Relaxed);
        }
    }

    /// `ReleaseBuild`: drops the counts / cursors; from now on the rows can be read.
    pub fn finish(&mut self) {
        self.build = Vec::new();
        // In place, as a slot has the size and alignment of a reference, and nothing to do, as
        // it has the same layout.
        self.values = std::mem::take(&mut self.slots)
            .into_iter()
            .map(|slot| MethodReference {
                dex: slot.dex.into_inner(),
                idx: slot.idx.into_inner(),
            })
            .collect();
    }

    /// References of `row`; empty outside the index or before layout.
    #[inline]
    pub fn get(&self, row: usize) -> &[MethodReference] {
        match (self.offsets.get(row), self.offsets.get(row.wrapping_add(1))) {
            (Some(&b), Some(&e)) => self.values.get(b as usize..e as usize).unwrap_or(&[]),
            _ => &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_then_layout_then_write() {
        let mut idx = CompactMethodIndex::begin_counts(3);
        assert!(idx.count(0));
        assert!(idx.count(2));
        assert!(idx.count(2));
        assert!(!idx.count(3));
        idx.finish_counts(3);
        assert_eq!(
            (idx.local_count(0), idx.local_count(1), idx.local_count(2)),
            (1, 0, 2)
        );
        assert_eq!(idx.local_count(9), 0);
        assert_eq!(idx.rows(), 3);

        idx.begin_layout();
        idx.add_row_count(1, 1);
        assert!(idx.allocate());
        assert_eq!(idx.edges(), 4);
        assert_eq!((idx.row_begin(1), idx.row_end(1)), (1, 2));
        for r in 0..3 {
            idx.reserve_local(r);
        }
        idx.write(0, 0, 7);
        idx.write(1, 1, 8);
        idx.write(2, 0, 9);
        idx.write(3, 0, 10);
        idx.finish();
        assert_eq!(idx.get(0), &[MethodReference { dex: 0, idx: 7 }]);
        assert_eq!(idx.get(1), &[MethodReference { dex: 1, idx: 8 }]);
        assert_eq!(idx.get(2).len(), 2);
        assert!(idx.get(3).is_empty());
    }

    #[test]
    fn empty_row_drops_local_edges() {
        let mut idx = CompactMethodIndex::begin_counts(2);
        idx.count(1);
        idx.finish_counts(1);
        idx.begin_layout();
        idx.empty_row(1);
        assert!(idx.allocate());
        assert_eq!(idx.edges(), 0);
        assert!(idx.get(1).is_empty());
    }
}
