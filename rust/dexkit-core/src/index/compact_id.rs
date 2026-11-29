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

//! `CompactIdIndex` (`compact_id_index.h`): rows of ids in one payload
//! vector, delimited by adjacent `u32` boundaries.

/// Immutable after publication. Build every row in increasing row order,
/// including empty rows; adjacent boundaries delimit rows and keep
/// duplicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactIdIndex<T> {
    /// `rows + 1` boundaries; row `r` is `ids[offsets[r]..offsets[r + 1]]`.
    offsets: Vec<u32>,
    ids: Vec<T>,
}

impl<T> Default for CompactIdIndex<T> {
    fn default() -> Self {
        CompactIdIndex {
            offsets: Vec::new(),
            ids: Vec::new(),
        }
    }
}

impl<T> CompactIdIndex<T> {
    /// `resize(rows)`: `rows` empty rows, ready to be built.
    pub fn with_rows(rows: usize) -> Self {
        CompactIdIndex {
            offsets: vec![0; rows.saturating_add(1)],
            ids: Vec::new(),
        }
    }

    /// `ReserveValues`: room for `values` ids in the payload.
    pub fn reserve_values(&mut self, values: usize) {
        self.ids.reserve(values);
    }

    /// Number of rows.
    pub fn rows(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    /// Total ids over all rows (`ValueCount`).
    pub fn value_count(&self) -> usize {
        self.ids.len()
    }

    /// `BeginRow`: opens `row` and returns the payload to append its ids to.
    /// A row outside the index is ignored by the matching [`end_row`].
    ///
    /// [`end_row`]: CompactIdIndex::end_row
    pub fn begin_row(&mut self, row: u32) -> &mut Vec<T> {
        let start = Self::offset(self.ids.len());
        let row = row as usize;
        if row < self.rows() {
            self.offsets[row] = start;
        }
        &mut self.ids
    }

    /// `EndRow`: closes `row` at the current payload length.
    pub fn end_row(&mut self, row: u32) {
        let end = Self::offset(self.ids.len());
        let row = row as usize;
        if row < self.rows() {
            self.offsets[row + 1] = end;
        }
    }

    /// Builds the whole index from one iterator per row, in row order.
    pub fn build(rows: usize, mut row: impl FnMut(u32, &mut Vec<T>)) -> Self {
        let mut index = Self::with_rows(rows);
        for r in 0..rows as u32 {
            row(r, index.begin_row(r));
            index.end_row(r);
        }
        index
    }

    /// The ids of `row`; empty for a row outside the index.
    #[inline]
    pub fn get(&self, row: usize) -> &[T] {
        match (self.offsets.get(row), self.offsets.get(row.wrapping_add(1))) {
            (Some(&begin), Some(&end)) => self.ids.get(begin as usize..end as usize).unwrap_or(&[]),
            _ => &[],
        }
    }

    /// A payload length as a boundary. Payloads are bounded by the dex size
    /// (a `u32`), so this cannot saturate for a real dex; `get` turns a
    /// saturated boundary into an empty row instead of a panic.
    fn offset(len: usize) -> u32 {
        u32::try_from(len).unwrap_or(u32::MAX)
    }
}

impl<T> std::ops::Index<usize> for CompactIdIndex<T> {
    type Output = [T];
    fn index(&self, row: usize) -> &[T] {
        self.get(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_delimited_by_adjacent_boundaries() {
        let idx = CompactIdIndex::build(4, |r, out| {
            for i in 0..r {
                out.push(r * 10 + i);
            }
        });
        assert_eq!(idx.rows(), 4);
        assert_eq!(idx.get(0), &[] as &[u32]);
        assert_eq!(idx.get(1), &[10]);
        assert_eq!(idx.get(3), &[30, 31, 32]);
        assert_eq!(&idx[2], &[20, 21]);
        assert_eq!(idx.value_count(), 6);
        assert!(idx.get(4).is_empty());
        assert!(idx.get(usize::MAX).is_empty());
    }

    #[test]
    fn empty_and_unbuilt_indexes_have_no_rows() {
        let idx: CompactIdIndex<u8> = CompactIdIndex::default();
        assert_eq!(idx.rows(), 0);
        assert!(idx.get(0).is_empty());
        let mut idx: CompactIdIndex<u8> = CompactIdIndex::with_rows(2);
        idx.begin_row(9).push(1);
        idx.end_row(9);
        assert!(idx.get(0).is_empty() && idx.get(1).is_empty());
    }
}
