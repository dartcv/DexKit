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

//! Per-job memo of strings that matched no keyword (`Core/dexkit/include/
//! negative_string_memo.h`, with the reservation of `QueryContext::TryReserveStringMemo`).
//!
//! A set bit means the keyword automaton ran to completion on that string with no hit for
//! this exact trie. A positive or a never visited string both take the normal path; nothing
//! is shared between jobs or dex files.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::inverted_string::word_count;

/// Bytes of memo bitmaps one query may hold at a time (`budget` of `TryReserveStringMemo`).
pub const STRING_MEMO_BUDGET: usize = 1024 * 1024;

/// The query-wide memo budget (`string_memo_bytes_`).
#[derive(Debug, Default)]
pub struct StringMemoBudget {
    used: AtomicUsize,
}

impl StringMemoBudget {
    /// `TryReserveStringMemo`.
    pub fn try_reserve(&self, bytes: usize) -> bool {
        if bytes > STRING_MEMO_BUDGET {
            return false;
        }
        let mut used = self.used.load(Ordering::Relaxed);
        while used <= STRING_MEMO_BUDGET - bytes {
            match self.used.compare_exchange_weak(
                used,
                used + bytes,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => used = current,
            }
        }
        false
    }

    /// `ReleaseStringMemo`.
    pub fn release(&self, bytes: usize) {
        self.used.fetch_sub(bytes, Ordering::Relaxed);
    }

    /// Bytes currently reserved.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }
}

/// The memo of one batch-query job over a dex of `strings` strings. It may hold no bitmap
/// (no budget left, or nothing to memoize): it then records nothing and contains nothing.
#[derive(Debug)]
pub struct NegativeStringMemo<'b> {
    budget: &'b StringMemoBudget,
    reserved: usize,
    bits: Vec<u64>,
}

impl<'b> NegativeStringMemo<'b> {
    /// `NegativeStringMemo(query, strings)`; `strings == 0` asks for no memo (the batch
    /// finder passes 0 when it does not parse every string).
    pub fn new(budget: &'b StringMemoBudget, strings: usize) -> Self {
        let words = word_count(strings);
        let requested = words * std::mem::size_of::<u64>();
        let reserved = if budget.try_reserve(requested) {
            requested
        } else {
            0
        };
        NegativeStringMemo {
            budget,
            reserved,
            bits: vec![0; reserved / std::mem::size_of::<u64>()],
        }
    }

    /// Whether `string` was recorded as matching nothing.
    #[inline]
    pub fn contains(&self, string: u32) -> bool {
        self.bits
            .get(string as usize / 64)
            .is_some_and(|w| w & (1u64 << (string % 64)) != 0)
    }

    /// `RecordEmpty`: the parse of `string` completed with no hit.
    #[inline]
    pub fn record_empty(&mut self, string: u32) {
        if let Some(w) = self.bits.get_mut(string as usize / 64) {
            *w |= 1u64 << (string % 64);
        }
    }

    /// Bytes of the budget this memo holds.
    pub fn reserved_bytes(&self) -> usize {
        self.reserved
    }
}

impl Drop for NegativeStringMemo<'_> {
    fn drop(&mut self) {
        self.budget.release(self.reserved);
    }
}
