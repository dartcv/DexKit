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

//! Descriptor-keyed tables that store no key bytes.
//!
//! The C++ core keys `phmap::flat_hash_map`s with `string_view`s into the
//! dex images (`DexItem::type_ids_map`, `DexKit::class_declare_dex_map`).
//! Here a table stores only values; the caller passes `key_of`, which maps a
//! stored value back to its descriptor bytes, for hashing on growth and for
//! equality on lookup.

use std::hash::BuildHasher;

use hashbrown::hash_table::Entry;
use hashbrown::{DefaultHashBuilder, HashTable};

/// Values keyed by descriptor bytes that `key_of` recovers from a value.
#[derive(Clone, Default)]
pub struct DescTable<V> {
    table: HashTable<V>,
    hasher: DefaultHashBuilder,
}

impl<V: Copy> DescTable<V> {
    pub fn with_capacity(n: usize) -> Self {
        DescTable {
            table: HashTable::with_capacity(n),
            hasher: DefaultHashBuilder::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.table.len()
    }

    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// Inserts `value` under `desc`, or replaces the stored value `old` when
    /// `replace(old, value)` holds. Returns whether `value` was stored.
    pub fn insert_if<'k>(
        &mut self,
        desc: &[u8],
        value: V,
        key_of: impl Fn(V) -> &'k [u8],
        replace: impl FnOnce(V, V) -> bool,
    ) -> bool {
        let hash = self.hasher.hash_one(desc);
        let hasher = &self.hasher;
        match self.table.entry(
            hash,
            |&v| key_of(v) == desc,
            |&v| hasher.hash_one(key_of(v)),
        ) {
            Entry::Occupied(mut slot) => {
                let stored = replace(*slot.get(), value);
                if stored {
                    *slot.get_mut() = value;
                }
                stored
            }
            Entry::Vacant(slot) => {
                slot.insert(value);
                true
            }
        }
    }

    /// Inserts or replaces the value under `desc` (last wins, like
    /// `map[key] = value`).
    pub fn insert_last<'k>(&mut self, desc: &[u8], value: V, key_of: impl Fn(V) -> &'k [u8]) {
        let hash = self.hasher.hash_one(desc);
        let hasher = &self.hasher;
        match self.table.entry(
            hash,
            |&v| key_of(v) == desc,
            |&v| hasher.hash_one(key_of(v)),
        ) {
            Entry::Occupied(mut slot) => *slot.get_mut() = value,
            Entry::Vacant(slot) => {
                slot.insert(value);
            }
        }
    }

    /// The value stored under `desc`.
    #[inline]
    pub fn get<'k>(&self, desc: &[u8], key_of: impl Fn(V) -> &'k [u8]) -> Option<V> {
        let hash = self.hasher.hash_one(desc);
        self.table.find(hash, |&v| key_of(v) == desc).copied()
    }
}

/// `class_declare_dex_map`: descriptor -> `(dex_id, type_idx)` of the dex
/// that defines the class (see `DexKit::class_decl` for which one).
pub type ClassDeclMap = DescTable<(u16, u32)>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditional_and_last_wins() {
        let keys: [&[u8]; 3] = [b"La;", b"Lb;", b"La;"];
        let key_of = |i: usize| keys[i];
        let mut highest = DescTable::default();
        // Insertion order does not matter for an order-based predicate.
        for i in [2, 1, 0] {
            highest.insert_if(keys[i], i, key_of, |old, new| new > old);
        }
        assert_eq!(highest.get(b"La;", key_of), Some(2));
        assert_eq!(highest.get(b"Lb;", key_of), Some(1));
        assert_eq!(highest.get(b"Lc;", key_of), None);
        assert_eq!(highest.len(), 2);

        let mut last = DescTable::default();
        for (i, k) in keys.iter().enumerate() {
            last.insert_last(k, i, key_of);
        }
        assert_eq!(last.get(b"La;", key_of), Some(2));
        assert_eq!(last.get(b"Lb;", key_of), Some(1));
    }

    #[test]
    fn grows_past_initial_capacity() {
        let keys: Vec<Vec<u8>> = (0..1000).map(|i| format!("Lk{i};").into_bytes()).collect();
        let key_of = |i: u32| keys[i as usize].as_slice();
        let mut t = DescTable::with_capacity(1);
        for i in 0..1000u32 {
            assert!(t.insert_if(&keys[i as usize], i, key_of, |_, _| false));
        }
        for i in 0..1000u32 {
            assert_eq!(t.get(&keys[i as usize], key_of), Some(i));
        }
    }
}
