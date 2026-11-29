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

//! The string side of `DexItem`: the sorted pool, the inverted string index
//! (`EnsureInvertedStrings`) and the keyword candidate groups of
//! `dex_item_string_candidates.cpp`.

use std::collections::{BTreeMap, BTreeSet};

use hashbrown::HashMap;

use super::DexItem;
use crate::index::inverted_string::{bitmap_plan_bytes, Bits, InvertedStringIndex};
use crate::index::keyword_trie::KeywordTrie;
use crate::index::string_pool::StringPool;
use crate::schema::StringMatchType;

/// `inverted_strings` and `inverted_string_bytes`: the reverse index of a dex and the total
/// length of the strings it indexes (saturating).
#[derive(Debug)]
pub struct InvertedStrings {
    pub index: InvertedStringIndex,
    pub bytes: usize,
}

/// `StringCandidateGroups`: for each group key, the entities (classes or methods) whose
/// strings satisfy all of the group's keywords.
pub type StringCandidateGroups<'k> = Vec<(&'k [u8], Bits)>;

impl DexItem {
    /// Number of strings.
    pub fn string_count(&self) -> usize {
        self.base.strings.len()
    }

    /// The sorted string pool.
    pub fn string_pool(&self) -> StringPool<'_> {
        StringPool::new(self)
    }

    /// `EnsureInvertedStrings`: builds the reverse index once from the kUsingString table.
    /// `None` when that table is not built, or the index does not fit 32-bit counts; callers
    /// then take their scanning path.
    pub fn ensure_inverted_strings(&self) -> Option<&InvertedStrings> {
        let forward = self.method_using_strings()?;
        self.lazy
            .inverted_strings
            .get_or_init(|| {
                let index = InvertedStringIndex::build(
                    self.string_count(),
                    self.dex().method_count(),
                    forward,
                )?;
                let mut bytes = 0usize;
                index.each_string(|id| bytes = bytes.saturating_add(self.string(id).len()));
                Some(InvertedStrings { index, bytes })
            })
            .as_ref()
    }

    /// The reverse index when it is already built (`inverted_strings_ready`).
    pub fn inverted_strings(&self) -> Option<&InvertedStrings> {
        self.lazy.inverted_strings.get().and_then(Option::as_ref)
    }

    /// `AccumulateMethodStringBytes`: adds the lengths of the strings of method `method_idx`
    /// to `bytes`. False, leaving `bytes` partly advanced, once the total could exceed the
    /// length of everything the index covers (so that a caller's sum cannot overflow).
    pub fn accumulate_method_string_bytes(&self, method_idx: u32, bytes: &mut usize) -> bool {
        let total = self.inverted_strings().map_or(0, |s| s.bytes);
        let Some(forward) = self.method_using_strings() else {
            return false;
        };
        for &string_id in forward.get(method_idx as usize) {
            let length = self.string(string_id).len();
            if length > total.saturating_sub(*bytes) {
                return false;
            }
            *bytes += length;
        }
        true
    }

    /// `BuildStringCandidateGroups`: runs `trie` over every indexed string and, per keyword,
    /// marks the entities (classes of the methods, or the methods) that use a string the
    /// keyword matches under its match type from `types`; then answers each group with the
    /// intersection of its keywords' entities. `None` where C++ returns false: the bitmaps
    /// would exceed the budget, the index is not available, or a group names a keyword
    /// `types` does not know.
    pub fn build_string_candidate_groups<'k>(
        &self,
        trie: &KeywordTrie,
        groups: &BTreeMap<&'k [u8], BTreeSet<&[u8]>>,
        types: &HashMap<&[u8], StringMatchType>,
        classes: bool,
    ) -> Option<StringCandidateGroups<'k>> {
        let entities = if classes {
            self.type_count()
        } else {
            self.dex().method_count()
        };
        // Includes keyword planes, output groups, and two working bitmaps.
        bitmap_plan_bytes(entities, self.type_count(), types.len(), groups.len())?;
        let inverted = self.ensure_inverted_strings()?;
        let mut ids: HashMap<&[u8], usize> = HashMap::with_capacity(types.len());
        let mut planes: Vec<Bits> = Vec::with_capacity(types.len());
        for &word in types.keys() {
            ids.insert(word, planes.len());
            planes.push(Bits::new(entities));
        }
        let mut last_string = vec![u32::MAX; planes.len()];
        let empty_string_id = self.empty_string_id();
        let dex = self.dex();
        let mut accept = |planes: &mut [Bits], string_id: u32, word: &[u8]| {
            let Some(&plane) = ids.get(word) else {
                return;
            };
            if last_string[plane] == string_id {
                return;
            }
            last_string[plane] = string_id;
            let bits = &mut planes[plane];
            inverted
                .index
                .visit_range(string_id as usize, string_id as usize + 1, |method| {
                    let entity = if classes {
                        dex.try_method(method).map(|m| usize::from(m.class_idx))
                    } else {
                        Some(method as usize)
                    };
                    if let Some(entity) = entity {
                        bits.set(entity);
                    }
                });
        };
        inverted.index.each_string(|string_id| {
            let value = self.string(string_id);
            trie.parse_text(value, |hit| {
                let word = trie.keyword(hit.keyword);
                let Some(&ty) = types.get(word) else {
                    return;
                };
                let matched = match ty {
                    StringMatchType::Contains => true,
                    StringMatchType::StartWith => hit.begin == 0,
                    StringMatchType::EndWith => hit.end == value.len(),
                    StringMatchType::Equal => hit.begin == 0 && hit.end == value.len(),
                    // Callers resolve SimilarRegex first; C++ aborts here.
                    _ => false,
                };
                if matched {
                    accept(&mut planes, string_id, word);
                }
            });
            if string_id == empty_string_id && types.contains_key(&b""[..]) {
                debug_assert_eq!(types.get(&b""[..]), Some(&StringMatchType::Equal));
                accept(&mut planes, string_id, b"");
            }
        });
        let mut any = Bits::new(entities);
        for plane in &planes {
            any.or(plane);
        }
        let mut result = Vec::with_capacity(groups.len());
        for (&key, required) in groups {
            // The original Batch matcher skips empty search_set even when this group has no
            // required keywords. Keep that observable condition.
            let mut matched = any.clone();
            for &word in required {
                matched.and(&planes[*ids.get(word)?]);
            }
            result.push((key, matched));
        }
        Some(result)
    }
}
