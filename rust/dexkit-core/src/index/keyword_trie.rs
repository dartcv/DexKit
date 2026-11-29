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

//! The multi-keyword automaton behind `using_strings` prefilters and batch finders, the
//! replacement of `acdat::AhoCorasickDoubleArrayTrie<std::string_view>` (`Core/third_party/
//! aho_corasick_trie/acdat`) on top of the `aho-corasick` crate.
//!
//! The C++ trie is built over the ASCII-lowercased keywords and walks the text lowercased as
//! well, so it finds every keyword at every position regardless of case. A hit of a keyword
//! that is case sensitive is kept only when the text slice equals the keyword byte for byte.
//! Keywords with the same lowercased form share a trie key and each reports its own hits.
//! [`KeywordTrie`] does the same: it builds an `ascii_case_insensitive` automaton over the
//! distinct lowercased keywords and filters its overlapping matches per keyword.
//!
//! Empty keywords never produce a hit here. The C++ trie differs: it emits no empty-keyword
//! hit at the root, but does at every text position from depth 2 on. No consumer depends on
//! those hits: an empty keyword is answered through `empty_string_id` instead, every match
//! type but `Contains` rejects a hit that does not span the string, and the extra hits only
//! make the C++ negative string memo record more (an optimization).

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use hashbrown::HashMap;

/// Up to this many distinct keywords a DFA is built; more use the contiguous NFA, which is
/// much smaller.
pub const DFA_KEYWORD_LIMIT: usize = 2000;

/// One occurrence of a keyword: `text[begin..end]`, of keyword number `keyword` of the list
/// the trie was built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    pub begin: usize,
    pub end: usize,
    pub keyword: usize,
}

struct Keyword {
    bytes: Box<[u8]>,
    ignore_case: bool,
}

/// An immutable automaton, shared between threads.
pub struct KeywordTrie {
    keywords: Vec<Keyword>,
    ac: Option<AhoCorasick>,
    /// For each automaton pattern, the keywords (by index) whose lowercased form it is.
    variants: Vec<Vec<u32>>,
}

impl KeywordTrie {
    /// `Builder::Build`: keywords with their `ignore_case` flag. `None` when the automaton
    /// exceeds the size limits of every `aho-corasick` kind (C++ has no limit); callers then
    /// take their scanning path, as for any other plan they cannot build.
    pub fn new(keywords: &[(&[u8], bool)]) -> Option<Self> {
        let mut pattern_of: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut variants: Vec<Vec<u32>> = Vec::new();
        let mut owned = Vec::with_capacity(keywords.len());
        for (i, &(bytes, ignore_case)) in keywords.iter().enumerate() {
            owned.push(Keyword {
                bytes: bytes.into(),
                ignore_case,
            });
            if bytes.is_empty() {
                continue;
            }
            let lowered = bytes.to_ascii_lowercase();
            let next = patterns.len();
            let id = *pattern_of.entry(lowered.clone()).or_insert_with(|| {
                patterns.push(lowered);
                variants.push(Vec::new());
                next
            });
            variants[id].push(i as u32);
        }
        let ac = match patterns.is_empty() {
            true => None,
            false => Some(build_automaton(&patterns)?),
        };
        Some(KeywordTrie {
            keywords: owned,
            ac,
            variants,
        })
    }

    /// Number of keywords the trie was built from.
    pub fn len(&self) -> usize {
        self.keywords.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keywords.is_empty()
    }

    /// Keyword `index` of the build list.
    pub fn keyword(&self, index: usize) -> &[u8] {
        &self.keywords[index].bytes
    }

    /// `ParseText`: calls `f` for every occurrence of every keyword in `text`, overlapping
    /// ones included. Hits come in increasing order of their end offset; the order among the
    /// hits that end together is not the C++ order.
    pub fn parse_text(&self, text: &[u8], mut f: impl FnMut(Hit)) {
        let Some(ac) = &self.ac else {
            return;
        };
        for m in ac.find_overlapping_iter(text) {
            let (begin, end) = (m.start(), m.end());
            for &k in &self.variants[m.pattern().as_usize()] {
                let keyword = &self.keywords[k as usize];
                if keyword.ignore_case || text[begin..end] == *keyword.bytes {
                    f(Hit {
                        begin,
                        end,
                        keyword: k as usize,
                    });
                }
            }
        }
    }

    /// [`parse_text`](Self::parse_text) collected.
    pub fn hits(&self, text: &[u8]) -> Vec<Hit> {
        let mut hits = Vec::new();
        self.parse_text(text, |h| hits.push(h));
        hits
    }
}

fn build_automaton(patterns: &[Vec<u8>]) -> Option<AhoCorasick> {
    let first = if patterns.len() <= DFA_KEYWORD_LIMIT {
        AhoCorasickKind::DFA
    } else {
        AhoCorasickKind::ContiguousNFA
    };
    // A DFA that does not fit the size limits falls back to the NFAs.
    [
        first,
        AhoCorasickKind::ContiguousNFA,
        AhoCorasickKind::NoncontiguousNFA,
    ]
    .into_iter()
    .find_map(|kind| {
        AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .kind(Some(kind))
            .ascii_case_insensitive(true)
            .build(patterns)
            .ok()
    })
}
