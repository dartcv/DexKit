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
//! An empty keyword is a hit of the C++ trie too, by the accident of how its failure states are
//! built, and the hit is observable: a keyword that normalizes to the empty text under
//! `EndWith` (Kotlin's `usingStrings("$", SimilarRegex)`) accepts it at the end of a string.
//! [`EmptyHits`] reproduces it.

use std::collections::VecDeque;

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use hashbrown::HashMap;

use crate::schema::StringMatchType;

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

impl Hit {
    /// Whether the hit, in a text of `len` bytes, is one under match type `ty`. Callers resolve
    /// `SimilarRegex` first (C++ aborts on it); a type outside the schema enum hits nothing
    /// (C++ reads an uninitialized `bool`, R27).
    pub fn satisfies(&self, ty: StringMatchType, len: usize) -> bool {
        match ty {
            StringMatchType::Contains => true,
            StringMatchType::StartWith => self.begin == 0,
            StringMatchType::EndWith => self.end == len,
            StringMatchType::Equal => self.begin == 0 && self.end == len,
            _ => false,
        }
    }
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
    /// The empty keywords (by index) and where they hit.
    empty: Option<Box<(Vec<u32>, EmptyHits)>>,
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
        let mut empty = Vec::new();
        for (i, &(bytes, ignore_case)) in keywords.iter().enumerate() {
            owned.push(Keyword {
                bytes: bytes.into(),
                ignore_case,
            });
            if bytes.is_empty() {
                empty.push(i as u32);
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
        let empty = (!empty.is_empty())
            .then(|| Box::new((empty, EmptyHits::new(keywords.iter().map(|k| k.0)))));
        Some(KeywordTrie {
            keywords: owned,
            ac,
            variants,
            empty,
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
    /// ones included. Hits come in increasing order of their end offset, then those of the
    /// empty keywords, also by offset; the order among the hits that end together is not the
    /// C++ order. (Every consumer only collects the keywords hit.)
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
        if let Some(empty) = &self.empty {
            let (keywords, hits) = &**empty;
            hits.each(text, |end| {
                for &k in keywords {
                    f(Hit {
                        begin: end,
                        end,
                        keyword: k as usize,
                    });
                }
            });
        }
    }

    /// [`parse_text`](Self::parse_text) collected.
    pub fn hits(&self, text: &[u8]) -> Vec<Hit> {
        let mut hits = Vec::new();
        self.parse_text(text, |h| hits.push(h));
        hits
    }
}

/// Where the C++ trie reports an empty keyword (`Builder::ConstructFailureStates`).
///
/// The empty keyword is an emit of the root. A state of depth 1 does not take over the emits of
/// its failure state, the root; a deeper one does. So the empty keyword is emitted in exactly
/// the states of depth 2 and more whose failure chain reaches the root without passing through
/// depth 1: after a byte sequence that ends with two or more bytes of a keyword's head, the
/// last of which is the first byte of no keyword.
#[derive(Debug)]
pub struct EmptyHits {
    nodes: Vec<EmptyNode>,
}

#[derive(Debug, Default)]
struct EmptyNode {
    /// Sorted by byte.
    children: Vec<(u8, u32)>,
    fail: u32,
    emits: bool,
}

impl EmptyHits {
    /// Over all keywords of the trie; the empty ones change nothing.
    pub fn new<'k>(keywords: impl Iterator<Item = &'k [u8]>) -> Self {
        let mut nodes = vec![EmptyNode::default()];
        for keyword in keywords {
            let mut node = 0usize;
            for c in keyword.to_ascii_lowercase() {
                let found = nodes[node].children.binary_search_by_key(&c, |e| e.0);
                node = match found {
                    Ok(i) => nodes[node].children[i].1 as usize,
                    Err(i) => {
                        let created = nodes.len();
                        nodes.push(EmptyNode::default());
                        nodes[node].children.insert(i, (c, created as u32));
                        created
                    }
                };
            }
        }
        let mut this = EmptyHits { nodes };
        // Breadth first; a state of depth 1 fails to the root and emits nothing.
        let mut queue: VecDeque<u32> = this.nodes[0].children.iter().map(|e| e.1).collect();
        while let Some(parent) = queue.pop_front() {
            let above = this.nodes[parent as usize].fail;
            for (c, child) in this.nodes[parent as usize].children.clone() {
                let fail = this.next(above, c);
                let emits = fail == 0 || this.nodes[fail as usize].emits;
                let node = &mut this.nodes[child as usize];
                (node.fail, node.emits) = (fail, emits);
                queue.push_back(child);
            }
        }
        this
    }

    /// The state after byte `c` (lowercase) in state `node`.
    fn next(&self, mut node: u32, c: u8) -> u32 {
        loop {
            let EmptyNode { children, fail, .. } = &self.nodes[node as usize];
            match children.binary_search_by_key(&c, |e| e.0) {
                Ok(i) => return children[i].1,
                Err(_) if node == 0 => return 0,
                Err(_) => node = *fail,
            }
        }
    }

    /// Whether an empty keyword of match type `ty` accepts a hit in `text`.
    pub fn any_satisfies(&self, ty: StringMatchType, text: &[u8]) -> bool {
        let mut any = false;
        self.each(text, |end| {
            let hit = Hit {
                begin: end,
                end,
                keyword: 0,
            };
            any |= hit.satisfies(ty, text.len());
        });
        any
    }

    /// Calls `f` with every end offset in `text` where an empty keyword is hit.
    pub fn each(&self, text: &[u8], mut f: impl FnMut(usize)) {
        let mut node = 0;
        for (i, c) in text.iter().enumerate() {
            node = self.next(node, c.to_ascii_lowercase());
            if self.nodes[node as usize].emits {
                f(i + 1);
            }
        }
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
