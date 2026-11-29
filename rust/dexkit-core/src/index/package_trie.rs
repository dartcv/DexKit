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

//! Package filter of `search_packages` / `exclude_packages` (`Core/dexkit/include/
//! package_trie.h`): a byte trie whose nodes carry a black/white flag, searched along a
//! type descriptor.

/// Bit of a node inserted as an excluded package.
pub const FLAG_BLACK: u8 = 1;
/// Bit of a node inserted as a searched package.
pub const FLAG_WHITE: u8 = 2;

const NODE_SIZE: usize = 256;

/// The outcome of [`PackageTrie::matches`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PackageHit {
    /// Some prefix of the descriptor was inserted as excluded (`flag & 1`).
    pub excluded: bool,
    /// Some prefix of the descriptor was inserted as searched (`flag >> 1`).
    pub included: bool,
}

/// `trie::PackageTrie`. Nodes are 256-entry rows of one flat table; `-1` is no child.
#[derive(Debug, Clone)]
pub struct PackageTrie {
    nodes: Vec<i32>,
    flags: Vec<u8>,
}

impl Default for PackageTrie {
    fn default() -> Self {
        PackageTrie {
            nodes: vec![-1; NODE_SIZE],
            flags: vec![0],
        }
    }
}

#[inline]
fn fold(c: u8, ignore_case: bool) -> u8 {
    if ignore_case {
        c.to_ascii_lowercase()
    } else {
        c
    }
}

impl PackageTrie {
    pub fn new() -> Self {
        Self::default()
    }

    /// `insert`: marks `word` as a searched (`is_white`) or excluded package. With
    /// `ignore_case` the word is stored ASCII lowercased.
    pub fn insert(&mut self, word: &[u8], is_white: bool, ignore_case: bool) {
        let mut node = 0usize;
        for &c in word {
            let c = usize::from(fold(c, ignore_case));
            let child = self.nodes[node * NODE_SIZE + c];
            node = if child == -1 {
                let created = self.flags.len();
                self.nodes[node * NODE_SIZE + c] = created as i32;
                self.nodes.extend(std::iter::repeat_n(-1, NODE_SIZE));
                self.flags.push(0);
                created
            } else {
                child as usize
            };
        }
        self.flags[node] |= 1 << u8::from(is_white);
    }

    /// `search`: the union of the flags of every inserted word that is a prefix of `word`
    /// ([`FLAG_BLACK`], [`FLAG_WHITE`]). The trie is case sensitive unless `ignore_case` is
    /// given here, and a trie filled with `ignore_case` only finds lowercase text unless the
    /// search folds too.
    pub fn search(&self, word: &[u8], ignore_case: bool) -> u8 {
        let mut node = 0usize;
        let mut flag = 0u8;
        for &c in word {
            let child = self.nodes[node * NODE_SIZE + usize::from(fold(c, ignore_case))];
            if child == -1 {
                return flag;
            }
            node = child as usize;
            flag |= self.flags[node];
        }
        flag
    }

    /// [`search`](Self::search) as the two questions the finders ask of a descriptor.
    pub fn matches(&self, desc: &[u8], ignore_case: bool) -> PackageHit {
        let flag = self.search(desc, ignore_case);
        PackageHit {
            excluded: flag & FLAG_BLACK != 0,
            included: flag & FLAG_WHITE != 0,
        }
    }
}
