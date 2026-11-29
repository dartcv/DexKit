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

//! Safe wrappers over the string entry points of the C shim: the C++ string matcher, the string
//! pool lookup, the inverted string index, the package trie and the Aho-Corasick trie.

use std::ffi::c_void;

use crate::cpp::CppBackend;

extern "C" {
    fn dk_string_match(hay: *const u8, len: usize, matcher: *const u8, matcher_len: usize) -> i32;
    fn dk_string_match_many(
        strings: *const *const u8,
        lens: *const usize,
        count: usize,
        matcher: *const u8,
        matcher_len: usize,
        out: *mut u8,
    ) -> i32;
    fn dk_find_ids(
        strings: *const *const u8,
        lens: *const usize,
        count: usize,
        ascii: *const u8,
        ascii_len: usize,
        prefix: i32,
        out: *mut usize,
    );
    fn dk_inverted_build(
        strings: usize,
        methods: usize,
        offsets: *const u32,
        ids: *const u32,
    ) -> *mut c_void;
    fn dk_inverted_visit(
        index: *mut c_void,
        begin: usize,
        end: usize,
        out: *mut u32,
        cap: usize,
    ) -> usize;
    fn dk_inverted_count(index: *mut c_void, begin: usize, end: usize) -> usize;
    fn dk_inverted_strings(index: *mut c_void, out: *mut u32, cap: usize) -> usize;
    fn dk_inverted_free(index: *mut c_void);
    fn dk_trie_new() -> *mut c_void;
    fn dk_trie_insert(trie: *mut c_void, word: *const u8, len: usize, white: i32, ignore: i32);
    fn dk_trie_search(trie: *mut c_void, word: *const u8, len: usize, ignore: i32) -> i32;
    fn dk_trie_free(trie: *mut c_void);
    fn dk_ac_new(
        keywords: *const *const u8,
        lens: *const usize,
        ignore: *const u8,
        count: usize,
    ) -> *mut c_void;
    fn dk_ac_parse(
        ac: *mut c_void,
        text: *const u8,
        len: usize,
        out: *mut u32,
        cap: usize,
    ) -> usize;
    fn dk_ac_free(ac: *mut c_void);
    fn dk_build_candidates(
        dk: *mut c_void,
        dex_index: i32,
        keywords: *const *const u8,
        lens: *const usize,
        ignore: *const u8,
        types: *const u8,
        keyword_count: usize,
        keys: *const *const u8,
        key_lens: *const usize,
        group_offsets: *const u32,
        group_keywords: *const u32,
        group_count: usize,
        classes: i32,
        out: *mut DkBuf,
    ) -> i32;
    fn dk_free(buf: *mut DkBuf);
}

#[repr(C)]
struct DkBuf {
    data: *mut u8,
    len: usize,
}

fn ptrs_and_lens(strings: &[&[u8]]) -> (Vec<*const u8>, Vec<usize>) {
    (
        strings.iter().map(|s| s.as_ptr()).collect(),
        strings.iter().map(|s| s.len()).collect(),
    )
}

/// `DexItem::IsStringMatched(hay, matcher)` of the C++ core; `matcher` is a finished
/// `StringMatcher` root buffer. `None` when the C++ verifier rejects the buffer.
pub fn cpp_string_match(hay: &[u8], matcher: &[u8]) -> Option<bool> {
    // SAFETY: both pointers and lengths come from live slices; the shim copies the matcher.
    let r = unsafe { dk_string_match(hay.as_ptr(), hay.len(), matcher.as_ptr(), matcher.len()) };
    match r {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// A table of strings prepared once for the shim calls that take a whole pool.
pub struct CppStringTable<'a> {
    ptrs: Vec<*const u8>,
    lens: Vec<usize>,
    _strings: std::marker::PhantomData<&'a [u8]>,
}

impl<'a> CppStringTable<'a> {
    pub fn new(strings: &[&'a [u8]]) -> Self {
        let (ptrs, lens) = ptrs_and_lens(strings);
        CppStringTable {
            ptrs,
            lens,
            _strings: std::marker::PhantomData,
        }
    }

    /// [`cpp_string_match`] of one matcher against every string of the table.
    pub fn string_match_many(&self, matcher: &[u8]) -> Option<Vec<bool>> {
        let mut out = vec![0u8; self.ptrs.len()];
        // SAFETY: `ptrs`/`lens` describe live slices (borrowed for `'a`) and `out` has room
        // for one byte per string.
        let r = unsafe {
            dk_string_match_many(
                self.ptrs.as_ptr(),
                self.lens.as_ptr(),
                self.ptrs.len(),
                matcher.as_ptr(),
                matcher.len(),
                out.as_mut_ptr(),
            )
        };
        (r == 0).then(|| out.into_iter().map(|b| b != 0).collect())
    }

    /// `string_pool::FindIds` over the table: `(begin, end, valid)`.
    pub fn find_ids(&self, ascii: &[u8], prefix: bool) -> (usize, usize, bool) {
        let mut out = [0usize; 3];
        // SAFETY: as in `string_match_many`; `out` holds the three results.
        unsafe {
            dk_find_ids(
                self.ptrs.as_ptr(),
                self.lens.as_ptr(),
                self.ptrs.len(),
                ascii.as_ptr(),
                ascii.len(),
                prefix as i32,
                out.as_mut_ptr(),
            )
        };
        (out[0], out[1], out[2] != 0)
    }
}

/// `inverted_string::Index` of the C++ core.
pub struct CppInvertedIndex(*mut c_void);

impl CppInvertedIndex {
    /// Builds the index over `rows` (one forward row of string ids per method); `None` when the
    /// C++ index is not ready afterwards.
    pub fn build(strings: usize, rows: &[&[u32]]) -> Option<Self> {
        let mut offsets = Vec::with_capacity(rows.len() + 1);
        let mut ids = Vec::new();
        offsets.push(0u32);
        for row in rows {
            ids.extend_from_slice(row);
            offsets.push(ids.len() as u32);
        }
        // SAFETY: `offsets` has `rows.len() + 1` entries bounding `ids`, which the shim only
        // reads during the call.
        let p = unsafe { dk_inverted_build(strings, rows.len(), offsets.as_ptr(), ids.as_ptr()) };
        (!p.is_null()).then_some(CppInvertedIndex(p))
    }

    fn collect(&self, f: impl Fn(*mut u32, usize) -> usize) -> Vec<u32> {
        let mut out = vec![0u32; 64];
        loop {
            let n = f(out.as_mut_ptr(), out.len());
            if n <= out.len() {
                out.truncate(n);
                return out;
            }
            out = vec![0u32; n];
        }
    }

    pub fn visit_range(&self, begin: usize, end: usize) -> Vec<u32> {
        // SAFETY: `self.0` is a live index and the callback gets a buffer of `cap` entries.
        self.collect(|out, cap| unsafe { dk_inverted_visit(self.0, begin, end, out, cap) })
    }

    pub fn count_range(&self, begin: usize, end: usize) -> usize {
        // SAFETY: `self.0` is a live index.
        unsafe { dk_inverted_count(self.0, begin, end) }
    }

    pub fn strings(&self) -> Vec<u32> {
        // SAFETY: as in `visit_range`.
        self.collect(|out, cap| unsafe { dk_inverted_strings(self.0, out, cap) })
    }
}

impl Drop for CppInvertedIndex {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from `dk_inverted_build` and is freed once.
        unsafe { dk_inverted_free(self.0) }
    }
}

/// `trie::PackageTrie` of the C++ core.
pub struct CppPackageTrie(*mut c_void);

impl Default for CppPackageTrie {
    fn default() -> Self {
        // SAFETY: no arguments.
        CppPackageTrie(unsafe { dk_trie_new() })
    }
}

impl CppPackageTrie {
    pub fn insert(&mut self, word: &[u8], is_white: bool, ignore_case: bool) {
        // SAFETY: `self.0` is a live trie; the word is copied during the call.
        unsafe {
            dk_trie_insert(
                self.0,
                word.as_ptr(),
                word.len(),
                is_white as i32,
                ignore_case as i32,
            )
        }
    }

    pub fn search(&mut self, word: &[u8], ignore_case: bool) -> u8 {
        // SAFETY: as in `insert`.
        unsafe { dk_trie_search(self.0, word.as_ptr(), word.len(), ignore_case as i32) as u8 }
    }
}

impl Drop for CppPackageTrie {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from `dk_trie_new` and is freed once.
        unsafe { dk_trie_free(self.0) }
    }
}

/// `acdat::AhoCorasickDoubleArrayTrie<std::string_view>` of the C++ core.
pub struct CppAhoCorasick(*mut c_void);

impl CppAhoCorasick {
    pub fn new(keywords: &[(&[u8], bool)]) -> Self {
        let slices: Vec<&[u8]> = keywords.iter().map(|k| k.0).collect();
        let (ptrs, lens) = ptrs_and_lens(&slices);
        let ignore: Vec<u8> = keywords.iter().map(|k| k.1 as u8).collect();
        // SAFETY: the arrays describe `keywords.len()` live slices; the shim copies them.
        CppAhoCorasick(unsafe {
            dk_ac_new(
                ptrs.as_ptr(),
                lens.as_ptr(),
                ignore.as_ptr(),
                keywords.len(),
            )
        })
    }

    /// The hits of `ParseText(text)` as `(begin, end, keyword index)`, in the C++ order.
    pub fn parse(&self, text: &[u8]) -> Vec<(u32, u32, u32)> {
        let mut out = vec![0u32; 3 * 64];
        loop {
            // SAFETY: `self.0` is a live trie and `out` holds `out.len() / 3` triples.
            let n = unsafe {
                dk_ac_parse(
                    self.0,
                    text.as_ptr(),
                    text.len(),
                    out.as_mut_ptr(),
                    out.len() / 3,
                )
            };
            if n <= out.len() / 3 {
                return (0..n)
                    .map(|i| (out[3 * i], out[3 * i + 1], out[3 * i + 2]))
                    .collect();
            }
            out = vec![0u32; 3 * n];
        }
    }
}

impl Drop for CppAhoCorasick {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from `dk_ac_new` and is freed once.
        unsafe { dk_ac_free(self.0) }
    }
}

/// One keyword of [`cpp_build_candidates`]: its bytes, `ignore_case` and `StringMatchType`
/// value (never `SimilarRegex`).
pub struct CandidateKeyword<'a> {
    pub bytes: &'a [u8],
    pub ignore_case: bool,
    pub match_type: i8,
}

/// `DexItem::BuildStringCandidateGroups` on dex `dex_index` of `cpp`, for groups `(key, indexes
/// of its keywords)` given in increasing key order. `None` where C++ returns false; otherwise
/// per group the entity ids, ascending.
pub fn cpp_build_candidates(
    cpp: &CppBackend,
    dex_index: usize,
    keywords: &[CandidateKeyword<'_>],
    groups: &[(&[u8], Vec<u32>)],
    classes: bool,
) -> Option<Vec<Vec<u32>>> {
    let words: Vec<&[u8]> = keywords.iter().map(|k| k.bytes).collect();
    let (kw_ptrs, kw_lens) = ptrs_and_lens(&words);
    let ignore: Vec<u8> = keywords.iter().map(|k| k.ignore_case as u8).collect();
    let types: Vec<u8> = keywords.iter().map(|k| k.match_type as u8).collect();
    let keys: Vec<&[u8]> = groups.iter().map(|g| g.0).collect();
    let (key_ptrs, key_lens) = ptrs_and_lens(&keys);
    let mut offsets = vec![0u32];
    let mut members = Vec::new();
    for (_, list) in groups {
        members.extend_from_slice(list);
        offsets.push(members.len() as u32);
    }
    let mut out = DkBuf {
        data: std::ptr::null_mut(),
        len: 0,
    };
    // SAFETY: every array describes the live slices above for the duration of the call; the
    // handle is live (owned by `cpp`); `out` is released with `dk_free`.
    let status = unsafe {
        dk_build_candidates(
            cpp.raw_handle(),
            dex_index as i32,
            kw_ptrs.as_ptr(),
            kw_lens.as_ptr(),
            ignore.as_ptr(),
            types.as_ptr(),
            keywords.len(),
            key_ptrs.as_ptr(),
            key_lens.as_ptr(),
            offsets.as_ptr(),
            members.as_ptr(),
            groups.len(),
            classes as i32,
            &mut out,
        )
    };
    assert_eq!(status, 0, "dk_build_candidates failed");
    // SAFETY: on success `out` holds `len` initialized bytes allocated by the shim.
    let bytes = unsafe { std::slice::from_raw_parts(out.data, out.len) }.to_vec();
    // SAFETY: `out` came from the shim and is freed once.
    unsafe { dk_free(&mut out) };
    let u32_at = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
    if u32_at(0) == 0 {
        return None;
    }
    let mut at = 4;
    let mut result = Vec::with_capacity(groups.len());
    for _ in groups {
        let n = u32_at(at) as usize;
        at += 4;
        result.push((0..n).map(|i| u32_at(at + 4 * i)).collect());
        at += 4 * n;
    }
    Some(result)
}
