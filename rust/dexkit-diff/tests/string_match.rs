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

//! String matching and the string indexes of the Rust core against the C++ core, through the
//! direct entry points of the shim (`dk_string_match` and friends):
//!
//! * `string_matches` over every string of the demo APK and of the multi-dex fixture, against
//!   matchers generated from real strings;
//! * the MUTF-8 edge strings (`C0 80`, a surrogate pair, Latin-1) with `ignore_case`;
//! * `find_ids` / `StringPool` against `string_pool::FindIds` on every real pool;
//! * the inverted string index against `inverted_string::Index`, built from the real forward
//!   `const-string` rows;
//! * the package trie against `trie::PackageTrie`;
//! * the keyword trie (the `aho-corasick` replacement of `AhoCorasickDoubleArrayTrie`) against
//!   the C++ trie, on every string.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dexkit_core::flags::K_USING_STRING;
use dexkit_core::index::inverted_string::InvertedStringIndex;
use dexkit_core::index::keyword_trie::KeywordTrie;
use dexkit_core::index::package_trie::PackageTrie;
use dexkit_core::index::string_pool::find_ids;
use dexkit_core::schema::{StringMatchType as T, StringMatcher, StringMatcherArgs};
use dexkit_core::string_match::{string_matches, StringPredicate};
use dexkit_core::DexItem;
use dexkit_diff::cpp_strings::{
    cpp_build_candidates, cpp_string_match, CandidateKeyword, CppAhoCorasick, CppInvertedIndex,
    CppPackageTrie, CppStringTable,
};
use dexkit_diff::{bench_apk, demo_apk, multidex_apk, CppBackend, RustBackend};
use flatbuffers::FlatBufferBuilder;

fn apks() -> Vec<(&'static str, std::path::PathBuf)> {
    let mut v = vec![("demo", demo_apk()), ("multidex", multidex_apk())];
    if let Some(bench) = bench_apk() {
        v.push(("bench", bench));
    }
    v
}

fn items(path: &std::path::Path) -> (RustBackend, Vec<Arc<DexItem>>) {
    let rust = RustBackend::open(path);
    let items = rust.kit().dex_items();
    (rust, items)
}

/// Every distinct string of every dex, in raw byte order.
fn distinct_strings(items: &[Arc<DexItem>]) -> Vec<Vec<u8>> {
    let mut all = BTreeSet::new();
    for item in items {
        for i in 0..item.string_count() as u32 {
            all.insert(item.string(i).to_vec());
        }
    }
    all.into_iter().collect()
}

/// A finished `StringMatcher` root; the value may be any bytes.
fn build(value: &[u8], ty: T, ignore_case: bool) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let raw = fbb.create_byte_string(value);
    let value = flatbuffers::WIPOffset::<&str>::new(raw.value());
    let m = StringMatcher::create(
        &mut fbb,
        &StringMatcherArgs {
            value: Some(value),
            match_type: ty,
            ignore_case,
        },
    );
    fbb.finish_minimal(m);
    fbb.finished_data().to_vec()
}

const TYPES: [T; 5] = [
    T::Contains,
    T::StartWith,
    T::EndWith,
    T::SimilarRegex,
    T::Equal,
];

#[test]
fn mutf8_edge_strings_match_like_cpp() {
    // C0 80 is the MUTF-8 NUL, ED A0 BD ED B8 80 a supplementary character as a surrogate pair,
    // C3 A9 / C3 89 are e-acute / E-acute: only A-Z fold with `ignore_case`.
    let haystacks: [&[u8]; 9] = [
        b"a\xc0\x80b",
        b"\xc0\x80",
        b"x\xed\xa0\xbd\xed\xb8\x80y",
        b"\xed\xa0\xbd\xed\xb8\x80",
        b"caf\xc3\xa9",
        b"CAF\xc3\x89",
        b"CAF\xc3\xa9",
        b"\xc3",
        b"",
    ];
    let patterns: [&str; 14] = [
        "",
        "a",
        "A",
        "b",
        "caf",
        "CAF",
        "\u{e9}",
        "\u{c9}",
        "\0",
        "\u{1f600}",
        "^caf",
        "\u{e9}$",
        "^CAF\u{e9}$",
        "^$",
    ];
    let mut compared = 0;
    for pat in patterns {
        for ty in TYPES {
            for ic in [false, true] {
                let bytes = build(pat.as_bytes(), ty, ic);
                let m = flatbuffers::root::<StringMatcher>(&bytes).unwrap();
                for hay in haystacks {
                    let cpp = cpp_string_match(hay, &bytes).expect("C++ verifies the matcher");
                    assert_eq!(
                        string_matches(hay, &m),
                        cpp,
                        "hay={hay:02x?} pat={pat:?} {ty:?} ignore_case={ic}"
                    );
                    compared += 1;
                }
            }
        }
    }
    assert_eq!(compared, 14 * 5 * 2 * 9);
    // Spot checks of what the rules above imply, so the diff cannot pass by both being wrong.
    let eq = |hay: &[u8], pat: &str, ty, ic| {
        string_matches(
            hay,
            &flatbuffers::root::<StringMatcher>(&build(pat.as_bytes(), ty, ic)).unwrap(),
        )
    };
    // A real NUL does not match the overlong C0 80 of a dex string.
    assert!(!eq(b"a\xc0\x80b", "a\0b", T::Equal, true));
    // A 4-byte UTF-8 character does not match its surrogate pair.
    assert!(!eq(
        b"\xed\xa0\xbd\xed\xb8\x80",
        "\u{1f600}",
        T::Contains,
        true
    ));
    // Latin-1 letters are not folded.
    assert!(!eq(b"caf\xc3\xa9", "CAF\u{c9}", T::Equal, true));
    assert!(eq(b"caf\xc3\xa9", "CAF\u{e9}", T::Equal, true));
}

/// Patterns drawn from a real string: the whole string, a prefix, a suffix, an infix and the
/// whole string in ASCII upper case, cut at character boundaries.
fn patterns_of(s: &str) -> Vec<String> {
    let cuts: Vec<usize> = s.char_indices().map(|(i, _)| i).chain([s.len()]).collect();
    let n = cuts.len() - 1; // characters
    let at = |k: usize| cuts[k.min(n)];
    let mut v = vec![s.to_string()];
    if n >= 2 {
        v.push(s[..at(n / 2)].to_string());
        v.push(s[at(n / 2)..].to_string());
    }
    if n >= 3 {
        v.push(s[at(n / 3)..at(n - n / 3)].to_string());
    }
    v.push(s.to_ascii_uppercase());
    v.dedup();
    v
}

/// Every match type and `ignore_case` for each pattern; `SimilarRegex` with every anchoring.
fn matchers_for(patterns: &[String]) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    for p in patterns {
        for ic in [false, true] {
            for ty in [T::Contains, T::StartWith, T::EndWith, T::Equal] {
                v.push(build(p.as_bytes(), ty, ic));
            }
            for form in [
                p.clone(),
                format!("^{p}"),
                format!("{p}$"),
                format!("^{p}$"),
            ] {
                v.push(build(form.as_bytes(), T::SimilarRegex, ic));
            }
        }
    }
    v
}

#[test]
fn string_matches_every_dex_string_like_cpp() {
    let mut total_strings = 0usize;
    let mut total_matchers = 0usize;
    let mut total_evals = 0u64;
    let mut positives = 0u64;
    for (name, path) in apks() {
        let (_rust, items) = items(&path);
        let strings = distinct_strings(&items);
        let hays: Vec<&[u8]> = strings.iter().map(|s| s.as_slice()).collect();
        let utf8: Vec<&str> = strings
            .iter()
            .filter_map(|s| std::str::from_utf8(s).ok())
            .collect();

        // Group 1: matchers of evenly spaced real strings (and fixed probes) against every
        // string. Evaluated one matcher at a time over the whole pool, in C++ and in Rust.
        let mut sources: Vec<&str> = ["", "L", "Ljava/lang/", ";", "<init>", "e\u{301}"]
            .into_iter()
            .collect();
        let step = (utf8.len() / 6).max(1);
        sources.extend(utf8.iter().step_by(step).copied());
        let mut matchers = Vec::new();
        for s in &sources {
            matchers.extend(matchers_for(&patterns_of(s)));
        }
        let table = CppStringTable::new(&hays);
        for bytes in &matchers {
            let m = flatbuffers::root::<StringMatcher>(bytes).unwrap();
            let pred = StringPredicate::from_matcher(&m);
            let cpp = table
                .string_match_many(bytes)
                .expect("C++ verifies the matcher");
            for (hay, &want) in hays.iter().zip(&cpp) {
                assert_eq!(string_matches(hay, &m), want, "{name}: {hay:02x?}");
                assert_eq!(pred.matches(hay), want, "{name}: predicate {hay:02x?}");
                positives += want as u64;
            }
            total_evals += hays.len() as u64;
        }
        total_matchers += matchers.len();

        // Group 2: every string is the source of an Equal / StartWith / Contains matcher, in
        // both case modes, tried on itself and on its three successors in byte order.
        for (i, s) in utf8.iter().enumerate() {
            let at = strings
                .binary_search_by(|x| x.as_slice().cmp(s.as_bytes()))
                .unwrap_or(i);
            for ty in [T::Equal, T::StartWith, T::Contains] {
                for ic in [false, true] {
                    let bytes = build(s.as_bytes(), ty, ic);
                    let m = flatbuffers::root::<StringMatcher>(&bytes).unwrap();
                    for hay in hays.iter().skip(at).take(4) {
                        let cpp = cpp_string_match(hay, &bytes).unwrap();
                        assert_eq!(string_matches(hay, &m), cpp, "{name}: {s:?} vs {hay:02x?}");
                        total_evals += 1;
                        positives += cpp as u64;
                    }
                    total_matchers += 1;
                }
            }
        }
        total_strings += strings.len();
        eprintln!(
            "{name}: {} distinct strings ({} valid UTF-8), {} matchers so far",
            strings.len(),
            utf8.len(),
            total_matchers
        );
    }
    eprintln!(
        "string_matches diff: {total_strings} strings, {total_matchers} matchers, \
         {total_evals} comparisons ({positives} matching)"
    );
    assert!(total_evals > 1_000_000);
    assert!(positives > 10_000, "the generated matchers must also match");
}

#[test]
fn find_ids_matches_cpp_on_every_pool() {
    for (name, path) in apks() {
        let (_rust, items) = items(&path);
        for item in &items {
            let pool: Vec<&[u8]> = (0..item.string_count() as u32)
                .map(|i| item.string(i))
                .collect();
            // Probes: every ASCII pool string and its prefixes (cut at 1, 2, 3 and half
            // bytes), the string with a byte appended, and strings that are not in the pool.
            let table = CppStringTable::new(&pool);
            let mut probes: BTreeSet<Vec<u8>> = BTreeSet::new();
            for s in pool.iter().filter(|s| s.is_ascii() && !s.is_empty()) {
                for cut in [1, 2, 3, s.len() / 2, s.len()] {
                    if (1..=s.len()).contains(&cut) {
                        probes.insert(s[..cut].to_vec());
                    }
                }
                let mut longer = s.to_vec();
                longer.push(b'~');
                probes.insert(longer);
            }
            for junk in [
                &b"L"[..],
                b"Lzzz",
                b"\x01",
                b"~",
                b" ",
                b"a",
                b"Ljava/lang/Object;",
            ] {
                probes.insert(junk.to_vec());
            }
            // Not valid probes: empty, NUL and non-ASCII patterns give no plan.
            for invalid in [&b""[..], b"\0", b"\xc3\xa9", b"a\xc3"] {
                probes.insert(invalid.to_vec());
            }
            let mut count = 0;
            for probe in &probes {
                for prefix in [false, true] {
                    let cpp = table.find_ids(probe, prefix);
                    let r = find_ids(&pool[..], probe, prefix);
                    assert_eq!(
                        (r.begin, r.end, r.valid),
                        cpp,
                        "{name}: dex {} probe {:?} prefix {prefix}",
                        item.id(),
                        String::from_utf8_lossy(probe)
                    );
                    count += 1;
                }
            }
            eprintln!("{name}: dex {} find_ids: {count} probes", item.id());
        }
    }
}

#[test]
fn inverted_index_matches_cpp_on_the_real_forward_rows() {
    for (name, path) in apks() {
        let (_rust, items) = items(&path);
        for item in &items {
            item.ensure_init(K_USING_STRING);
            let table = item.method_using_strings().expect("kUsingString is built");
            let rows: Vec<&[u32]> = (0..table.rows()).map(|m| table.get(m)).collect();
            let strings = item.string_count();
            let cpp = CppInvertedIndex::build(strings, &rows).expect("C++ builds the index");
            let rust = InvertedStringIndex::build(strings, rows.len(), table)
                .expect("the Rust index builds");

            let mut each = Vec::new();
            rust.each_string(|id| each.push(id));
            assert_eq!(each, cpp.strings(), "{name}: indexed strings");
            let visit = |a: usize, b: usize| {
                let mut v = Vec::new();
                rust.visit_range(a, b, |m| v.push(m));
                v
            };
            // Every single-string range, then every range of ids that share a first byte
            // (what a StartWith lookup selects) and pseudo-random ranges.
            for id in 0..strings {
                assert_eq!(
                    visit(id, id + 1),
                    cpp.visit_range(id, id + 1),
                    "{name}: {id}"
                );
                assert_eq!(rust.count_range(id, id + 1), cpp.count_range(id, id + 1));
            }
            let mut seed = 0x9e3779b97f4a7c15u64;
            let mut next = || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };
            for _ in 0..2000 {
                let a = (next() % (strings as u64 + 1)) as usize;
                let b = a + (next() % (strings as u64 + 1 - a as u64)) as usize;
                assert_eq!(visit(a, b), cpp.visit_range(a, b), "{name}: {a}..{b}");
                assert_eq!(rust.count_range(a, b), cpp.count_range(a, b));
            }
            assert_eq!(visit(0, strings), cpp.visit_range(0, strings));

            // The DexItem publishes the same index when kUsingString is built.
            let owned = item.inverted_strings().expect("built with kUsingString");
            let mut again = Vec::new();
            owned.index.visit_range(0, strings, |m| again.push(m));
            assert_eq!(again, visit(0, strings));
            eprintln!(
                "{name}: dex {} inverted index: {} strings, {} methods, {} edges",
                item.id(),
                strings,
                rows.len(),
                table.value_count()
            );
        }
    }
}

#[test]
fn package_trie_matches_cpp() {
    for (name, path) in apks() {
        let (_rust, items) = items(&path);
        let mut types: BTreeSet<Vec<u8>> = BTreeSet::new();
        for item in &items {
            for t in 0..item.type_count() as u32 {
                types.insert(item.type_name(t).to_vec());
            }
        }
        // Package prefixes of the real descriptors, as a query would pass them.
        let mut packages: Vec<Vec<u8>> = Vec::new();
        for t in &types {
            if let Some(slash) = t.iter().rposition(|&b| b == b'/') {
                let mut p = t[..=slash].to_vec();
                if p.len() > 2 {
                    p.drain(..1); // the `L`
                }
                packages.push(p);
            }
        }
        packages.sort();
        packages.dedup();
        for ignore_case in [false, true] {
            let mut cpp = CppPackageTrie::default();
            let mut rust = PackageTrie::default();
            for (i, p) in packages.iter().enumerate().step_by(3) {
                let white = i % 2 == 0;
                cpp.insert(p, white, ignore_case);
                rust.insert(p, white, ignore_case);
                // Upper-cased and with a leading `L`, as the descriptor starts.
                let mut upper = b"L".to_vec();
                upper.extend(p.to_ascii_uppercase());
                cpp.insert(&upper, !white, ignore_case);
                rust.insert(&upper, !white, ignore_case);
            }
            for t in &types {
                for query_ic in [false, true] {
                    let c = cpp.search(t, query_ic);
                    assert_eq!(
                        rust.search(t, query_ic),
                        c,
                        "{name}: {} ic={ignore_case}/{query_ic}",
                        String::from_utf8_lossy(t)
                    );
                    let hit = rust.matches(t, query_ic);
                    assert_eq!((hit.excluded, hit.included), (c & 1 != 0, c >> 1 != 0));
                }
            }
        }
    }
}

#[test]
fn keyword_trie_matches_cpp_hit_for_hit() {
    let mut total_hits = 0u64;
    let mut total_texts = 0usize;
    let mut empty_hits = 0usize;
    for (name, path) in apks() {
        let (_rust, items) = items(&path);
        let strings = distinct_strings(&items);
        // Keywords: substrings of real ASCII strings (both case modes, case twins, exact
        // duplicates), and enough of them to cross the DFA limit of the Rust automaton.
        let mut keywords: Vec<Vec<u8>> = Vec::new();
        for (i, s) in strings
            .iter()
            .enumerate()
            .filter(|(_, s)| s.is_ascii() && s.len() >= 4)
        {
            if i % 5 != 0 {
                continue;
            }
            let k = &s[1..s.len().min(9)];
            keywords.push(k.to_vec());
            keywords.push(k.to_ascii_uppercase());
        }
        keywords.extend([
            b"a".to_vec(),
            b"L".to_vec(),
            b"/".to_vec(),
            b"Ljava/".to_vec(),
        ]);
        for limit in [30usize, 400, keywords.len().min(2600)] {
            let mut list: Vec<(Vec<u8>, bool)> = keywords
                .iter()
                .take(limit)
                .enumerate()
                .map(|(i, k)| (k.clone(), i % 3 == 0))
                .collect();
            if let Some(first) = list.first().cloned() {
                list.push(first); // an exact duplicate
            }
            // Twice, in either mode: every copy of the empty keyword hits inside the others.
            list.push((Vec::new(), false));
            list.insert(list.len() / 2, (Vec::new(), true));
            let refs: Vec<(&[u8], bool)> = list.iter().map(|(k, ic)| (k.as_slice(), *ic)).collect();
            let cpp = CppAhoCorasick::new(&refs);
            let rust = KeywordTrie::new(&refs).expect("builds");
            for text in &strings {
                let mut want = cpp.parse(text);
                let mut got: Vec<(u32, u32, u32)> = Vec::new();
                rust.parse_text(text, |h| {
                    got.push((h.begin as u32, h.end as u32, h.keyword as u32))
                });
                // The order within a text differs (aho-corasick reports by end offset and
                // pattern id); consumers only accumulate bits, so compare as multisets.
                want.sort_unstable();
                got.sort_unstable();
                assert_eq!(
                    got,
                    want,
                    "{name}: {limit} keywords on {:?}",
                    String::from_utf8_lossy(text)
                );
                total_hits += got.len() as u64;
                empty_hits += got.iter().filter(|h| h.0 == h.1).count();
                total_texts += 1;
            }
        }
    }
    eprintln!(
        "keyword trie diff: {total_texts} (text, keyword set) pairs, {total_hits} hits, \
         {empty_hits} of the empty keyword"
    );
    assert!(total_hits > 10_000 && empty_hits > 10_000);
}

// ---- StringPool ----------------------------------------------------------------------------

#[test]
fn string_pool_candidates_equal_a_scan_and_the_cpp_matcher() {
    let mut matchers_checked = 0usize;
    let mut ranged = 0usize;
    for (name, path) in apks() {
        let (_rust, items) = items(&path);
        for item in &items {
            let pool = item.string_pool();
            let n = pool.len() as u32;
            let strings: Vec<&[u8]> = (0..n).map(|i| pool.get(i)).collect();
            let table = CppStringTable::new(&strings);
            // find_equal finds every string at its own id, and nothing that is not there.
            for id in 0..n {
                let s = pool.get(id);
                let first = strings.iter().position(|x| *x == s).unwrap() as u32;
                assert_eq!(
                    pool.find_equal(s),
                    Some(first),
                    "{name}: find_equal {s:02x?}"
                );
            }
            for absent in [
                &b"\x01nope"[..],
                b"~",
                b"Lno/Such;",
                b"\xc3\xa9\xc3\xa9\xc3\xa9",
            ] {
                assert_eq!(
                    pool.find_equal(absent),
                    strings.iter().position(|x| *x == absent).map(|i| i as u32)
                );
            }

            // Matchers: Equal / StartWith (planned through the sorted pool) and the others
            // (scanned), from real strings, in both case modes and as SimilarRegex.
            let step = (n as usize / 6).max(1);
            let mut sources: Vec<String> = ["", "L", "Ljava/", "java/lang/Object", "\u{e9}"]
                .into_iter()
                .map(String::from)
                .collect();
            sources.extend(
                strings
                    .iter()
                    .step_by(step)
                    .filter_map(|s| std::str::from_utf8(s).ok())
                    .map(String::from),
            );
            for src in &sources {
                for p in patterns_of(src) {
                    for ic in [false, true] {
                        let forms = [
                            (p.clone(), T::Equal),
                            (p.clone(), T::StartWith),
                            (p.clone(), T::EndWith),
                            (p.clone(), T::Contains),
                            (format!("^{p}"), T::SimilarRegex),
                            (format!("^{p}$"), T::SimilarRegex),
                            (format!("{p}$"), T::SimilarRegex),
                        ];
                        for (pattern, ty) in forms {
                            let bytes = build(pattern.as_bytes(), ty, ic);
                            let m = flatbuffers::root::<StringMatcher>(&bytes).unwrap();
                            let want: Vec<u32> = table
                                .string_match_many(&bytes)
                                .unwrap()
                                .iter()
                                .enumerate()
                                .filter(|(_, hit)| **hit)
                                .map(|(i, _)| i as u32)
                                .collect();
                            assert_eq!(
                                pool.candidates(&m),
                                want,
                                "{name}: {pattern:?} {ty:?} ic={ic}"
                            );
                            matchers_checked += 1;
                            let normalized_ty = if ty == T::SimilarRegex {
                                pattern.starts_with('^')
                            } else {
                                false
                            };
                            ranged += (!ic
                                && (ty == T::Equal || ty == T::StartWith || normalized_ty)
                                && pool.find_ids(p.as_bytes(), true).valid)
                                as usize;
                        }
                    }
                }
            }
        }
    }
    eprintln!("StringPool::candidates: {matchers_checked} matchers ({ranged} plannable)");
    assert!(matchers_checked > 2_000 && ranged > 200);
}

// ---- BuildStringCandidateGroups --------------------------------------------------------------

#[test]
fn candidate_groups_match_cpp_and_a_brute_force_oracle() {
    use hashbrown::HashMap;
    let mut compared = 0usize;
    let mut non_empty = 0usize;
    for (name, path) in apks() {
        let (_rust, items) = items(&path);
        let cpp = CppBackend::open(&path);
        for (dex_index, item) in items.iter().enumerate() {
            item.ensure_init(K_USING_STRING);
            let forward = item.method_using_strings().unwrap();
            let inverted = item.inverted_strings().unwrap();
            let mut used = Vec::new();
            inverted.index.each_string(|id| used.push(id));
            if used.is_empty() {
                continue;
            }

            // Keywords drawn from strings some method uses, cycling through the type, the
            // case mode and the shape (whole, prefix, suffix, infix, upper case).
            let step = (used.len() / 40).max(1);
            let mut keywords: Vec<(Vec<u8>, bool, T)> = Vec::new();
            for (j, &id) in used.iter().step_by(step).enumerate() {
                let s = item.string(id);
                let h = s.len() / 2;
                let word = match j % 5 {
                    0 => s.to_vec(),
                    1 => s[..h.max(1).min(s.len())].to_vec(),
                    2 => s[h..].to_vec(),
                    3 => s[s.len() / 3..s.len() - s.len() / 3].to_vec(),
                    _ => s.to_ascii_uppercase(),
                };
                let ty = [T::Contains, T::StartWith, T::EndWith, T::Equal][j % 4];
                if !word.is_empty() && !keywords.iter().any(|k| k.0 == word) {
                    keywords.push((word, j % 3 == 0, ty));
                }
            }
            if used.contains(&item.empty_string_id()) {
                keywords.push((Vec::new(), false, T::Equal));
            }
            let kw = |i: usize| keywords[i.min(keywords.len() - 1)].0.as_slice();
            let all: Vec<u32> = (0..keywords.len().min(8) as u32).collect();
            let group_defs: Vec<(&[u8], Vec<u32>)> = vec![
                (b"g0", vec![0]),
                (b"g1", vec![1, 2]),
                (b"g2", vec![3, 4, 5]),
                (b"g3", all),
                (b"g4", vec![]),
                (b"g5", vec![keywords.len() as u32 - 1]),
            ];
            let group_defs: Vec<(&[u8], Vec<u32>)> = group_defs
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        v.into_iter()
                            .map(|i| i.min(keywords.len() as u32 - 1))
                            .collect(),
                    )
                })
                .collect();

            let trie = KeywordTrie::new(
                &keywords
                    .iter()
                    .map(|k| (k.0.as_slice(), k.1))
                    .collect::<Vec<_>>(),
            )
            .expect("builds");
            let mut groups: BTreeMap<&[u8], BTreeSet<&[u8]>> = BTreeMap::new();
            for (key, members) in &group_defs {
                groups.insert(key, members.iter().map(|&i| kw(i as usize)).collect());
            }
            let types: HashMap<&[u8], T> = keywords.iter().map(|k| (k.0.as_slice(), k.2)).collect();
            let cpp_keywords: Vec<CandidateKeyword<'_>> = keywords
                .iter()
                .map(|k| CandidateKeyword {
                    bytes: &k.0,
                    ignore_case: k.1,
                    match_type: k.2 .0,
                })
                .collect();
            let methods = item.dex().method_count();

            for classes in [false, true] {
                let got = item
                    .build_string_candidate_groups(&trie, &groups, &types, classes)
                    .expect("Rust builds the groups");
                let rust: Vec<Vec<u32>> = got
                    .iter()
                    .map(|(_, bits)| {
                        let mut v = Vec::new();
                        bits.each(|id| v.push(id));
                        v
                    })
                    .collect();
                let keys: Vec<&[u8]> = got.iter().map(|g| g.0).collect();
                assert_eq!(keys, group_defs.iter().map(|g| g.0).collect::<Vec<_>>());
                let theirs =
                    cpp_build_candidates(&cpp, dex_index, &cpp_keywords, &group_defs, classes)
                        .expect("C++ builds the groups");
                assert_eq!(rust, theirs, "{name}: dex {dex_index} classes={classes}");

                // Brute force, independent of both: an entity is a candidate of a keyword
                // when a method of it loads a string the keyword matches.
                let entity = |m: u32| -> u32 {
                    if classes {
                        u32::from(item.dex().method(m).class_idx)
                    } else {
                        m
                    }
                };
                let mut per_keyword: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); keywords.len()];
                for m in 0..methods as u32 {
                    for &sid in forward.get(m as usize) {
                        let s = item.string(sid);
                        for (k, (word, ic, ty)) in keywords.iter().enumerate() {
                            if StringPredicate::new(word, *ty, *ic).matches(s) {
                                per_keyword[k].insert(entity(m));
                            }
                        }
                    }
                }
                let any: BTreeSet<u32> = per_keyword.iter().flatten().copied().collect();
                for ((_, members), got) in group_defs.iter().zip(&rust) {
                    let mut want = any.clone();
                    for &i in members {
                        want = want
                            .intersection(&per_keyword[i as usize])
                            .copied()
                            .collect();
                    }
                    assert_eq!(
                        got,
                        &want.into_iter().collect::<Vec<_>>(),
                        "{name}: brute force"
                    );
                    non_empty += !got.is_empty() as usize;
                }
                compared += group_defs.len();
            }

            // AccumulateMethodStringBytes: the sum of the lengths of a method's strings.
            let total = inverted.bytes;
            for m in 0..methods as u32 {
                let mut bytes = 0usize;
                let ok = item.accumulate_method_string_bytes(m, &mut bytes);
                let sum: usize = forward
                    .get(m as usize)
                    .iter()
                    .map(|&s| item.string(s).len())
                    .sum();
                assert!(ok == (sum <= total), "method {m}");
                if ok {
                    assert_eq!(bytes, sum);
                }
            }
        }
    }
    eprintln!("candidate groups: {compared} (dex, mode, group) results, {non_empty} non-empty");
    assert!(compared >= 12 && non_empty > 0);
}
