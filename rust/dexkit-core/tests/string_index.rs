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

//! The string indexes against brute-force oracles on synthetic data: the sorted pool lookup
//! with MUTF-8 ordering traps, the inverted string index, the package trie, the negative memo
//! and the keyword trie. (Parity with the C++ implementations on real dex files is checked by
//! `dexkit-diff/tests/string_match.rs`.)

use std::collections::BTreeSet;

use dexkit_core::index::inverted_string::{
    bitmap_plan_bytes, word_count, Bits, InvertedStringIndex, BITMAP_BUDGET,
};
use dexkit_core::index::keyword_trie::KeywordTrie;
use dexkit_core::index::negative_memo::{NegativeStringMemo, StringMemoBudget, STRING_MEMO_BUDGET};
use dexkit_core::index::package_trie::{PackageTrie, FLAG_BLACK, FLAG_WHITE};
use dexkit_core::index::string_pool::{find_ids, is_nonempty_ascii};

// ---- string pool ---------------------------------------------------------------------------

/// UTF-16 code units of a well-formed MUTF-8 string: the order a dex sorts its pool by.
fn utf16_key(s: &[u8]) -> Vec<u16> {
    let mut units = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b < 0x80 {
            units.push(u16::from(b));
            i += 1;
        } else if b & 0xe0 == 0xc0 {
            units.push((u16::from(b & 0x1f) << 6) | u16::from(s[i + 1] & 0x3f));
            i += 2;
        } else {
            units.push(
                (u16::from(b & 0x0f) << 12)
                    | (u16::from(s[i + 1] & 0x3f) << 6)
                    | u16::from(s[i + 2] & 0x3f),
            );
            i += 3;
        }
    }
    units
}

fn sorted_pool(strings: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut pool: Vec<Vec<u8>> = strings.iter().map(|s| s.to_vec()).collect();
    pool.sort_by_key(|s| utf16_key(s));
    pool.dedup();
    pool
}

#[test]
fn find_ids_equals_a_scan_on_a_pool_with_ordering_traps() {
    // Surrogate pairs (ED A0 BD ED B8 80) sort below U+E000.. but above ASCII by code unit, and
    // an overlong NUL (C0 80) sorts below every other string starting with a letter.
    let raw: &[&[u8]] = &[
        b"",
        b"\xc0\x80",
        b"\xc0\x80a",
        b"A",
        b"AB",
        b"ABC",
        b"Abc",
        b"L",
        b"Lab/",
        b"Lab/Cd;",
        b"Lab/Cd;->x",
        b"Lac",
        b"a",
        b"ab",
        b"ab\xc0\x80",
        b"abc",
        b"abd",
        b"b",
        b"caf\xc3\xa9",
        b"x\xed\xa0\xbd\xed\xb8\x80",
        b"\xed\xa0\xbd\xed\xb8\x80",
        b"\xee\x80\x80",
        b"\xef\xbf\xbf",
    ];
    let pool = sorted_pool(raw);
    let refs: Vec<&[u8]> = pool.iter().map(|s| s.as_slice()).collect();
    let mut probes: BTreeSet<Vec<u8>> = BTreeSet::new();
    for s in raw {
        for cut in 0..=s.len() {
            probes.insert(s[..cut].to_vec());
        }
    }
    probes.extend([
        b"~".to_vec(),
        b"Lab".to_vec(),
        b"abe".to_vec(),
        b"\x01".to_vec(),
    ]);
    let mut planned = 0;
    for probe in &probes {
        for prefix in [false, true] {
            let r = find_ids(&refs[..], probe, prefix);
            if !is_nonempty_ascii(probe) {
                assert!(!r.valid, "{probe:?} cannot be planned");
                continue;
            }
            assert!(r.valid, "{probe:?}");
            let want: Vec<usize> = (0..refs.len())
                .filter(|&i| {
                    if prefix {
                        refs[i].starts_with(probe)
                    } else {
                        refs[i] == &probe[..]
                    }
                })
                .collect();
            let got: Vec<usize> = (r.begin..r.end).collect();
            assert_eq!(got, want, "{probe:?} prefix={prefix}");
            planned += 1;
        }
    }
    assert!(planned >= 40, "{planned}");
}

#[test]
fn find_ids_abandons_the_plan_on_a_malformed_unit() {
    // A truncated sequence, a stray continuation byte and a bare NUL in the pool.
    for bad in [
        &b"a\xc3"[..],
        b"a\x80",
        b"a\0",
        b"a\xff",
        b"a\xe0\x80\x80",
        b"a\xc1\x81",
    ] {
        let pool: [&[u8]; 3] = [b"a", bad, b"b"];
        for probe in [&b"a"[..], b"ab", b"b", b"abc"] {
            for prefix in [false, true] {
                let r = find_ids(&pool[..], probe, prefix);
                // Either the probes never reached the malformed string, or the plan is
                // abandoned: never a wrong valid range.
                if r.valid {
                    let want: Vec<usize> = (0..3)
                        .filter(|&i| {
                            if prefix {
                                pool[i].starts_with(probe)
                            } else {
                                pool[i] == probe
                            }
                        })
                        .collect();
                    assert_eq!(
                        (r.begin..r.end).collect::<Vec<_>>(),
                        want,
                        "{bad:?}/{probe:?}"
                    );
                }
            }
        }
    }
    // A probe only decodes as many units as it has bytes: "a" never reaches the bad byte.
    let pool: [&[u8]; 3] = [b"a", b"a\xc3", b"b"];
    assert!(find_ids(&pool[..], b"a", true).valid);
    assert!(!find_ids(&pool[..], b"ab", true).valid);
    assert!(!find_ids(&pool[..], b"ab", false).valid);
}

#[test]
fn find_ids_on_the_empty_pool() {
    let pool: [&[u8]; 0] = [];
    let r = find_ids(&pool[..], b"a", true);
    assert!(r.valid && r.begin == r.end);
}

// ---- inverted string index -----------------------------------------------------------------

/// Brute force: the (method, string) pairs in a string range, as `VisitRange` orders them.
fn brute_visit(rows: &[Vec<u32>], strings: usize, begin: usize, end: usize) -> Vec<u32> {
    // Methods per string (deduplicated within a method), ascending.
    let mut per: Vec<Vec<u32>> = vec![Vec::new(); strings];
    for (m, row) in rows.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for &id in row {
            if seen.insert(id) {
                per[id as usize].push(m as u32);
            }
        }
    }
    let end = end.min(strings);
    let (mut ones, mut manys): (Vec<u32>, Vec<u32>) = (Vec::new(), Vec::new());
    for list in per.iter().take(end).skip(begin) {
        match list.len() {
            0 => {}
            1 => ones.extend(list),
            _ => manys.extend(list),
        }
    }
    ones.extend(manys);
    ones
}

fn rows_with(methods: usize, strings: usize, seed: u64) -> Vec<Vec<u32>> {
    let mut s = seed;
    let mut next = move || {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (s >> 33) as u32
    };
    (0..methods)
        .map(|_| {
            let n = next() % 6;
            (0..n)
                // Skewed so some strings are shared by many methods and some by one.
                .map(|_| {
                    if next() % 3 == 0 {
                        next() % 7
                    } else {
                        next() % strings as u32
                    }
                })
                .collect()
        })
        .collect()
}

#[test]
fn inverted_index_equals_brute_force() {
    // 70000 methods exercises the 32-bit rows, 300 the 16-bit ones.
    for (methods, strings, seed) in [(300usize, 400usize, 1u64), (70_000, 3000, 2), (5, 130, 3)] {
        let rows = rows_with(methods, strings, seed);
        let index = InvertedStringIndex::build(strings, methods, &rows[..]).unwrap();
        let mut each = Vec::new();
        index.each_string(|id| each.push(id));
        let used: BTreeSet<u32> = rows.iter().flatten().copied().collect();
        assert_eq!(each, used.iter().copied().collect::<Vec<_>>());
        assert_eq!(index.string_count(), used.len());

        let mut ranges = vec![(0, strings), (0, 0), (3, 3), (strings, strings), (5, 2)];
        ranges.extend((0..strings).step_by(7).map(|a| (a, a + 1)));
        ranges.extend(
            (0..strings)
                .step_by(31)
                .map(|a| (a, (a * 3 + 17).min(strings))),
        );
        for (a, b) in ranges {
            let mut got = Vec::new();
            index.visit_range(a, b, |m| got.push(m));
            let want = if a >= b {
                vec![]
            } else {
                brute_visit(&rows, strings, a, b)
            };
            assert_eq!(got, want, "{methods} methods, range {a}..{b}");
            assert_eq!(index.count_range(a, b), want.len(), "count {a}..{b}");
        }
    }
}

#[test]
fn inverted_index_skips_ids_outside_the_string_table() {
    let rows = [vec![0u32, 99, 1], vec![1, 1, 0]];
    let index = InvertedStringIndex::build(2, 2, &rows[..]).unwrap();
    let mut got = Vec::new();
    index.visit_range(0, 2, |m| got.push(m));
    assert_eq!(got, vec![0, 1, 0, 1]);
}

#[test]
fn bits_and_plan_budget() {
    let mut a = Bits::new(130);
    let mut b = Bits::new(130);
    for i in [0, 63, 64, 129] {
        a.set(i);
    }
    for i in [63, 64, 100] {
        b.set(i);
    }
    a.set(500); // outside: ignored
    assert!(!a.has(500) && !a.has(1) && a.has(129));
    let mut or = a.clone();
    or.or(&b);
    let mut and = a.clone();
    and.and(&b);
    let ids = |x: &Bits| {
        let mut v = Vec::new();
        x.each(|i| v.push(i));
        v
    };
    assert_eq!(ids(&or), vec![0, 63, 64, 100, 129]);
    assert_eq!(ids(&and), vec![63, 64]);
    assert_eq!(and.count_ones(), 2);
    assert_eq!(word_count(0), 0);
    assert_eq!(word_count(64), 1);
    assert_eq!(word_count(65), 2);

    // BitmapPlanBytes: bytes of (keywords + groups + 2) bitmaps, or None when out of budget.
    assert_eq!(bitmap_plan_bytes(64, 64, 1, 1), Some(4 * 8));
    assert_eq!(bitmap_plan_bytes(0, 64, 1, 1), None);
    assert_eq!(bitmap_plan_bytes(64, 64, 0, 1), None);
    assert_eq!(bitmap_plan_bytes(64, 64, 1, 0), None);
    let words = BITMAP_BUDGET / 8;
    assert_eq!(bitmap_plan_bytes(words * 64 + 1, 64, 1, 1), None);
    // Four bitmaps of a quarter of the budget fit exactly; with 6 MiB bitmaps only two slots
    // exist, one short of the two spare ones a plan needs.
    assert_eq!(
        bitmap_plan_bytes(BITMAP_BUDGET * 2, 64, 1, 1),
        Some(BITMAP_BUDGET)
    );
    assert_eq!(bitmap_plan_bytes(6 * 1024 * 1024 * 8, 64, 1, 1), None);
    // The groups must also fit next to a type union of their own size.
    assert_eq!(bitmap_plan_bytes(64, 64, 1, BITMAP_BUDGET / 8), None);
}

// ---- package trie --------------------------------------------------------------------------

#[test]
fn package_trie_flags_prefixes() {
    let mut t = PackageTrie::new();
    t.insert(b"Lcom/foo/", true, false);
    t.insert(b"Lcom/foo/bar/", false, false);
    t.insert(b"Lorg/", false, false);
    assert_eq!(t.search(b"Lcom/foo/A;", false), FLAG_WHITE);
    assert_eq!(t.search(b"Lcom/foo/bar/B;", false), FLAG_WHITE | FLAG_BLACK);
    assert_eq!(t.search(b"Lorg/x/Y;", false), FLAG_BLACK);
    assert_eq!(t.search(b"Lcom/fo", false), 0);
    assert_eq!(t.search(b"", false), 0);
    assert_eq!(t.search(b"Lcom/FOO/A;", false), 0);
    assert_eq!(t.search(b"Lcom/foo/barX", false), FLAG_WHITE);
    // A prefix need not end at a package boundary, like the C++ trie.
    t.insert(b"Lnet/ba", false, false);
    assert_eq!(t.search(b"Lnet/bar/Foo;", false), FLAG_BLACK);

    let hit = t.matches(b"Lcom/foo/bar/B;", false);
    assert!(hit.excluded && hit.included);
    let hit = t.matches(b"Lorg/x/Y;", false);
    assert!(hit.excluded && !hit.included);
    let hit = t.matches(b"Lnone;", false);
    assert!(!hit.excluded && !hit.included);

    let mut ci = PackageTrie::new();
    ci.insert(b"Lcom/Foo/", true, true);
    assert_eq!(ci.search(b"LCOM/foo/A;", true), FLAG_WHITE);
    assert_eq!(ci.search(b"lcom/FOO/A;", true), FLAG_WHITE);
    // Stored lowercased: a case sensitive search of the original spelling misses it.
    assert_eq!(ci.search(b"Lcom/Foo/A;", false), 0);
    // Bytes above 0x7f are not folded.
    ci.insert(b"L\xc3\x89/", false, true);
    assert_eq!(ci.search(b"L\xc3\x89/x", true), FLAG_BLACK);
    assert_eq!(ci.search(b"L\xc3\xa9/x", true), 0);
}

// ---- negative memo -------------------------------------------------------------------------

#[test]
fn negative_memo_records_within_the_budget() {
    let budget = StringMemoBudget::default();
    {
        let mut memo = NegativeStringMemo::new(&budget, 130);
        assert_eq!(memo.reserved_bytes(), 24);
        assert_eq!(budget.used(), 24);
        assert!(!memo.contains(0) && !memo.contains(129));
        memo.record_empty(0);
        memo.record_empty(129);
        assert!(memo.contains(0) && memo.contains(129) && !memo.contains(1));
        // Outside the bitmap: nothing recorded, nothing found.
        memo.record_empty(10_000);
        assert!(!memo.contains(10_000));
    }
    assert_eq!(
        budget.used(),
        0,
        "the lease is released when the memo is dropped"
    );
}

#[test]
fn negative_memo_without_budget_or_strings_records_nothing() {
    let budget = StringMemoBudget::default();
    let zero = NegativeStringMemo::new(&budget, 0);
    assert_eq!(zero.reserved_bytes(), 0);
    // 1 MiB of bitmaps is the whole budget: 8 Mi strings fit exactly, one more does not.
    let fits = NegativeStringMemo::new(&budget, STRING_MEMO_BUDGET * 8);
    assert_eq!(fits.reserved_bytes(), STRING_MEMO_BUDGET);
    let mut over = NegativeStringMemo::new(&budget, 64);
    assert_eq!(over.reserved_bytes(), 0, "no budget left");
    over.record_empty(3);
    assert!(!over.contains(3));
    drop(over);
    assert_eq!(budget.used(), STRING_MEMO_BUDGET);
    drop(fits);
    assert_eq!(budget.used(), 0);
    let too_big = NegativeStringMemo::new(&budget, STRING_MEMO_BUDGET * 8 + 1);
    assert_eq!(too_big.reserved_bytes(), 0);
}

// ---- keyword trie --------------------------------------------------------------------------

/// Where `acdat` hits an empty keyword: after the head of a keyword, two bytes or longer, whose
/// last byte starts no keyword.
fn naive_empty_hits<'a>(
    keywords: &'a [(Vec<u8>, bool)],
    text: &'a [u8],
) -> impl Iterator<Item = usize> + 'a {
    let heads = |s: &[u8]| {
        keywords
            .iter()
            .any(|(kw, _)| kw.len() >= s.len() && kw[..s.len()].eq_ignore_ascii_case(s))
    };
    (1..=text.len()).filter(move |&end| {
        !heads(&text[end - 1..end]) && (0..end - 1).any(|begin| heads(&text[begin..end]))
    })
}

/// Naive hits: every keyword at every position, case rules of `acdat`.
fn naive_hits(keywords: &[(Vec<u8>, bool)], text: &[u8]) -> Vec<(usize, usize, usize)> {
    let mut v = Vec::new();
    for (k, (kw, ic)) in keywords.iter().enumerate() {
        if kw.is_empty() {
            v.extend(naive_empty_hits(keywords, text).map(|end| (end, end, k)));
            continue;
        }
        if kw.len() > text.len() {
            continue;
        }
        for begin in 0..=text.len() - kw.len() {
            let slice = &text[begin..begin + kw.len()];
            let hit = if *ic {
                slice.eq_ignore_ascii_case(kw)
            } else {
                slice == &kw[..]
            };
            // The trie finds the lowercased keyword anywhere; only a case sensitive keyword
            // is then compared exactly.
            if hit {
                v.push((begin, begin + kw.len(), k));
            }
        }
    }
    v.sort_unstable();
    v
}

#[test]
fn keyword_trie_equals_the_naive_scan() {
    let keywords: Vec<(Vec<u8>, bool)> = vec![
        (b"abc".to_vec(), false),
        (b"ABC".to_vec(), false),
        (b"abc".to_vec(), true),
        (b"aBc".to_vec(), true),
        (b"bc".to_vec(), false),
        (b"c".to_vec(), true),
        (b"".to_vec(), false),
        (b"abc".to_vec(), false), // exact duplicate of keyword 0
        (b"\xc3\xa9".to_vec(), true),
        (b"\xc3\x89".to_vec(), true),
        (b"a\0b".to_vec(), false),
    ];
    let refs: Vec<(&[u8], bool)> = keywords.iter().map(|(k, i)| (k.as_slice(), *i)).collect();
    let trie = KeywordTrie::new(&refs).expect("builds");
    assert_eq!(trie.len(), keywords.len());
    assert_eq!(trie.keyword(3), b"aBc");
    for text in [
        &b"abcABCaBcxbcc"[..],
        b"",
        b"ABC",
        b"a\0babc",
        b"caf\xc3\xa9 CAF\xc3\x89",
        b"\xc3",
    ] {
        let mut got: Vec<(usize, usize, usize)> = trie
            .hits(text)
            .iter()
            .map(|h| (h.begin, h.end, h.keyword))
            .collect();
        got.sort_unstable();
        assert_eq!(got, naive_hits(&keywords, text), "{text:?}");
    }
}

#[test]
fn keyword_trie_switches_to_the_nfa_past_the_dfa_limit() {
    // 2500 distinct keywords: more than the DFA limit.
    let keywords: Vec<(Vec<u8>, bool)> = (0..2500)
        .map(|i| (format!("kw{i:04}x").into_bytes(), i % 2 == 0))
        .collect();
    let refs: Vec<(&[u8], bool)> = keywords.iter().map(|(k, i)| (k.as_slice(), *i)).collect();
    let trie = KeywordTrie::new(&refs).expect("builds");
    let text = b"zzkw0007x KW0008x kw2499x KW2499x kw0001xkw0002x";
    let mut got: Vec<_> = trie
        .hits(text)
        .iter()
        .map(|h| (h.begin, h.end, h.keyword))
        .collect();
    got.sort_unstable();
    assert_eq!(got, naive_hits(&keywords, text));
    assert!(got.len() >= 5);
}

#[test]
fn empty_keywords_hit_inside_the_other_keywords() {
    let ends = |keywords: &[&[u8]], text: &[u8]| -> Vec<usize> {
        let list: Vec<(&[u8], bool)> = keywords.iter().map(|&k| (k, false)).collect();
        let trie = KeywordTrie::new(&list).expect("builds");
        let owned: Vec<_> = list.iter().map(|(k, ic)| (k.to_vec(), *ic)).collect();
        let naive: Vec<usize> = naive_empty_hits(&owned, text).collect();
        let hits: Vec<usize> = trie
            .hits(text)
            .iter()
            .filter(|h| trie.keyword(h.keyword).is_empty())
            .map(|h| h.end)
            .collect();
        assert_eq!(hits, naive, "{keywords:?} {text:?}");
        hits
    };
    // Not at the root and not after one byte of a keyword, whatever its case flag.
    assert_eq!(ends(&[b"abc", b""], b"abc"), [2, 3]);
    assert_eq!(ends(&[b"abc", b""], b"ABab x"), [2, 4]);
    assert_eq!(ends(&[b"a", b""], b"aaa"), [0usize; 0]);
    // `b` starts a keyword: the state after `ab` fails to a state of depth 1.
    assert_eq!(ends(&[b"abc", b"b", b""], b"abc"), [3]);
    assert_eq!(ends(&[b"abc", b"bcd", b""], b"abcd"), [3, 4]);
    assert_eq!(ends(&[b"aab", b""], b"aaab"), [4]);
    assert_eq!(ends(&[b"abc", b""], b""), [0usize; 0]);
}

#[test]
fn keyword_trie_with_only_empty_keywords_has_no_hits() {
    let trie = KeywordTrie::new(&[(b"", false), (b"", true)]).expect("builds");
    assert!(trie.hits(b"abc").is_empty());
    assert!(KeywordTrie::new(&[])
        .expect("builds")
        .hits(b"abc")
        .is_empty());
}
