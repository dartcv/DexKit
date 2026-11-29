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

//! `string_matches` against `string_match.h` and `ConvertSimilarRegex`: every match type, with
//! and without `ignore_case`, on empty patterns, patterns equal to the haystack and non-ASCII
//! bytes. Case folding is ASCII only (`GetIgnoreCaseChar`), byte for byte.

use dexkit_core::schema::{StringMatchType as T, StringMatcher, StringMatcherArgs};
use dexkit_core::string_match::{
    normalize_similar_regex, string_matches, string_matches_opt, StringPredicate,
};
use flatbuffers::FlatBufferBuilder;

/// A finished `StringMatcher` root; `value` may be any bytes, like a string read from a dex.
fn build(value: Option<&[u8]>, ty: T, ignore_case: bool) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let value = value.map(|v| {
        let raw = fbb.create_byte_string(v);
        flatbuffers::WIPOffset::<&str>::new(raw.value())
    });
    let m = StringMatcher::create(
        &mut fbb,
        &StringMatcherArgs {
            value,
            match_type: ty,
            ignore_case,
        },
    );
    fbb.finish_minimal(m);
    fbb.finished_data().to_vec()
}

fn matches(hay: &[u8], pat: &str, ty: T, ic: bool) -> bool {
    let bytes = build(Some(pat.as_bytes()), ty, ic);
    let m = flatbuffers::root::<StringMatcher>(&bytes).unwrap();
    let got = string_matches(hay, &m);
    // The compiled predicate must agree with the one-shot function.
    let pred = StringPredicate::from_matcher(&m);
    assert_eq!(
        pred.matches(hay),
        got,
        "predicate: {hay:?} {pat:?} {ty:?} {ic}"
    );
    got
}

#[test]
fn table_of_match_types() {
    // (haystack, pattern, type, ignore_case, expected)
    #[rustfmt::skip]
    let cases: &[(&str, &str, T, bool, bool)] = &[
        // Contains
        ("Hello World", "lo W", T::Contains, false, true),
        ("Hello", "hello", T::Contains, false, false),
        ("Hello", "hello", T::Contains, true, true),
        ("HELLO", "ell", T::Contains, true, true),
        ("", "", T::Contains, false, true),
        ("abc", "", T::Contains, true, true),
        ("abc", "abc", T::Contains, false, true),
        ("abc", "ABC", T::Contains, true, true),
        ("abc", "ABC", T::Contains, false, false),
        ("abc", "abcd", T::Contains, true, false),
        ("aab", "ab", T::Contains, false, true),
        ("abababc", "ababc", T::Contains, false, true),
        ("abababc", "ABABC", T::Contains, true, true),
        ("caf\u{e9}", "\u{e9}", T::Contains, false, true),
        ("caf\u{e9}", "\u{e9}", T::Contains, true, true),
        ("caf\u{e9}", "\u{c9}", T::Contains, true, false),
        ("CAF\u{e9}", "caf\u{e9}", T::Contains, true, true),
        // StartWith
        ("Hello", "He", T::StartWith, false, true),
        ("Hello", "he", T::StartWith, false, false),
        ("Hello", "he", T::StartWith, true, true),
        ("", "", T::StartWith, false, true),
        ("abc", "", T::StartWith, true, true),
        ("abc", "abc", T::StartWith, false, true),
        ("abc", "abcd", T::StartWith, true, false),
        ("\u{e9}a", "\u{e9}", T::StartWith, false, true),
        ("\u{e9}a", "\u{c9}", T::StartWith, true, false),
        ("\u{e9}A", "\u{e9}a", T::StartWith, true, true),
        // EndWith
        ("Hello", "lo", T::EndWith, false, true),
        ("Hello", "LO", T::EndWith, false, false),
        ("Hello", "LO", T::EndWith, true, true),
        ("", "", T::EndWith, false, true),
        ("abc", "", T::EndWith, true, true),
        ("abc", "abc", T::EndWith, false, true),
        ("abc", "xabc", T::EndWith, true, false),
        ("a\u{e9}", "\u{e9}", T::EndWith, false, true),
        ("a\u{e9}", "\u{c9}", T::EndWith, true, false),
        ("A\u{e9}", "a\u{e9}", T::EndWith, true, true),
        // Equal
        ("abc", "abc", T::Equal, false, true),
        ("abc", "ABC", T::Equal, false, false),
        ("abc", "ABC", T::Equal, true, true),
        ("", "", T::Equal, false, true),
        ("", "", T::Equal, true, true),
        ("abc", "", T::Equal, true, false),
        ("", "a", T::Equal, true, false),
        ("abc", "abcd", T::Equal, true, false),
        ("\u{e9}", "\u{e9}", T::Equal, false, true),
        ("\u{e9}", "\u{c9}", T::Equal, true, false),
        ("\u{e9}x", "\u{e9}X", T::Equal, true, true),
        // SimilarRegex: only a leading `^` and a trailing `$` mean anything.
        ("abc", "^ab", T::SimilarRegex, false, true),
        ("xabc", "^ab", T::SimilarRegex, false, false),
        ("abc", "bc$", T::SimilarRegex, false, true),
        ("abcx", "bc$", T::SimilarRegex, false, false),
        ("abc", "^abc$", T::SimilarRegex, false, true),
        ("abcd", "^abc$", T::SimilarRegex, false, false),
        ("xabcx", "abc", T::SimilarRegex, false, true),
        ("ABC", "^abc$", T::SimilarRegex, true, true),
        ("ABC", "^abc$", T::SimilarRegex, false, false),
        ("anything", "^", T::SimilarRegex, false, true),
        ("anything", "$", T::SimilarRegex, false, true),
        ("", "^$", T::SimilarRegex, false, true),
        ("a", "^$", T::SimilarRegex, false, false),
        ("^ab", "^^a", T::SimilarRegex, false, true),
        ("ab", "^^a", T::SimilarRegex, false, false),
        ("xa$", "a$$", T::SimilarRegex, false, true),
        ("xa", "a$$", T::SimilarRegex, false, false),
        ("x$a", "$a", T::SimilarRegex, false, true),
        ("xa^b", "a^b", T::SimilarRegex, false, true),
        ("\u{e9}a", "^\u{e9}", T::SimilarRegex, true, true),
        ("a\u{e9}", "\u{e9}$", T::SimilarRegex, false, true),
        // Only one anchor is consumed per side.
        ("^", "^^", T::SimilarRegex, false, true),
        ("$", "$$", T::SimilarRegex, false, true),
    ];
    for &(hay, pat, ty, ic, want) in cases {
        assert_eq!(
            matches(hay.as_bytes(), pat, ty, ic),
            want,
            "hay={hay:?} pat={pat:?} type={ty:?} ignore_case={ic}"
        );
    }
}

#[test]
fn null_matcher_and_null_value_match_everything() {
    assert!(string_matches_opt(b"x", None));
    let bytes = build(None, T::Equal, false);
    let m = flatbuffers::root::<StringMatcher>(&bytes).unwrap();
    assert!(string_matches(b"anything", &m));
    assert!(StringPredicate::from_matcher(&m).matches(b""));
    assert!(string_matches_opt(b"x", Some(&m)));
}

#[test]
fn unknown_match_type_never_matches() {
    // The C++ switch leaves `condition` unset for it; the port must not match or panic.
    assert!(!matches(b"abc", "abc", T(42), false));
    assert!(!matches(b"abc", "", T(-1), true));
}

#[test]
fn normalize_similar_regex_like_convert_similar_regex() {
    let n = |p: &str, t| {
        let (p, t) = normalize_similar_regex(p.as_bytes(), t);
        (String::from_utf8(p.to_vec()).unwrap(), t)
    };
    assert_eq!(n("abc", T::SimilarRegex), ("abc".into(), T::Contains));
    assert_eq!(n("^abc", T::SimilarRegex), ("abc".into(), T::StartWith));
    assert_eq!(n("abc$", T::SimilarRegex), ("abc".into(), T::EndWith));
    assert_eq!(n("^abc$", T::SimilarRegex), ("abc".into(), T::Equal));
    assert_eq!(n("^", T::SimilarRegex), ("".into(), T::StartWith));
    assert_eq!(n("$", T::SimilarRegex), ("".into(), T::EndWith));
    assert_eq!(n("^$", T::SimilarRegex), ("".into(), T::Equal));
    assert_eq!(n("", T::SimilarRegex), ("".into(), T::Contains));
    // Other types keep their pattern, anchors included.
    assert_eq!(n("^abc$", T::Contains), ("^abc$".into(), T::Contains));
    assert_eq!(n("^abc$", T::Equal), ("^abc$".into(), T::Equal));
}

/// The semantics of `kmp::*` spelled out naively: fold ASCII `A-Z` byte by byte, compare raw.
fn oracle(hay: &[u8], pat: &[u8], ty: T, ic: bool) -> bool {
    let fold = |b: &[u8]| -> Vec<u8> {
        b.iter()
            .map(|&c| {
                if ic && c.is_ascii_uppercase() {
                    c + 32
                } else {
                    c
                }
            })
            .collect()
    };
    let (h, p) = (fold(hay), fold(pat));
    match ty {
        T::Contains => p.is_empty() || h.windows(p.len()).any(|w| w == &p[..]),
        T::StartWith => h.starts_with(&p),
        T::EndWith => h.ends_with(&p),
        T::Equal => h == p,
        _ => unreachable!(),
    }
}

#[test]
fn exhaustive_small_alphabet_matches_the_naive_oracle() {
    fn words<T: Clone>(alphabet: &[T], max_len: usize) -> Vec<Vec<T>> {
        let mut all: Vec<Vec<T>> = vec![vec![]];
        let mut layer: Vec<Vec<T>> = vec![vec![]];
        for _ in 0..max_len {
            layer = layer
                .iter()
                .flat_map(|w| {
                    alphabet.iter().map(move |c| {
                        let mut w = w.clone();
                        w.push(c.clone());
                        w
                    })
                })
                .collect();
            all.extend(layer.iter().cloned());
        }
        all
    }
    // Patterns come from a query, so they are valid UTF-8; the letters include the pair that
    // would fold only under Unicode case folding (C3 89 vs C3 A9) and NUL.
    let patterns: Vec<Vec<u8>> = words(&['a', 'A', 'b', '\u{e9}', '\u{c9}', '\0'], 4)
        .into_iter()
        .map(|w| w.into_iter().collect::<String>().into_bytes())
        .collect();
    // Haystacks are raw dex bytes: any byte, including halves of a character.
    let haystacks = words(&[b'a', b'A', b'b', 0xc3, 0x89, 0xa9, 0x00], 3);
    let mut checked = 0u64;
    for ty in [T::Contains, T::StartWith, T::EndWith, T::Equal] {
        for ic in [false, true] {
            for pat in &patterns {
                let bytes = build(Some(pat), ty, ic);
                let m = flatbuffers::root::<StringMatcher>(&bytes).unwrap();
                let pred = StringPredicate::from_matcher(&m);
                for hay in &haystacks {
                    let want = oracle(hay, pat, ty, ic);
                    assert_eq!(
                        string_matches(hay, &m),
                        want,
                        "hay={hay:?} pat={pat:?} {ty:?} ic={ic}"
                    );
                    assert_eq!(pred.matches(hay), want);
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 1_000_000, "{checked}");
}

#[test]
fn long_haystacks_use_the_substring_search_correctly() {
    let mut hay = vec![b'a'; 5000];
    hay.extend_from_slice(b"needLE");
    hay.extend(std::iter::repeat_n(b'b', 5000));
    assert!(matches(&hay, "needle", T::Contains, true));
    assert!(!matches(&hay, "needle", T::Contains, false));
    assert!(matches(&hay, "needLE", T::Contains, false));
    assert!(!matches(&hay, &"a".repeat(5001), T::Contains, true));
    assert!(matches(&hay, &"a".repeat(5000), T::StartWith, true));
    assert!(matches(&hay, &"B".repeat(5000), T::EndWith, true));
}
