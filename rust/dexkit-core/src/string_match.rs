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

//! Matching a dex string against a `StringMatcher` (`Core/dexkit/include/string_match.h`,
//! `IsStringMatchedAtomic` and `ConvertSimilarRegex` of `dex_item_matcher.cpp`).
//!
//! Strings are raw MUTF-8 bytes and compared as raw bytes, as C++ compares `string_view`s.
//! `ignore_case` folds ASCII `A-Z` to `a-z`, byte by byte, on both sides
//! (`kmp::GetIgnoreCaseChar`: `c >= 'A' && c <= 'Z'`); every other byte, including the bytes
//! of non-ASCII characters, compares as is. There is no Unicode case folding.
//!
//! `SimilarRegex` is not a regex: a leading `^` and a trailing `$` select start/end/equal
//! matching and everything else is literal ([`normalize_similar_regex`]).

use std::borrow::Cow;

use memchr::{memchr, memchr2, memmem};

use crate::schema::{StringMatchType, StringMatcher};

/// `ConvertSimilarRegex`: the pattern and match type `SimilarRegex` stands for. A leading `^` is
/// consumed and selects `StartWith`; a trailing `$` of what is left is consumed and selects
/// `Equal` after a `^`, else `EndWith`. Any other type is returned unchanged.
pub fn normalize_similar_regex(pattern: &[u8], ty: StringMatchType) -> (&[u8], StringMatchType) {
    if ty != StringMatchType::SimilarRegex {
        return (pattern, ty);
    }
    let mut ty = StringMatchType::Contains;
    let mut pattern = pattern;
    if let [b'^', rest @ ..] = pattern {
        ty = StringMatchType::StartWith;
        pattern = rest;
    }
    if let [rest @ .., b'$'] = pattern {
        ty = if ty == StringMatchType::StartWith {
            StringMatchType::Equal
        } else {
            StringMatchType::EndWith
        };
        pattern = rest;
    }
    (pattern, ty)
}

/// The four primitives of `string_match.h`, plus the two outcomes that need no pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Contains,
    StartWith,
    EndWith,
    Equal,
    /// `value()` is null: `IsStringMatchedAtomic` accepts every string.
    Always,
    /// A match type outside the schema enum; the C++ switch has no case for it.
    Never,
}

fn kind_of(ty: StringMatchType) -> Kind {
    match ty {
        StringMatchType::Contains => Kind::Contains,
        StringMatchType::StartWith => Kind::StartWith,
        StringMatchType::EndWith => Kind::EndWith,
        StringMatchType::Equal => Kind::Equal,
        _ => Kind::Never,
    }
}

/// `kmp::FindIndex(...) != -1` with `ignore_case`, without allocating: candidate starts come
/// from `memchr` on the first byte of the pattern (both cases when it is a letter) and the rest
/// is compared with `eq_ignore_ascii_case`, which folds exactly `A-Z`.
fn contains_ignore_case(hay: &[u8], pat: &[u8]) -> bool {
    let Some((&first, rest)) = pat.split_first() else {
        return true;
    };
    if pat.len() > hay.len() {
        return false;
    }
    let (lower, upper) = (first.to_ascii_lowercase(), first.to_ascii_uppercase());
    let last_start = hay.len() - pat.len();
    let mut from = 0;
    while from <= last_start {
        let window = &hay[from..=last_start];
        let found = if lower == upper {
            memchr(lower, window)
        } else {
            memchr2(lower, upper, window)
        };
        let Some(offset) = found else {
            return false;
        };
        let start = from + offset;
        if hay[start + 1..start + pat.len()].eq_ignore_ascii_case(rest) {
            return true;
        }
        from = start + 1;
    }
    false
}

fn starts_with(hay: &[u8], pat: &[u8], ignore_case: bool) -> bool {
    hay.len() >= pat.len() && {
        let head = &hay[..pat.len()];
        if ignore_case {
            head.eq_ignore_ascii_case(pat)
        } else {
            head == pat
        }
    }
}

fn ends_with(hay: &[u8], pat: &[u8], ignore_case: bool) -> bool {
    hay.len() >= pat.len() && {
        let tail = &hay[hay.len() - pat.len()..];
        if ignore_case {
            tail.eq_ignore_ascii_case(pat)
        } else {
            tail == pat
        }
    }
}

fn equals(hay: &[u8], pat: &[u8], ignore_case: bool) -> bool {
    if ignore_case {
        hay.eq_ignore_ascii_case(pat)
    } else {
        hay == pat
    }
}

/// Matches one haystack against an already normalized pattern.
#[inline]
fn matches_kind(hay: &[u8], pat: &[u8], kind: Kind, ignore_case: bool) -> bool {
    match kind {
        Kind::Always => true,
        Kind::Never => false,
        Kind::StartWith => starts_with(hay, pat, ignore_case),
        Kind::EndWith => ends_with(hay, pat, ignore_case),
        Kind::Equal => equals(hay, pat, ignore_case),
        Kind::Contains if ignore_case => contains_ignore_case(hay, pat),
        Kind::Contains => memmem::find(hay, pat).is_some(),
    }
}

/// `IsStringMatchedAtomic`: whether `hay` satisfies `m`. A matcher without a value accepts
/// every string; a match type outside the schema enum accepts none.
#[inline]
pub fn string_matches(hay: &[u8], m: &StringMatcher<'_>) -> bool {
    StringTest::new(Some(m)).matches(hay)
}

/// `DexItem::IsStringMatched`: a null matcher accepts every string.
pub fn string_matches_opt(hay: &[u8], m: Option<&StringMatcher<'_>>) -> bool {
    m.is_none_or(|m| string_matches(hay, m))
}

/// A `StringMatcher` read from the query, to match a few haystacks: cheaper to make than a
/// [`StringPredicate`].
#[derive(Clone, Copy)]
pub(crate) struct StringTest<'a> {
    pattern: &'a [u8],
    kind: Kind,
    ignore_case: bool,
}

impl<'a> StringTest<'a> {
    /// The semantics of [`string_matches_opt`].
    #[inline]
    pub(crate) fn new(m: Option<&StringMatcher<'a>>) -> Self {
        let Some((m, value)) = m.and_then(|m| Some((m, m.value()?))) else {
            return StringTest {
                pattern: &[],
                kind: Kind::Always,
                ignore_case: false,
            };
        };
        let (pattern, ty) = normalize_similar_regex(value.as_bytes(), m.match_type());
        StringTest {
            pattern,
            kind: kind_of(ty),
            ignore_case: m.ignore_case(),
        }
    }

    /// Whether it accepts every string, so that there is no need to look at one.
    #[inline]
    pub(crate) fn is_any(&self) -> bool {
        self.kind == Kind::Always
    }

    #[inline]
    pub(crate) fn matches(&self, hay: &[u8]) -> bool {
        matches_kind(hay, self.pattern, self.kind, self.ignore_case)
    }
}

/// A matcher prepared once for many haystacks: the pattern is normalized and, for a
/// case-sensitive `Contains`, its substring searcher built.
pub struct StringPredicate<'p> {
    pattern: Cow<'p, [u8]>,
    kind: Kind,
    ignore_case: bool,
    finder: Option<memmem::Finder<'p>>,
}

impl<'p> StringPredicate<'p> {
    /// Normalizes `pattern` like [`string_matches`] does.
    pub fn new(pattern: &'p [u8], ty: StringMatchType, ignore_case: bool) -> Self {
        let (pattern, ty) = normalize_similar_regex(pattern, ty);
        Self::prepared(pattern, kind_of(ty), ignore_case)
    }

    /// The predicate of a matcher, with the semantics of [`string_matches`].
    pub fn from_matcher(m: &StringMatcher<'p>) -> Self {
        match m.value() {
            None => Self::prepared(&[], Kind::Always, false),
            Some(value) => Self::new(value.as_bytes(), m.match_type(), m.ignore_case()),
        }
    }

    fn prepared(pattern: &'p [u8], kind: Kind, ignore_case: bool) -> Self {
        let finder = (kind == Kind::Contains && !ignore_case).then(|| memmem::Finder::new(pattern));
        StringPredicate {
            pattern: Cow::Borrowed(pattern),
            kind,
            ignore_case,
            finder,
        }
    }

    #[inline]
    pub fn matches(&self, hay: &[u8]) -> bool {
        match &self.finder {
            Some(finder) => finder.find(hay).is_some(),
            None => matches_kind(hay, &self.pattern, self.kind, self.ignore_case),
        }
    }

    /// The same predicate owning its pattern, to be kept past the query buffer it came from.
    pub fn into_owned(self) -> StringPredicate<'static> {
        StringPredicate {
            pattern: Cow::Owned(self.pattern.into_owned()),
            kind: self.kind,
            ignore_case: self.ignore_case,
            finder: self.finder.map(memmem::Finder::into_owned),
        }
    }
}
