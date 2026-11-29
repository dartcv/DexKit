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

//! `DexItem::IsAnnotationMatched`, `IsAnnotationUsingStringsMatched` and
//! `IsAnnotationsMatched` (with `GetAnnotationUsingStrings`), in C++ order.
//!
//! Annotation sets come from the `DexItem` tables (checked set offsets), re-parsed here.
//!
//! ## `RetentionPolicyType` and `TargetElementType`
//!
//! A matcher with a `policy` or `target_element_types` looks at the annotations of the
//! annotation class itself, and only when that class is defined in the same dex as the
//! annotated item (C++ reads `this->class_annotations[annotation type]`, null for a type of
//! another dex). The policy is the `RetentionPolicy` constant of its `@Retention` and the
//! targets the `ElementType` constants of its `@Target` (`DexItem::retention_policy` /
//! `target_element`). Deliberate differences from C++, on inputs where it is undefined:
//!
//! - an annotation class without `@Retention` (resp. `@Target`) does not match a policy (resp.
//!   target) matcher; C++ dereferences a null annotation;
//! - (ruling R35) `@Target.value` is an `ElementType[]` and is read as such (each enum
//!   constant of the array, or a lone enum constant); C++ reads the array as an enum value (`u.enum_value` of
//!   an array value) and uses whatever index that yields, which in practice is no known
//!   constant and becomes `TargetElementType::Type` through `operator[]` (inserting into a
//!   map shared between query threads). An `ElementType` constant the schema does not know
//!   (e.g. `MODULE`) sets no bit here.

use super::class::class_matches;
use super::encode_value::annotation_elements_match;
use super::{hungarian, in_count_range, MatchCtx, MatchResult};
use crate::dex::{AnnotationSet, EncodedAnnotation, EncodedValue};
use crate::schema::{
    AnnotationMatcher, AnnotationsMatcher, MatchType, StringMatchType, StringMatcher,
};
use crate::string_match::{normalize_similar_regex, StringPredicate};

/// `IsAnnotationMatched`.
pub fn annotation_matches(
    ctx: &MatchCtx<'_>,
    annotation: &EncodedAnnotation<'_>,
    m: Option<AnnotationMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let ctx = ctx.nested()?;
    if !class_matches(&ctx, annotation.type_idx, m.type_())? {
        return Ok(false);
    }
    let policy = m.policy();
    let target_element_types = m.target_element_types();
    if target_element_types.is_some() || policy.0 != 0 {
        let item = ctx.item;
        // `class_annotations[type]` is null for a type of another dex.
        if !item.is_type_defined(annotation.type_idx) {
            return Ok(false);
        }
        let Some(class_annotations) =
            crate::getters::class_annotation_set(item, annotation.type_idx)
        else {
            return Ok(false);
        };
        let mut retention_annotation = None;
        let mut target_annotation = None;
        for (_, ann) in class_annotations.iter() {
            if ann.type_idx == item.annotation_retention_class_id() {
                retention_annotation = Some(ann);
            } else if ann.type_idx == item.annotation_target_class_id() {
                target_annotation = Some(ann);
            }
        }
        if policy.0 != 0 {
            let Some(retention) = retention_annotation else {
                return Ok(false);
            };
            let field_idx = match retention.elements().next().map(|e| e.value) {
                Some(EncodedValue::Enum(field_idx)) => field_idx,
                _ => return Ok(false),
            };
            if item.retention_policy(field_idx) != Some(policy) {
                return Ok(false);
            }
        }
        if let Some(target_element_types) = target_element_types {
            let Some(target) = target_annotation else {
                return Ok(false);
            };
            let mut target_flags = 0u32;
            let mut add = |field_idx: u32| {
                if let Some(t) = item.target_element(field_idx) {
                    target_flags |= 1u32.wrapping_shl(u32::from(t.0 as u8));
                }
            };
            for element in target.elements() {
                match element.value {
                    EncodedValue::Enum(field_idx) => add(field_idx),
                    EncodedValue::Array(values) => {
                        for value in values.iter() {
                            if let EncodedValue::Enum(field_idx) = value {
                                add(field_idx);
                            }
                        }
                    }
                    _ => {}
                }
            }
            let mut matcher_flags = 0u32;
            for t in target_element_types.types().into_iter().flatten() {
                matcher_flags |= 1u32.wrapping_shl(u32::from(t.0 as u8));
            }
            let condition = match target_element_types.match_type() {
                MatchType::Equal => target_flags == matcher_flags,
                MatchType::Contains => target_flags & matcher_flags == matcher_flags,
                _ => false,
            };
            if !condition {
                return Ok(false);
            }
        }
    }
    if !annotation_elements_match(&ctx, annotation, m.elements())? {
        return Ok(false);
    }
    if !annotation_using_strings_match(&ctx, annotation, &m) {
        return Ok(false);
    }
    Ok(true)
}

/// `GetAnnotationUsingStrings`: the string values of the elements of `annotation`, of the
/// values of its array elements (one level) and, recursively, of its annotation values (also
/// those inside array elements). Walked with an explicit stack.
fn get_annotation_using_strings(annotation: &EncodedAnnotation<'_>) -> Vec<u32> {
    let mut result = Vec::new();
    let mut pending = vec![*annotation];
    while let Some(annotation) = pending.pop() {
        for element in annotation.elements() {
            match element.value {
                EncodedValue::String(idx) => result.push(idx),
                EncodedValue::Annotation(sub) => pending.push(sub),
                EncodedValue::Array(values) => {
                    for value in values.iter() {
                        match value {
                            EncodedValue::String(idx) => result.push(idx),
                            EncodedValue::Annotation(sub) => pending.push(sub),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
    result
}

/// `CanUseKeywordUsingStringsMatchers`: every matcher has a value.
fn can_use_keyword_using_strings_matchers<'a>(
    matchers: impl IntoIterator<Item = StringMatcher<'a>>,
) -> bool {
    matchers.into_iter().all(|m| m.value().is_some())
}

/// `IsAnnotationUsingStringsMatched`.
///
/// When a matcher has no value, every matcher must accept one of the strings
/// (`IsStringMatched`, a valueless one accepting any). Otherwise C++ runs the keyword trie:
/// the matchers become keywords (deduplicated by their normalized text, the match type of the
/// last one with that text winning, each keeping its own `ignore_case`), and every keyword
/// must be hit by some string under its match type. A trie hit of a keyword in a string is an
/// occurrence of it (ASCII case-folded if `ignore_case`), so "hit under the match type" is
/// [`StringPredicate`] with that type; the trie never reports the empty keyword, which C++
/// counts as hit when one of the strings is the empty string.
fn annotation_using_strings_match(
    ctx: &MatchCtx<'_>,
    annotation: &EncodedAnnotation<'_>,
    m: &AnnotationMatcher<'_>,
) -> bool {
    let Some(matchers) = m.using_strings() else {
        return true;
    };
    let item = ctx.item;
    let using_string_ids = get_annotation_using_strings(annotation);
    if !can_use_keyword_using_strings_matchers(matchers) {
        return matchers.iter().all(|m| {
            let predicate = StringPredicate::from_matcher(&m);
            using_string_ids
                .iter()
                .any(|&idx| predicate.matches(item.string(idx)))
        });
    }
    let keywords = Keywords::new(matchers.iter());
    let has_empty_string = using_string_ids
        .iter()
        .any(|&idx| idx == item.empty_string_id());
    let matched = keywords.iter().all(|keyword| {
        if keyword.value.is_empty() {
            return has_empty_string;
        }
        keyword.predicates.iter().any(|predicate| {
            using_string_ids
                .iter()
                .any(|&idx| predicate.matches(item.string(idx)))
        })
    });
    matched
}

/// One distinct keyword of a `using_strings` list: its text and one predicate per distinct
/// `ignore_case` the matchers with that text asked for, all with the match type of the last
/// such matcher (`match_type_map[keyword] = type`).
struct Keyword<'a> {
    value: &'a [u8],
    predicates: Vec<StringPredicate<'a>>,
}

struct Keywords<'a> {
    keywords: Vec<Keyword<'a>>,
}

impl<'a> Keywords<'a> {
    fn new(matchers: impl Iterator<Item = StringMatcher<'a>>) -> Self {
        // (text, last match type, ignore_case variants seen)
        let mut entries: Vec<(&'a [u8], StringMatchType, [bool; 2])> = Vec::new();
        for m in matchers {
            let Some(value) = m.value() else { continue };
            let (value, match_type) = normalize_similar_regex(value.as_bytes(), m.match_type());
            let variant = usize::from(m.ignore_case());
            match entries.iter_mut().find(|(v, _, _)| *v == value) {
                Some(entry) => {
                    entry.1 = match_type;
                    entry.2[variant] = true;
                }
                None => {
                    let mut seen = [false; 2];
                    seen[variant] = true;
                    entries.push((value, match_type, seen));
                }
            }
        }
        let keywords = entries
            .into_iter()
            .map(|(value, match_type, seen)| Keyword {
                value,
                predicates: [false, true]
                    .into_iter()
                    .filter(|&ignore_case| seen[usize::from(ignore_case)])
                    .map(|ignore_case| StringPredicate::new(value, match_type, ignore_case))
                    .collect(),
            })
            .collect();
        Keywords { keywords }
    }

    fn iter(&self) -> impl Iterator<Item = &Keyword<'a>> {
        self.keywords.iter()
    }
}

/// `IsAnnotationsMatched`: the size of the set must be in `annotation_count`, and every
/// annotation matcher needs a distinct annotation it accepts (all of them for `Equal`). A
/// missing set is an empty one.
pub fn annotations_match(
    ctx: &MatchCtx<'_>,
    set: Option<AnnotationSet<'_>>,
    m: Option<AnnotationsMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let annotation_set_size = set.map_or(0, |s| s.len());
    if !in_count_range(annotation_set_size, m.annotation_count()) {
        return Ok(false);
    }
    if let Some(matchers) = m.annotations() {
        if matchers.len() > annotation_set_size {
            return Ok(false);
        }
        let annotations: Vec<EncodedAnnotation<'_>> = set
            .into_iter()
            .flat_map(|s| s.iter())
            .map(|(_, a)| a)
            .collect();
        let count = hungarian(annotations.len(), matchers.len(), |j, i| {
            annotation_matches(ctx, &annotations[j], Some(matchers.get(i)))
        })?;
        if count != matchers.len() {
            return Ok(false);
        }
        if m.match_type() == MatchType::Equal && count != annotation_set_size {
            return Ok(false);
        }
    }
    Ok(true)
}
