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

//! `DexItem::IsClassMatched` and the class sub-matchers it needs to match annotation types
//! and class values: `IsTypeNameMatched`, `IsClassModifiersMatched`,
//! `IsClassSmaliSourceMatched` and `IsClassAnnotationMatched` (C++ order).
//!
//! Partial port: `super_class`, `using_strings`, `interfaces`, `fields` and `methods` come
//! with the member matchers (Task 15); until then a matcher setting one of them is
//! [`MatchError::Unported`].

use super::access::access_matches;
use super::annotation::annotations_match;
use super::MatchResult;
use super::{has_non_empty, match_all_of, match_any_of, match_none_of, MatchCtx, MatchError};
use crate::results::class_modifiers;
use crate::schema::{
    AccessFlagsMatcher, AnnotationsMatcher, ClassMatcher, StringMatchType, StringMatcher,
};
use crate::string_match::{normalize_similar_regex, string_matches_opt, StringPredicate};
use crate::DexItem;

/// `HasLogicalGroups(ClassMatcher)`.
fn has_logical_groups(m: &ClassMatcher<'_>) -> bool {
    has_non_empty(m.all_of()) || has_non_empty(m.any_of()) || has_non_empty(m.none_of())
}

fn unported(m: &ClassMatcher<'_>) -> Option<&'static str> {
    if m.super_class().is_some() {
        Some("ClassMatcher.super_class")
    } else if m.using_strings().is_some() {
        Some("ClassMatcher.using_strings")
    } else if m.interfaces().is_some() {
        Some("ClassMatcher.interfaces")
    } else if m.fields().is_some() {
        Some("ClassMatcher.fields")
    } else if m.methods().is_some() {
        Some("ClassMatcher.methods")
    } else {
        None
    }
}

/// `IsClassMatched`. A type this dex does not define is matched in the dex that does
/// (`GetClassDeclaredPair`), if any.
pub fn class_matches(
    ctx: &MatchCtx<'_>,
    type_idx: u32,
    m: Option<ClassMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let ctx = ctx.nested()?;
    let item = ctx.item;
    if !item.is_type_defined(type_idx) {
        if let Some((dex_id, idx)) = ctx.kit.class_decl(item.type_name(type_idx)) {
            if let Some(declared) = ctx.kit.dex_item(dex_id) {
                // The declaring dex defines it, so C++ does not redirect again there; the
                // redirect takes no extra level.
                return class_matches_here(&ctx.on(&declared), idx, m);
            }
        }
    }
    class_matches_here(&ctx, type_idx, m)
}

/// The body of `IsClassMatched` after the cross-dex redirect.
fn class_matches_here(ctx: &MatchCtx<'_>, type_idx: u32, m: ClassMatcher<'_>) -> MatchResult {
    let item = ctx.item;
    let defined = item.is_type_defined(type_idx);
    if let Some(name) = unported(&m) {
        return Err(MatchError::Unported(name));
    }
    if !type_name_matches(item, type_idx, m.class_name()) {
        return Ok(false);
    }
    if !class_smali_source_matches(item, type_idx, m.smali_source()) {
        return Ok(false);
    }
    if !class_modifiers_matches(item, type_idx, m.modifiers()) {
        return Ok(false);
    }
    if m.access_flags().is_some()
        && (!defined || !access_matches(item.class_access_flags(type_idx), m.access_flags()))
    {
        return Ok(false);
    }
    if !class_annotation_matches(ctx, type_idx, m.annotations())? {
        return Ok(false);
    }
    if !has_logical_groups(&m) {
        return Ok(true);
    }
    if !match_all_of(m.all_of(), |c| class_matches(ctx, type_idx, Some(c)))? {
        return Ok(false);
    }
    if !match_any_of(m.any_of(), |c| class_matches(ctx, type_idx, Some(c)))? {
        return Ok(false);
    }
    if !match_none_of(m.none_of(), |c| class_matches(ctx, type_idx, Some(c)))? {
        return Ok(false);
    }
    Ok(true)
}

/// `IsPrimitiveName` -> `GetPrimitiveType`.
fn primitive_type(name: &[u8]) -> Option<u8> {
    Some(match name {
        b"boolean" => b'Z',
        b"byte" => b'B',
        b"char" => b'C',
        b"short" => b'S',
        b"int" => b'I',
        b"long" => b'J',
        b"float" => b'F',
        b"double" => b'D',
        b"void" => b'V',
        _ => return None,
    })
}

/// `NameToDescriptor(type_name, type_start, type_end)` (`dex_descriptor_util.h`): one `[` per
/// trailing `[]`, then the primitive letter or the name with `.` -> `/`, wrapped in `L` / `;`
/// as asked. The C++ recursion drops the two flags (back to their `true` defaults) once an
/// array suffix was consumed; this loop does the same without recursing.
pub(crate) fn name_to_descriptor(type_name: &[u8], type_start: bool, type_end: bool) -> Vec<u8> {
    let mut name = type_name;
    let mut dims = 0;
    while let Some(rest) = name.strip_suffix(b"[]") {
        name = rest;
        dims += 1;
    }
    let (start, end) = if dims > 0 {
        (true, true)
    } else {
        (type_start, type_end)
    };
    let mut out = vec![b'['; dims];
    if let Some(letter) = primitive_type(name) {
        out.push(letter);
        return out;
    }
    if start {
        out.push(b'L');
    }
    out.extend(name.iter().map(|&c| if c == b'.' { b'/' } else { c }));
    if end {
        out.push(b';');
    }
    out
}

/// `IsTypeNameMatched`: the class name pattern (a Java name, optionally with `[]` suffixes) is
/// turned into a descriptor fragment and matched against the component descriptor of the type;
/// the array dimensions must be equal (`EndWith`, `Equal`) or at most the type's
/// (`StartWith`, `Contains`).
pub fn type_name_matches(item: &DexItem, type_idx: u32, m: Option<StringMatcher<'_>>) -> bool {
    let Some(m) = m else {
        return true;
    };
    let Some(value) = m.value().filter(|v| !v.is_empty()) else {
        return true;
    };
    let type_array_count = item.type_name_array_count(type_idx);
    // `type_name.substr(type_array_count)` throws when the count (0xFF for an all-`[` name)
    // runs past the name.
    let Some(component) = item
        .type_name(type_idx)
        .get(usize::from(type_array_count)..)
    else {
        return false;
    };
    let (match_str, match_type) = normalize_similar_regex(value.as_bytes(), m.match_type());
    // `(uint8_t) (match_str.size() - find_index) / 2`: the cast applies before the division.
    let array_count = match match_str.iter().position(|&c| c == b'[') {
        Some(at) => usize::from((match_str.len() - at) as u8 / 2),
        None => 0,
    };
    let match_name_type = &match_str[..match_str.len() - array_count * 2];
    let start_flag = matches!(
        match_type,
        StringMatchType::StartWith | StringMatchType::Equal
    );
    let end_flag = matches!(
        match_type,
        StringMatchType::EndWith | StringMatchType::Equal
    );
    let match_name = name_to_descriptor(match_name_type, start_flag, end_flag);
    let match_array_count = array_count as u8;
    let name_matches =
        || StringPredicate::new(&match_name, match_type, m.ignore_case()).matches(component);
    match match_type {
        StringMatchType::StartWith | StringMatchType::Contains => {
            name_matches() && match_array_count <= type_array_count
        }
        StringMatchType::EndWith | StringMatchType::Equal => {
            name_matches() && match_array_count == type_array_count
        }
        _ => false,
    }
}

/// `IsClassModifiersMatched`: only a class defined here has modifiers.
fn class_modifiers_matches(
    item: &DexItem,
    type_idx: u32,
    m: Option<AccessFlagsMatcher<'_>>,
) -> bool {
    if m.is_none() {
        return true;
    }
    item.is_type_defined(type_idx) && access_matches(class_modifiers(item, type_idx), m)
}

/// `IsClassSmaliSourceMatched`: only a class defined here has a source file.
fn class_smali_source_matches(item: &DexItem, type_idx: u32, m: Option<StringMatcher<'_>>) -> bool {
    if m.is_none() {
        return true;
    }
    item.is_type_defined(type_idx)
        && string_matches_opt(item.class_source_file(type_idx), m.as_ref())
}

/// `IsClassAnnotationMatched`: only a class defined here has class annotations.
fn class_annotation_matches(
    ctx: &MatchCtx<'_>,
    type_idx: u32,
    m: Option<AnnotationsMatcher<'_>>,
) -> MatchResult {
    if m.is_none() {
        return Ok(true);
    }
    if !ctx.item.is_type_defined(type_idx) {
        return Ok(false);
    }
    let set = crate::getters::class_annotation_set(ctx.item, type_idx);
    annotations_match(ctx, set, m)
}

#[cfg(test)]
mod tests {
    use super::name_to_descriptor;

    #[test]
    fn name_to_descriptor_like_cpp() {
        assert_eq!(
            name_to_descriptor(b"java.lang.String", true, true),
            b"Ljava/lang/String;"
        );
        assert_eq!(name_to_descriptor(b"lang.Str", false, false), b"lang/Str");
        assert_eq!(name_to_descriptor(b"lang.Str", false, true), b"lang/Str;");
        assert_eq!(name_to_descriptor(b"int", false, false), b"I");
        assert_eq!(name_to_descriptor(b"int[][]", false, false), b"[[I");
        // The flags are dropped once a `[]` suffix was consumed.
        assert_eq!(name_to_descriptor(b"a.B[]", false, false), b"[La/B;");
        assert_eq!(name_to_descriptor(b"", false, false), b"");
    }
}
