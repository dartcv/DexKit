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

//! `DexItem::IsMethodMatched` (method values of annotations), `IsProtoShortyMatched` and
//! `IsMethodAnnotationMatched`.
//!
//! Partial port: `op_codes`, `using_strings`, `parameters`, `using_fields`,
//! `invoking_methods` and `method_callers` come with the member matchers (Task 15); until
//! then a matcher setting one of them is [`MatchError::Unported`].

use super::access::access_matches;
use super::annotation::annotations_match;
use super::class::class_matches;
use super::number::using_numbers_match;
use super::MatchResult;
use super::{has_non_empty, match_all_of, match_any_of, match_none_of, MatchCtx, MatchError};
use crate::results::java_method_modifiers;
use crate::schema::{AnnotationsMatcher, MethodMatcher};
use crate::string_match::string_matches_opt;
use crate::DexItem;

/// `HasLogicalGroups(MethodMatcher)`.
fn has_logical_groups(m: &MethodMatcher<'_>) -> bool {
    has_non_empty(m.all_of()) || has_non_empty(m.any_of()) || has_non_empty(m.none_of())
}

fn unported(m: &MethodMatcher<'_>) -> Option<&'static str> {
    if m.op_codes().is_some() {
        Some("MethodMatcher.op_codes")
    } else if m.using_strings().is_some() {
        Some("MethodMatcher.using_strings")
    } else if m.parameters().is_some() {
        Some("MethodMatcher.parameters")
    } else if m.using_fields().is_some() {
        Some("MethodMatcher.using_fields")
    } else if m.invoking_methods().is_some() {
        Some("MethodMatcher.invoking_methods")
    } else if m.method_callers().is_some() {
        Some("MethodMatcher.method_callers")
    } else {
        None
    }
}

/// `IsMethodMatched`. A method bound to its definition in another dex (`method_cross_info`)
/// is matched there.
pub fn method_matches(
    ctx: &MatchCtx<'_>,
    method_idx: u32,
    m: Option<MethodMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let ctx = ctx.nested()?;
    if let Some((dex_id, idx)) = ctx.item.method_cross_info(method_idx) {
        if let Some(declared) = ctx.kit.dex_item(dex_id) {
            // The definition is not bound again there; the redirect takes no extra level.
            return method_matches_here(&ctx.on(&declared), idx, m);
        }
    }
    method_matches_here(&ctx, method_idx, m)
}

/// The body of `IsMethodMatched` after the cross-dex redirect.
fn method_matches_here(ctx: &MatchCtx<'_>, method_idx: u32, m: MethodMatcher<'_>) -> MatchResult {
    if let Some(name) = unported(&m) {
        return Err(MatchError::Unported(name));
    }
    let item = ctx.item;
    let dex = item.dex();
    let Some(method) = dex.try_method(method_idx) else {
        return Ok(false);
    };
    if !string_matches_opt(item.string(method.name_idx), m.method_name().as_ref()) {
        return Ok(false);
    }
    let access_flags = item.method_access_flags(method_idx);
    if !access_matches(java_method_modifiers(access_flags), m.modifiers())
        || !access_matches(access_flags, m.access_flags())
    {
        return Ok(false);
    }
    if !class_matches(ctx, u32::from(method.class_idx), m.declaring_class())? {
        return Ok(false);
    }
    if !method_annotation_matches(ctx, method_idx, m.annotations())? {
        return Ok(false);
    }
    let Some(proto) = dex.try_proto(u32::from(method.proto_idx)) else {
        return Ok(false);
    };
    if !proto_shorty_matches(item, proto.shorty_idx, m.proto_shorty()) {
        return Ok(false);
    }
    if !class_matches(ctx, proto.return_type_idx, m.return_type())? {
        return Ok(false);
    }
    if !using_numbers_match(ctx, method_idx, &m)? {
        return Ok(false);
    }
    if !has_logical_groups(&m) {
        return Ok(true);
    }
    if !match_all_of(m.all_of(), |x| method_matches(ctx, method_idx, Some(x)))? {
        return Ok(false);
    }
    if !match_any_of(m.any_of(), |x| method_matches(ctx, method_idx, Some(x)))? {
        return Ok(false);
    }
    if !match_none_of(m.none_of(), |x| method_matches(ctx, method_idx, Some(x)))? {
        return Ok(false);
    }
    Ok(true)
}

/// `IsProtoShortyMatched`: byte equality.
fn proto_shorty_matches(item: &DexItem, shorty_idx: u32, m: Option<&str>) -> bool {
    m.is_none_or(|m| item.string(shorty_idx) == m.as_bytes())
}

/// `IsMethodAnnotationMatched`.
fn method_annotation_matches(
    ctx: &MatchCtx<'_>,
    method_idx: u32,
    m: Option<AnnotationsMatcher<'_>>,
) -> MatchResult {
    if m.is_none() {
        return Ok(true);
    }
    let set = crate::getters::method_annotation_set(ctx.item, method_idx);
    annotations_match(ctx, set, m)
}
