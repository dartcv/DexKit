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

//! `DexItem::IsFieldMatched` (enum values of annotations) and `IsFieldAnnotationMatched`.
//!
//! Partial port: `get_methods` and `put_methods` come with the member matchers (Task 15);
//! until then a matcher setting one of them is [`MatchError::Unported`].

use super::access::access_matches;
use super::annotation::annotations_match;
use super::class::class_matches;
use super::MatchResult;
use super::{has_non_empty, match_all_of, match_any_of, match_none_of, MatchCtx, MatchError};
use crate::results::java_modifiers;
use crate::schema::{AnnotationsMatcher, FieldMatcher};
use crate::string_match::string_matches_opt;

/// `HasLogicalGroups(FieldMatcher)`.
fn has_logical_groups(m: &FieldMatcher<'_>) -> bool {
    has_non_empty(m.all_of()) || has_non_empty(m.any_of()) || has_non_empty(m.none_of())
}

fn unported(m: &FieldMatcher<'_>) -> Option<&'static str> {
    if m.get_methods().is_some() {
        Some("FieldMatcher.get_methods")
    } else if m.put_methods().is_some() {
        Some("FieldMatcher.put_methods")
    } else {
        None
    }
}

/// `IsFieldMatched`. A field bound to its definition in another dex (`field_cross_info`) is
/// matched there.
pub fn field_matches(
    ctx: &MatchCtx<'_>,
    field_idx: u32,
    m: Option<FieldMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let ctx = ctx.nested()?;
    if let Some((dex_id, idx)) = ctx.item.field_cross_info(field_idx) {
        if let Some(declared) = ctx.kit.dex_item(dex_id) {
            // The definition is not bound again there; the redirect takes no extra level.
            return field_matches_here(&ctx.on(&declared), idx, m);
        }
    }
    field_matches_here(&ctx, field_idx, m)
}

/// The body of `IsFieldMatched` after the cross-dex redirect.
fn field_matches_here(ctx: &MatchCtx<'_>, field_idx: u32, m: FieldMatcher<'_>) -> MatchResult {
    if let Some(name) = unported(&m) {
        return Err(MatchError::Unported(name));
    }
    let item = ctx.item;
    let Some(field) = item.dex().try_field(field_idx) else {
        return Ok(false);
    };
    if !string_matches_opt(item.string(field.name_idx), m.field_name().as_ref()) {
        return Ok(false);
    }
    let access_flags = item.field_access_flags(field_idx);
    if !access_matches(java_modifiers(access_flags), m.modifiers())
        || !access_matches(access_flags, m.access_flags())
    {
        return Ok(false);
    }
    if !class_matches(ctx, u32::from(field.class_idx), m.declaring_class())? {
        return Ok(false);
    }
    if !class_matches(ctx, u32::from(field.type_idx), m.type_class())? {
        return Ok(false);
    }
    if !field_annotation_matches(ctx, field_idx, m.annotations())? {
        return Ok(false);
    }
    if !has_logical_groups(&m) {
        return Ok(true);
    }
    if !match_all_of(m.all_of(), |f| field_matches(ctx, field_idx, Some(f)))? {
        return Ok(false);
    }
    if !match_any_of(m.any_of(), |f| field_matches(ctx, field_idx, Some(f)))? {
        return Ok(false);
    }
    if !match_none_of(m.none_of(), |f| field_matches(ctx, field_idx, Some(f)))? {
        return Ok(false);
    }
    Ok(true)
}

/// `IsFieldAnnotationMatched`.
fn field_annotation_matches(
    ctx: &MatchCtx<'_>,
    field_idx: u32,
    m: Option<AnnotationsMatcher<'_>>,
) -> MatchResult {
    if m.is_none() {
        return Ok(true);
    }
    let set = crate::getters::field_annotation_set(ctx.item, field_idx);
    annotations_match(ctx, set, m)
}
