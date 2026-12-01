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

//! `DexItem::IsFieldMatched`, `IsFieldAnnotationMatched`, `IsFieldGetMethodsMatched` and
//! `IsFieldPutMethodsMatched`.

use super::access::access_matches;
use super::annotation::annotations_match;
use super::class::class_matches;
use super::using::method_refs_match;
use super::MatchResult;
use super::{has_non_empty, match_all_of, match_any_of, match_none_of, MatchCtx};
use crate::index::CompactMethodIndex;
use crate::results::java_modifiers;
use crate::schema::{AnnotationsMatcher, FieldMatcher, MethodsMatcher};
use crate::string_match::string_matches_opt;
use crate::DexItem;

/// `HasLogicalGroups(FieldMatcher)`.
fn has_logical_groups(m: &FieldMatcher<'_>) -> bool {
    has_non_empty(m.all_of()) || has_non_empty(m.any_of()) || has_non_empty(m.none_of())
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
        if let Some(declared) = ctx.dexes.dex_item(dex_id) {
            // The definition is not bound again there; the redirect takes no extra level.
            return field_matches_here(&ctx.on(declared), idx, m);
        }
    }
    field_matches_here(&ctx, field_idx, m)
}

/// The body of `IsFieldMatched` after the cross-dex redirect.
fn field_matches_here(ctx: &MatchCtx<'_>, field_idx: u32, m: FieldMatcher<'_>) -> MatchResult {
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
    if !field_rw_methods_match(ctx, field_idx, m.get_methods(), DexItem::field_get_methods)? {
        return Ok(false);
    }
    if !field_rw_methods_match(ctx, field_idx, m.put_methods(), DexItem::field_put_methods)? {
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

/// `IsFieldGetMethodsMatched` / `IsFieldPutMethodsMatched`: over the `(dex, method)` readers
/// or writers of the field (the aggregated `field_get_method_ids` / `field_put_method_ids`).
/// Without the table (C++ `DEXKIT_CHECK`s it) nothing reads or writes it.
fn field_rw_methods_match(
    ctx: &MatchCtx<'_>,
    field_idx: u32,
    m: Option<MethodsMatcher<'_>>,
    table: fn(&DexItem) -> Option<&CompactMethodIndex>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let ids = table(ctx.item).map_or(&[][..], |t| t.get(field_idx as usize));
    method_refs_match(ctx, ids, m)
}

#[cfg(test)]
mod tests {
    use flatbuffers::WIPOffset;

    use crate::matcher::test_support::*;
    use crate::schema::*;

    /// `field_name = name` with `get_methods` / `put_methods` holding one matcher per
    /// declaring class.
    fn rw_query(
        name: &'static str,
        put: bool,
        classes: &[&'static str],
        match_type: MatchType,
    ) -> Vec<u8> {
        let classes = classes.to_vec();
        field_query(move |b| {
            let field_name = Some(eq(b, name));
            let entries: Vec<WIPOffset<MethodMatcher<'_>>> = classes
                .iter()
                .map(|c| {
                    let declaring_class = Some(class_named(b, c));
                    MethodMatcher::create(
                        b,
                        &MethodMatcherArgs {
                            declaring_class,
                            ..Default::default()
                        },
                    )
                })
                .collect();
            let methods = Some(b.create_vector(&entries));
            let rw = Some(MethodsMatcher::create(
                b,
                &MethodsMatcherArgs {
                    methods,
                    match_type,
                    ..Default::default()
                },
            ));
            let (get_methods, put_methods) = if put { (None, rw) } else { (rw, None) };
            FieldMatcher::create(
                b,
                &FieldMatcherArgs {
                    field_name,
                    get_methods,
                    put_methods,
                    ..Default::default()
                },
            )
        })
    }

    #[test]
    fn field_writers_and_readers_cross_dex() {
        let kit = multidex();
        // Helper.sField (classes2.dex) is written by Main.run (classes.dex), Helper.localUse
        // and Far.far (classes3.dex), and read by Main.run and Helper.staticCall.
        let (item, helper) = class_in(kit, "Lp2/Helper;");
        let s_field = item
            .class_field_ids(helper)
            .into_iter()
            .find(|&f| item.string(item.dex().try_field(f).unwrap().name_idx) == b"sField")
            .unwrap();
        let hit = |q: &[u8]| field_hit(kit, &item, s_field, q);
        use MatchType as M;
        assert!(hit(&rw_query("sField", true, &["p3.Far"], M::Contains)));
        assert!(hit(&rw_query(
            "sField",
            true,
            &["p3.Far", "p1.Main", "p2.Helper"],
            M::Equal
        )));
        assert!(!hit(&rw_query(
            "sField",
            true,
            &["p3.Far", "p1.Main"],
            M::Equal
        )));
        assert!(!hit(&rw_query("sField", false, &["p3.Far"], M::Contains)));
        assert!(hit(&rw_query(
            "sField",
            false,
            &["p1.Main", "p2.Helper"],
            M::Equal
        )));
        assert!(!hit(&rw_query("iField", true, &["p3.Far"], M::Contains)));
    }
}
