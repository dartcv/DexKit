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

//! `DexItem::IsMethodMatched`, `IsProtoShortyMatched` and `IsMethodAnnotationMatched`. The
//! sub-matchers on the code live in [`super::op_codes`], [`super::parameters`],
//! [`super::using`] and [`super::number`].

use super::access::access_matches;
use super::annotation::annotations_match;
use super::class::class_matches;
use super::number::using_numbers_match;
use super::op_codes::method_op_codes_match;
use super::parameters::parameters_match;
use super::using::{callers_match, invokes_match, method_using_strings_match, using_fields_match};
use super::MatchResult;
use super::{has_non_empty, match_all_of, match_any_of, match_none_of, MatchCtx, Present};
use crate::results::java_method_modifiers;
use crate::schema::{AnnotationsMatcher, MethodMatcher};
use crate::string_match::StringTest;
use crate::DexItem;

/// `HasLogicalGroups(MethodMatcher)`.
fn has_logical_groups(m: &MethodMatcher<'_>) -> bool {
    has_non_empty(m.all_of()) || has_non_empty(m.any_of()) || has_non_empty(m.none_of())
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
    // The name first, as C++: it rejects most methods. A method is only bound to a definition
    // of its own name (`HasSameMethodIdentity`), so the dex at hand can tell.
    let name = StringTest::new(m.method_name().as_ref());
    if !ctx.item.method_name_matches(method_idx, &name) {
        return Ok(false);
    }
    if let Some((dex_id, idx)) = ctx.item.method_cross_info(method_idx) {
        if let Some(declared) = ctx.dexes.dex_item(dex_id) {
            // The definition is not bound again there; the redirect takes no extra level.
            return method_matches_here(&ctx.on(declared), idx, m);
        }
    }
    method_matches_here(&ctx, method_idx, m)
}

/// The body of `IsMethodMatched` after the name and the cross-dex redirect.
fn method_matches_here(ctx: &MatchCtx<'_>, method_idx: u32, m: MethodMatcher<'_>) -> MatchResult {
    let item = ctx.item;
    let Some(method) = item.method_id(method_idx) else {
        return Ok(false);
    };
    type M<'a> = MethodMatcher<'a>;
    let set = Present::of(&m._tab);
    if set.any(&[M::VT_MODIFIERS, M::VT_ACCESS_FLAGS]) {
        let access_flags = item.method_access_flags(method_idx);
        if !access_matches(java_method_modifiers(access_flags), m.modifiers())
            || !access_matches(access_flags, m.access_flags())
        {
            return Ok(false);
        }
    }
    if set.has(M::VT_DECLARING_CLASS)
        && !class_matches(ctx, u32::from(method.class_idx), m.declaring_class())?
    {
        return Ok(false);
    }
    if set.has(M::VT_OP_CODES) && !method_op_codes_match(ctx, method_idx, m.op_codes()) {
        return Ok(false);
    }
    if set.has(M::VT_USING_STRINGS) && !method_using_strings_match(ctx, method_idx, &m) {
        return Ok(false);
    }
    if set.has(M::VT_ANNOTATIONS) && !method_annotation_matches(ctx, method_idx, m.annotations())? {
        return Ok(false);
    }
    // A method without a prototype matches nothing.
    if usize::from(method.proto_idx) >= item.proto_count() {
        return Ok(false);
    }
    if set.any(&[M::VT_PROTO_SHORTY, M::VT_RETURN_TYPE]) {
        let Some(proto) = item.dex().try_proto(u32::from(method.proto_idx)) else {
            return Ok(false);
        };
        if !proto_shorty_matches(item, proto.shorty_idx, m.proto_shorty())
            || !class_matches(ctx, proto.return_type_idx, m.return_type())?
        {
            return Ok(false);
        }
    }
    if set.has(M::VT_PARAMETERS) && !parameters_match(ctx, method_idx, m.parameters())? {
        return Ok(false);
    }
    if set.has(M::VT_USING_FIELDS) && !using_fields_match(ctx, method_idx, &m)? {
        return Ok(false);
    }
    if set.has(M::VT_INVOKING_METHODS) && !invokes_match(ctx, method_idx, m.invoking_methods())? {
        return Ok(false);
    }
    if set.has(M::VT_METHOD_CALLERS) && !callers_match(ctx, method_idx, m.method_callers())? {
        return Ok(false);
    }
    if set.any(&[M::VT_USING_NUMBERS_TYPE, M::VT_USING_NUMBERS])
        && !using_numbers_match(ctx, method_idx, &m)?
    {
        return Ok(false);
    }
    if !set.any(&[M::VT_ALL_OF, M::VT_ANY_OF, M::VT_NONE_OF]) || !has_logical_groups(&m) {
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

#[cfg(test)]
mod tests {
    use crate::matcher::test_support::*;
    use crate::schema::*;

    const PLAY: &str = "Lorg/luckypray/dexkit/demo/PlayActivity;";

    /// `{ name, proto_shorty, return_type, declaring_class, modifiers }`, each optional.
    fn basic_query(
        name: Option<&'static str>,
        shorty: Option<&'static str>,
        ret: Option<&'static str>,
        declaring: Option<&'static str>,
        modifiers: Option<(u32, MatchType)>,
    ) -> Vec<u8> {
        method_query(move |b| {
            let method_name = name.map(|n| eq(b, n));
            let proto_shorty = shorty.map(|s| b.create_string(s));
            let return_type = ret.map(|r| class_named(b, r));
            let declaring_class = declaring.map(|d| class_named(b, d));
            let modifiers = modifiers.map(|(flags, match_type)| {
                AccessFlagsMatcher::create(b, &AccessFlagsMatcherArgs { flags, match_type })
            });
            MethodMatcher::create(
                b,
                &MethodMatcherArgs {
                    method_name,
                    proto_shorty,
                    return_type,
                    declaring_class,
                    modifiers,
                    ..Default::default()
                },
            )
        })
    }

    #[test]
    fn name_proto_return_declaring_and_modifiers() {
        let kit = demo();
        let (item, on_create) = method_in(kit, PLAY, "onCreate");
        let hit = |q: &[u8]| method_hit(kit, &item, on_create, q);
        let play = "org.luckypray.dexkit.demo.PlayActivity";
        assert!(hit(&basic_query(
            Some("onCreate"),
            Some("VL"),
            Some("void"),
            Some(play),
            None
        )));
        assert!(!hit(&basic_query(Some("onStart"), None, None, None, None)));
        assert!(!hit(&basic_query(None, Some("V"), None, None, None)));
        assert!(!hit(&basic_query(None, None, Some("int"), None, None)));
        assert!(!hit(&basic_query(
            None,
            None,
            None,
            Some("android.app.Activity"),
            None
        )));
        // `protected` in the source; R8 made it `public` (0x1) in the demo.
        assert!(hit(&basic_query(
            None,
            None,
            None,
            None,
            Some((0x1, MatchType::Contains))
        )));
        assert!(!hit(&basic_query(
            None,
            None,
            None,
            None,
            Some((0x4, MatchType::Contains))
        )));
        assert!(hit(&basic_query(
            None,
            None,
            None,
            None,
            Some((0x1, MatchType::Equal))
        )));
        assert!(!hit(&basic_query(
            None,
            None,
            None,
            None,
            Some((0x9, MatchType::Equal))
        )));
    }

    #[test]
    fn logical_groups() {
        let kit = demo();
        let (item, on_create) = method_in(kit, PLAY, "onCreate");
        let group = |all: &'static [&'static str],
                     any: &'static [&'static str],
                     none: &'static [&'static str]| {
            method_query(move |b| {
                let mut list = |names: &[&str]| {
                    (!names.is_empty()).then(|| {
                        let v: Vec<_> = names.iter().map(|n| method_named(b, n)).collect();
                        b.create_vector(&v)
                    })
                };
                let all_of = list(all);
                let any_of = list(any);
                let none_of = list(none);
                MethodMatcher::create(
                    b,
                    &MethodMatcherArgs {
                        all_of,
                        any_of,
                        none_of,
                        ..Default::default()
                    },
                )
            })
        };
        let hit = |q: &[u8]| method_hit(kit, &item, on_create, q);
        assert!(hit(&group(&["onCreate"], &["x", "onCreate"], &["x"])));
        assert!(!hit(&group(&["onCreate", "x"], &[], &[])));
        assert!(!hit(&group(&[], &["x", "y"], &[])));
        assert!(!hit(&group(&[], &[], &["onCreate"])));
    }

    #[test]
    fn method_ref_of_another_dex_is_matched_at_its_definition() {
        let kit = multidex();
        // classes.dex refers to p2.Helper.staticCall (int) -> int, defined in classes2.dex,
        // whose code reads `Helper.sField`.
        let (main, _) = class_in(kit, "Lp1/Main;");
        let dex = main.dex();
        let idx = (0..dex.method_count() as u32)
            .find(|&m| {
                let id = dex.try_method(m).unwrap();
                main.type_name(u32::from(id.class_idx)) == b"Lp2/Helper;"
                    && main.string(id.name_idx) == b"staticCall"
            })
            .expect("Main's dex refers to Helper.staticCall");
        let (definer, _) = class_in(kit, "Lp2/Helper;");
        assert_eq!(
            main.method_cross_info(idx).map(|(d, _)| d),
            Some(definer.id())
        );
        assert!(main.method_code(idx).is_none());
        let reads = |using_type| {
            method_query(move |b| {
                let field = Some(field_typed(b, "int"));
                let uses =
                    UsingFieldMatcher::create(b, &UsingFieldMatcherArgs { field, using_type });
                let using_fields = Some(b.create_vector(&[uses]));
                let method_name = Some(eq(b, "staticCall"));
                MethodMatcher::create(
                    b,
                    &MethodMatcherArgs {
                        method_name,
                        using_fields,
                        ..Default::default()
                    },
                )
            })
        };
        assert!(method_hit(kit, &main, idx, &reads(UsingType::Get)));
        assert!(!method_hit(kit, &main, idx, &reads(UsingType::Put)));
    }
}
