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

//! `DexItem::IsClassMatched` and its sub-matchers, in C++ order: `IsTypeNameMatched`,
//! `IsClassModifiersMatched`, `IsClassSmaliSourceMatched`, `IsClassUsingStringsMatched`,
//! `IsSuperClassMatched`, `IsInterfacesMatched`, `IsClassAnnotationMatched`,
//! `IsFieldsMatched` and `IsMethodsMatched`.
//!
//! A type another dex defines is matched there (`GetClassDeclaredPair`, ruling R30). One
//! that no dex defines is matched here, where only its name says anything: every
//! sub-matcher that needs the definition fails, except `super_class`, which C++ reads from
//! `class_defs[type_def_idx[type]]`, i.e. class_def 0 for a type this dex does not define.
//! That quirk is kept; with no class_def at all (C++ reads out of bounds) it does not match.

use std::rc::Rc;

use super::access::access_matches;
use super::annotation::annotations_match;
use super::cache::{table_key, CacheScope};
use super::field::field_matches;
use super::method::method_matches;
use super::using::UsingStrings;
use super::{
    has_non_empty, hungarian, in_count_range, match_all_of, match_any_of, match_none_of, MatchCtx,
    MatchResult,
};
use crate::results::class_modifiers;
use crate::schema::{
    AccessFlagsMatcher, AnnotationsMatcher, ClassMatcher, FieldsMatcher, InterfacesMatcher,
    MatchType, MethodsMatcher, StringMatchType, StringMatcher,
};
use crate::string_match::{normalize_similar_regex, string_matches_opt, StringPredicate};
use crate::DexItem;

/// `HasLogicalGroups(ClassMatcher)`.
fn has_logical_groups(m: &ClassMatcher<'_>) -> bool {
    has_non_empty(m.all_of()) || has_non_empty(m.any_of()) || has_non_empty(m.none_of())
}

/// `IsClassMatched`. A type this dex does not define is matched in the dex that does
/// (`GetClassDeclaredPair`), if any. A type idx outside this dex matches nothing (C++ reads
/// out of bounds; only a class_def without a superclass, `java.lang.Object`, leads there).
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
    if type_idx as usize >= item.type_count() {
        return Ok(false);
    }
    if !item.is_type_defined(type_idx) {
        if let Some((dex_id, idx)) = ctx.dexes.class_decl(item.type_name(type_idx)) {
            if let Some(declared) = ctx.dexes.dex_item(dex_id) {
                // The declaring dex defines it, so C++ does not redirect again there; the
                // redirect takes no extra level.
                return class_matches_here(&ctx.on(declared), idx, m);
            }
        }
    }
    class_matches_here(&ctx, type_idx, m)
}

/// The body of `IsClassMatched` after the cross-dex redirect.
fn class_matches_here(ctx: &MatchCtx<'_>, type_idx: u32, m: ClassMatcher<'_>) -> MatchResult {
    let item = ctx.item;
    let defined = item.is_type_defined(type_idx);
    if !type_name_matches(ctx, type_idx, m.class_name()) {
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
    if !super_class_matches(ctx, type_idx, m.super_class())? {
        return Ok(false);
    }
    if !class_using_strings_match(ctx, type_idx, &m) {
        return Ok(false);
    }
    if !class_annotation_matches(ctx, type_idx, m.annotations())? {
        return Ok(false);
    }
    if !interfaces_match(ctx, type_idx, m.interfaces())? {
        return Ok(false);
    }
    if !fields_match(ctx, type_idx, m.fields())? {
        return Ok(false);
    }
    if !methods_match(ctx, type_idx, m.methods())? {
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

/// What a class name pattern stands for (the `StringMatcherNormalized` and
/// `TypeNameDescriptor` caches): the descriptor fragment of the component type, its match
/// type and the array dimensions.
pub(crate) struct TypeNamePattern {
    component: StringPredicate<'static>,
    match_type: StringMatchType,
    array_count: u8,
}

impl TypeNamePattern {
    /// The pattern of a matcher with a non-empty value.
    fn new(value: &[u8], match_type: StringMatchType, ignore_case: bool) -> Self {
        let (match_str, match_type) = normalize_similar_regex(value, match_type);
        // `(uint8_t) (match_str.size() - find_index) / 2`: the cast applies before the
        // division.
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
        TypeNamePattern {
            component: StringPredicate::new(&match_name, match_type, ignore_case).into_owned(),
            match_type,
            array_count: array_count as u8,
        }
    }
}

/// `IsTypeNameMatched`: the class name pattern (a Java name, optionally with `[]` suffixes) is
/// turned into a descriptor fragment and matched against the component descriptor of the type;
/// the array dimensions must be equal (`EndWith`, `Equal`) or at most the type's
/// (`StartWith`, `Contains`).
pub fn type_name_matches(ctx: &MatchCtx<'_>, type_idx: u32, m: Option<StringMatcher<'_>>) -> bool {
    let Some(m) = m else {
        return true;
    };
    let Some(value) = m.value().filter(|v| !v.is_empty()) else {
        return true;
    };
    let item = ctx.item;
    let type_array_count = item.type_name_array_count(type_idx);
    // `type_name.substr(type_array_count)` throws when the count (0xFF for an all-`[` name)
    // runs past the name.
    let Some(component) = item
        .type_name(type_idx)
        .get(usize::from(type_array_count)..)
    else {
        return false;
    };
    let pattern: Rc<TypeNamePattern> =
        ctx.cache
            .get_or_insert(CacheScope::TypeNameDescriptor, table_key(&m._tab), || {
                TypeNamePattern::new(value.as_bytes(), m.match_type(), m.ignore_case())
            });
    match pattern.match_type {
        StringMatchType::StartWith | StringMatchType::Contains => {
            pattern.component.matches(component) && pattern.array_count <= type_array_count
        }
        StringMatchType::EndWith | StringMatchType::Equal => {
            pattern.component.matches(component) && pattern.array_count == type_array_count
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

/// `IsClassUsingStringsMatched`: the strings of every method of a class defined here, under
/// the semantics of [`UsingStrings`], or the root string candidates a find task proved for
/// this list (`MatchScope`, see [`MatchCtx::with_root_strings`]).
pub fn class_using_strings_match(ctx: &MatchCtx<'_>, type_idx: u32, m: &ClassMatcher<'_>) -> bool {
    let Some(matchers) = m.using_strings() else {
        return true;
    };
    let item = ctx.item;
    if !item.is_type_defined(type_idx) {
        return false;
    }
    if let Some(hits) = ctx.proven_strings(&matchers, true) {
        return hits.has(type_idx as usize);
    }
    let using = UsingStrings::cached(ctx, CacheScope::ClassUsingStrings, &m._tab, matchers);
    let methods = item.class_method_ids(type_idx);
    match item.method_using_strings() {
        Some(table) => using.matches(
            item,
            methods
                .iter()
                .flat_map(|&method| table.get(method as usize).iter().copied()),
        ),
        None => {
            let ids: Vec<u32> = methods
                .iter()
                .flat_map(|&method| item.method_using_string_ids(method))
                .collect();
            using.matches(item, ids.iter().copied())
        }
    }
}

/// `IsSuperClassMatched`: the superclass of `class_defs[type_def_idx[type_idx]]`; see the
/// module docs for a type this dex does not define.
fn super_class_matches(
    ctx: &MatchCtx<'_>,
    type_idx: u32,
    m: Option<ClassMatcher<'_>>,
) -> MatchResult {
    if m.is_none() {
        return Ok(true);
    }
    let item = ctx.item;
    let def = item
        .raw_class_def_idx(type_idx)
        .and_then(|def_idx| item.dex().class_defs().get(usize::from(def_idx)));
    match def {
        Some(def) => class_matches(ctx, def.superclass_idx, m),
        None => Ok(false),
    }
}

/// `IsInterfacesMatched`: the interface count must be in `interface_count`, and every
/// interface matcher needs a distinct interface it accepts (all of them for `Equal`).
pub fn interfaces_match(
    ctx: &MatchCtx<'_>,
    type_idx: u32,
    m: Option<InterfacesMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let item = ctx.item;
    if !item.is_type_defined(type_idx) {
        return Ok(false);
    }
    let interfaces = item.interface_type_ids(type_idx);
    if !in_count_range(interfaces.len(), m.interface_count()) {
        return Ok(false);
    }
    if let Some(matchers) = m.interfaces() {
        let count = hungarian(interfaces.len(), matchers.len(), |j, i| {
            match interfaces.get(j) {
                Some(interface) => class_matches(ctx, u32::from(interface), Some(matchers.get(i))),
                None => Ok(false),
            }
        })?;
        if count != matchers.len() {
            return Ok(false);
        }
        if m.match_type() == MatchType::Equal && count != interfaces.len() {
            return Ok(false);
        }
    }
    Ok(true)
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

/// `IsFieldsMatched`: over the field ids declared by the class (`GetClassFieldIds`), like
/// [`interfaces_match`].
pub fn fields_match(
    ctx: &MatchCtx<'_>,
    type_idx: u32,
    m: Option<FieldsMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let item = ctx.item;
    if !item.is_type_defined(type_idx) {
        return Ok(false);
    }
    let fields = item.class_field_ids(type_idx);
    if !in_count_range(fields.len(), m.field_count()) {
        return Ok(false);
    }
    if let Some(matchers) = m.fields() {
        let count = hungarian(fields.len(), matchers.len(), |j, i| match fields.get(j) {
            Some(field) => field_matches(ctx, field, Some(matchers.get(i))),
            None => Ok(false),
        })?;
        if count != matchers.len() {
            return Ok(false);
        }
        if m.match_type() == MatchType::Equal && count != fields.len() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `IsMethodsMatched`: over the methods the class defines (`class_method_ids`), like
/// [`interfaces_match`].
pub fn methods_match(
    ctx: &MatchCtx<'_>,
    type_idx: u32,
    m: Option<MethodsMatcher<'_>>,
) -> MatchResult {
    let Some(m) = m else {
        return Ok(true);
    };
    let item = ctx.item;
    if !item.is_type_defined(type_idx) {
        return Ok(false);
    }
    let methods = item.class_method_ids(type_idx);
    if !in_count_range(methods.len(), m.method_count()) {
        return Ok(false);
    }
    if let Some(matchers) = m.methods() {
        let count = hungarian(methods.len(), matchers.len(), |j, i| {
            method_matches(ctx, methods[j], Some(matchers.get(i)))
        })?;
        if count != matchers.len() {
            return Ok(false);
        }
        if m.match_type() == MatchType::Equal && count != methods.len() {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::name_to_descriptor;
    use crate::matcher::test_support::*;
    use crate::schema::*;

    /// `super_class { name; fields { count }; methods { name } }`.
    fn super_with_members(
        super_name: &'static str,
        field_count: i32,
        method: &'static str,
    ) -> Vec<u8> {
        class_query(|b| {
            let class_name = Some(eq(b, super_name));
            let field_count = Some(range(b, field_count, field_count));
            let fields = Some(FieldsMatcher::create(
                b,
                &FieldsMatcherArgs {
                    field_count,
                    ..Default::default()
                },
            ));
            let m = method_named(b, method);
            let methods = Some(b.create_vector(&[m]));
            let methods = Some(MethodsMatcher::create(
                b,
                &MethodsMatcherArgs {
                    methods,
                    ..Default::default()
                },
            ));
            let super_class = Some(ClassMatcher::create(
                b,
                &ClassMatcherArgs {
                    class_name,
                    fields,
                    methods,
                    ..Default::default()
                },
            ));
            ClassMatcher::create(
                b,
                &ClassMatcherArgs {
                    super_class,
                    ..Default::default()
                },
            )
        })
    }

    /// `super_class { name[0]; super_class { name[1]; ... } }`.
    fn super_chain(names: &[&'static str]) -> Vec<u8> {
        let names = names.to_vec();
        class_query(move |b| {
            let mut inner: Option<flatbuffers::WIPOffset<ClassMatcher<'_>>> = None;
            for name in names.iter().rev() {
                let class_name = Some(eq(b, name));
                inner = Some(ClassMatcher::create(
                    b,
                    &ClassMatcherArgs {
                        class_name,
                        super_class: inner,
                        ..Default::default()
                    },
                ));
            }
            ClassMatcher::create(
                b,
                &ClassMatcherArgs {
                    super_class: inner,
                    ..Default::default()
                },
            )
        })
    }

    #[test]
    fn a_new_query_id_drops_entries_of_a_reused_buffer_address() {
        use crate::matcher::cache::table_key;
        use crate::matcher::{next_query_id, MatchCtx, WorkerCache};
        let kit = multidex();
        let dexes = kit.dexes();
        let (main, main_idx) = class_in(kit, "Lp1/Main;");
        let (base, base_idx) = class_in(kit, "Lp2/Base;");
        // Two queries of the same layout: their class name matchers sit at the same offset.
        let query_a = class_query(|b| class_named(b, "p1.Main"));
        let query_b = class_query(|b| class_named(b, "p2.Base"));
        assert_eq!(query_a.len(), query_b.len());
        let name_key = |buf: &[u8]| table_key(&class_of(buf).class_name().unwrap()._tab);
        let cache = WorkerCache::new();
        let hit = |query_id, buf: &[u8], item: &crate::DexItem, idx| {
            let ctx = MatchCtx::new(&dexes, item, cache.bind(query_id, buf));
            super::class_matches(&ctx, idx, Some(class_of(buf))).unwrap()
        };
        let mut buf = Vec::with_capacity(query_a.len());
        buf.extend_from_slice(&query_a);
        let q1 = next_query_id();
        assert!(hit(q1, &buf, &main, main_idx));
        assert_eq!(cache.len(), 1);
        let key = name_key(&buf);
        // The same allocation now holds query B: the address of every table is reused.
        buf.clear();
        buf.extend_from_slice(&query_b);
        assert_eq!(name_key(&buf), key);
        // Under a new id the entry of query A is gone.
        let q2 = next_query_id();
        assert!(!hit(q2, &buf, &main, main_idx));
        assert!(hit(q2, &buf, &base, base_idx));
        // Reusing an id for new bytes is what the protocol forbids: the stale descriptor of
        // query B would answer for query A.
        buf.clear();
        buf.extend_from_slice(&query_a);
        assert!(!hit(q2, &buf, &main, main_idx));
        assert!(hit(next_query_id(), &buf, &main, main_idx));
    }

    #[test]
    fn superclass_matcher_crosses_dex() {
        let kit = multidex();
        // p1.Main (classes.dex) extends p2.Base (classes2.dex): Base has 2 fields
        // (baseField, baseStatic) and baseMethod, which only its own dex knows.
        let (main, main_idx) = class_in(kit, "Lp1/Main;");
        let (base, _) = class_in(kit, "Lp2/Base;");
        assert_ne!(main.id(), base.id());
        assert!(class_hit(
            kit,
            &main,
            main_idx,
            &super_with_members("p2.Base", 2, "baseMethod")
        ));
        assert!(!class_hit(
            kit,
            &main,
            main_idx,
            &super_with_members("p2.Base", 3, "baseMethod")
        ));
        assert!(!class_hit(
            kit,
            &main,
            main_idx,
            &super_with_members("p2.Base", 2, "derivedMethod")
        ));
        assert!(!class_hit(
            kit,
            &main,
            main_idx,
            &super_chain(&["p2.Derived"])
        ));
        // p3.Far (classes3.dex) -> p2.Derived -> p2.Base (classes2.dex) -> java.lang.Object.
        let (far, far_idx) = class_in(kit, "Lp3/Far;");
        let chain = ["p2.Derived", "p2.Base", "java.lang.Object"];
        assert!(class_hit(kit, &far, far_idx, &super_chain(&chain)));
        assert!(!class_hit(
            kit,
            &far,
            far_idx,
            &super_chain(&["p2.Derived", "p2.Derived"])
        ));
    }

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
