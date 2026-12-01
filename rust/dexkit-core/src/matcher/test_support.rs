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

//! Fixtures and query builders shared by the member matcher tests: the demo APK
//! (`PlayActivity`, `RandomUtil` of `KtReadMeTest.kt`) and the three-dex fixture of the diff
//! crate (`p1.Main` / `p2.Base` / `p3.Far`, which extend classes of other dex files).

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use flatbuffers::{FlatBufferBuilder, WIPOffset};

use super::{MatchCtx, WorkerCache};
use crate::flags::*;
use crate::matcher::next_query_id;
use crate::schema::*;
use crate::{DexItem, DexKit};

pub(crate) type B<'a> = FlatBufferBuilder<'a>;

/// Every table a member matcher reads.
pub(crate) const MEMBER_FLAGS: u32 = K_CLASS_ANNOTATION
    | K_FIELD_ANNOTATION
    | K_METHOD_ANNOTATION
    | K_PARAM_ANNOTATION
    | K_USING_STRING
    | K_METHOD_INVOKING
    | K_CALLER_METHOD
    | K_METHOD_USING_FIELD
    | K_RW_FIELD_METHOD
    | K_OP_SEQUENCE
    | K_USING_NUMBER
    | K_CROSS_REF_IDENTITY_FLAGS;

fn open(rel: &str) -> DexKit {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    let kit = DexKit::open(&path, 0).unwrap_or_else(|e| panic!("open {rel}: {e:?}"));
    drop(kit.enter_query(MEMBER_FLAGS));
    kit
}

/// `dexkit/apk/demo.apk` with every member table built.
pub(crate) fn demo() -> &'static DexKit {
    static KIT: OnceLock<DexKit> = OnceLock::new();
    KIT.get_or_init(|| open("../../dexkit/apk/demo.apk"))
}

/// The three-dex fixture with every member table built.
pub(crate) fn multidex() -> &'static DexKit {
    static KIT: OnceLock<DexKit> = OnceLock::new();
    KIT.get_or_init(|| open("../dexkit-diff/fixtures/multidex/multidex.apk"))
}

/// The dex defining class `desc` and its type idx there.
pub(crate) fn class_in(kit: &DexKit, desc: &str) -> (Arc<DexItem>, u32) {
    let (dex, idx) = kit.class_decl(desc.as_bytes()).expect("class is defined");
    (kit.dex_item(dex).unwrap(), idx)
}

/// The dex defining class `desc` and the idx of its (first) method `name`.
pub(crate) fn method_in(kit: &DexKit, desc: &str, name: &str) -> (Arc<DexItem>, u32) {
    let (item, type_idx) = class_in(kit, desc);
    let dex = item.dex();
    let idx = item
        .class_method_ids(type_idx)
        .iter()
        .copied()
        .find(|&m| item.string(dex.try_method(m).unwrap().name_idx) == name.as_bytes())
        .unwrap_or_else(|| panic!("{desc} has no method {name}"));
    (item, idx)
}

/// The dex defining class `desc` and the idx of its only method with proto shorty `shorty`
/// (the demo's own methods are renamed by R8; their protos are not).
pub(crate) fn method_by_shorty(kit: &DexKit, desc: &str, shorty: &str) -> (Arc<DexItem>, u32) {
    let (item, type_idx) = class_in(kit, desc);
    let dex = item.dex();
    let found: Vec<u32> = item
        .class_method_ids(type_idx)
        .iter()
        .copied()
        .filter(|&m| {
            let proto = dex
                .try_proto(u32::from(dex.try_method(m).unwrap().proto_idx))
                .unwrap();
            item.string(proto.shorty_idx) == shorty.as_bytes()
        })
        .collect();
    assert_eq!(found.len(), 1, "{desc} methods with shorty {shorty}");
    (item, found[0])
}

/// A field matcher on the type only.
pub(crate) fn field_typed<'a>(b: &mut B<'a>, ty: &str) -> WIPOffset<FieldMatcher<'a>> {
    let type_class = Some(class_named(b, ty));
    FieldMatcher::create(
        b,
        &FieldMatcherArgs {
            type_class,
            ..Default::default()
        },
    )
}

/// Runs `f` on a fresh context on `item`, its cache bound to the query buffer `buf`.
pub(crate) fn with_ctx<R>(
    kit: &DexKit,
    item: &DexItem,
    buf: &[u8],
    f: impl FnOnce(&MatchCtx<'_>) -> R,
) -> R {
    let cache = WorkerCache::default();
    let dexes = kit.dexes();
    f(&MatchCtx::new(
        &dexes,
        item,
        cache.bind(next_query_id(), buf),
    ))
}

pub(crate) fn string<'a>(
    b: &mut B<'a>,
    v: &str,
    ty: StringMatchType,
) -> WIPOffset<StringMatcher<'a>> {
    let value = b.create_string(v);
    StringMatcher::create(
        b,
        &StringMatcherArgs {
            value: Some(value),
            match_type: ty,
            ignore_case: false,
        },
    )
}

pub(crate) fn eq<'a>(b: &mut B<'a>, v: &str) -> WIPOffset<StringMatcher<'a>> {
    string(b, v, StringMatchType::Equal)
}

pub(crate) fn range<'a>(b: &mut B<'a>, min: i32, max: i32) -> WIPOffset<IntRange<'a>> {
    IntRange::create(b, &IntRangeArgs { min, max })
}

/// A class matcher on the Java name only.
pub(crate) fn class_named<'a>(b: &mut B<'a>, name: &str) -> WIPOffset<ClassMatcher<'a>> {
    let class_name = Some(eq(b, name));
    ClassMatcher::create(
        b,
        &ClassMatcherArgs {
            class_name,
            ..Default::default()
        },
    )
}

/// A method matcher on the name only.
pub(crate) fn method_named<'a>(b: &mut B<'a>, name: &str) -> WIPOffset<MethodMatcher<'a>> {
    let method_name = Some(eq(b, name));
    MethodMatcher::create(
        b,
        &MethodMatcherArgs {
            method_name,
            ..Default::default()
        },
    )
}

/// A `FindClass` query around `m`.
pub(crate) fn class_query(
    build: impl for<'a> FnOnce(&mut B<'a>) -> WIPOffset<ClassMatcher<'a>>,
) -> Vec<u8> {
    let mut b = B::new();
    let matcher = Some(build(&mut b));
    let root = FindClass::create(
        &mut b,
        &FindClassArgs {
            matcher,
            ..Default::default()
        },
    );
    b.finish(root, None);
    b.finished_data().to_vec()
}

/// A `FindMethod` query around `m`.
pub(crate) fn method_query(
    build: impl for<'a> FnOnce(&mut B<'a>) -> WIPOffset<MethodMatcher<'a>>,
) -> Vec<u8> {
    let mut b = B::new();
    let matcher = Some(build(&mut b));
    let root = FindMethod::create(
        &mut b,
        &FindMethodArgs {
            matcher,
            ..Default::default()
        },
    );
    b.finish(root, None);
    b.finished_data().to_vec()
}

/// A `FindField` query around `m`.
pub(crate) fn field_query(
    build: impl for<'a> FnOnce(&mut B<'a>) -> WIPOffset<FieldMatcher<'a>>,
) -> Vec<u8> {
    let mut b = B::new();
    let matcher = Some(build(&mut b));
    let root = FindField::create(
        &mut b,
        &FindFieldArgs {
            matcher,
            ..Default::default()
        },
    );
    b.finish(root, None);
    b.finished_data().to_vec()
}

pub(crate) fn class_of(buf: &[u8]) -> ClassMatcher<'_> {
    flatbuffers::root::<FindClass>(buf)
        .expect("verifies")
        .matcher()
        .unwrap()
}

pub(crate) fn method_of(buf: &[u8]) -> MethodMatcher<'_> {
    flatbuffers::root::<FindMethod>(buf)
        .expect("verifies")
        .matcher()
        .unwrap()
}

pub(crate) fn field_of(buf: &[u8]) -> FieldMatcher<'_> {
    flatbuffers::root::<FindField>(buf)
        .expect("verifies")
        .matcher()
        .unwrap()
}

/// `method_matches` of the `FindMethod` query `buf` on method `idx` of `item`.
pub(crate) fn method_hit(kit: &DexKit, item: &DexItem, idx: u32, buf: &[u8]) -> bool {
    with_ctx(kit, item, buf, |ctx| {
        super::method::method_matches(ctx, idx, Some(method_of(buf))).unwrap()
    })
}

/// `class_matches` of the `FindClass` query `buf` on type `idx` of `item`.
pub(crate) fn class_hit(kit: &DexKit, item: &DexItem, idx: u32, buf: &[u8]) -> bool {
    with_ctx(kit, item, buf, |ctx| {
        super::class::class_matches(ctx, idx, Some(class_of(buf))).unwrap()
    })
}

/// `field_matches` of the `FindField` query `buf` on field `idx` of `item`.
pub(crate) fn field_hit(kit: &DexKit, item: &DexItem, idx: u32, buf: &[u8]) -> bool {
    with_ctx(kit, item, buf, |ctx| {
        super::field::field_matches(ctx, idx, Some(field_of(buf))).unwrap()
    })
}
