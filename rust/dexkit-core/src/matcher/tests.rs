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

//! Matcher tests on the annotations of the demo APK (`dexkit/apk/demo.apk`):
//!
//! * `PlayActivity` carries `@Router(path = "/play")`; `Router` is `@Retention(RUNTIME)` and
//!   `@Target({TYPE})`;
//! * Kotlin classes carry `@kotlin.Metadata(mv = {1, 8, 0}, d1 = {...}, d2 = {...}, k = 1, ...)`;
//! * `androidx.annotation.FloatRange` has an `AnnotationDefault` whose value is a nested
//!   `@FloatRange(from = -inf, to = inf, ...)`.

use std::path::PathBuf;
use std::sync::OnceLock;

use flatbuffers::{FlatBufferBuilder, UnionWIPOffset, WIPOffset};

use super::number::{number_matches, QueryNumber, EPS};
use super::*;
use crate::dex::AnnotationSet;
use crate::flags::*;
use crate::index::{EncodeNumber, NumberLiteral};
use crate::schema::*;
use crate::DexKit;

type B<'a> = FlatBufferBuilder<'a>;

fn demo() -> &'static DexKit {
    static KIT: OnceLock<DexKit> = OnceLock::new();
    KIT.get_or_init(|| {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk");
        let kit = DexKit::open(&path, 0).expect("open demo.apk");
        drop(kit.enter_query(
            K_CLASS_ANNOTATION
                | K_FIELD_ANNOTATION
                | K_METHOD_ANNOTATION
                | K_CROSS_REF_IDENTITY_FLAGS,
        ));
        kit
    })
}

/// Runs `f` with a context on the dex defining `desc` and the class annotation set of `desc`.
fn with_class<R>(desc: &str, f: impl FnOnce(&MatchCtx<'_>, Option<AnnotationSet<'_>>) -> R) -> R {
    let kit = demo();
    let (dex, type_idx) = kit.class_decl(desc.as_bytes()).expect("class is defined");
    let item = kit.dex_item(dex).unwrap();
    // The queries are built inside `f`, after the context: no cache.
    let dexes = kit.dexes();
    let ctx = MatchCtx::new(&dexes, &item, BoundCache::disabled());
    let set = crate::getters::class_annotation_set(&item, type_idx);
    f(&ctx, set)
}

/// A verified `AnnotationsMatcher`: it is wrapped in a `FindClass` query, the root type the
/// verifier knows.
fn finish_annotations(mut b: B<'_>, m: WIPOffset<AnnotationsMatcher<'_>>) -> Vec<u8> {
    let class = ClassMatcher::create(
        &mut b,
        &ClassMatcherArgs {
            annotations: Some(m),
            ..Default::default()
        },
    );
    let root = FindClass::create(
        &mut b,
        &FindClassArgs {
            matcher: Some(class),
            ..Default::default()
        },
    );
    b.finish(root, None);
    b.finished_data().to_vec()
}

fn annotations_of(buf: &[u8]) -> AnnotationsMatcher<'_> {
    flatbuffers::root::<FindClass>(buf)
        .expect("verifies")
        .matcher()
        .unwrap()
        .annotations()
        .unwrap()
}

fn eq<'a>(b: &mut B<'a>, v: &str) -> WIPOffset<StringMatcher<'a>> {
    let value = b.create_string(v);
    StringMatcher::create(
        b,
        &StringMatcherArgs {
            value: Some(value),
            match_type: StringMatchType::Equal,
            ignore_case: false,
        },
    )
}

fn named<'a>(b: &mut B<'a>, name: &str) -> WIPOffset<ClassMatcher<'a>> {
    let class_name = Some(eq(b, name));
    ClassMatcher::create(
        b,
        &ClassMatcherArgs {
            class_name,
            ..Default::default()
        },
    )
}

fn one_annotation<'a>(
    b: &mut B<'a>,
    m: WIPOffset<AnnotationMatcher<'a>>,
) -> WIPOffset<AnnotationsMatcher<'a>> {
    let annotations = Some(b.create_vector(&[m]));
    AnnotationsMatcher::create(
        b,
        &AnnotationsMatcherArgs {
            annotations,
            ..Default::default()
        },
    )
}

fn element<'a>(
    b: &mut B<'a>,
    name: &str,
    value_type: AnnotationEncodeValueMatcher,
    value: WIPOffset<UnionWIPOffset>,
) -> WIPOffset<AnnotationElementMatcher<'a>> {
    let name = Some(eq(b, name));
    AnnotationElementMatcher::create(
        b,
        &AnnotationElementMatcherArgs {
            name,
            value_type,
            value: Some(value),
        },
    )
}

fn elements<'a>(
    b: &mut B<'a>,
    xs: &[WIPOffset<AnnotationElementMatcher<'a>>],
) -> WIPOffset<AnnotationElementsMatcher<'a>> {
    let elements = Some(b.create_vector(xs));
    AnnotationElementsMatcher::create(
        b,
        &AnnotationElementsMatcherArgs {
            elements,
            ..Default::default()
        },
    )
}

fn range<'a>(b: &mut B<'a>, min: i32, max: i32) -> WIPOffset<IntRange<'a>> {
    IntRange::create(b, &IntRangeArgs { min, max })
}

fn int<'a>(b: &mut B<'a>, value: i32) -> WIPOffset<UnionWIPOffset> {
    EncodeValueInt::create(b, &EncodeValueIntArgs { value }).as_union_value()
}

fn array<'a>(
    b: &mut B<'a>,
    values: &[(AnnotationEncodeValueMatcher, WIPOffset<UnionWIPOffset>)],
    match_type: MatchType,
    value_count: Option<WIPOffset<IntRange<'a>>>,
) -> WIPOffset<AnnotationEncodeArrayMatcher<'a>> {
    let types: Vec<u8> = values.iter().map(|(t, _)| t.0).collect();
    let elems: Vec<WIPOffset<UnionVectorElement<'static>>> = values
        .iter()
        .map(|(_, v)| WIPOffset::new(v.value()))
        .collect();
    let values_type = Some(b.create_vector(&types));
    let values = Some(b.create_vector(&elems));
    AnnotationEncodeArrayMatcher::create(
        b,
        &AnnotationEncodeArrayMatcherArgs {
            values_type,
            values,
            match_type,
            value_count,
        },
    )
}

/// `@Router` on `PlayActivity` with the given policy.
fn router_with_policy(policy: RetentionPolicyType) -> Vec<u8> {
    let mut b = B::new();
    let ty = named(&mut b, "org.luckypray.dexkit.demo.annotations.Router");
    let ann = AnnotationMatcher::create(
        &mut b,
        &AnnotationMatcherArgs {
            type_: Some(ty),
            policy,
            ..Default::default()
        },
    );
    let m = one_annotation(&mut b, ann);
    finish_annotations(b, m)
}

#[test]
fn retention_runtime_annotation_matches() {
    let runtime = router_with_policy(RetentionPolicyType::Runtime);
    let class = router_with_policy(RetentionPolicyType::Class);
    with_class("Lorg/luckypray/dexkit/demo/PlayActivity;", |ctx, set| {
        assert!(annotation::annotations_match(ctx, set, Some(annotations_of(&runtime))).unwrap());
        assert!(!annotation::annotations_match(ctx, set, Some(annotations_of(&class))).unwrap());
    });
}

/// `@Retention(value = <field_name>)` on `Router` itself.
fn retention_value(field_name: &str) -> Vec<u8> {
    let mut b = B::new();
    let field_name = Some(eq(&mut b, field_name));
    let declaring_class = Some(named(&mut b, "java.lang.annotation.RetentionPolicy"));
    let field = FieldMatcher::create(
        &mut b,
        &FieldMatcherArgs {
            field_name,
            declaring_class,
            ..Default::default()
        },
    );
    let e = element(
        &mut b,
        "value",
        AnnotationEncodeValueMatcher::FieldMatcher,
        field.as_union_value(),
    );
    let elements = Some(elements(&mut b, &[e]));
    let ty = named(&mut b, "java.lang.annotation.Retention");
    let ann = AnnotationMatcher::create(
        &mut b,
        &AnnotationMatcherArgs {
            type_: Some(ty),
            elements,
            ..Default::default()
        },
    );
    let m = one_annotation(&mut b, ann);
    finish_annotations(b, m)
}

#[test]
fn enum_encode_value_matches_by_field_name() {
    let runtime = retention_value("RUNTIME");
    let class = retention_value("CLASS");
    with_class(
        "Lorg/luckypray/dexkit/demo/annotations/Router;",
        |ctx, set| {
            assert!(
                annotation::annotations_match(ctx, set, Some(annotations_of(&runtime))).unwrap()
            );
            assert!(
                !annotation::annotations_match(ctx, set, Some(annotations_of(&class))).unwrap()
            );
        },
    );
}

/// `@kotlin.Metadata(mv = <array matcher>)`.
fn metadata_mv(values: &[i32], match_type: MatchType, count: Option<(i32, i32)>) -> Vec<u8> {
    let mut b = B::new();
    let values: Vec<_> = values
        .iter()
        .map(|&v| (AnnotationEncodeValueMatcher::EncodeValueInt, int(&mut b, v)))
        .collect();
    let count = count.map(|(min, max)| range(&mut b, min, max));
    let mv = array(&mut b, &values, match_type, count);
    let e = element(
        &mut b,
        "mv",
        AnnotationEncodeValueMatcher::AnnotationEncodeArrayMatcher,
        mv.as_union_value(),
    );
    let elements = Some(elements(&mut b, &[e]));
    let ty = named(&mut b, "kotlin.Metadata");
    let ann = AnnotationMatcher::create(
        &mut b,
        &AnnotationMatcherArgs {
            type_: Some(ty),
            elements,
            ..Default::default()
        },
    );
    let m = one_annotation(&mut b, ann);
    finish_annotations(b, m)
}

/// `AnnotationDefault(value = @FloatRange(from = <from>, to = <to>))`: an annotation nested in
/// an annotation element, with double values.
fn float_range_default(from: f64, to: f64) -> Vec<u8> {
    let mut b = B::new();
    let from = EncodeValueDouble::create(&mut b, &EncodeValueDoubleArgs { value: from });
    let to = EncodeValueDouble::create(&mut b, &EncodeValueDoubleArgs { value: to });
    let from = element(
        &mut b,
        "from",
        AnnotationEncodeValueMatcher::EncodeValueDouble,
        from.as_union_value(),
    );
    let to = element(
        &mut b,
        "to",
        AnnotationEncodeValueMatcher::EncodeValueDouble,
        to.as_union_value(),
    );
    let inner_elements = Some(elements(&mut b, &[from, to]));
    let inner_ty = named(&mut b, "androidx.annotation.FloatRange");
    let inner = AnnotationMatcher::create(
        &mut b,
        &AnnotationMatcherArgs {
            type_: Some(inner_ty),
            elements: inner_elements,
            ..Default::default()
        },
    );
    let value = element(
        &mut b,
        "value",
        AnnotationEncodeValueMatcher::AnnotationMatcher,
        inner.as_union_value(),
    );
    let outer_elements = Some(elements(&mut b, &[value]));
    let ty = named(&mut b, "dalvik.annotation.AnnotationDefault");
    let ann = AnnotationMatcher::create(
        &mut b,
        &AnnotationMatcherArgs {
            type_: Some(ty),
            elements: outer_elements,
            ..Default::default()
        },
    );
    let m = one_annotation(&mut b, ann);
    finish_annotations(b, m)
}

/// Array value matchers with count ranges, and an annotation nested in an annotation value
/// (the demo has no array nested in an array: Java annotation values cannot be one).
#[test]
fn array_count_range_and_nested_annotation() {
    with_class(
        "Landroidx/activity/BackEventCompat$SwipeEdge;",
        |ctx, set| {
            let check =
                |buf: &[u8]| annotation::annotations_match(ctx, set, Some(annotations_of(buf)));
            // mv = {1, 8, 0}
            assert!(check(&metadata_mv(&[1, 8], MatchType::Contains, Some((3, 3)))).unwrap());
            assert!(check(&metadata_mv(&[0, 1, 8], MatchType::Equal, None)).unwrap());
            assert!(!check(&metadata_mv(&[1, 8], MatchType::Equal, None)).unwrap());
            assert!(!check(&metadata_mv(&[1], MatchType::Contains, Some((4, 10)))).unwrap());
            assert!(!check(&metadata_mv(&[1], MatchType::Contains, Some((0, 2)))).unwrap());
            // A negative minimum compares as a huge unsigned size, like C++ (`size_t < int`).
            assert!(!check(&metadata_mv(&[1], MatchType::Contains, Some((-1, 10)))).unwrap());
            // Each matcher needs a distinct value: two `1`s cannot both match the single 1.
            assert!(!check(&metadata_mv(&[1, 1], MatchType::Contains, None)).unwrap());
        },
    );
    with_class("Landroidx/annotation/FloatRange;", |ctx, set| {
        let check = |buf: &[u8]| annotation::annotations_match(ctx, set, Some(annotations_of(buf)));
        assert!(check(&float_range_default(f64::NEG_INFINITY, f64::INFINITY)).unwrap());
        assert!(!check(&float_range_default(f64::NEG_INFINITY, 1.0)).unwrap());
    });
}

/// `IsNumberMatched`: a `const-wide` double literal against a float matcher, and integer
/// literals of every width against integer matchers of every width.
#[test]
fn float_number_matches_double_within_cpp_epsilon() {
    assert_eq!(EPS, 1e-6);
    const CONST_WIDE: u8 = 0x18;
    const CONST: u8 = 0x14;
    const CONST_WIDE_16: u8 = 0x16;
    const ADD_INT_LIT8: u8 = 0xd8;
    let wide = |v: f64| EncodeNumber {
        op: CONST_WIDE,
        value: NumberLiteral::Long(v.to_bits() as i64),
    };
    let narrow = |v: f32| EncodeNumber {
        op: CONST,
        value: NumberLiteral::Int(v.to_bits() as i32),
    };
    // 0.1f widened differs from 0.1 by ~1.5e-9 < EPS.
    assert!(number_matches(&wide(0.1), QueryNumber::Float(0.1)));
    assert!(number_matches(&narrow(0.1), QueryNumber::Double(0.1)));
    assert!(number_matches(
        &wide(1.0 + 0.9e-6),
        QueryNumber::Double(1.0)
    ));
    assert!(!number_matches(&wide(1.0 + 2e-6), QueryNumber::Double(1.0)));
    assert!(number_matches(
        &wide(f64::INFINITY),
        QueryNumber::Float(f32::INFINITY)
    ));
    assert!(!number_matches(
        &wide(f64::NAN),
        QueryNumber::Double(f64::NAN)
    ));
    // A literal operand of a binop is an integer, never a float bit pattern.
    let lit8 = EncodeNumber {
        op: ADD_INT_LIT8,
        value: NumberLiteral::Byte(0),
    };
    assert!(!number_matches(&lit8, QueryNumber::Float(0.0)));
    assert!(number_matches(&lit8, QueryNumber::Long(0)));
    // int <-> long: the integer value is compared, whatever the widths.
    let wide5 = EncodeNumber {
        op: CONST_WIDE_16,
        value: NumberLiteral::Long(5),
    };
    assert!(number_matches(&wide5, QueryNumber::Int(5)));
    assert!(number_matches(&wide5, QueryNumber::Byte(5)));
    assert!(number_matches(&narrow(0.0), QueryNumber::Long(0)));
    assert!(!number_matches(&wide5, QueryNumber::Short(-5)));
}

#[test]
fn access_flags_contains_and_equal() {
    let mut b = B::new();
    let contains = AccessFlagsMatcher::create(
        &mut b,
        &AccessFlagsMatcherArgs {
            flags: 0x0009,
            match_type: MatchType::Contains,
        },
    );
    b.finish(contains, None);
    let buf = b.finished_data().to_vec();
    let m = flatbuffers::root::<AccessFlagsMatcher>(&buf).unwrap();
    assert!(access::access_matches(0x0019, Some(m)));
    assert!(!access::access_matches(0x0001, Some(m)));
    assert!(access::access_matches(0, None));

    let mut b = B::new();
    let equal = AccessFlagsMatcher::create(
        &mut b,
        &AccessFlagsMatcherArgs {
            flags: 0x0009,
            match_type: MatchType::Equal,
        },
    );
    b.finish(equal, None);
    let buf = b.finished_data().to_vec();
    let m = flatbuffers::root::<AccessFlagsMatcher>(&buf).unwrap();
    assert!(access::access_matches(0x0009, Some(m)));
    assert!(!access::access_matches(0x0019, Some(m)));
}

/// `@Router` whose type matcher is `depth` nested `all_of` groups around the class name.
fn router_all_of_chain(depth: u32) -> Vec<u8> {
    let mut b = B::new();
    let mut class = named(&mut b, "org.luckypray.dexkit.demo.annotations.Router");
    for _ in 0..depth {
        let all_of = Some(b.create_vector(&[class]));
        class = ClassMatcher::create(
            &mut b,
            &ClassMatcherArgs {
                all_of,
                ..Default::default()
            },
        );
    }
    let ann = AnnotationMatcher::create(
        &mut b,
        &AnnotationMatcherArgs {
            type_: Some(class),
            ..Default::default()
        },
    );
    let m = one_annotation(&mut b, ann);
    finish_annotations(b, m)
}

/// A matcher nested deeper than `MAX_MATCHER_DEPTH` is an error, not a stack overflow.
#[test]
fn over_deep_annotation_matcher_is_an_error() {
    // Nested matchers need a verifier with a larger depth budget than the default 64.
    let opts = flatbuffers::VerifierOptions {
        max_depth: 4096,
        ..Default::default()
    };
    let shallow = router_all_of_chain(16);
    let deep = router_all_of_chain(crate::analyze::MAX_MATCHER_DEPTH + 8);
    let annotations = |buf| {
        flatbuffers::root_with_opts::<FindClass>(&opts, buf)
            .unwrap()
            .matcher()
            .unwrap()
            .annotations()
            .unwrap()
    };
    with_class("Lorg/luckypray/dexkit/demo/PlayActivity;", |ctx, set| {
        assert!(annotation::annotations_match(ctx, set, Some(annotations(&shallow))).unwrap());
        assert!(matches!(
            annotation::annotations_match(ctx, set, Some(annotations(&deep))),
            Err(MatchError::TooDeep)
        ));
    });
}

/// `@<annotation>` whose type has the given `@Target` matcher.
fn with_targets(annotation: &str, types: &[TargetElementType], match_type: MatchType) -> Vec<u8> {
    let mut b = B::new();
    let ty = named(&mut b, annotation);
    let types = Some(b.create_vector(types));
    let targets = TargetElementTypesMatcher::create(
        &mut b,
        &TargetElementTypesMatcherArgs { types, match_type },
    );
    let ann = AnnotationMatcher::create(
        &mut b,
        &AnnotationMatcherArgs {
            type_: Some(ty),
            target_element_types: Some(targets),
            ..Default::default()
        },
    );
    let m = one_annotation(&mut b, ann);
    finish_annotations(b, m)
}

/// The first class of the demo whose class annotations include `desc`.
fn class_annotated_with(desc: &str) -> String {
    let kit = demo();
    let item = kit.dex_item(0).unwrap();
    let target = item
        .type_idx(desc.as_bytes())
        .expect("annotation type is referenced");
    let class = item
        .class_def_types()
        .find(|&t| {
            crate::getters::class_annotation_set(&item, t)
                .is_some_and(|set| set.iter().any(|(_, a)| a.type_idx == target))
        })
        .expect("an annotated class");
    String::from_utf8(item.type_name(class).to_vec()).unwrap()
}

/// `TargetElementType` matchers against the real `@Target` of the annotation class:
/// `RestrictTo` is `@Target({ANNOTATION_TYPE, TYPE, METHOD, CONSTRUCTOR, FIELD, PACKAGE})`,
/// `Router` is `@Target({TYPE})`.
#[test]
fn target_element_types_match_the_real_target() {
    use TargetElementType as T;
    let restrict_to = "androidx.annotation.RestrictTo";
    let all = [
        T::AnnotationType,
        T::Type,
        T::Method,
        T::Constructor,
        T::Field,
        T::Package,
    ];
    let cases: [(&[T], MatchType, bool); 8] = [
        (&all, MatchType::Equal, true),
        (
            &[
                T::Package,
                T::Field,
                T::Method,
                T::Type,
                T::Constructor,
                T::AnnotationType,
            ],
            MatchType::Equal,
            true,
        ),
        (&[T::Method, T::Field], MatchType::Contains, true),
        (&[], MatchType::Contains, true),
        (&[T::Method, T::Parameter], MatchType::Contains, false),
        (&[T::Type], MatchType::Equal, false),
        (&all[..5], MatchType::Equal, false),
        (&[T::TypeUse], MatchType::Contains, false),
    ];
    with_class(
        &class_annotated_with("Landroidx/annotation/RestrictTo;"),
        |ctx, set| {
            for (types, match_type, want) in cases {
                let buf = with_targets(restrict_to, types, match_type);
                let got =
                    annotation::annotations_match(ctx, set, Some(annotations_of(&buf))).unwrap();
                assert_eq!(got, want, "{types:?} {match_type:?}");
            }
        },
    );
    let router = "org.luckypray.dexkit.demo.annotations.Router";
    with_class("Lorg/luckypray/dexkit/demo/PlayActivity;", |ctx, set| {
        let check = |types: &[T], match_type| {
            let buf = with_targets(router, types, match_type);
            annotation::annotations_match(ctx, set, Some(annotations_of(&buf))).unwrap()
        };
        assert!(check(&[T::Type], MatchType::Equal));
        assert!(!check(&[T::Type, T::Method], MatchType::Equal));
        assert!(!check(&[T::Field], MatchType::Contains));
    });
}
