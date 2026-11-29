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

//! Query analysis on hostile shapes the C++ oracle cannot be diffed on (it recurses without
//! bound and reads union vectors unchecked). Parity on well-formed queries is diffed against
//! C++ in `dexkit-diff/tests/analyze.rs`.

use dexkit_core::analyze::{
    analyze_find_class, analyze_find_method, AnalyzeError, MAX_MATCHER_DEPTH,
};
use dexkit_core::flags::{K_CLASS_ANNOTATION, K_METHOD_ANNOTATION};
use dexkit_core::schema::*;
use flatbuffers::{FlatBufferBuilder, VerifierOptions, WIPOffset};

fn as_element<T>(offset: WIPOffset<T>) -> WIPOffset<UnionVectorElement<'static>> {
    WIPOffset::new(offset.value())
}

/// A `FindMethod` whose method annotation has one element holding `depth` nested
/// single-element annotation arrays around a class matcher. Each array level is a separate
/// union vector, so the root verifier sees only one level of it.
fn nested_arrays(depth: usize) -> Vec<u8> {
    nested_arrays_with_tag(depth, None)
}

/// [`nested_arrays`] whose element tag is replaced by `element_tag` when given.
fn nested_arrays_with_tag(depth: usize, element_tag: Option<u8>) -> Vec<u8> {
    let mut b = FlatBufferBuilder::new();
    let name = b.create_string("a.Deep");
    let name = StringMatcher::create(
        &mut b,
        &StringMatcherArgs {
            value: Some(name),
            match_type: StringMatchType::Equal,
            ignore_case: false,
        },
    );
    let leaf = ClassMatcher::create(
        &mut b,
        &ClassMatcherArgs {
            class_name: Some(name),
            ..Default::default()
        },
    );
    let mut value = (
        AnnotationEncodeValueMatcher::ClassMatcher,
        leaf.as_union_value(),
    );
    for _ in 0..depth {
        let types = b.create_vector(&[value.0 .0]);
        let values = b.create_vector(&[as_element(value.1)]);
        let array = AnnotationEncodeArrayMatcher::create(
            &mut b,
            &AnnotationEncodeArrayMatcherArgs {
                values_type: Some(types),
                values: Some(values),
                ..Default::default()
            },
        );
        value = (
            AnnotationEncodeValueMatcher::AnnotationEncodeArrayMatcher,
            array.as_union_value(),
        );
    }
    let element = AnnotationElementMatcher::create(
        &mut b,
        &AnnotationElementMatcherArgs {
            name: None,
            value_type: element_tag.map_or(value.0, AnnotationEncodeValueMatcher),
            value: Some(value.1),
        },
    );
    let elements = b.create_vector(&[element]);
    let elements = AnnotationElementsMatcher::create(
        &mut b,
        &AnnotationElementsMatcherArgs {
            elements: Some(elements),
            ..Default::default()
        },
    );
    let annotation = AnnotationMatcher::create(
        &mut b,
        &AnnotationMatcherArgs {
            elements: Some(elements),
            ..Default::default()
        },
    );
    let annotations = b.create_vector(&[annotation]);
    let annotations = AnnotationsMatcher::create(
        &mut b,
        &AnnotationsMatcherArgs {
            annotations: Some(annotations),
            ..Default::default()
        },
    );
    let matcher = MethodMatcher::create(
        &mut b,
        &MethodMatcherArgs {
            annotations: Some(annotations),
            ..Default::default()
        },
    );
    let root = FindMethod::create(
        &mut b,
        &FindMethodArgs {
            matcher: Some(matcher),
            ..Default::default()
        },
    );
    b.finish(root, None);
    b.finished_data().to_vec()
}

#[test]
fn shallow_union_nesting_is_analyzed() {
    let bytes = nested_arrays(20);
    let q = flatbuffers::root::<FindMethod>(&bytes).expect("verifies");
    let ret = analyze_find_method(&q).expect("analyzes");
    assert_eq!(ret.need_flags, K_METHOD_ANNOTATION);
    // Arrays keep the type depth; only the class value adds a hop (depth 2): declared.
    assert_eq!(ret.declare_class, ["a.Deep"]);
}

#[test]
fn deep_union_nesting_is_rejected() {
    let bytes = nested_arrays(MAX_MATCHER_DEPTH as usize + 10);
    let q = flatbuffers::root::<FindMethod>(&bytes).expect("each union level verifies alone");
    assert!(matches!(
        analyze_find_method(&q),
        Err(AnalyzeError::TooDeep)
    ));
}

#[test]
fn deep_table_nesting_is_rejected() {
    // 300 nested superclass matchers, verified with a raised depth limit as a permissive
    // caller might. The verifier itself recurses per table and needs more stack than a debug
    // test thread has, so this runs on a large one; the analysis alone fits in 256 KiB.
    let bytes = super_chain(300);
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            let opts = VerifierOptions {
                max_depth: 1000,
                ..Default::default()
            };
            let q = flatbuffers::root_with_opts::<FindClass>(&opts, &bytes).expect("verifies");
            assert!(matches!(analyze_find_class(&q), Err(AnalyzeError::TooDeep)));
            // Just under the bound is fine.
            let shallower = super_chain(200);
            let q = flatbuffers::root_with_opts::<FindClass>(&opts, &shallower).expect("verifies");
            assert!(analyze_find_class(&q).is_ok());
        })
        .unwrap()
        .join()
        .unwrap();
}

/// A `FindClass` with `depth` nested superclass matchers.
fn super_chain(depth: usize) -> Vec<u8> {
    let mut b = FlatBufferBuilder::new();
    let mut m = ClassMatcher::create(&mut b, &ClassMatcherArgs::default());
    for _ in 0..depth {
        m = ClassMatcher::create(
            &mut b,
            &ClassMatcherArgs {
                super_class: Some(m),
                ..Default::default()
            },
        );
    }
    let root = FindClass::create(
        &mut b,
        &FindClassArgs {
            matcher: Some(m),
            ..Default::default()
        },
    );
    b.finish(root, None);
    b.finished_data().to_vec()
}

#[test]
fn malformed_union_vector_is_an_error() {
    let mut b = FlatBufferBuilder::new();
    let int = EncodeValueInt::create(&mut b, &EncodeValueIntArgs { value: 1 });
    // Two tags, one value.
    let types = b.create_vector(&[
        AnnotationEncodeValueMatcher::EncodeValueInt.0,
        AnnotationEncodeValueMatcher::EncodeValueInt.0,
    ]);
    let values = b.create_vector(&[as_element(int)]);
    let array = AnnotationEncodeArrayMatcher::create(
        &mut b,
        &AnnotationEncodeArrayMatcherArgs {
            values_type: Some(types),
            values: Some(values),
            ..Default::default()
        },
    );
    let element = AnnotationElementMatcher::create(
        &mut b,
        &AnnotationElementMatcherArgs {
            name: None,
            value_type: AnnotationEncodeValueMatcher::AnnotationEncodeArrayMatcher,
            value: Some(array.as_union_value()),
        },
    );
    let elements = b.create_vector(&[element]);
    let elements = AnnotationElementsMatcher::create(
        &mut b,
        &AnnotationElementsMatcherArgs {
            elements: Some(elements),
            ..Default::default()
        },
    );
    let annotation = AnnotationMatcher::create(
        &mut b,
        &AnnotationMatcherArgs {
            elements: Some(elements),
            policy: RetentionPolicyType::Runtime,
            ..Default::default()
        },
    );
    let annotations = b.create_vector(&[annotation]);
    let annotations = AnnotationsMatcher::create(
        &mut b,
        &AnnotationsMatcherArgs {
            annotations: Some(annotations),
            ..Default::default()
        },
    );
    let matcher = ClassMatcher::create(
        &mut b,
        &ClassMatcherArgs {
            annotations: Some(annotations),
            ..Default::default()
        },
    );
    let root = FindClass::create(
        &mut b,
        &FindClassArgs {
            matcher: Some(matcher),
            ..Default::default()
        },
    );
    b.finish(root, None);
    let q = flatbuffers::root::<FindClass>(b.finished_data()).expect("verifies");
    let err = analyze_find_class(&q).expect_err("mismatched union vector");
    assert!(matches!(err, AnalyzeError::UnionVector(_)), "{err}");
    let _ = K_CLASS_ANNOTATION;
}

#[test]
fn unknown_element_tag_is_rejected() {
    // Tag 99 on the single union `AnnotationElementMatcher.value`: the verifier accepts it.
    let bytes = nested_arrays_with_tag(1, Some(99));
    let q = flatbuffers::root::<FindMethod>(&bytes).expect("verifies");
    match analyze_find_method(&q) {
        Err(AnalyzeError::UnknownTag(e)) => assert_eq!(e.tag, 99),
        other => panic!("{other:?}"),
    }
}
