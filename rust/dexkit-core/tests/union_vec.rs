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

use dexkit_core::schema::{
    AnnotationEncodeArrayMatcher, AnnotationEncodeArrayMatcherArgs, AnnotationEncodeValueMatcher,
    EncodeValueBoolean, EncodeValueBooleanArgs, EncodeValueByte, EncodeValueByteArgs,
    EncodeValueDouble, EncodeValueDoubleArgs, EncodeValueInt, EncodeValueIntArgs,
    InvalidUnionVector, MatcherValue, MethodMatcher, MethodMatcherArgs, Number, NumberValue,
    StringMatcher, StringMatcherArgs, UnionVectorElement,
};
use flatbuffers::{FlatBufferBuilder, ForwardsUOffset, Vector, WIPOffset};

fn as_element<T>(offset: WIPOffset<T>) -> WIPOffset<UnionVectorElement<'static>> {
    WIPOffset::new(offset.value())
}

/// Builds an `AnnotationEncodeArrayMatcher` with mixed element types.
fn build_array_matcher() -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let int = EncodeValueInt::create(&mut fbb, &EncodeValueIntArgs { value: 7 });
    let text = fbb.create_string("abc");
    let string = StringMatcher::create(
        &mut fbb,
        &StringMatcherArgs {
            value: Some(text),
            ignore_case: true,
            ..Default::default()
        },
    );
    let boolean = EncodeValueBoolean::create(&mut fbb, &EncodeValueBooleanArgs { value: true });
    let double = EncodeValueDouble::create(&mut fbb, &EncodeValueDoubleArgs { value: 1.5 });
    let types = fbb.create_vector(&[
        AnnotationEncodeValueMatcher::EncodeValueInt.0,
        AnnotationEncodeValueMatcher::StringMatcher.0,
        AnnotationEncodeValueMatcher::EncodeValueBoolean.0,
        AnnotationEncodeValueMatcher::EncodeValueDouble.0,
    ]);
    let values = fbb.create_vector(&[
        as_element(int),
        as_element(string),
        as_element(boolean),
        as_element(double),
    ]);
    let root = AnnotationEncodeArrayMatcher::create(
        &mut fbb,
        &AnnotationEncodeArrayMatcherArgs {
            values_type: Some(types),
            values: Some(values),
            ..Default::default()
        },
    );
    fbb.finish(root, None);
    fbb.finished_data().to_vec()
}

fn check_array_values(buf: &[u8]) {
    let matcher = flatbuffers::root::<AnnotationEncodeArrayMatcher>(buf).expect("root verifies");
    let values = matcher.checked_values().expect("checked values");
    assert_eq!(values.len(), 4);
    match values[0] {
        MatcherValue::Int(v) => assert_eq!(v.value(), 7),
        other => panic!("unexpected {other:?}"),
    }
    match values[1] {
        MatcherValue::String(v) => {
            assert_eq!(v.value(), Some("abc"));
            assert!(v.ignore_case());
        }
        other => panic!("unexpected {other:?}"),
    }
    match values[2] {
        MatcherValue::Boolean(v) => assert!(v.value()),
        other => panic!("unexpected {other:?}"),
    }
    match values[3] {
        MatcherValue::Double(v) => assert_eq!(v.value(), 1.5),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn vtable_slots_match_the_original_schema() {
    // A union field takes two vtable slots (type, then value); these are the slots the
    // original `[Union]` fields occupy in the C++/Kotlin generated code.
    assert_eq!(AnnotationEncodeArrayMatcher::VT_VALUES_TYPE, 4);
    assert_eq!(AnnotationEncodeArrayMatcher::VT_VALUES, 6);
    assert_eq!(MethodMatcher::VT_USING_NUMBERS_TYPE, 24);
    assert_eq!(MethodMatcher::VT_USING_NUMBERS, 26);
}

#[test]
fn array_matcher_roundtrip_mixed_types() {
    check_array_values(&build_array_matcher());
}

#[test]
fn array_matcher_reads_flatc_binary_fixture() {
    // Produced by flatc from the ORIGINAL schema (real vector of unions) out of
    // fixtures/annotation_array_matcher.json, proving wire compatibility.
    check_array_values(include_bytes!("fixtures/annotation_array_matcher.bin"));
}

fn check_numbers(buf: &[u8]) {
    let matcher = flatbuffers::root::<MethodMatcher>(buf).expect("root verifies");
    let numbers = matcher.checked_using_numbers().expect("checked numbers");
    assert_eq!(numbers.len(), 3);
    match numbers[0] {
        NumberValue::Int(v) => assert_eq!(v.value(), 42),
        other => panic!("unexpected {other:?}"),
    }
    match numbers[1] {
        NumberValue::Double(v) => assert_eq!(v.value(), 2.5),
        other => panic!("unexpected {other:?}"),
    }
    match numbers[2] {
        NumberValue::Byte(v) => assert_eq!(v.value(), -3),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn method_matcher_numbers_roundtrip() {
    let mut fbb = FlatBufferBuilder::new();
    let int = EncodeValueInt::create(&mut fbb, &EncodeValueIntArgs { value: 42 });
    let double = EncodeValueDouble::create(&mut fbb, &EncodeValueDoubleArgs { value: 2.5 });
    let byte = EncodeValueByte::create(&mut fbb, &EncodeValueByteArgs { value: -3 });
    let types = fbb.create_vector(&[
        Number::EncodeValueInt.0,
        Number::EncodeValueDouble.0,
        Number::EncodeValueByte.0,
    ]);
    let values = fbb.create_vector(&[as_element(int), as_element(double), as_element(byte)]);
    let root = MethodMatcher::create(
        &mut fbb,
        &MethodMatcherArgs {
            using_numbers_type: Some(types),
            using_numbers: Some(values),
            ..Default::default()
        },
    );
    fbb.finish(root, None);
    check_numbers(fbb.finished_data());
}

#[test]
fn method_matcher_numbers_read_flatc_binary_fixture() {
    check_numbers(include_bytes!("fixtures/method_matcher_numbers.bin"));
}

#[test]
fn absent_vectors_read_as_empty() {
    let mut fbb = FlatBufferBuilder::new();
    let root = AnnotationEncodeArrayMatcher::create(&mut fbb, &Default::default());
    fbb.finish(root, None);
    let matcher = flatbuffers::root::<AnnotationEncodeArrayMatcher>(fbb.finished_data()).unwrap();
    assert!(matcher.checked_values().unwrap().is_empty());
}

fn array_with(types: Option<&[u8]>, element_count: Option<usize>) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let types = types.map(|t| fbb.create_vector(t));
    let values = element_count.map(|n| {
        let elements: Vec<_> = (0..n)
            .map(|i| {
                as_element(EncodeValueInt::create(
                    &mut fbb,
                    &EncodeValueIntArgs { value: i as i32 },
                ))
            })
            .collect();
        fbb.create_vector(&elements)
    });
    let root = AnnotationEncodeArrayMatcher::create(
        &mut fbb,
        &AnnotationEncodeArrayMatcherArgs {
            values_type: types,
            values,
            ..Default::default()
        },
    );
    fbb.finish(root, None);
    fbb.finished_data().to_vec()
}

fn checked(buf: &[u8]) -> Result<usize, InvalidUnionVector> {
    flatbuffers::root::<AnnotationEncodeArrayMatcher>(buf)
        .expect("root verifies")
        .checked_values()
        .map(|v| v.len())
}

#[test]
fn rejects_mismatched_lengths() {
    let int = AnnotationEncodeValueMatcher::EncodeValueInt.0;
    let buf = array_with(Some(&[int, int]), Some(1));
    assert!(matches!(
        checked(&buf),
        Err(InvalidUnionVector::LengthMismatch {
            types: 2,
            values: 1
        })
    ));
    let buf = array_with(Some(&[int]), Some(3));
    assert!(matches!(
        checked(&buf),
        Err(InvalidUnionVector::LengthMismatch {
            types: 1,
            values: 3
        })
    ));
}

#[test]
fn rejects_one_vector_absent() {
    let int = AnnotationEncodeValueMatcher::EncodeValueInt.0;
    assert!(matches!(
        checked(&array_with(Some(&[int]), None)),
        Err(InvalidUnionVector::MissingVector { missing: "value" })
    ));
    assert!(matches!(
        checked(&array_with(None, Some(1))),
        Err(InvalidUnionVector::MissingVector { missing: "type" })
    ));
}

#[test]
fn rejects_unknown_and_none_tags() {
    for tag in [AnnotationEncodeValueMatcher::NONE.0, 16, 99, 255] {
        let buf = array_with(Some(&[tag]), Some(1));
        assert!(
            matches!(checked(&buf), Err(InvalidUnionVector::UnknownTag { index: 0, tag: t }) if t == tag),
            "tag {tag}"
        );
    }
    // Number has only 6 variants: tag 7 is valid for AnnotationEncodeValueMatcher but not here.
    let mut fbb = FlatBufferBuilder::new();
    let int = EncodeValueInt::create(&mut fbb, &EncodeValueIntArgs { value: 1 });
    let types = fbb.create_vector(&[7u8]);
    let values = fbb.create_vector(&[as_element(int)]);
    let root = MethodMatcher::create(
        &mut fbb,
        &MethodMatcherArgs {
            using_numbers_type: Some(types),
            using_numbers: Some(values),
            ..Default::default()
        },
    );
    fbb.finish(root, None);
    let matcher = flatbuffers::root::<MethodMatcher>(fbb.finished_data()).unwrap();
    assert!(matches!(
        matcher.checked_using_numbers(),
        Err(InvalidUnionVector::UnknownTag { index: 0, tag: 7 })
    ));
}

/// Position of the (sole) string element's `value` field slot inside the buffer.
fn string_element_slots(buf: &[u8]) -> (usize, usize) {
    let matcher = flatbuffers::root::<AnnotationEncodeArrayMatcher>(buf).unwrap();
    let values: Vector<'_, ForwardsUOffset<UnionVectorElement>> = matcher.values().unwrap();
    let tab = values.get(0)._tab;
    let vtable = tab.vtable();
    let field = vtable.get(StringMatcher::VT_VALUE) as usize;
    assert_ne!(field, 0, "value field must be present");
    // (position of the string offset inside the table, position of the vtable entry)
    let vtable_pos =
        tab.loc() - i32::from_le_bytes(buf[tab.loc()..tab.loc() + 4].try_into().unwrap()) as usize;
    (
        tab.loc() + field,
        vtable_pos + StringMatcher::VT_VALUE as usize,
    )
}

fn array_with_string_element() -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let text = fbb.create_string("abc");
    let string = StringMatcher::create(
        &mut fbb,
        &StringMatcherArgs {
            value: Some(text),
            ..Default::default()
        },
    );
    let types = fbb.create_vector(&[AnnotationEncodeValueMatcher::StringMatcher.0]);
    let values = fbb.create_vector(&[as_element(string)]);
    let root = AnnotationEncodeArrayMatcher::create(
        &mut fbb,
        &AnnotationEncodeArrayMatcherArgs {
            values_type: Some(types),
            values: Some(values),
            ..Default::default()
        },
    );
    fbb.finish(root, None);
    fbb.finished_data().to_vec()
}

#[test]
fn rejects_corrupt_element_string_offset() {
    let mut buf = array_with_string_element();
    assert_eq!(checked(&buf).unwrap(), 1);
    let (string_offset_pos, _) = string_element_slots(&buf);
    // Point the string far outside the buffer. The placeholder table still verifies.
    buf[string_offset_pos..string_offset_pos + 4].copy_from_slice(&0x7fff_fff0u32.to_le_bytes());
    assert!(matches!(
        checked(&buf),
        Err(InvalidUnionVector::Element { index: 0, .. })
    ));
}

#[test]
fn rejects_corrupt_element_vtable_slot() {
    let mut buf = array_with_string_element();
    let (_, vtable_slot_pos) = string_element_slots(&buf);
    // Claim the string field lives far beyond the end of the table.
    buf[vtable_slot_pos..vtable_slot_pos + 2].copy_from_slice(&0x7ff0u16.to_le_bytes());
    assert!(matches!(
        checked(&buf),
        Err(InvalidUnionVector::Element { index: 0, .. })
    ));
}

#[test]
fn truncated_buffers_fail_root_verification_without_panicking() {
    let buf = build_array_matcher();
    for len in 0..buf.len() {
        if let Ok(matcher) = flatbuffers::root::<AnnotationEncodeArrayMatcher>(&buf[..len]) {
            // A prefix can only verify if every referenced byte is present.
            let _ = matcher.checked_values();
        }
    }
}

/// An `AnnotationElementMatcher` root with tag `tag` and, if `with_value`, an int value table.
fn build_element(tag: u8, with_value: bool) -> Vec<u8> {
    use dexkit_core::schema::{AnnotationElementMatcher, AnnotationElementMatcherArgs};
    let mut fbb = FlatBufferBuilder::new();
    let value = with_value.then(|| {
        EncodeValueInt::create(&mut fbb, &EncodeValueIntArgs { value: 5 }).as_union_value()
    });
    let root = AnnotationElementMatcher::create(
        &mut fbb,
        &AnnotationElementMatcherArgs {
            name: None,
            value_type: AnnotationEncodeValueMatcher(tag),
            value,
        },
    );
    fbb.finish(root, None);
    fbb.finished_data().to_vec()
}

#[test]
fn single_union_known_tag_reads_its_variant() {
    use dexkit_core::schema::AnnotationElementMatcher;
    let bytes = build_element(AnnotationEncodeValueMatcher::EncodeValueInt.0, true);
    let m = flatbuffers::root::<AnnotationElementMatcher>(&bytes).expect("verifies");
    match m.checked_value() {
        Ok(Some(MatcherValue::Int(v))) => assert_eq!(v.value(), 5),
        other => panic!("{other:?}"),
    }
}

#[test]
fn single_union_absent_is_none() {
    use dexkit_core::schema::AnnotationElementMatcher;
    let bytes = build_element(0, false);
    let m = flatbuffers::root::<AnnotationElementMatcher>(&bytes).expect("verifies");
    assert!(matches!(m.checked_value(), Ok(None)));
    // A tag without its value table, known or not, does not even verify.
    for tag in [AnnotationEncodeValueMatcher::ClassMatcher.0, 99] {
        let bytes = build_element(tag, false);
        assert!(
            flatbuffers::root::<AnnotationElementMatcher>(&bytes).is_err(),
            "tag {tag}"
        );
    }
}

#[test]
fn single_union_unknown_tag_is_rejected() {
    use dexkit_core::schema::{AnnotationElementMatcher, UnknownUnionTag};
    let bytes = build_element(99, true);
    // The generated verifier accepts an unknown single-union tag (with any value table)...
    let m = flatbuffers::root::<AnnotationElementMatcher>(&bytes).expect("verifies");
    // ...the checked accessor does not.
    assert_eq!(
        m.checked_value().unwrap_err(),
        UnknownUnionTag {
            field: "AnnotationElementMatcher.value",
            tag: 99
        }
    );
}

#[test]
fn single_union_none_tag_with_a_value_is_rejected() {
    use dexkit_core::schema::{AnnotationElementMatcher, UnknownUnionTag};
    // Without an explicit tag the verifier already rejects the value (`InconsistentUnion`).
    assert!(flatbuffers::root::<AnnotationElementMatcher>(&build_element(0, true)).is_err());
    // With the NONE tag written out, it accepts the value without looking at it...
    let mut fbb = FlatBufferBuilder::new();
    fbb.force_defaults(true);
    let value = EncodeValueInt::create(&mut fbb, &EncodeValueIntArgs { value: 5 }).as_union_value();
    let root = AnnotationElementMatcher::create(
        &mut fbb,
        &dexkit_core::schema::AnnotationElementMatcherArgs {
            name: None,
            value_type: AnnotationEncodeValueMatcher::NONE,
            value: Some(value),
        },
    );
    fbb.finish(root, None);
    let bytes = fbb.finished_data().to_vec();
    let m = flatbuffers::root::<AnnotationElementMatcher>(&bytes).expect("verifies");
    // ...the checked accessor treats it as malformed instead of as "no value".
    assert_eq!(
        m.checked_value().unwrap_err(),
        UnknownUnionTag {
            field: "AnnotationElementMatcher.value",
            tag: 0
        }
    );
}
