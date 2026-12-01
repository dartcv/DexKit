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

//! Getter behavior that needs no C++ oracle: cached tables against lazy reads, annotation value
//! kinds the demo does not contain, and hostile ids.

use std::path::PathBuf;

use dexkit_core::dex::EncodedValue;
use dexkit_core::flags::*;
use dexkit_core::index::encode_id;
use dexkit_core::results::encode_value_meta;
use dexkit_core::schema::*;
use dexkit_core::DexKit;
use flatbuffers::FlatBufferBuilder;

fn demo() -> DexKit {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk");
    DexKit::open(&path, 0).expect("open demo.apk")
}

type Snapshot = Vec<Vec<u8>>;

/// Every getter that can read either a built table or the dex, on every `step`th id.
fn snapshot(kit: &DexKit, step: usize, with_undefined_classes: bool) -> Snapshot {
    let mut out = Vec::new();
    for item in kit.dex_items() {
        let d = item.id();
        for t in (0..item.type_count() as u32).step_by(step) {
            if with_undefined_classes || item.is_type_defined(t) {
                out.push(kit.get_class_annotations(encode_id(d, t)));
            }
        }
        for f in (0..item.dex().field_count() as u32).step_by(step) {
            out.push(kit.get_field_annotations(encode_id(d, f)));
        }
        for m in (0..item.dex().method_count() as u32).step_by(step) {
            let id = encode_id(d, m);
            out.push(kit.get_method_annotations(id));
            out.push(kit.get_parameter_annotations(id));
            out.push(kit.get_method_op_codes(id));
            out.push(kit.get_using_numbers(id));
            out.push(kit.get_using_strings(id).concat());
        }
    }
    out
}

#[test]
fn cached_tables_agree_with_lazy_reads() {
    let kit = demo();
    // C++ reads class_def 0 for a type the dex does not define while the table is not built
    // and nothing once it is, so undefined classes are left out of the comparison.
    let lazy = snapshot(&kit, 3, false);
    let _guard = kit.enter_query(
        K_CLASS_ANNOTATION
            | K_FIELD_ANNOTATION
            | K_METHOD_ANNOTATION
            | K_PARAM_ANNOTATION
            | K_USING_STRING
            | K_OP_SEQUENCE
            | K_USING_NUMBER,
    );
    let cached = snapshot(&kit, 3, false);
    assert!(
        kit.dex_items()
            .iter()
            .all(|i| i.method_op_seqs().is_some() && i.class_annotations().is_some()),
        "the tables are built"
    );
    assert_eq!(lazy.len(), cached.len());
    for (i, (a, b)) in lazy.iter().zip(&cached).enumerate() {
        assert_eq!(a, b, "snapshot entry {i}");
    }
}

#[test]
fn every_value_kind_is_written() {
    let kit = demo();
    let item = kit.dex_item(0).expect("a dex");
    let cases: Vec<(
        EncodedValue<'static>,
        AnnotationEncodeValueType,
        AnnotationEncodeValue,
    )> = vec![
        (
            EncodedValue::Byte(-3),
            AnnotationEncodeValueType::ByteValue,
            AnnotationEncodeValue::EncodeValueByte,
        ),
        (
            EncodedValue::Short(-300),
            AnnotationEncodeValueType::ShortValue,
            AnnotationEncodeValue::EncodeValueShort,
        ),
        (
            EncodedValue::Char(0xfffe),
            AnnotationEncodeValueType::CharValue,
            AnnotationEncodeValue::EncodeValueChar,
        ),
        (
            EncodedValue::Int(i32::MIN),
            AnnotationEncodeValueType::IntValue,
            AnnotationEncodeValue::EncodeValueInt,
        ),
        (
            EncodedValue::Long(i64::MAX),
            AnnotationEncodeValueType::LongValue,
            AnnotationEncodeValue::EncodeValueLong,
        ),
        (
            EncodedValue::Float(1.5),
            AnnotationEncodeValueType::FloatValue,
            AnnotationEncodeValue::EncodeValueFloat,
        ),
        (
            EncodedValue::Double(-2.5),
            AnnotationEncodeValueType::DoubleValue,
            AnnotationEncodeValue::EncodeValueDouble,
        ),
        (
            EncodedValue::Null,
            AnnotationEncodeValueType::NullValue,
            AnnotationEncodeValue::EncodeValueNull,
        ),
        (
            EncodedValue::Boolean(true),
            AnnotationEncodeValueType::BoolValue,
            AnnotationEncodeValue::EncodeValueBoolean,
        ),
    ];
    for (value, ty, tag) in cases {
        let mut b = FlatBufferBuilder::new();
        let root = encode_value_meta(&mut b, &kit.dexes(), &item, value);
        b.finish(root, None);
        let meta =
            flatbuffers::root::<AnnotationEncodeValueMeta>(b.finished_data()).expect("verifies");
        assert_eq!(meta.type_(), ty);
        assert_eq!(meta.value_type(), tag);
        match value {
            EncodedValue::Byte(v) => {
                assert_eq!(meta.value_as_encode_value_byte().unwrap().value(), v)
            }
            EncodedValue::Short(v) => {
                assert_eq!(meta.value_as_encode_value_short().unwrap().value(), v)
            }
            EncodedValue::Char(v) => {
                assert_eq!(meta.value_as_encode_value_char().unwrap().value(), v as i16)
            }
            EncodedValue::Float(v) => {
                assert_eq!(meta.value_as_encode_value_float().unwrap().value(), v)
            }
            EncodedValue::Boolean(v) => {
                assert!(meta.value_as_encode_value_boolean().unwrap().value() == v)
            }
            _ => {}
        }
    }
}

#[test]
fn hostile_ids_give_empty_results() {
    let kit = demo();
    for id in [-1, i64::MIN, i64::MAX, 1 << 40, (0xFFFFi64 << 32) | 3] {
        assert_eq!(kit.get_parameter_names(id), None);
        assert!(kit.get_method_op_codes(id).is_empty());
        assert!(kit.get_using_strings(id).is_empty());
        for bytes in [
            kit.get_class_annotations(id),
            kit.get_parameter_annotations(id),
            kit.get_using_numbers(id),
            kit.get_using_fields(id),
        ] {
            assert!(!bytes.is_empty());
        }
        let holder = kit.get_class_by_ids(&[id]);
        let rows = flatbuffers::root::<ClassMetaArrayHolder>(&holder).expect("verifies");
        let row = rows.classes().expect("rows").get(0);
        assert_eq!(row.id(), u32::MAX);
        assert_eq!(row.dex_id(), u32::MAX);
    }
    // In a dex, but past its tables.
    let id = encode_id(0, 0x7fff_ffff);
    assert_eq!(kit.get_parameter_names(id), None);
    let rows = kit.get_method_by_ids(&[id]);
    let rows = flatbuffers::root::<MethodMetaArrayHolder>(&rows).expect("verifies");
    assert_eq!(rows.methods().expect("rows").get(0).id(), u32::MAX);
}
