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

use dexkit_core::schema::{
    AnnotationElementMatcher, AnnotationElementMatcherArgs, AnnotationElementsMatcher,
    AnnotationElementsMatcherArgs, AnnotationEncodeArrayMatcher, AnnotationEncodeArrayMatcherArgs,
    AnnotationEncodeValueMatcher, AnnotationMatcher, AnnotationMatcherArgs, AnnotationsMatcher,
    AnnotationsMatcherArgs, BatchFindClassUsingStrings, BatchFindClassUsingStringsArgs,
    BatchFindMethodUsingStrings, BatchFindMethodUsingStringsArgs, BatchUsingStringsMatcher,
    BatchUsingStringsMatcherArgs, ClassMatcher, ClassMatcherArgs, ClassMeta, EncodeValueBoolean,
    EncodeValueBooleanArgs, EncodeValueDouble, EncodeValueDoubleArgs, EncodeValueInt,
    EncodeValueIntArgs, EncodeValueLong, EncodeValueLongArgs, FindClass, FindClassArgs, FindMethod,
    FindMethodArgs, MethodMatcher, MethodMatcherArgs, Number, StringMatchType, StringMatcher,
    StringMatcherArgs, UnionVectorElement,
};
use dexkit_diff::backend::{encode_id, encode_ids, InputKind};
use dexkit_diff::normalize::decode;
use dexkit_diff::{cpp_verify, demo_apk, Backend, CppBackend, Op, Value};
use flatbuffers::{FlatBufferBuilder, WIPOffset};

const MAIN_ACTIVITY: &str = "Lorg/luckypray/dexkit/demo/MainActivity;";

fn demo() -> CppBackend {
    CppBackend::open(demo_apk())
}

#[test]
fn cpp_backend_loads_demo() {
    let cpp = demo();
    assert!(cpp.dex_num() >= 1);

    // GetClassData returns a bare `ClassMeta` root (DexKitBridge.kt reads it with
    // `getRootAsClassMeta`), not a `ClassMetaArrayHolder`.
    let bytes = cpp.query(Op::GetClassData, MAIN_ACTIVITY.as_bytes());
    let meta = flatbuffers::root::<ClassMeta>(&bytes).expect("a ClassMeta buffer");
    assert_eq!(meta.dex_descriptor(), Some(MAIN_ACTIVITY));

    // The normalizer sees the same thing.
    let Value::Table(fields) = decode(Op::GetClassData, &bytes).unwrap() else {
        panic!("a table");
    };
    assert_eq!(
        fields["dex_descriptor"],
        Value::Scalar(MAIN_ACTIVITY.to_owned())
    );
}

#[test]
fn unknown_class_is_a_null_result() {
    let cpp = demo();
    assert!(cpp.query(Op::GetClassData, b"Lno/such/Clazz;").is_empty());
    assert_eq!(decode(Op::GetClassData, &[]).unwrap(), Value::Null);
}

fn encoded(dex_id: u32, id: u32) -> i64 {
    (i64::from(dex_id) << 32) | i64::from(id)
}

/// The `dex_descriptor` of the first member that `op` (a `Get*ByIds`) returns for `ids`.
fn member_descriptor(cpp: &CppBackend, op: Op, ids: &[i64]) -> Option<String> {
    let rows = cpp.query(op, &encode_ids(ids));
    let Value::Table(holder) = decode(op, &rows).unwrap() else {
        panic!("a holder table");
    };
    let Value::List(rows) = holder.values().next()? else {
        panic!("a list of members");
    };
    let Some(Value::Table(row)) = rows.first() else {
        return None;
    };
    let Value::Scalar(descriptor) = &row["dex_descriptor"] else {
        panic!("a descriptor");
    };
    Some(descriptor.clone())
}

#[test]
fn every_op_runs_and_decodes_on_demo() {
    let cpp = demo();
    let class_bytes = cpp.query(Op::GetClassData, MAIN_ACTIVITY.as_bytes());
    let class = flatbuffers::root::<ClassMeta>(&class_bytes).unwrap();
    let class_id = encoded(class.dex_id(), class.id());
    let method_ids: Vec<i64> = class
        .methods()
        .expect("MainActivity has methods")
        .iter()
        .map(|m| encoded(class.dex_id(), m as u32))
        .collect();
    let field_ids: Vec<i64> = class
        .fields()
        .into_iter()
        .flatten()
        .map(|f| encoded(class.dex_id(), f as u32))
        .collect();
    assert!(!method_ids.is_empty());

    let mut ran = Vec::new();
    let mut non_null = 0;
    for &op in Op::ALL {
        let inputs: Vec<Vec<u8>> = match op.input_kind() {
            InputKind::Query(_) => {
                let mut fbb = FlatBufferBuilder::new();
                let root = FindClass::create(&mut fbb, &FindClassArgs::default());
                fbb.finish(root, None);
                match op {
                    // Only the FindClass root is built here; the other four are covered by
                    // the union-vector test and by the per-matcher tasks.
                    Op::FindClass => vec![fbb.finished_data().to_vec()],
                    _ => continue,
                }
            }
            InputKind::Descriptor => {
                let descriptor = match op {
                    Op::GetClassData => MAIN_ACTIVITY.to_owned(),
                    Op::GetMethodData => {
                        member_descriptor(&cpp, Op::GetMethodByIds, &method_ids[..1])
                            .expect("MainActivity has a method")
                    }
                    _ => member_descriptor(&cpp, Op::GetFieldByIds, &field_ids)
                        .unwrap_or_else(|| format!("{MAIN_ACTIVITY}->nope:I")),
                };
                vec![descriptor.into_bytes()]
            }
            InputKind::Ids => {
                let ids = match op {
                    Op::GetClassByIds => vec![class_id],
                    Op::GetMethodByIds => method_ids.clone(),
                    _ => field_ids.clone(),
                };
                vec![encode_ids(&ids)]
            }
            InputKind::Id => {
                let ids: Vec<i64> = match op {
                    Op::GetClassAnnotations => vec![class_id],
                    Op::GetFieldAnnotations | Op::FieldGetMethods | Op::FieldPutMethods => {
                        field_ids.clone()
                    }
                    _ => method_ids.clone(),
                };
                ids.into_iter().map(encode_id).collect()
            }
        };
        for input in &inputs {
            let result = cpp.query(op, input);
            decode(op, &result).unwrap_or_else(|e| panic!("{}: {e}", op.name()));
            non_null += usize::from(!result.is_empty());
        }
        ran.push(op);
    }
    // Most getters have something to say about MainActivity; this guards against the whole
    // harness silently decoding nothing.
    assert!(non_null >= 20, "only {non_null} non-null results");
    // Everything except the four query roots that this test does not build.
    assert_eq!(ran.len(), Op::ALL.len() - 4);
}

fn as_element<T>(offset: WIPOffset<T>) -> WIPOffset<UnionVectorElement<'static>> {
    WIPOffset::new(offset.value())
}

/// A `FindMethod` whose `MethodMatcher.using_numbers` mixes element types.
fn find_method_with_mixed_numbers() -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let int = EncodeValueInt::create(&mut fbb, &EncodeValueIntArgs { value: 42 });
    let long = EncodeValueLong::create(&mut fbb, &EncodeValueLongArgs { value: -7 });
    let double = EncodeValueDouble::create(&mut fbb, &EncodeValueDoubleArgs { value: 2.5 });
    let types = fbb.create_vector(&[
        Number::EncodeValueInt.0,
        Number::EncodeValueLong.0,
        Number::EncodeValueDouble.0,
    ]);
    let values = fbb.create_vector(&[as_element(int), as_element(long), as_element(double)]);
    let matcher = MethodMatcher::create(
        &mut fbb,
        &MethodMatcherArgs {
            using_numbers_type: Some(types),
            using_numbers: Some(values),
            ..Default::default()
        },
    );
    let root = FindMethod::create(
        &mut fbb,
        &FindMethodArgs {
            matcher: Some(matcher),
            ..Default::default()
        },
    );
    fbb.finish(root, None);
    fbb.finished_data().to_vec()
}

/// A `FindClass` that reaches an `AnnotationEncodeArrayMatcher` with mixed `values` through
/// class -> annotations -> annotation -> elements -> element value.
fn find_class_with_mixed_annotation_array() -> Vec<u8> {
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
    let array = AnnotationEncodeArrayMatcher::create(
        &mut fbb,
        &AnnotationEncodeArrayMatcherArgs {
            values_type: Some(types),
            values: Some(values),
            ..Default::default()
        },
    );
    let element = AnnotationElementMatcher::create(
        &mut fbb,
        &AnnotationElementMatcherArgs {
            value_type: AnnotationEncodeValueMatcher::AnnotationEncodeArrayMatcher,
            value: Some(array.as_union_value()),
            ..Default::default()
        },
    );
    let elements_vec = fbb.create_vector(&[element]);
    let elements = AnnotationElementsMatcher::create(
        &mut fbb,
        &AnnotationElementsMatcherArgs {
            elements: Some(elements_vec),
            ..Default::default()
        },
    );
    let annotation = AnnotationMatcher::create(
        &mut fbb,
        &AnnotationMatcherArgs {
            elements: Some(elements),
            ..Default::default()
        },
    );
    let annotations_vec = fbb.create_vector(&[annotation]);
    let annotations = AnnotationsMatcher::create(
        &mut fbb,
        &AnnotationsMatcherArgs {
            annotations: Some(annotations_vec),
            ..Default::default()
        },
    );
    let matcher = ClassMatcher::create(
        &mut fbb,
        &ClassMatcherArgs {
            annotations: Some(annotations),
            ..Default::default()
        },
    );
    let root = FindClass::create(
        &mut fbb,
        &FindClassArgs {
            matcher: Some(matcher),
            ..Default::default()
        },
    );
    fbb.finish(root, None);
    fbb.finished_data().to_vec()
}

#[test]
fn rust_built_union_vectors_pass_cpp_verifier() {
    let method = find_method_with_mixed_numbers();
    let class = find_class_with_mixed_annotation_array();
    assert_eq!(cpp_verify(Op::FindMethod, &method), Some(true));
    assert_eq!(cpp_verify(Op::FindClass, &class), Some(true));

    // The C++ core must be able to run them: no crash, and a decodable (here empty) answer.
    let cpp = demo();
    for (op, query) in [(Op::FindMethod, &method), (Op::FindClass, &class)] {
        let result = cpp
            .try_query(op, query)
            .expect("the C++ core accepts the query");
        decode(op, &result).unwrap_or_else(|e| panic!("{}: {e}", op.name()));
    }
}

#[test]
fn cpp_verifier_rejects_what_it_should() {
    assert_eq!(cpp_verify(Op::FindMethod, &[1, 2, 3]), Some(false));
    // Not a query operation.
    assert_eq!(cpp_verify(Op::GetClassData, &[]), None);

    // `using_numbers_type` and `using_numbers` of different lengths.
    let mut fbb = FlatBufferBuilder::new();
    let int = EncodeValueInt::create(&mut fbb, &EncodeValueIntArgs { value: 1 });
    let types = fbb.create_vector(&[Number::EncodeValueInt.0, Number::EncodeValueInt.0]);
    let values = fbb.create_vector(&[as_element(int)]);
    let matcher = MethodMatcher::create(
        &mut fbb,
        &MethodMatcherArgs {
            using_numbers_type: Some(types),
            using_numbers: Some(values),
            ..Default::default()
        },
    );
    let root = FindMethod::create(
        &mut fbb,
        &FindMethodArgs {
            matcher: Some(matcher),
            ..Default::default()
        },
    );
    fbb.finish(root, None);
    assert_eq!(cpp_verify(Op::FindMethod, fbb.finished_data()), Some(false));

    // The harness refuses to run an unverified query instead of crashing the C++ core.
    let cpp = demo();
    let err = cpp.try_query(Op::FindMethod, &[1, 2, 3]).unwrap_err();
    assert_eq!(err, dexkit_diff::CppError::Unverified);
}

#[test]
fn failure_report_renders_the_query_as_json_and_both_trees() {
    let query = find_method_with_mixed_numbers();
    let rendered = dexkit_diff::compare::render_query(Op::FindMethod, &query);
    if std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schema/flatc")
        .is_file()
    {
        assert!(rendered.contains("using_numbers"), "{rendered}");
    }

    let cpp = demo();
    let a = cpp.query(Op::GetClassData, MAIN_ACTIVITY.as_bytes());
    // Same bytes: fine.
    dexkit_diff::assert_same(Op::GetClassData, MAIN_ACTIVITY.as_bytes(), &a, &a);

    // Another class of the demo app: a real structural mismatch between two FlatBuffers.
    let mut fbb = FlatBufferBuilder::new();
    let root = FindClass::create(&mut fbb, &FindClassArgs::default());
    fbb.finish(root, None);
    let all = cpp.query(Op::FindClass, fbb.finished_data());
    let holder = flatbuffers::root::<dexkit_core::schema::ClassMetaArrayHolder>(&all).unwrap();
    let other = holder
        .classes()
        .unwrap()
        .iter()
        .find_map(|c| c.dex_descriptor().filter(|d| *d != MAIN_ACTIVITY))
        .expect("the demo app has another class")
        .to_owned();
    let b = cpp.query(Op::GetClassData, other.as_bytes());
    let panic = std::panic::catch_unwind(|| {
        dexkit_diff::assert_same(Op::GetClassData, MAIN_ACTIVITY.as_bytes(), &a, &b)
    });
    let message = *panic.unwrap_err().downcast::<String>().unwrap();
    assert!(
        message.contains("results differ at ") && message.contains("--- C++ (result) ---"),
        "{message}"
    );
    assert!(message.contains("--- Rust (result) ---"), "{message}");
    assert!(message.contains(&other), "{message}");
}

#[test]
fn set_thread_num_controls_the_worker_count_without_breaking_queries() {
    let mut fbb = FlatBufferBuilder::new();
    let root = FindClass::create(&mut fbb, &FindClassArgs::default());
    fbb.finish(root, None);
    let query = fbb.finished_data();

    let cpp = demo();
    cpp.set_thread_num(1);
    let single = cpp.query(Op::FindClass, query);
    assert_eq!(
        single,
        cpp.query(Op::FindClass, query),
        "1 thread is deterministic"
    );
    cpp.set_thread_num(4);
    let multi = cpp.query(Op::FindClass, query);
    // Same rows whatever the thread count; their order is Task 18's business.
    let (Value::Table(a), Value::Table(b)) = (
        decode(Op::FindClass, &single).unwrap(),
        decode(Op::FindClass, &multi).unwrap(),
    ) else {
        panic!("tables")
    };
    let (Value::List(mut a), Value::List(mut b)) = (a["classes"].clone(), b["classes"].clone())
    else {
        panic!("lists")
    };
    a.sort();
    b.sort();
    assert_eq!(a, b);
    assert!(!a.is_empty());
}

/// A batch query with one matcher `key` that looks for the string `needle`.
fn batch_query(op: Op, key: &str, needle: &str) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let value = fbb.create_string(needle);
    let string = StringMatcher::create(
        &mut fbb,
        &StringMatcherArgs {
            value: Some(value),
            match_type: StringMatchType::Equal,
            ..Default::default()
        },
    );
    let strings = fbb.create_vector(&[string]);
    let union_key = fbb.create_string(key);
    let matcher = BatchUsingStringsMatcher::create(
        &mut fbb,
        &BatchUsingStringsMatcherArgs {
            union_key: Some(union_key),
            using_strings: Some(strings),
        },
    );
    let matchers = fbb.create_vector(&[matcher]);
    if op == Op::BatchFindClassUsingStrings {
        let root = BatchFindClassUsingStrings::create(
            &mut fbb,
            &BatchFindClassUsingStringsArgs {
                matchers: Some(matchers),
                ..Default::default()
            },
        );
        fbb.finish(root, None);
    } else {
        let root = BatchFindMethodUsingStrings::create(
            &mut fbb,
            &BatchFindMethodUsingStringsArgs {
                matchers: Some(matchers),
                ..Default::default()
            },
        );
        fbb.finish(root, None);
    }
    fbb.finished_data().to_vec()
}

#[test]
fn batch_queries_decode_through_the_batch_normalizers() {
    let cpp = demo();
    let class_bytes = cpp.query(Op::GetClassData, MAIN_ACTIVITY.as_bytes());
    let class = flatbuffers::root::<ClassMeta>(&class_bytes).unwrap();

    // A string that a MainActivity method really uses.
    let needle = class
        .methods()
        .expect("MainActivity has methods")
        .iter()
        .find_map(|m| {
            let strings = cpp.query(
                Op::GetMethodUsingStrings,
                &encode_id(encoded(class.dex_id(), m as u32)),
            );
            let Value::List(strings) = decode(Op::GetMethodUsingStrings, &strings).unwrap() else {
                panic!("a list")
            };
            strings.into_iter().find_map(|s| match s {
                Value::Scalar(s) if !s.is_empty() && !s.contains('\\') => Some(s),
                _ => None,
            })
        })
        .expect("a MainActivity method uses a string");

    for (op, rows) in [
        (Op::BatchFindClassUsingStrings, "classes"),
        (Op::BatchFindMethodUsingStrings, "methods"),
    ] {
        let result = cpp.query(op, &batch_query(op, "key", &needle));
        let Value::Table(holder) = decode(op, &result).unwrap_or_else(|e| panic!("{e}")) else {
            panic!("{}: a table", op.name())
        };
        let Value::List(items) = &holder["items"] else {
            panic!("{}: items", op.name())
        };
        assert_eq!(items.len(), 1, "{}", op.name());
        let Value::Table(item) = &items[0] else {
            panic!("{}: an item table", op.name())
        };
        assert_eq!(item["union_key"], Value::Scalar("key".to_owned()));
        let Value::List(found) = &item[rows] else {
            panic!("{}: {rows}", op.name())
        };
        assert!(
            !found.is_empty(),
            "{} finds nothing for {needle:?}",
            op.name()
        );
    }
}
