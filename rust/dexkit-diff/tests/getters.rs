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

//! Getter parity: every `Get*` operation of the Rust core must return what the C++ core returns,
//! for every class, method and field of every dex of the demo APK, of the multi-dex fixture
//! (`fixtures/multidex`) and of the bench APK when `$DEXKIT_BENCH_APK` is set.
//!
//! Each APK is diffed twice: fresh, and warm, i.e. after queries that build the cross-ref
//! tables (field identities, caller and field read/write aggregates) on both cores. Several
//! getters redirect a member another dex defines to that dex once those tables exist.

use std::path::PathBuf;
use std::sync::Arc;

use dexkit_core::index::encode_id;
use dexkit_core::DexItem;
use dexkit_diff::backend::{encode_id as id_bytes, encode_ids};
use dexkit_diff::{
    assert_same, bench_apk, demo_apk, multidex_apk, Backend, CppBackend, Op, RustBackend,
};

/// Whether the cross-ref tables are built before diffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Fresh,
    Warm,
}

/// Every APK in both states, as `(label, path, state)`.
fn apks() -> Vec<(String, PathBuf, State)> {
    let mut paths = vec![("demo", demo_apk()), ("multidex", multidex_apk())];
    if let Some(bench) = bench_apk() {
        paths.push(("bench", bench));
    }
    let mut v = Vec::new();
    for (name, path) in paths {
        for state in [State::Fresh, State::Warm] {
            let label = format!(
                "{name}/{}",
                if state == State::Fresh {
                    "fresh"
                } else {
                    "warm"
                }
            );
            v.push((label, path.clone(), state));
        }
    }
    v
}

/// Counts the ids diffed per getter and prints them (`--nocapture`).
struct Tally(Vec<(Op, usize)>);

impl Tally {
    fn new() -> Self {
        Tally(Vec::new())
    }
    fn add(&mut self, op: Op, n: usize) {
        match self.0.iter_mut().find(|(o, _)| *o == op) {
            Some((_, c)) => *c += n,
            None => self.0.push((op, n)),
        }
    }
    fn report(&self, apk: &str) {
        for (op, n) in &self.0 {
            println!("getters[{apk}] {}: {n} ids diffed", op.name());
        }
    }
}

/// Runs `op` on both backends and asserts the results are the same.
#[track_caller]
fn check(cpp: &CppBackend, rust: &RustBackend, op: Op, input: &[u8]) {
    let c = cpp
        .try_query(op, input)
        .unwrap_or_else(|e| panic!("C++ {} failed: {e}", op.name()));
    let r = rust.query(op, input);
    assert_same(op, input, &c, &r);
}

fn open(path: &PathBuf, state: State) -> (CppBackend, RustBackend) {
    let (cpp, rust) = (CppBackend::open(path), RustBackend::open(path));
    if state == State::Warm {
        warm(&cpp, &rust);
    }
    (cpp, rust)
}

/// Builds the cross-ref tables on both cores: field identities (`GetUsingFields`), the field
/// read/write aggregates (`FieldGetMethods`) and the caller aggregates (`GetCallMethods`).
fn warm(cpp: &CppBackend, rust: &RustBackend) {
    let id = id_bytes(encode_id(0, 0));
    for op in [
        Op::GetMethodUsingFields,
        Op::FieldGetMethods,
        Op::GetCallMethods,
    ] {
        check(cpp, rust, op, &id);
    }
}

fn items(rust: &RustBackend) -> Vec<Arc<DexItem>> {
    rust.kit().dex_items()
}

/// `GetMethodDescriptor`, written out independently of the core under test.
fn method_descriptor(item: &DexItem, idx: u32) -> Vec<u8> {
    let dex = item.dex();
    let m = dex.method(idx);
    let p = dex.proto(u32::from(m.proto_idx));
    let mut d = item.type_name(u32::from(m.class_idx)).to_vec();
    d.extend_from_slice(b"->");
    d.extend_from_slice(item.string(m.name_idx));
    d.push(b'(');
    for t in item.proto_parameters(u32::from(m.proto_idx)).iter() {
        d.extend_from_slice(item.type_name(u32::from(t)));
    }
    d.push(b')');
    d.extend_from_slice(item.type_name(p.return_type_idx));
    d
}

/// `GetFieldDescriptor`, written out independently of the core under test.
fn field_descriptor(item: &DexItem, idx: u32) -> Vec<u8> {
    let dex = item.dex();
    let f = dex.field(idx);
    let mut d = item.type_name(u32::from(f.class_idx)).to_vec();
    d.extend_from_slice(b"->");
    d.extend_from_slice(item.string(f.name_idx));
    d.push(b':');
    d.extend_from_slice(item.type_name(u32::from(f.type_idx)));
    d
}

fn type_count(item: &DexItem) -> u32 {
    item.type_count() as u32
}
fn method_count(item: &DexItem) -> u32 {
    item.dex().method_count() as u32
}
fn field_count(item: &DexItem) -> u32 {
    item.dex().field_count() as u32
}

#[test]
fn every_class_data_matches() {
    for (name, path, state) in apks() {
        let (cpp, rust) = open(&path, state);
        let mut tally = Tally::new();
        for item in items(&rust) {
            // Every defined class by descriptor.
            for t in item.class_def_types() {
                check(&cpp, &rust, Op::GetClassData, item.type_name(t));
                tally.add(Op::GetClassData, 1);
            }
            // Every type id (defined or only referenced) by id: one batch and one query each.
            let ids: Vec<i64> = (0..type_count(&item))
                .map(|t| encode_id(item.id(), t))
                .collect();
            check(&cpp, &rust, Op::GetClassByIds, &encode_ids(&ids));
            for id in &ids {
                check(&cpp, &rust, Op::GetClassByIds, &encode_ids(&[*id]));
            }
            tally.add(Op::GetClassByIds, ids.len());
        }
        // Descriptors no dex declares: referenced-only, array, malformed, empty.
        for d in [
            &b"Ljava/lang/Object;"[..],
            b"[Ljava/lang/Object;",
            b"Lno/such/Clazz;",
            b"I",
            b"",
            b"L",
            b"->",
        ] {
            check(&cpp, &rust, Op::GetClassData, d);
        }
        check(&cpp, &rust, Op::GetClassByIds, &encode_ids(&[]));
        tally.report(&name);
    }
}

#[test]
fn every_method_data_matches() {
    for (name, path, state) in apks() {
        let (cpp, rust) = open(&path, state);
        let mut tally = Tally::new();
        for item in items(&rust) {
            let n = method_count(&item);
            for m in 0..n {
                check(&cpp, &rust, Op::GetMethodData, &method_descriptor(&item, m));
            }
            tally.add(Op::GetMethodData, n as usize);
            let ids: Vec<i64> = (0..n).map(|m| encode_id(item.id(), m)).collect();
            check(&cpp, &rust, Op::GetMethodByIds, &encode_ids(&ids));
            for id in ids.iter().step_by(7) {
                check(&cpp, &rust, Op::GetMethodByIds, &encode_ids(&[*id]));
            }
            tally.add(Op::GetMethodByIds, ids.len());
        }
        // Descriptors that find no method, or are not method descriptors at all.
        let item = &items(&rust)[0];
        let class = item.type_name(item.class_def_types().next().expect("a class"));
        let mut bad: Vec<Vec<u8>> = vec![
            b"Lno/such/Clazz;->m()V".to_vec(),
            b"Ljava/lang/Object;->toString()Ljava/lang/String;".to_vec(),
            b"".to_vec(),
            b"->".to_vec(),
            b"(".to_vec(),
        ];
        for tail in [
            &b"->nope()V"[..],
            b"->x:I",
            b"->(",
            b"->a(V)V",
            b"->a()",
            b"nonsense",
        ] {
            let mut d = class.to_vec();
            d.extend_from_slice(tail);
            bad.push(d);
        }
        for d in &bad {
            check(&cpp, &rust, Op::GetMethodData, d);
        }
        check(&cpp, &rust, Op::GetMethodByIds, &encode_ids(&[]));
        tally.report(&name);
    }
}

#[test]
fn every_field_data_matches() {
    for (name, path, state) in apks() {
        let (cpp, rust) = open(&path, state);
        let mut tally = Tally::new();
        for item in items(&rust) {
            let n = field_count(&item);
            for f in 0..n {
                check(&cpp, &rust, Op::GetFieldData, &field_descriptor(&item, f));
            }
            tally.add(Op::GetFieldData, n as usize);
            let ids: Vec<i64> = (0..n).map(|f| encode_id(item.id(), f)).collect();
            check(&cpp, &rust, Op::GetFieldByIds, &encode_ids(&ids));
            for id in ids.iter().step_by(7) {
                check(&cpp, &rust, Op::GetFieldByIds, &encode_ids(&[*id]));
            }
            tally.add(Op::GetFieldByIds, ids.len());
        }
        let item = &items(&rust)[0];
        let class = item.type_name(item.class_def_types().next().expect("a class"));
        let mut bad: Vec<Vec<u8>> = vec![
            b"Lno/such/Clazz;->x:I".to_vec(),
            b"".to_vec(),
            b"->".to_vec(),
            b":".to_vec(),
        ];
        for tail in [
            &b"->nope:I"[..],
            b"->x:V",
            b"->x:II",
            b"->x",
            b"->m()V",
            b"nonsense",
        ] {
            let mut d = class.to_vec();
            d.extend_from_slice(tail);
            bad.push(d);
        }
        for d in &bad {
            check(&cpp, &rust, Op::GetFieldData, d);
        }
        check(&cpp, &rust, Op::GetFieldByIds, &encode_ids(&[]));
        tally.report(&name);
    }
}

#[test]
fn every_annotation_getter_matches() {
    for (name, path, state) in apks() {
        let (cpp, rust) = open(&path, state);
        let mut tally = Tally::new();
        for item in items(&rust) {
            // Every type id, defined or not: C++ reads class_def 0 for an undefined type.
            for t in 0..type_count(&item) {
                check(
                    &cpp,
                    &rust,
                    Op::GetClassAnnotations,
                    &id_bytes(encode_id(item.id(), t)),
                );
            }
            tally.add(Op::GetClassAnnotations, type_count(&item) as usize);
            for f in 0..field_count(&item) {
                check(
                    &cpp,
                    &rust,
                    Op::GetFieldAnnotations,
                    &id_bytes(encode_id(item.id(), f)),
                );
            }
            tally.add(Op::GetFieldAnnotations, field_count(&item) as usize);
            for m in 0..method_count(&item) {
                check(
                    &cpp,
                    &rust,
                    Op::GetMethodAnnotations,
                    &id_bytes(encode_id(item.id(), m)),
                );
            }
            tally.add(Op::GetMethodAnnotations, method_count(&item) as usize);
        }
        tally.report(&name);
    }
}

#[test]
fn every_param_names_and_annotations_match() {
    for (name, path, state) in apks() {
        let (cpp, rust) = open(&path, state);
        let mut tally = Tally::new();
        for item in items(&rust) {
            for m in 0..method_count(&item) {
                let id = id_bytes(encode_id(item.id(), m));
                check(&cpp, &rust, Op::GetParameterNames, &id);
                check(&cpp, &rust, Op::GetParameterAnnotations, &id);
            }
            tally.add(Op::GetParameterNames, method_count(&item) as usize);
            tally.add(Op::GetParameterAnnotations, method_count(&item) as usize);
        }
        tally.report(&name);
    }
}

#[test]
fn every_opcodes_strings_numbers_fields_match() {
    for (name, path, state) in apks() {
        let (cpp, rust) = open(&path, state);
        let mut tally = Tally::new();
        for item in items(&rust) {
            for m in 0..method_count(&item) {
                let id = id_bytes(encode_id(item.id(), m));
                check(&cpp, &rust, Op::GetMethodOpCodes, &id);
                check(&cpp, &rust, Op::GetMethodUsingStrings, &id);
                check(&cpp, &rust, Op::GetMethodUsingNumbers, &id);
                check(&cpp, &rust, Op::GetMethodUsingFields, &id);
            }
            let n = method_count(&item) as usize;
            for op in [
                Op::GetMethodOpCodes,
                Op::GetMethodUsingStrings,
                Op::GetMethodUsingNumbers,
                Op::GetMethodUsingFields,
            ] {
                tally.add(op, n);
            }
        }
        tally.report(&name);
    }
}

/// Ids come from callers and can be hostile; the Rust core must never panic on them.
#[test]
fn hostile_ids_never_panic() {
    for (_, path, state) in apks() {
        let (_, rust) = open(&path, state);
        hostile_ids_on(&rust);
    }
}

fn hostile_ids_on(rust: &RustBackend) {
    let hostile = [
        -1i64,
        i64::MIN,
        i64::MAX,
        1 << 32,
        0xFFFF_FFFF,
        (0xFFFFi64 << 32) | 0xFFFF_FFFF,
        (0x1_0000i64) << 32,
        (3i64 << 40) | 5,
    ];
    let single = [
        Op::GetClassAnnotations,
        Op::GetFieldAnnotations,
        Op::GetMethodAnnotations,
        Op::GetParameterAnnotations,
        Op::GetParameterNames,
        Op::GetMethodOpCodes,
        Op::GetMethodUsingStrings,
        Op::GetMethodUsingNumbers,
        Op::GetMethodUsingFields,
        Op::GetCallMethods,
        Op::GetInvokeMethods,
        Op::FieldGetMethods,
        Op::FieldPutMethods,
    ];
    for id in hostile {
        for op in single {
            let _ = rust.query(op, &id_bytes(id));
        }
        for op in [Op::GetClassByIds, Op::GetMethodByIds, Op::GetFieldByIds] {
            let _ = rust.query(op, &encode_ids(&[id, 0, id]));
        }
    }
    // Malformed input lengths are the shim's business, not the core's.
    for d in [&b"\xff\xfe"[..], b"L;->", b"\0"] {
        for op in [Op::GetClassData, Op::GetMethodData, Op::GetFieldData] {
            let _ = rust.query(op, d);
        }
    }
}

/// The diffs above must not be vacuous: the demo has to exercise every getter with real
/// content, including every annotation value kind it contains.
#[test]
fn demo_exercises_every_getter() {
    use dexkit_diff::normalize::decode;
    use std::collections::BTreeSet;

    let (_, rust) = open(&demo_apk(), State::Fresh);
    let mut non_empty = std::collections::BTreeMap::<&str, usize>::new();
    let mut kinds = BTreeSet::new();
    for item in items(&rust) {
        let mut note = |label: &'static str, op: Op, id: i64, needle: &str| {
            let bytes = rust.query(op, &id_bytes(id));
            if bytes.is_empty() {
                return;
            }
            let text = decode(op, &bytes).expect("decodes").pretty();
            if text.contains(needle) {
                *non_empty.entry(label).or_default() += 1;
            }
            for line in text.lines() {
                if let Some(kind) = line.trim().strip_prefix("type: ") {
                    kinds.insert(kind.to_owned());
                }
            }
        };
        for t in item.class_def_types() {
            note(
                "class annotations",
                Op::GetClassAnnotations,
                encode_id(item.id(), t),
                "type_descriptor",
            );
        }
        for f in 0..field_count(&item) {
            note(
                "field annotations",
                Op::GetFieldAnnotations,
                encode_id(item.id(), f),
                "type_descriptor",
            );
        }
        for m in 0..method_count(&item) {
            let id = encode_id(item.id(), m);
            note(
                "method annotations",
                Op::GetMethodAnnotations,
                id,
                "type_descriptor",
            );
            note(
                "parameter annotations",
                Op::GetParameterAnnotations,
                id,
                "type_descriptor",
            );
            note("parameter names", Op::GetParameterNames, id, "");
            note("opcodes", Op::GetMethodOpCodes, id, "0");
            note("using strings", Op::GetMethodUsingStrings, id, "\"");
            note("using numbers", Op::GetMethodUsingNumbers, id, "op_code");
            note("using fields", Op::GetMethodUsingFields, id, "using_type");
        }
    }
    println!("coverage: {non_empty:?}");
    println!("annotation value kinds: {kinds:?}");
    for label in [
        "class annotations",
        "field annotations",
        "method annotations",
        "parameter annotations",
        "parameter names",
        "opcodes",
        "using strings",
        "using numbers",
        "using fields",
    ] {
        assert!(
            non_empty.get(label).copied().unwrap_or(0) > 0,
            "the demo has no {label}"
        );
    }
}
