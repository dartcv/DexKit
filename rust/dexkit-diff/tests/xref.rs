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

//! Cross-reference parity: `GetCallMethods`, `GetInvokeMethods`, `FieldGetMethods` and
//! `FieldPutMethods` of the Rust core must return what the C++ core returns, row for row and
//! in the same order, for every method and field of every dex.
//!
//! The tables behind them are built on first use and depend on what was built before (a
//! `GetUsingFields` call builds field identities without the read/write aggregates), so each
//! APK is diffed in several build orders, and once with a single worker thread.

use std::path::PathBuf;
use std::sync::Arc;

use dexkit_core::index::encode_id;
use dexkit_core::schema::MethodMetaArrayHolder;
use dexkit_core::DexItem;
use dexkit_diff::backend::encode_id as id_bytes;
use dexkit_diff::{
    assert_same, bench_apk, demo_apk, multidex_apk, Backend, CppBackend, Op, RustBackend,
};

fn apks() -> Vec<(&'static str, PathBuf)> {
    let mut v = vec![("demo", demo_apk()), ("multidex", multidex_apk())];
    if let Some(bench) = bench_apk() {
        v.push(("bench", bench));
    }
    v
}

#[track_caller]
fn check(cpp: &CppBackend, rust: &RustBackend, op: Op, input: &[u8]) -> Vec<u8> {
    let c = cpp
        .try_query(op, input)
        .unwrap_or_else(|e| panic!("C++ {} failed: {e}", op.name()));
    let r = rust.query(op, input);
    assert_same(op, input, &c, &r);
    r
}

fn items(rust: &RustBackend) -> Vec<Arc<DexItem>> {
    rust.kit().dex_items()
}

/// Rows of a `MethodMetaArrayHolder` result.
fn rows(bytes: &[u8]) -> usize {
    flatbuffers::root::<MethodMetaArrayHolder>(bytes)
        .expect("a MethodMetaArrayHolder")
        .methods()
        .map_or(0, |m| m.len())
}

/// The order in which the cross-ref tables get built.
#[derive(Debug, Clone, Copy)]
enum First {
    /// Callers first, then the field read/write aggregates.
    Methods,
    /// Field read/write aggregates first, then callers.
    Fields,
    /// `GetUsingFields` on every method first: field identities without aggregates.
    Identity,
}

fn diff_methods(cpp: &CppBackend, rust: &RustBackend, non_empty: &mut [usize; 4]) {
    for item in items(rust) {
        for m in 0..item.dex().method_count() as u32 {
            let id = id_bytes(encode_id(item.id(), m));
            non_empty[0] += usize::from(rows(&check(cpp, rust, Op::GetCallMethods, &id)) > 0);
            non_empty[1] += usize::from(rows(&check(cpp, rust, Op::GetInvokeMethods, &id)) > 0);
        }
    }
}

fn diff_fields(cpp: &CppBackend, rust: &RustBackend, non_empty: &mut [usize; 4]) {
    for item in items(rust) {
        for f in 0..item.dex().field_count() as u32 {
            let id = id_bytes(encode_id(item.id(), f));
            non_empty[2] += usize::from(rows(&check(cpp, rust, Op::FieldGetMethods, &id)) > 0);
            non_empty[3] += usize::from(rows(&check(cpp, rust, Op::FieldPutMethods, &id)) > 0);
        }
    }
}

#[test]
fn every_xref_getter_matches() {
    let variants = [
        (First::Methods, Some(1)),
        (First::Methods, None),
        (First::Fields, None),
        (First::Identity, None),
    ];
    for (name, path) in apks() {
        for (first, threads) in variants {
            let (cpp, rust) = (CppBackend::open(&path), RustBackend::open(&path));
            if let Some(n) = threads {
                cpp.set_thread_num(n);
                rust.set_thread_num(n);
            }
            let mut non_empty = [0usize; 4];
            let mut ids = [0usize; 2];
            for item in items(&rust) {
                ids[0] += item.dex().method_count();
                ids[1] += item.dex().field_count();
            }
            match first {
                First::Methods => {
                    diff_methods(&cpp, &rust, &mut non_empty);
                    diff_fields(&cpp, &rust, &mut non_empty);
                }
                First::Fields => {
                    diff_fields(&cpp, &rust, &mut non_empty);
                    diff_methods(&cpp, &rust, &mut non_empty);
                }
                First::Identity => {
                    for item in items(&rust) {
                        for m in 0..item.dex().method_count() as u32 {
                            let id = id_bytes(encode_id(item.id(), m));
                            check(&cpp, &rust, Op::GetMethodUsingFields, &id);
                        }
                    }
                    diff_fields(&cpp, &rust, &mut non_empty);
                    diff_methods(&cpp, &rust, &mut non_empty);
                }
            }
            println!(
                "xref[{name} first={first:?} threads={threads:?}]: {} methods x2, {} fields x2 diffed; \
                 non-empty call={} invoke={} get={} put={}",
                ids[0], ids[1], non_empty[0], non_empty[1], non_empty[2], non_empty[3]
            );
            assert!(
                non_empty.iter().all(|&n| n > 0),
                "{name}: vacuous xref diff"
            );
        }
    }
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

fn method_id(rust: &RustBackend, dex: u16, descriptor: &str) -> i64 {
    let item = rust.kit().dex_item(dex).expect("dex");
    let m = (0..item.dex().method_count() as u32)
        .find(|&m| method_descriptor(&item, m) == descriptor.as_bytes())
        .unwrap_or_else(|| panic!("{descriptor} in dex {dex}"));
    encode_id(dex, m)
}

fn field_id(rust: &RustBackend, dex: u16, class: &str, name: &str) -> i64 {
    let item = rust.kit().dex_item(dex).expect("dex");
    let dex_file = item.dex();
    let f = (0..dex_file.field_count() as u32)
        .find(|&f| {
            let fid = dex_file.field(f);
            item.type_name(u32::from(fid.class_idx)) == class.as_bytes()
                && item.string(fid.name_idx) == name.as_bytes()
        })
        .unwrap_or_else(|| panic!("{class}->{name} in dex {dex}"));
    encode_id(dex, f)
}

/// `(dex_id, descriptor)` of every row of a `MethodMetaArrayHolder`.
fn methods_of(bytes: &[u8]) -> Vec<(u32, String)> {
    let holder = flatbuffers::root::<MethodMetaArrayHolder>(bytes).expect("holder");
    holder
        .methods()
        .map(|ms| {
            ms.iter()
                .map(|m| (m.dex_id(), m.dex_descriptor().unwrap_or("").to_owned()))
                .collect()
        })
        .unwrap_or_default()
}

/// The fixture really crosses dex boundaries, and the Rust core sees the same edges as C++ in
/// the expected order: local edges first, then imports by ascending source dex.
#[test]
fn multidex_fixture_has_cross_dex_edges() {
    let path = multidex_apk();
    let (cpp, rust) = (CppBackend::open(&path), RustBackend::open(&path));
    assert_eq!(rust.dex_num(), 3);

    let target = method_id(&rust, 0, "Lp1/Main;->target()V");
    let callers = methods_of(&check(&cpp, &rust, Op::GetCallMethods, &id_bytes(target)));
    let dexes: Vec<u32> = callers.iter().map(|(d, _)| *d).collect();
    assert_eq!(dexes, [0, 1, 1, 2], "callers of Main.target: {callers:?}");

    // classes.dex only references Helper.staticCall; its callers live in its defining dex.
    let alias = method_id(&rust, 0, "Lp2/Helper;->staticCall(I)I");
    assert!(methods_of(&check(&cpp, &rust, Op::GetCallMethods, &id_bytes(alias))).is_empty());
    let static_call = method_id(&rust, 1, "Lp2/Helper;->staticCall(I)I");
    let callers = methods_of(&check(
        &cpp,
        &rust,
        Op::GetCallMethods,
        &id_bytes(static_call),
    ));
    let dexes: Vec<u32> = callers.iter().map(|(d, _)| *d).collect();
    assert_eq!(
        dexes,
        [1, 1, 1, 0, 2],
        "callers of Helper.staticCall: {callers:?}"
    );

    // Invoked methods another dex defines are described by that dex.
    let run = method_id(&rust, 0, "Lp1/Main;->run(I)V");
    let invoked = methods_of(&check(&cpp, &rust, Op::GetInvokeMethods, &id_bytes(run)));
    assert!(invoked.contains(&(1, "Lp2/Helper;->staticCall(I)I".to_owned())));
    assert!(
        invoked.contains(&(2, "Lp3/Far;->far()V".to_owned())),
        "{invoked:?}"
    );

    let counter = field_id(&rust, 0, "Lp1/Main;", "counter");
    let getters = methods_of(&check(&cpp, &rust, Op::FieldGetMethods, &id_bytes(counter)));
    let putters = methods_of(&check(&cpp, &rust, Op::FieldPutMethods, &id_bytes(counter)));
    assert!(getters.iter().any(|(d, _)| *d == 1), "{getters:?}");
    assert!(putters.iter().any(|(d, _)| *d == 2), "{putters:?}");
}
