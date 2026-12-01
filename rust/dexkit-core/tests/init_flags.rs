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

//! Per-dex indexes behind init flags, id encoding, class declarations and
//! the executor contract.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use dexkit_core::exec::{run_all, Executor, ScopedExecutor, SerialExecutor};
use dexkit_core::flags::*;
use dexkit_core::index::{decode_id, encode_id, try_decode_id, NumberLiteral};
use dexkit_core::matcher::next_query_id;
use dexkit_core::mmap::{map_file, Image};
use dexkit_core::scheduler::QueryPriority;
use dexkit_core::zip::extract_dex_images;
use dexkit_core::{DexItem, DexKit};

const PLAY_ACTIVITY: &[u8] = b"Lorg/luckypray/dexkit/demo/PlayActivity;";

fn demo_apk() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk")
}

fn demo_dex() -> Vec<u8> {
    let apk = Arc::new(map_file(&demo_apk()).expect("map demo.apk"));
    extract_dex_images(apk, 1)
        .expect("extract")
        .remove(0)
        .bytes()
        .to_vec()
}

fn demo_kit() -> DexKit {
    DexKit::open(&demo_apk(), 0).expect("open demo.apk")
}

/// The method of `PlayActivity` named `name`, as `(item, method_idx)`.
fn play_activity_method(kit: &DexKit, name: &[u8]) -> (Arc<DexItem>, u32) {
    let (dex_id, type_idx) = kit
        .class_decl(PLAY_ACTIVITY)
        .expect("PlayActivity declared");
    let item = kit.dex_item(dex_id).unwrap();
    let dex = item.dex();
    let method = item
        .class_method_ids(type_idx)
        .iter()
        .copied()
        .find(|&m| dex.string(dex.method(m).name_idx) == name)
        .expect("method defined");
    (item, method)
}

#[test]
fn flag_constants_match_cpp_bit_for_bit() {
    // constant.h
    assert_eq!(F_HEADER, 0x0001);
    assert_eq!(F_STRING, 0x0002);
    assert_eq!(F_TYPE, 0x0004);
    assert_eq!(F_PROTO, 0x0008);
    assert_eq!(F_FIELD, 0x0010);
    assert_eq!(F_METHOD, 0x0020);
    assert_eq!(F_ANNOTATION, 0x0040);
    assert_eq!(F_OP_CODE_SEQ, 0x1000);
    assert_eq!(F_DEFAULT, 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0020);
    // analyze.h
    assert_eq!(K_CLASS_ANNOTATION, 0x0010);
    assert_eq!(K_FIELD_ANNOTATION, 0x0020);
    assert_eq!(K_METHOD_ANNOTATION, 0x0040);
    assert_eq!(K_PARAM_ANNOTATION, 0x0080);
    assert_eq!(K_USING_STRING, 0x0100);
    assert_eq!(K_METHOD_INVOKING, 0x0200);
    assert_eq!(K_CALLER_METHOD, 0x0400);
    assert_eq!(K_METHOD_USING_FIELD, 0x0800);
    assert_eq!(K_RW_FIELD_METHOD, 0x1000);
    assert_eq!(K_OP_SEQUENCE, 0x2000);
    assert_eq!(K_USING_NUMBER, 0x4000);
    assert_eq!(K_FIELD_IDENTITY, 0x8000);
    assert_eq!(K_CROSS_REF_IDENTITY_FLAGS, 0x0400 | 0x8000);
}

#[test]
fn normalize_adds_field_identity_and_using_field_for_rw_field() {
    assert_eq!(normalize_init_flags(0), 0);
    assert_eq!(normalize_init_flags(K_USING_STRING), K_USING_STRING);
    assert_eq!(
        normalize_init_flags(K_RW_FIELD_METHOD),
        K_RW_FIELD_METHOD | K_FIELD_IDENTITY | K_METHOD_USING_FIELD
    );
    assert_eq!(normalize_init_flags(u32::MAX), u32::MAX);
    assert_eq!(normalize_init_flags(K_FIELD_IDENTITY), K_FIELD_IDENTITY);
}

#[test]
fn encode_decode_roundtrip() {
    for &(dex, idx) in &[
        (0u16, 0u32),
        (0, 1),
        (1, 0),
        (3, 0x1234),
        (u16::MAX, u32::MAX),
        (7, 0x8000_0000),
    ] {
        let id = encode_id(dex, idx);
        // Kotlin `BaseData.getEncodeId`: (dexId.toLong() shl 32) or id.toLong()
        assert_eq!(id, (i64::from(dex) << 32) | i64::from(idx));
        assert_eq!(decode_id(id), (dex, idx));
        assert_eq!(try_decode_id(id), Some((dex, idx)));
    }
    // C++ splits with `id >> 32` and `id & UINT32_MAX`.
    assert_eq!(decode_id(0x0000_0002_0000_0005), (2, 5));
    assert_eq!(try_decode_id(-1), None);
    assert_eq!(try_decode_id(1 << 48), None);
}

#[test]
fn class_decl_finds_defined_classes_only() {
    let kit = demo_kit();
    let (dex_id, type_idx) = kit.class_decl(PLAY_ACTIVITY).expect("declared");
    let item = kit.dex_item(dex_id).unwrap();
    assert_eq!(item.type_name(type_idx), PLAY_ACTIVITY);
    assert!(item.is_type_defined(type_idx));
    assert_eq!(item.type_idx(PLAY_ACTIVITY), Some(type_idx));
    // Referenced but declared nowhere in the APK.
    assert_eq!(kit.class_decl(b"Ljava/lang/Object;"), None);
    assert_eq!(kit.class_decl(b"Lno/such/Type;"), None);
}

/// Ruling R30: the highest dex id defining a class wins, as C++'s serial
/// `AddDex`/`AddImage` paths produce, whatever order the items are built in.
#[test]
fn duplicate_class_highest_dex_wins() {
    const MAIN: &[u8] = b"Lorg/luckypray/dexkit/demo/MainActivity;";
    // One image per call: serial in C++ too.
    let kit = DexKit::new();
    kit.add_dex_bytes(demo_dex()).unwrap();
    kit.add_dex_bytes(demo_dex()).unwrap();
    assert_eq!(kit.dex_num(), 2);
    assert_eq!(kit.class_decl(MAIN).expect("declared").0, 1);
    kit.add_dex_bytes(demo_dex()).unwrap();
    assert_eq!(kit.class_decl(MAIN).unwrap().0, 2);

    // Several images in one call are built in parallel; still the highest id.
    for threads in [1, 4] {
        let kit = DexKit::new();
        kit.set_thread_num(threads);
        let images = (0..5).map(|_| Image::Owned(demo_dex())).collect();
        kit.add_images(images).unwrap();
        let (dex_id, type_idx) = kit.class_decl(MAIN).unwrap();
        assert_eq!(dex_id, 4);
        assert_eq!(kit.dex_item(4).unwrap().type_name(type_idx), MAIN);
    }
}

#[test]
fn base_tables_follow_class_data() {
    let kit = demo_kit();
    let (dex_id, type_idx) = kit.class_decl(PLAY_ACTIVITY).unwrap();
    let item = kit.dex_item(dex_id).unwrap();
    let dex = item.dex();
    let methods = item.class_method_ids(type_idx);
    assert!(!methods.is_empty());
    assert!(methods.windows(2).all(|w| w[0] < w[1]), "rows are sorted");
    for &m in methods {
        assert_eq!(u32::from(dex.method(m).class_idx), type_idx);
    }
    // R8 rewrites every source file attribute of the release demo.
    assert_eq!(item.class_source_file(type_idx), b"SourceFile");
    // public class PlayActivity
    assert_eq!(item.class_access_flags(type_idx) & 0x1, 0x1);
    let (_, on_create) = play_activity_method(&kit, b"onCreate");
    assert!(item.method_code(on_create).is_some());
    // Field ranges are grouped by declaring type.
    for f in item.field_ids(type_idx) {
        assert_eq!(u32::from(dex.field(f).class_idx), type_idx);
    }
    assert!(!item.class_field_ids(type_idx).is_empty());
    // Out-of-range ids give empty values instead of panicking.
    assert!(item.class_method_ids(u32::MAX).is_empty());
    assert_eq!(item.type_name(u32::MAX), b"");
}

#[test]
fn ensure_init_builds_requested_tables_only() {
    let kit = demo_kit();
    let (item, on_create) = play_activity_method(&kit, b"onCreate");
    assert!(item.need_init(K_USING_STRING));
    assert!(item.method_using_strings().is_none());
    item.ensure_init(K_USING_STRING);
    assert!(!item.need_init(K_USING_STRING));
    assert!(item.method_op_seqs().is_none());

    let strings: Vec<&[u8]> = item
        .method_using_strings()
        .unwrap()
        .get(on_create as usize)
        .iter()
        .map(|&s| item.string(s))
        .collect();
    assert!(strings.contains(&&b"onCreate"[..]), "{strings:?}");
    assert!(strings.contains(&&b"PlayActivity"[..]), "{strings:?}");
}

#[test]
fn ensure_init_full_cache_builds_every_table() {
    let kit = demo_kit();
    let (item, on_create) = play_activity_method(&kit, b"onCreate");
    item.ensure_init(u32::MAX);
    // kFieldIdentity is a cross-ref flag and never becomes a dex flag.
    assert_eq!(item.ready_flags(), !K_FIELD_IDENTITY);
    let m = on_create as usize;
    let ops = item.method_op_seqs().unwrap().get(m);
    assert_eq!(
        ops.len(),
        item.method_code(on_create).unwrap().iter().count()
    );
    let invokes = item.method_invokings().unwrap().get(m);
    assert!(!invokes.is_empty());
    let dex = item.dex();
    // super.onCreate(...)
    assert!(invokes
        .iter()
        .any(|&i| dex.string(dex.method(u32::from(i)).name_idx) == b"onCreate"));
    assert!(item.method_using_fields().unwrap().rows() == dex.method_count());
    assert!(item.method_using_numbers().unwrap().rows() == dex.method_count());
    let callers = item.method_caller_counts().unwrap();
    let total: u64 = (0..dex.method_count() as u32)
        .map(|i| u64::from(callers.local_count(i)))
        .sum();
    assert_eq!(total, callers.edges());
    assert!(item.field_get_counts().is_some());
    assert!(item.field_put_counts().is_some());
    // @Router(path = "/play") on PlayActivity.
    let (_, type_idx) = kit.class_decl(PLAY_ACTIVITY).unwrap();
    assert_ne!(item.class_annotations().unwrap()[type_idx as usize], 0);
    assert!(item.field_annotations().is_some());
    assert!(item.method_annotations().is_some());
    assert_eq!(
        item.method_parameter_annotations().unwrap().rows(),
        dex.method_count()
    );
}

#[test]
fn using_numbers_decode_literals_like_cpp() {
    let kit = demo_kit();
    let item = kit.dex_item(0).unwrap();
    item.ensure_init(K_USING_NUMBER);
    let numbers = item.method_using_numbers().unwrap();
    let dex = item.dex();
    let mut seen = 0;
    for m in 0..dex.method_count() as u32 {
        let Some(code) = item.method_code(m) else {
            continue;
        };
        const CHECKED: [u8; 4] = [0x12, 0x13, 0x19, 0xd8];
        let got: Vec<_> = numbers
            .get(m as usize)
            .iter()
            .filter(|n| CHECKED.contains(&n.op))
            .map(|n| (n.op, n.value))
            .collect();
        let mut expect = Vec::new();
        for (_, op, insn) in code.iter() {
            let value = match op {
                // const/4 vA, #+B
                0x12 => {
                    let v = (insn.get(0).unwrap() >> 12) as i32;
                    Some(NumberLiteral::Int(if v & 8 != 0 { v - 16 } else { v }))
                }
                // const/16
                0x13 => Some(NumberLiteral::Int(insn.get(1).unwrap() as i16 as i32)),
                // const-wide/high16
                0x19 => Some(NumberLiteral::Long(
                    (u64::from(insn.get(1).unwrap()) << 48) as i64,
                )),
                // add-int/lit8
                0xd8 => Some(NumberLiteral::Byte((insn.get(1).unwrap() >> 8) as i8)),
                _ => None,
            };
            expect.extend(value.map(|v| (op, v)));
        }
        assert_eq!(got, expect, "method {m}");
        seen += got.len();
    }
    assert!(seen > 0);
}

#[test]
fn concurrent_ensure_init_publishes_one_table() {
    let kit = demo_kit();
    for item in kit.dex_items() {
        let barrier = Barrier::new(8);
        let ptrs: Vec<usize> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        item.ensure_init(K_USING_STRING);
                        item.method_using_strings().unwrap() as *const _ as usize
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(ptrs.windows(2).all(|w| w[0] == w[1]));
    }
}

#[test]
fn enter_query_warms_every_dex() {
    let kit = DexKit::new();
    kit.add_dex_bytes(demo_dex()).unwrap();
    kit.add_dex_bytes(demo_dex()).unwrap();
    kit.add_dex_bytes(demo_dex()).unwrap();
    kit.set_thread_num(4);
    {
        let guard = kit.enter_query(K_OP_SEQUENCE | K_RW_FIELD_METHOD);
        assert_eq!(guard.items().len(), 3);
        for item in guard.items() {
            assert!(!item.need_init(K_OP_SEQUENCE | K_RW_FIELD_METHOD | K_METHOD_USING_FIELD));
            assert!(item.method_op_seqs().is_some());
            assert!(item.method_using_fields().is_some());
            // Cross-ref aggregation (Task 12) is not a per-dex flag.
            assert_eq!(item.ready_flags() & K_FIELD_IDENTITY, 0);
        }
        let ids: Vec<u16> = run_all(
            &*guard.executor(next_query_id(), QueryPriority::Normal),
            guard.items().iter().map(|i| move || i.id()).collect(),
        );
        assert_eq!(ids, vec![0, 1, 2]);
    }
    // Flag 0 warms nothing.
    let kit = DexKit::new();
    kit.add_dex_bytes(demo_dex()).unwrap();
    let guard = kit.enter_query(0);
    assert_eq!(guard.items()[0].ready_flags(), 0);
}

#[test]
fn run_all_keeps_submission_order_and_borrows_locals() {
    let words = [String::from("a"), String::from("bb"), String::from("ccc")];
    let tasks: Vec<_> = words.iter().map(|w| move || w.len()).collect();
    assert_eq!(run_all(&SerialExecutor::new(), tasks), vec![1, 2, 3]);

    // A parallel executor keeps the order too, whatever order tasks finish in.
    let ran = AtomicUsize::new(0);
    let tasks: Vec<_> = (0..64u64)
        .map(|i| {
            let ran = &ran;
            move || {
                std::thread::sleep(std::time::Duration::from_micros((64 - i) * 20));
                ran.fetch_add(1, Ordering::Relaxed);
                i * 2
            }
        })
        .collect();
    let out = run_all(&ScopedExecutor::new(4), tasks);
    assert_eq!(out, (0..64).map(|i| i * 2).collect::<Vec<_>>());
    assert_eq!(ran.load(Ordering::Relaxed), 64);

    let empty: Vec<fn() -> u8> = Vec::new();
    assert!(run_all(&ScopedExecutor::new(4), empty).is_empty());
}

#[test]
fn serial_executor_reports_its_skip_predicate() {
    let never = SerialExecutor::new();
    assert!(!never.should_skip());
    let stop = std::sync::atomic::AtomicBool::new(false);
    let check = || stop.load(Ordering::Relaxed);
    let exec = SerialExecutor::with_skip(&check);
    let dyn_exec: &dyn Executor = &exec;
    assert!(!dyn_exec.should_skip());
    stop.store(true, Ordering::Relaxed);
    assert!(dyn_exec.should_skip());
    // run_all still runs every task; skipping is the task's decision.
    let out = run_all(dyn_exec, vec![|| 1, || 2]);
    assert_eq!(out, vec![1, 2]);
}

/// Deterministic corruption of the demo dex: loading may fail, but neither
/// loading nor building every table may panic.
#[test]
fn hostile_dex_never_panics() {
    let base = demo_dex();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..24 {
        let mut bytes = base.clone();
        let flips = 1 + next() % 64;
        for _ in 0..flips {
            // Leave the 0x70-byte header alone so most inputs still load.
            let pos = 0x70 + (next() as usize) % (bytes.len() - 0x70);
            bytes[pos] = next() as u8;
        }
        let kit = DexKit::new();
        if kit.add_dex_bytes(bytes).is_ok() {
            drop(kit.enter_query(u32::MAX));
            let _ = kit.class_decl(PLAY_ACTIVITY);
        }
    }
}
