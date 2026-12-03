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
//! Admission of queries (`EnterQueryExecution`, `LeaveQueryExecution`): the limit of concurrent
//! queries and its FIFO order, warm-ups, their barrier, and what happens when one panics.
//!
//! No test depends on how long anything takes: who waits is read from the engine
//! ([`DexKit::admission`]), and every wait has a limit, so a lost wakeup fails a test instead of
//! hanging it.

use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use dexkit_core::exec::run_all;
use dexkit_core::flags::*;
use dexkit_core::matcher::next_query_id;
use dexkit_core::scheduler::QueryPriority;
use dexkit_core::schema::*;
use dexkit_core::{DexKit, QueryGuard};
use flatbuffers::{root, FlatBufferBuilder};

const LIMIT: Duration = Duration::from_secs(60);

/// Runs `f` on its own thread and fails if it takes longer than twice [`LIMIT`].
fn timeboxed(f: impl FnOnce() + Send + 'static) {
    let (done, finished) = channel();
    let thread = std::thread::spawn(move || {
        let result = catch_unwind(AssertUnwindSafe(f));
        let _ = done.send(());
        if let Err(panic) = result {
            resume_unwind(panic);
        }
    });
    finished.recv_timeout(LIMIT * 2).expect("the test hangs");
    if let Err(panic) = thread.join() {
        resume_unwind(panic);
    }
}

/// Waits until `cond` holds. The state it waits for lasts until the test goes on.
#[track_caller]
fn until(what: &str, cond: impl Fn() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < LIMIT, "{what}");
        std::thread::yield_now();
    }
}

fn demo_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk")
}

/// The bytes of the demo app's first dex.
fn demo_dex() -> Vec<u8> {
    let kit = DexKit::open(&demo_path(), 0).expect("demo.apk opens");
    let item = kit.dex_item(0).expect("a dex");
    item.image().bytes().to_vec()
}

/// An engine with the demo app's first dex, whose warm-ups call `hook` before they build.
fn hooked(hook: impl Fn(u32) + Send + Sync + 'static) -> Arc<DexKit> {
    let kit = DexKit::new();
    kit.add_dex_bytes(demo_dex()).expect("a dex");
    kit.set_test_warm_up(Some(Arc::new(hook)));
    Arc::new(kit)
}

/// An engine, and the flags of the warm-ups it ran that had something to build. As in C++, a
/// query that looks while a warm-up runs asks for another, which then finds everything built.
fn logged() -> (Arc<DexKit>, Arc<Mutex<Vec<u32>>>) {
    logged_after(|_| ())
}

/// [`logged`], where each such warm-up first calls `hook`.
fn logged_after(
    hook: impl Fn(&DexKit) + Send + Sync + 'static,
) -> (Arc<DexKit>, Arc<Mutex<Vec<u32>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let kit = hooked(|_| ());
    let (weak, seen) = (Arc::downgrade(&kit), log.clone());
    kit.set_test_warm_up(Some(Arc::new(move |flags| {
        let kit = weak.upgrade().expect("the engine is alive");
        let missing = |flags| kit.dex_items().iter().any(|i| i.need_init(flags));
        if missing(flags & !K_FIELD_IDENTITY) {
            hook(&kit);
            seen.lock().unwrap().push(flags);
        }
    })));
    (kit, log)
}

fn active(kit: &DexKit) -> usize {
    kit.admission().active
}

fn queued(kit: &DexKit) -> usize {
    kit.admission().queued
}

fn waiting(kit: &DexKit) -> usize {
    kit.admission().waiting
}

/// Nothing is entered, queued, waiting or pending.
#[track_caller]
fn assert_idle(kit: &DexKit) {
    let state = kit.admission();
    assert_eq!((state.active, state.queued, state.waiting), (0, 0, 0));
    assert_eq!((state.pending_flags, state.inflight), (0, false));
}

/// Enters on another thread, and leaves.
fn entering(kit: &Arc<DexKit>, flags: u32) -> std::thread::JoinHandle<()> {
    let kit = kit.clone();
    std::thread::spawn(move || drop(kit.enter_query(flags)))
}

/// Runs `task` on the engine's pool for an entered query.
fn on_pool(guard: &QueryGuard<'_>, task: impl Fn() + Sync) {
    let exec = guard.executor(next_query_id(), QueryPriority::Normal);
    run_all(&*exec, vec![&task]);
}

// ---- the limit -------------------------------------------------------------------------------

/// 4 threads run a query each. Without a limit all 4 meet inside. With `max = 1` whoever is
/// inside is there alone, with all others queued.
#[test]
fn max_concurrent_one_serializes_queries() {
    timeboxed(|| {
        let kit = DexKit::new();
        kit.set_thread_num(4);
        let barrier = Barrier::new(4);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    on_pool(&kit.enter_query(0), || {
                        barrier.wait();
                    })
                });
            }
        });
        kit.set_max_concurrent_queries(1);
        let (inside, left) = (AtomicUsize::new(0), AtomicUsize::new(4));
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    let guard = kit.enter_query(0);
                    on_pool(&guard, || {
                        assert_eq!(inside.fetch_add(1, Ordering::SeqCst), 0);
                        let others = left.fetch_sub(1, Ordering::SeqCst) - 1;
                        until("the others queue", || queued(&kit) == others);
                        assert_eq!(active(&kit), 1);
                        assert_eq!(inside.fetch_sub(1, Ordering::SeqCst), 1);
                    });
                });
            }
        });
        assert_idle(&kit);
    });
}

#[test]
fn a_limit_of_two_admits_two() {
    timeboxed(|| {
        let kit = Arc::new(DexKit::new());
        kit.set_max_concurrent_queries(2);
        let first = kit.enter_query(0);
        let second = kit.enter_query(0);
        let third = entering(&kit, 0);
        until("the third queues", || queued(&kit) == 1);
        assert_eq!(active(&kit), 2);
        drop(first);
        third.join().unwrap();
        drop(second);
        assert_idle(&kit);
    });
}

/// Waiting queries enter in the order they came, also one that comes while others leave.
#[test]
fn admission_is_fifo() {
    timeboxed(|| {
        let kit = DexKit::new();
        kit.set_max_concurrent_queries(1);
        let order = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            let holder = kit.enter_query(0);
            for i in 0..8 {
                let (kit, order) = (&kit, &order);
                s.spawn(move || {
                    let _guard = kit.enter_query(0);
                    order.lock().unwrap().push(i);
                    if i == 0 {
                        s.spawn(move || {
                            let _guard = kit.enter_query(0);
                            order.lock().unwrap().push(8);
                        });
                        until("the late one queues", || queued(kit) == 8);
                    }
                });
                until("it queues", || queued(kit) == i + 1);
            }
            drop(holder);
        });
        assert_eq!(*order.lock().unwrap(), (0..9).collect::<Vec<_>>());
        assert_idle(&kit);
    });
}

/// Raising or removing the limit admits who waits, without anyone leaving.
#[test]
fn waiters_see_a_changed_limit() {
    timeboxed(|| {
        for limit in [3, 0] {
            let kit = DexKit::new();
            kit.set_max_concurrent_queries(1);
            let (inside, go) = (Barrier::new(3), Barrier::new(3));
            std::thread::scope(|s| {
                let _holder = kit.enter_query(0);
                for _ in 0..2 {
                    s.spawn(|| {
                        let _guard = kit.enter_query(0);
                        inside.wait();
                        go.wait();
                    });
                }
                until("both queue", || queued(&kit) == 2);
                kit.set_max_concurrent_queries(limit);
                inside.wait();
                assert_eq!((active(&kit), queued(&kit)), (3, 0));
                go.wait();
            });
            assert_idle(&kit);
        }
    });
}

/// A limit lowered below what runs holds back new queries until enough have left.
#[test]
fn a_lowered_limit_applies_to_the_next_query() {
    timeboxed(|| {
        let kit = Arc::new(DexKit::new());
        kit.set_max_concurrent_queries(3);
        let first = kit.enter_query(0);
        let second = kit.enter_query(0);
        kit.set_max_concurrent_queries(1);
        let third = entering(&kit, 0);
        until("it queues", || queued(&kit) == 1);
        drop(first);
        assert_eq!((active(&kit), queued(&kit)), (1, 1));
        until("it waits again", || waiting(&kit) == 1);
        drop(second);
        third.join().unwrap();
        assert_idle(&kit);
    });
}

#[test]
fn a_panic_in_a_query_releases_its_slot() {
    timeboxed(|| {
        let kit = Arc::new(DexKit::new());
        kit.set_max_concurrent_queries(1);
        for on_worker in [true, false] {
            let query = || {
                let guard = kit.enter_query(0);
                if on_worker {
                    on_pool(&guard, || panic!("injected"));
                }
                panic!("injected");
            };
            assert!(catch_unwind(AssertUnwindSafe(query)).is_err());
            assert_idle(&kit);
            entering(&kit, 0).join().unwrap();
        }
    });
}

/// A waiting query gets in when the running one panics.
#[test]
fn a_panic_in_a_query_wakes_the_next() {
    timeboxed(|| {
        let kit = Arc::new(DexKit::new());
        kit.set_max_concurrent_queries(1);
        let mut next = None;
        let query = || {
            let _guard = kit.enter_query(0);
            next = Some(entering(&kit, 0));
            until("it queues", || queued(&kit) == 1);
            panic!("injected");
        };
        assert!(catch_unwind(AssertUnwindSafe(query)).is_err());
        next.expect("it was started").join().unwrap();
        assert_idle(&kit);
    });
}

/// No query or getter enters twice: each runs alone at `max = 1`, cold and warm.
#[test]
fn every_operation_enters_once() {
    timeboxed(|| {
        for warm in [false, true] {
            let kit = DexKit::open(&demo_path(), 0).expect("demo.apk opens");
            kit.set_max_concurrent_queries(1);
            if warm {
                kit.init_full_cache().unwrap();
            }
            let id = 1;
            let descriptor = kit.dex_item(0).unwrap().type_name(0).to_vec();
            let _ = kit.get_class_data(&descriptor);
            let _ = kit.get_method_data(b"La;->a()V");
            let _ = kit.get_field_data(b"La;->a:I");
            let _ = kit.get_class_by_ids(&[id]);
            let _ = kit.get_method_by_ids(&[id]);
            let _ = kit.get_field_by_ids(&[id]);
            let _ = kit.get_class_annotations(id);
            let _ = kit.get_field_annotations(id);
            let _ = kit.get_method_annotations(id);
            let _ = kit.get_parameter_annotations(id);
            let _ = kit.get_parameter_names(id);
            let _ = kit.get_method_op_codes(id);
            let _ = kit.get_using_strings(id);
            let _ = kit.get_using_numbers(id);
            let _ = kit.get_using_fields(id);
            let _ = kit.get_call_methods(id);
            let _ = kit.get_invoke_methods(id);
            let _ = kit.field_get_methods(id);
            let _ = kit.field_put_methods(id);
            let mut b = FlatBufferBuilder::new();
            let q = FindClass::create(&mut b, &FindClassArgs::default());
            b.finish(q, None);
            kit.find_class(root::<FindClass>(b.finished_data()).unwrap())
                .unwrap();
            let mut b = FlatBufferBuilder::new();
            let q = FindMethod::create(&mut b, &FindMethodArgs::default());
            b.finish(q, None);
            kit.find_method(root::<FindMethod>(b.finished_data()).unwrap())
                .unwrap();
            let mut b = FlatBufferBuilder::new();
            let q = FindField::create(&mut b, &FindFieldArgs::default());
            b.finish(q, None);
            kit.find_field(root::<FindField>(b.finished_data()).unwrap())
                .unwrap();
            let mut b = FlatBufferBuilder::new();
            let matchers = b.create_vector::<flatbuffers::WIPOffset<BatchUsingStringsMatcher>>(&[]);
            let args = BatchFindClassUsingStringsArgs {
                matchers: Some(matchers),
                ..Default::default()
            };
            let q = BatchFindClassUsingStrings::create(&mut b, &args);
            b.finish(q, None);
            kit.batch_find_class_using_strings(
                root::<BatchFindClassUsingStrings>(b.finished_data()).unwrap(),
            )
            .unwrap();
            let mut b = FlatBufferBuilder::new();
            let matchers = b.create_vector::<flatbuffers::WIPOffset<BatchUsingStringsMatcher>>(&[]);
            let args = BatchFindMethodUsingStringsArgs {
                matchers: Some(matchers),
                ..Default::default()
            };
            let q = BatchFindMethodUsingStrings::create(&mut b, &args);
            b.finish(q, None);
            kit.batch_find_method_using_strings(
                root::<BatchFindMethodUsingStrings>(b.finished_data()).unwrap(),
            )
            .unwrap();
            assert_idle(&kit);
        }
    });
}

// ---- warm-ups --------------------------------------------------------------------------------

/// 8 queries that need the same tables: one warm-up, for which the other 7 wait.
#[test]
fn concurrent_warmup_builds_once() {
    timeboxed(|| {
        let (kit, log) = logged_after(|kit| {
            until("the others wait", || waiting(kit) == 7);
            assert!(kit.admission().inflight);
            assert_eq!(active(kit), 0);
        });
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let guard = kit.enter_query(K_OP_SEQUENCE | K_RW_FIELD_METHOD);
                    assert!(guard.items()[0].method_op_seqs().is_some());
                });
            }
        });
        let flags = K_OP_SEQUENCE | K_RW_FIELD_METHOD | K_FIELD_IDENTITY | K_METHOD_USING_FIELD;
        assert_eq!(*log.lock().unwrap(), [flags]);
        assert_idle(&kit);
    });
}

/// Queries that wait to warm up share one warm-up, which runs once nothing is active.
#[test]
fn waiting_warmups_are_merged_and_wait_for_active_queries() {
    timeboxed(|| {
        let (kit, log) = logged();
        let holder = kit.enter_query(0);
        let first = entering(&kit, K_OP_SEQUENCE);
        until("it waits", || waiting(&kit) == 1);
        let second = entering(&kit, K_USING_NUMBER);
        until("it waits too", || waiting(&kit) == 2);
        // A pending warm-up holds back queries that need nothing.
        let third = entering(&kit, 0);
        until("it waits as well", || waiting(&kit) == 3);
        let state = kit.admission();
        assert_eq!(state.pending_flags, K_OP_SEQUENCE | K_USING_NUMBER);
        assert_eq!((state.active, state.inflight), (1, false));
        assert!(log.lock().unwrap().is_empty());
        drop(holder);
        for thread in [first, second, third] {
            thread.join().unwrap();
        }
        assert_eq!(*log.lock().unwrap(), [K_OP_SEQUENCE | K_USING_NUMBER]);
        assert_idle(&kit);
    });
}

/// A query whose tables are there enters while others run, without a warm-up.
#[test]
fn a_warm_query_does_not_wait() {
    timeboxed(|| {
        let (kit, log) = logged();
        drop(kit.enter_query(K_OP_SEQUENCE));
        let _holder = kit.enter_query(K_OP_SEQUENCE);
        entering(&kit, K_OP_SEQUENCE).join().unwrap();
        assert_eq!(*log.lock().unwrap(), [K_OP_SEQUENCE]);
    });
}

/// While a warm-up runs, nothing enters.
#[test]
fn an_inflight_warmup_blocks_entry() {
    timeboxed(|| {
        let (entered, running) = channel();
        let (go, wait) = channel::<()>();
        let wait = Mutex::new(wait);
        let kit = hooked(move |_| {
            entered.send(()).expect("the test waits");
            wait.lock().unwrap().recv_timeout(LIMIT).expect("a signal");
        });
        let warming = entering(&kit, K_OP_SEQUENCE);
        running.recv_timeout(LIMIT).expect("it warms up");
        let other = entering(&kit, 0);
        until("the other waits", || waiting(&kit) == 1);
        assert_eq!(active(&kit), 0);
        go.send(()).expect("it waits");
        warming.join().unwrap();
        other.join().unwrap();
        assert_idle(&kit);
    });
}

/// A query that waited for the warm-up another one ran enters although that one, and no longer
/// the barrier, is there. C++ may leave such a waiter asleep until no query is active.
#[test]
fn the_barrier_ends_with_the_warmup() {
    timeboxed(|| {
        // Who wakes first is not up to the test, so it tries often.
        for _ in 0..200 {
            let kit = Arc::new(DexKit::new());
            let holder = kit.enter_query(0);
            let meet = Arc::new(Barrier::new(2));
            let threads = [(); 2].map(|_| {
                let (kit, meet) = (kit.clone(), meet.clone());
                std::thread::spawn(move || {
                    let _guard = kit.enter_query(K_CALLER_METHOD);
                    meet.wait();
                })
            });
            until("both wait", || waiting(&kit) == 2);
            drop(holder);
            for thread in threads {
                thread.join().unwrap();
            }
        }
    });
}

#[test]
fn a_panicking_warmup_fails_its_query_and_wakes_the_others() {
    timeboxed(|| {
        let runs = Arc::new(AtomicUsize::new(0));
        let (count, kit_cell) = (runs.clone(), Arc::new(Mutex::new(std::sync::Weak::new())));
        let weak = kit_cell.clone();
        let kit = hooked(move |_| {
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                let kit: Arc<DexKit> = weak.lock().unwrap().upgrade().expect("alive");
                until("the others wait", || waiting(&kit) == 3);
                panic!("injected");
            }
        });
        *kit_cell.lock().unwrap() = Arc::downgrade(&kit);
        let threads = [(); 4].map(|_| entering(&kit, K_OP_SEQUENCE));
        let failed = threads.into_iter().filter_map(|t| t.join().err()).count();
        assert_eq!(failed, 1, "only the query that ran the first warm-up fails");
        assert_eq!(runs.load(Ordering::SeqCst), 2, "another one ran it again");
        assert_idle(&kit);
        drop(kit.enter_query(K_OP_SEQUENCE));
    });
}

/// A merged warm-up that panics fails the query that needs the panicking table, not the one
/// that happened to run it for both. Either may start waiting first, and the first waiter
/// mostly is the one that runs the warm-up.
#[test]
fn a_query_does_not_fail_of_a_warmup_it_does_not_need() {
    timeboxed(|| {
        for order in [
            [K_USING_NUMBER, K_OP_SEQUENCE],
            [K_OP_SEQUENCE, K_USING_NUMBER],
        ] {
            for _ in 0..50 {
                let kit = hooked(|flags| assert!(flags & K_USING_NUMBER == 0, "injected"));
                let holder = kit.enter_query(0);
                let mut queries = vec![];
                for flags in order {
                    queries.push((flags, entering(&kit, flags)));
                    until("it waits", || waiting(&kit) == queries.len());
                }
                queries.push((0, entering(&kit, 0)));
                until("all wait", || waiting(&kit) == 3);
                drop(holder);
                for (flags, query) in queries {
                    let failed = query.join().is_err();
                    assert_eq!(
                        failed,
                        flags == K_USING_NUMBER,
                        "{order:x?}, flags {flags:#x}"
                    );
                }
                assert_idle(&kit);
            }
        }
    });
}

/// A query that unwinds out of a warm-up while it has a ticket takes the ticket with it.
#[test]
fn a_panicking_warmup_gives_its_ticket_back() {
    timeboxed(|| {
        let fail = Arc::new(AtomicUsize::new(0));
        let failing = fail.clone();
        let kit = hooked(move |_| assert_eq!(failing.load(Ordering::SeqCst), 0, "injected"));
        kit.set_max_concurrent_queries(1);
        drop(kit.enter_query(K_OP_SEQUENCE));
        let holder = kit.enter_query(0);
        let queues = entering(&kit, K_OP_SEQUENCE);
        until("it queues", || queued(&kit) == 1);
        // It was warm, and is not when its turn comes.
        kit.add_dex_bytes(demo_dex()).unwrap();
        fail.store(1, Ordering::SeqCst);
        drop(holder);
        assert!(queues.join().is_err());
        assert_idle(&kit);
        entering(&kit, 0).join().unwrap();
        fail.store(0, Ordering::SeqCst);
        entering(&kit, K_OP_SEQUENCE).join().unwrap();
        assert_idle(&kit);
    });
}

// ---- adding dex files, the full cache --------------------------------------------------------

/// A dex file added while a query waits is searched, and warm, when the query enters; adding
/// does not wait for queries, nor does a running query see it.
#[test]
fn a_dex_added_while_a_query_waits_is_warm_when_it_enters() {
    timeboxed(|| {
        let (kit, log) = logged();
        kit.set_max_concurrent_queries(1);
        drop(kit.enter_query(K_OP_SEQUENCE));
        let holder = kit.enter_query(0);
        let waiter = {
            let kit = kit.clone();
            std::thread::spawn(move || {
                let guard = kit.enter_query(K_OP_SEQUENCE);
                let built = guard.items().iter().map(|i| i.method_op_seqs().is_some());
                assert_eq!(built.collect::<Vec<_>>(), [true, true]);
            })
        };
        until("it queues", || queued(&kit) == 1);
        kit.add_dex_bytes(demo_dex()).unwrap();
        assert_eq!((holder.items().len(), kit.dex_num()), (1, 2));
        drop(holder);
        waiter.join().unwrap();
        assert_eq!(*log.lock().unwrap(), [K_OP_SEQUENCE, K_OP_SEQUENCE]);
        assert_idle(&kit);
    });
}

/// The C++ core defines `ADD_DEX_AFTER_CROSS_BUILD` and never returns it (ruling R25): a dex
/// file added after a full warm-up is loaded, and warmed by the next one.
#[test]
fn full_cache_then_add_dex_loads_it() {
    timeboxed(|| {
        let (kit, log) = logged();
        kit.init_full_cache().unwrap();
        kit.init_full_cache().unwrap();
        assert_eq!(*log.lock().unwrap(), [u32::MAX]);
        kit.add_dex_bytes(demo_dex()).unwrap();
        assert_eq!(kit.dex_num(), 2);
        let full = !K_FIELD_IDENTITY;
        assert!(kit.dex_item(1).unwrap().need_init(full));
        kit.init_full_cache().unwrap();
        assert_eq!(*log.lock().unwrap(), [u32::MAX, u32::MAX]);
        for item in kit.dex_items() {
            assert!(!item.need_init(full));
            let cross = item.cross_ready_flags() & K_CROSS_REF_IDENTITY_FLAGS;
            assert_eq!(cross, K_CROSS_REF_IDENTITY_FLAGS);
        }
        let aggregates = K_CALLER_METHOD | K_RW_FIELD_METHOD;
        assert_eq!(kit.cross_ref_aggregate_flags() & aggregates, aggregates);
    });
}

#[test]
fn full_cache_of_an_empty_engine_returns() {
    timeboxed(|| {
        let kit = DexKit::new();
        kit.init_full_cache().unwrap();
        assert_idle(&kit);
    });
}
