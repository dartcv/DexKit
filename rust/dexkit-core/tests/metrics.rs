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
//! The internal metrics of an engine, its queries and its pool. Counters only; of the times it
//! checks their order and whether they were taken.
#![cfg(feature = "internal-metrics")]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::Arc;

use dexkit_core::exec::{Executor, Job};
use dexkit_core::matcher::next_query_id;
use dexkit_core::metrics::*;
use dexkit_core::scheduler::QueryPriority;
use dexkit_core::schema::*;
use dexkit_core::DexKit;
use flatbuffers::{root, FlatBufferBuilder};

fn demo(threads: u32) -> DexKit {
    let apk = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk");
    let kit = DexKit::open(&apk, 0).expect("demo.apk opens");
    kit.set_thread_num(threads);
    kit
}

/// An engine that measures.
fn measured(threads: u32) -> DexKit {
    let kit = demo(threads);
    kit.set_query_metrics_enabled(true);
    kit
}

fn last() -> QueryMetricsSnapshot {
    DexKit::last_query_metrics_snapshot()
}

fn find_class(kit: &DexKit, find_first: bool) {
    let mut b = FlatBufferBuilder::new();
    let args = FindClassArgs {
        find_first,
        ..Default::default()
    };
    let query = FindClass::create(&mut b, &args);
    b.finish(query, None);
    let query = root::<FindClass>(b.finished_data()).expect("a query");
    kit.find_class(query).expect("it matches");
}

fn find_method(kit: &DexKit) {
    let mut b = FlatBufferBuilder::new();
    let query = FindMethod::create(&mut b, &FindMethodArgs::default());
    b.finish(query, None);
    let query = root::<FindMethod>(b.finished_data()).expect("a query");
    kit.find_method(query).expect("it matches");
}

fn find_field(kit: &DexKit) {
    let mut b = FlatBufferBuilder::new();
    let query = FindField::create(&mut b, &FindFieldArgs::default());
    b.finish(query, None);
    let query = root::<FindField>(b.finished_data()).expect("a query");
    kit.find_field(query).expect("it matches");
}

fn batch_find(kit: &DexKit, class: bool) {
    let mut b = FlatBufferBuilder::new();
    let none: [flatbuffers::WIPOffset<BatchUsingStringsMatcher>; 0] = [];
    let matchers = Some(b.create_vector(&none));
    if class {
        let args = BatchFindClassUsingStringsArgs {
            matchers,
            ..Default::default()
        };
        let query = BatchFindClassUsingStrings::create(&mut b, &args);
        b.finish(query, None);
        let query = root::<BatchFindClassUsingStrings>(b.finished_data()).expect("a query");
        kit.batch_find_class_using_strings(query)
            .expect("it answers");
    } else {
        let args = BatchFindMethodUsingStringsArgs {
            matchers,
            ..Default::default()
        };
        let query = BatchFindMethodUsingStrings::create(&mut b, &args);
        b.finish(query, None);
        let query = root::<BatchFindMethodUsingStrings>(b.finished_data()).expect("a query");
        kit.batch_find_method_using_strings(query)
            .expect("it answers");
    }
}

/// `FindClass` on the class of the demo app's first class_def, by its name: the fast path.
fn find_declared_class(kit: &DexKit) {
    let item = kit.dex_item(0).expect("a dex");
    let type_idx = item.class_def_types().next().expect("a class");
    let descriptor = String::from_utf8(item.type_name(type_idx).to_vec()).expect("ascii");
    let mut b = FlatBufferBuilder::new();
    let name = StringMatcherArgs {
        value: Some(b.create_string(&descriptor)),
        match_type: StringMatchType::Equal,
        ..Default::default()
    };
    let class_name = Some(StringMatcher::create(&mut b, &name));
    let args = ClassMatcherArgs {
        class_name,
        ..Default::default()
    };
    let matcher = Some(ClassMatcher::create(&mut b, &args));
    let args = FindClassArgs {
        matcher,
        ..Default::default()
    };
    let query = FindClass::create(&mut b, &args);
    b.finish(query, None);
    let query = root::<FindClass>(b.finished_data()).expect("a query");
    kit.find_class(query).expect("it matches");
}

/// How many tasks `FindClass` without a matcher has (`BATCH_SIZE / 2` class_defs each).
fn class_tasks(kit: &DexKit) -> u32 {
    let items = kit.dex_items();
    let tasks = items
        .iter()
        .map(|i| i.dex().class_defs().len().div_ceil(500));
    u32::try_from(tasks.sum::<usize>()).expect("few")
}

#[test]
fn a_query_is_counted_exactly() {
    for threads in [1, 4] {
        let kit = measured(threads);
        find_class(&kit, false);
        let m = last();
        let tasks = class_tasks(&kit);
        assert!(tasks > 0);
        let counts = (m.submitted_tasks, m.dispatched_tasks, m.completed_tasks);
        assert_eq!(counts, (tasks, tasks, tasks));
        assert_eq!(
            (m.base_dispatched_tasks, m.bonus_dispatched_tasks),
            (tasks, 0)
        );
        assert!((1..=threads).contains(&m.max_in_flight));
        assert_eq!(m.max_query_share_count, 1);
        let times = [
            0,
            m.preprocess_completed_ns,
            m.first_dispatch_delay_ns,
            m.submission_completed_ns,
            m.workers_completed_ns,
            m.completed_ns,
        ];
        assert!(times.is_sorted(), "{m:?}");
        let tasks = [
            m.first_dispatch_delay_ns,
            m.first_task_start_delay_ns,
            m.last_task_finish_delay_ns,
            m.workers_completed_ns,
        ];
        assert!(tasks.is_sorted(), "{m:?}");
        assert!(m.task_runtime_max_ns <= m.task_runtime_total_ns);
        assert_eq!(m.first_bonus_dispatch_delay_ns, -1);
        // The pool counted the same tasks.
        let pool = kit.query_scheduler_metrics_snapshot();
        assert_eq!(pool.dispatched_tasks, m.dispatched_tasks as usize);
        assert_eq!(pool.base_dispatched_tasks, pool.dispatched_tasks);
        assert_eq!(pool.max_visible_query_share_count, 1);
    }
}

/// A query on the fast path has no task, and every step of it is still marked.
#[test]
fn a_query_without_tasks_is_marked() {
    let kit = measured(2);
    find_declared_class(&kit);
    let m = last();
    assert_eq!((m.submitted_tasks, m.dispatched_tasks), (0, 0));
    assert_eq!(
        (m.first_dispatch_delay_ns, m.first_task_start_delay_ns),
        (-1, -1)
    );
    let times = [
        0,
        m.preprocess_completed_ns,
        m.submission_completed_ns,
        m.workers_completed_ns,
        m.completed_ns,
    ];
    assert!(times.is_sorted(), "{m:?}");
    assert_eq!(kit.query_scheduler_metrics_snapshot(), Default::default());
}

/// Nothing is measured unless it was turned on, and a query that is not measured leaves nothing
/// of the one before (`PublishSnapshotToCurrentThread` of a query that is not).
#[test]
fn metrics_are_off_until_turned_on() {
    let kit = demo(2);
    assert_eq!(last(), QueryMetricsSnapshot::default());
    find_class(&kit, false);
    assert_eq!(last(), QueryMetricsSnapshot::default());
    assert_eq!(kit.query_metrics_history_snapshot(), Default::default());
    // The pool counts always.
    assert!(kit.query_scheduler_metrics_snapshot().dispatched_tasks > 0);
    kit.set_query_metrics_enabled(true);
    find_class(&kit, false);
    assert!(last().submitted_tasks > 0);
    find_class(&demo(1), false);
    assert_eq!(last(), QueryMetricsSnapshot::default());
}

/// The last query is of the thread, whatever engine it asked; the history is of the engine,
/// whatever thread asked.
#[test]
fn last_is_per_thread_and_the_history_per_engine() {
    let (kit, other) = (measured(2), measured(2));
    find_class(&kit, false);
    std::thread::scope(|s| {
        s.spawn(|| {
            assert_eq!(last(), QueryMetricsSnapshot::default());
            find_method(&kit);
            assert!(last().submitted_tasks > 0);
        });
    });
    let mine = last();
    find_class(&other, false);
    assert_ne!(last(), mine);
    let history = kit.query_metrics_history_snapshot();
    assert_eq!(history.records.len(), 2);
    assert_eq!(history.records[0].metrics, mine);
    let history = other.query_metrics_history_snapshot();
    assert_eq!(history.records.len(), 1);
    assert_eq!(history.records[0].metrics, last());
}

#[test]
fn the_history_names_every_kind_and_priority() {
    let kit = measured(2);
    find_class(&kit, false);
    find_class(&kit, true);
    find_method(&kit);
    find_field(&kit);
    batch_find(&kit, true);
    batch_find(&kit, false);
    // Getters are not queries.
    let _ = kit.get_class_by_ids(&[0]);
    let history = kit.query_metrics_history_snapshot();
    let rows: Vec<_> = history
        .records
        .iter()
        .map(|r| (r.kind, r.priority))
        .collect();
    use QueryKind::*;
    use QueryPriority::*;
    assert_eq!(
        rows,
        [
            (FindClass, Normal),
            (FindClass, LatencySensitive),
            (FindMethod, Normal),
            (FindField, Normal),
            (BatchFindClassUsingStrings, Normal),
            (BatchFindMethodUsingStrings, Normal),
        ]
    );
    // One task per dex for a batch.
    let dexes = u32::try_from(kit.dex_num()).expect("few");
    for batch in &history.records[4..] {
        assert_eq!(batch.metrics.submitted_tasks, dexes);
        assert_eq!(batch.metrics.completed_tasks, dexes);
        assert!(batch.metrics.submission_completed_ns >= 0);
    }
    assert_eq!(history.records[5].metrics, last());
    assert_eq!(
        kit.query_metrics_history_snapshot(),
        history,
        "reading is free"
    );
}

/// The history keeps the newest 256 queries and counts the others.
#[test]
fn the_history_drops_its_oldest() {
    let kit = measured(1);
    find_method(&kit);
    for _ in 0..QUERY_METRICS_HISTORY_CAPACITY {
        find_declared_class(&kit);
    }
    let history = kit.query_metrics_history_snapshot();
    assert_eq!(history.dropped_records, 1);
    assert_eq!(history.records.len(), 256);
    assert!(history
        .records
        .iter()
        .all(|r| r.kind == QueryKind::FindClass));
    kit.reset_query_metrics_history();
    assert_eq!(kit.query_metrics_history_snapshot(), Default::default());
    find_method(&kit);
    assert_eq!(kit.query_metrics_history_snapshot().records.len(), 1);
    // Turning it off empties it, turning it on does not.
    kit.set_query_metrics_enabled(true);
    assert_eq!(kit.query_metrics_history_snapshot().records.len(), 1);
    kit.set_query_metrics_enabled(false);
    assert_eq!(kit.query_metrics_history_snapshot(), Default::default());
}

/// The counters of the pool go with it, and can be reset.
#[test]
fn the_pool_counts_until_it_is_reset() {
    let kit = measured(2);
    assert_eq!(kit.query_scheduler_metrics_snapshot(), Default::default());
    kit.reset_query_scheduler_metrics();
    find_class(&kit, false);
    let once = kit.query_scheduler_metrics_snapshot();
    assert!(once.dispatched_tasks > 0);
    find_class(&kit, false);
    let twice = kit.query_scheduler_metrics_snapshot();
    assert_eq!(twice.dispatched_tasks, 2 * once.dispatched_tasks);
    kit.reset_query_scheduler_metrics();
    let reset = kit.query_scheduler_metrics_snapshot();
    assert_eq!(reset.dispatched_tasks, 0);
    find_class(&kit, false);
    kit.set_thread_num(2);
    assert_eq!(kit.query_scheduler_metrics_snapshot(), Default::default());
}

/// What a query without tasks makes the pool count: the calls of C++ (`AttachQuery`,
/// `ActivateQuery` once, `DetachQuery`).
#[test]
fn the_calls_of_a_query_are_those_of_cpp() {
    let kit = demo(1);
    let guard = kit.enter_query(0);
    let exec = guard.executor(next_query_id(), QueryPriority::Normal);
    drop(exec);
    let counts = kit.query_scheduler_metrics_snapshot();
    assert_eq!((counts.share_count_syncs, counts.refill_rounds), (4, 2));
    assert_eq!(counts.max_visible_query_share_count, 1);
}

/// A query that panics has no answer, so nothing is published or recorded.
#[test]
fn a_query_that_panics_is_not_recorded() {
    struct Panics;
    impl Executor for Panics {
        fn should_skip(&self) -> bool {
            false
        }
        fn execute<'scope>(&self, _: Vec<Job<'scope>>) {
            panic!("injected");
        }
    }
    let kit = measured(1);
    find_class(&kit, false);
    let before = last();
    kit.set_test_executor(Some(Arc::new(Panics)));
    assert!(catch_unwind(AssertUnwindSafe(|| find_class(&kit, false))).is_err());
    assert_eq!(last(), before);
    assert_eq!(kit.query_metrics_history_snapshot().records.len(), 1);
}
