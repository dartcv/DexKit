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
//! Internal metrics (feature `internal-metrics`, `DEXKIT_ENABLE_INTERNAL_METRICS` in C++):
//! counters of the scheduler (`query_scheduler.h`) and, while they are turned on, of every
//! query (`query_context.h`).
//!
//! Counters are taken at the same points as in C++. What differs: a `find_first` query may
//! complete other tasks than in C++, where any match skips the tasks that did not start (R38).
//! Times are nanoseconds since the query began; -1 is "did not happen".

use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;

use crate::dexkit::DexKit;
use crate::scheduler::QueryPriority;
pub use crate::trace::QueryKind;

/// `kQueryMetricsHistoryCapacity`.
pub const QUERY_METRICS_HISTORY_CAPACITY: usize = 256;

/// Counters of a pool since it was made or they were reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuerySchedulerMetricsSnapshot {
    pub share_count_syncs: usize,
    pub share_count_changes: usize,
    pub budget_rebalances: usize,
    pub runnable_queue_rebuilds: usize,
    pub refill_rounds: usize,
    pub dispatched_tasks: usize,
    pub base_dispatched_tasks: usize,
    pub bonus_dispatched_tasks: usize,
    pub max_total_in_flight: usize,
    pub max_visible_query_share_count: usize,
    pub max_runnable_queue_size: usize,
}

/// What was measured of one query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryMetricsSnapshot {
    pub submitted_tasks: u32,
    pub dispatched_tasks: u32,
    pub base_dispatched_tasks: u32,
    pub bonus_dispatched_tasks: u32,
    pub completed_tasks: u32,
    pub max_in_flight: u32,
    pub max_query_share_count: u32,
    pub first_dispatch_delay_ns: i64,
    pub first_bonus_dispatch_delay_ns: i64,
    pub first_task_start_delay_ns: i64,
    pub last_task_finish_delay_ns: i64,
    pub task_runtime_total_ns: i64,
    pub task_runtime_max_ns: i64,
    pub preprocess_completed_ns: i64,
    pub submission_completed_ns: i64,
    pub workers_completed_ns: i64,
    pub completed_ns: i64,
}

impl Default for QueryMetricsSnapshot {
    fn default() -> Self {
        QueryMetricsSnapshot {
            submitted_tasks: 0,
            dispatched_tasks: 0,
            base_dispatched_tasks: 0,
            bonus_dispatched_tasks: 0,
            completed_tasks: 0,
            max_in_flight: 0,
            max_query_share_count: 0,
            first_dispatch_delay_ns: -1,
            first_bonus_dispatch_delay_ns: -1,
            first_task_start_delay_ns: -1,
            last_task_finish_delay_ns: -1,
            task_runtime_total_ns: 0,
            task_runtime_max_ns: 0,
            preprocess_completed_ns: -1,
            submission_completed_ns: -1,
            workers_completed_ns: -1,
            completed_ns: -1,
        }
    }
}

/// One query of the history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryMetricsRecord {
    pub kind: QueryKind,
    pub priority: QueryPriority,
    pub metrics: QueryMetricsSnapshot,
}

/// The newest [`QUERY_METRICS_HISTORY_CAPACITY`] measured queries, oldest first, and how many
/// older ones were dropped.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryMetricsHistorySnapshot {
    pub dropped_records: u64,
    pub records: Vec<QueryMetricsRecord>,
}

thread_local! {
    /// `last_query_metrics_snapshot_`: of the last query this thread asked for, on any engine.
    static LAST: Cell<QueryMetricsSnapshot> = Cell::new(QueryMetricsSnapshot::default());
}

pub(crate) fn publish_last(snapshot: QueryMetricsSnapshot) {
    LAST.set(snapshot);
}

/// `QueryMetrics`: the counters of a running query.
pub(crate) struct QueryMetrics {
    created_at: Instant,
    submitted_tasks: AtomicU32,
    dispatched_tasks: AtomicU32,
    base_dispatched_tasks: AtomicU32,
    bonus_dispatched_tasks: AtomicU32,
    completed_tasks: AtomicU32,
    max_in_flight: AtomicU32,
    max_query_share_count: AtomicU32,
    first_dispatch_delay_ns: AtomicI64,
    first_bonus_dispatch_delay_ns: AtomicI64,
    first_task_start_delay_ns: AtomicI64,
    last_task_finish_delay_ns: AtomicI64,
    task_runtime_total_ns: AtomicI64,
    task_runtime_max_ns: AtomicI64,
    preprocess_completed_ns: AtomicI64,
    submission_completed_ns: AtomicI64,
    workers_completed_ns: AtomicI64,
    completed_ns: AtomicI64,
}

fn ns(from: Instant, to: Instant) -> i64 {
    i64::try_from(to.saturating_duration_since(from).as_nanos()).unwrap_or(i64::MAX)
}

/// `StoreTimestampIfUnset`.
fn store_if_unset(target: &AtomicI64, value: i64) {
    let _ = target.compare_exchange(-1, value, Ordering::AcqRel, Ordering::Relaxed);
}

impl QueryMetrics {
    pub(crate) fn new() -> Self {
        let unset = || AtomicI64::new(-1);
        QueryMetrics {
            created_at: Instant::now(),
            submitted_tasks: AtomicU32::new(0),
            dispatched_tasks: AtomicU32::new(0),
            base_dispatched_tasks: AtomicU32::new(0),
            bonus_dispatched_tasks: AtomicU32::new(0),
            completed_tasks: AtomicU32::new(0),
            max_in_flight: AtomicU32::new(0),
            max_query_share_count: AtomicU32::new(0),
            first_dispatch_delay_ns: unset(),
            first_bonus_dispatch_delay_ns: unset(),
            first_task_start_delay_ns: unset(),
            last_task_finish_delay_ns: unset(),
            task_runtime_total_ns: AtomicI64::new(0),
            task_runtime_max_ns: AtomicI64::new(0),
            preprocess_completed_ns: unset(),
            submission_completed_ns: unset(),
            workers_completed_ns: unset(),
            completed_ns: unset(),
        }
    }

    fn relative_now_ns(&self) -> i64 {
        ns(self.created_at, Instant::now())
    }

    pub(crate) fn mark_preprocess_completed(&self) {
        store_if_unset(&self.preprocess_completed_ns, self.relative_now_ns());
    }

    pub(crate) fn mark_submission_completed(&self) {
        store_if_unset(&self.submission_completed_ns, self.relative_now_ns());
    }

    pub(crate) fn mark_workers_completed(&self) {
        store_if_unset(&self.workers_completed_ns, self.relative_now_ns());
    }

    pub(crate) fn mark_completed(&self) {
        store_if_unset(&self.completed_ns, self.relative_now_ns());
    }

    pub(crate) fn mark_task_submitted(&self) {
        self.submitted_tasks.fetch_add(1, Ordering::Relaxed);
    }

    /// `MarkTaskDispatched`. Called under the lock of the pool.
    pub(crate) fn mark_task_dispatched(&self, bonus: bool, in_flight: usize, share_count: usize) {
        self.dispatched_tasks.fetch_add(1, Ordering::Relaxed);
        let by_phase = match bonus {
            true => &self.bonus_dispatched_tasks,
            false => &self.base_dispatched_tasks,
        };
        by_phase.fetch_add(1, Ordering::Relaxed);
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        self.max_in_flight
            .fetch_max(count(in_flight), Ordering::Relaxed);
        self.max_query_share_count
            .fetch_max(count(share_count), Ordering::Relaxed);
        let delay = self.relative_now_ns();
        store_if_unset(&self.first_dispatch_delay_ns, delay);
        if bonus {
            store_if_unset(&self.first_bonus_dispatch_delay_ns, delay);
        }
    }

    /// `TaskExecutionScope` around `task`, and `MarkTaskCompleted` unless it panics.
    pub(crate) fn run_task<R>(&self, task: impl FnOnce() -> R) -> R {
        struct Scope<'a>(&'a QueryMetrics, Instant);
        impl Drop for Scope<'_> {
            fn drop(&mut self) {
                let Scope(metrics, start) = self;
                let finish = Instant::now();
                let runtime = ns(*start, finish);
                metrics
                    .task_runtime_total_ns
                    .fetch_add(runtime, Ordering::Relaxed);
                metrics
                    .task_runtime_max_ns
                    .fetch_max(runtime, Ordering::Relaxed);
                metrics
                    .last_task_finish_delay_ns
                    .fetch_max(ns(metrics.created_at, finish), Ordering::Relaxed);
            }
        }
        let start = Instant::now();
        let _scope = Scope(self, start);
        // `UpdateMinOrSet`.
        let delay = ns(self.created_at, start);
        let first = &self.first_task_start_delay_ns;
        let mut old = first.load(Ordering::Relaxed);
        while old < 0 || delay < old {
            match first.compare_exchange_weak(old, delay, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(now) => old = now,
            }
        }
        let result = task();
        self.completed_tasks.fetch_add(1, Ordering::Relaxed);
        result
    }

    /// `SnapshotMetrics`.
    pub(crate) fn snapshot(&self) -> QueryMetricsSnapshot {
        let count = |n: &AtomicU32| n.load(Ordering::Relaxed);
        let time = |n: &AtomicI64| n.load(Ordering::Relaxed);
        QueryMetricsSnapshot {
            submitted_tasks: count(&self.submitted_tasks),
            dispatched_tasks: count(&self.dispatched_tasks),
            base_dispatched_tasks: count(&self.base_dispatched_tasks),
            bonus_dispatched_tasks: count(&self.bonus_dispatched_tasks),
            completed_tasks: count(&self.completed_tasks),
            max_in_flight: count(&self.max_in_flight),
            max_query_share_count: count(&self.max_query_share_count),
            first_dispatch_delay_ns: time(&self.first_dispatch_delay_ns),
            first_bonus_dispatch_delay_ns: time(&self.first_bonus_dispatch_delay_ns),
            first_task_start_delay_ns: time(&self.first_task_start_delay_ns),
            last_task_finish_delay_ns: time(&self.last_task_finish_delay_ns),
            task_runtime_total_ns: time(&self.task_runtime_total_ns),
            task_runtime_max_ns: time(&self.task_runtime_max_ns),
            preprocess_completed_ns: time(&self.preprocess_completed_ns),
            submission_completed_ns: time(&self.submission_completed_ns),
            workers_completed_ns: time(&self.workers_completed_ns),
            completed_ns: time(&self.completed_ns),
        }
    }
}

#[derive(Default)]
struct History {
    records: VecDeque<QueryMetricsRecord>,
    dropped: u64,
}

/// The metrics of an engine.
#[derive(Default)]
pub(crate) struct EngineMetrics {
    enabled: AtomicBool,
    history: Mutex<History>,
}

impl EngineMetrics {
    pub(crate) fn begin(&self) -> Option<Arc<QueryMetrics>> {
        let enabled = self.enabled.load(Ordering::Acquire);
        enabled.then(|| Arc::new(QueryMetrics::new()))
    }

    /// `RecordQueryMetrics`.
    pub(crate) fn record(
        &self,
        kind: QueryKind,
        priority: QueryPriority,
        metrics: QueryMetricsSnapshot,
    ) {
        let mut history = self.history.lock();
        if history.records.len() >= QUERY_METRICS_HISTORY_CAPACITY {
            history.records.pop_front();
            history.dropped += 1;
        }
        history.records.push_back(QueryMetricsRecord {
            kind,
            priority,
            metrics,
        });
    }

    fn reset_history(&self) {
        let old = std::mem::take(&mut *self.history.lock());
        drop(old);
    }
}

impl DexKit {
    /// `SetQueryMetricsEnabled`: off at first. Turning it off empties the history. A query that
    /// runs goes on as it began.
    pub fn set_query_metrics_enabled(&self, enabled: bool) {
        self.metrics().enabled.store(enabled, Ordering::Release);
        if !enabled {
            self.metrics().reset_history();
        }
    }

    /// `GetQuerySchedulerMetricsSnapshot`: zeros while there is no pool.
    pub fn query_scheduler_metrics_snapshot(&self) -> QuerySchedulerMetricsSnapshot {
        let pool = self.current_query_pool();
        pool.map_or_else(Default::default, |pool| pool.metrics_snapshot())
    }

    /// `ResetQuerySchedulerMetrics`.
    pub fn reset_query_scheduler_metrics(&self) {
        if let Some(pool) = self.current_query_pool() {
            pool.reset_metrics();
        }
    }

    /// `GetLastQueryMetricsSnapshot`: of the last query that the calling thread asked for, on
    /// any engine; the default if it was not measured.
    pub fn last_query_metrics_snapshot() -> QueryMetricsSnapshot {
        LAST.get()
    }

    /// `GetQueryMetricsHistorySnapshot`.
    pub fn query_metrics_history_snapshot(&self) -> QueryMetricsHistorySnapshot {
        let history = self.metrics().history.lock();
        QueryMetricsHistorySnapshot {
            dropped_records: history.dropped,
            records: history.records.iter().copied().collect(),
        }
    }

    /// `ResetQueryMetricsHistory`.
    pub fn reset_query_metrics_history(&self) {
        self.metrics().reset_history();
    }
}
