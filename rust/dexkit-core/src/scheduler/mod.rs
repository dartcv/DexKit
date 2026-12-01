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

//! The shared query pool: a port of `QueryScheduler` (`query_scheduler.h`) and its
//! `ThreadPool`, and of the query executor (`query_executor.h`).
//!
//! Every engine has one pool of `thread_num` workers, which all of its queries share
//! ([`DexKit`](crate::DexKit) makes it when a query first needs it). `state` decides which task
//! runs next, `executor` is what a query runs its tasks on, `task` is what is queued.
//!
//! # Locks
//!
//! A pool has one lock, around the dispatch state and the queue of dispatched tasks. No task,
//! predicate or destructor of a task runs under it, and it is the only lock that attaching,
//! submitting, activating and detaching take. The engine's lock around its current pool is held
//! to look the pool up or to create it, and a task needs neither.
//!
//! # Life of the workers
//!
//! A worker owns the shared part of the pool, not the [`SharedScheduler`] itself, whose last
//! drop tells the workers to leave once everything dispatched and activated has run, and joins
//! them. A pool worker (of this or another pool) that drops it does not join, as it would wait
//! for itself or for a worker that waits for it; the workers then leave on their own.
//!
//! # Worker caches
//!
//! The matcher cache of a worker (`matcher::cache`) belongs to one query. A worker drops its
//! entries before it runs a task of another query, and before it waits for work: an idle pool
//! holds nothing of any query. Binding to the new query's id resets the cache as well, so a
//! value cannot cross queries even for a task that binds it itself.

mod executor;
mod state;
mod task;

use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::Arc;
use std::thread::JoinHandle;

use parking_lot::{Condvar, Mutex, MutexGuard};

pub use executor::{QueryExecutor, ShouldSkip};
pub(crate) use task::discard;
pub use task::{Task, TaskHandle};

use crate::exec::WORKER_STACK_SIZE;
use crate::matcher::detach_worker_cache;
use state::{DispatchTask, SchedulerState};

/// `QueryPriority` (`query_context.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum QueryPriority {
    #[default]
    Normal = 0,
    /// `find_first` queries: one more task than their share in every round.
    LatencySensitive = 1,
}

/// The most workers a pool starts. C++ has no limit, and dies of `std::system_error` when the
/// system has one; results do not depend on the number of workers.
const MAX_WORKERS: usize = 1024;

struct PoolState {
    dispatch: SchedulerState<Task>,
    /// Dispatched tasks that no worker took yet, oldest first.
    ready: VecDeque<DispatchTask<Task>>,
    stop: bool,
}

struct Shared {
    state: Mutex<PoolState>,
    /// Signalled for every task that becomes ready, and when the workers shall leave.
    work: Condvar,
}

thread_local! {
    /// The pool this thread runs tasks of (its address), and the worker id there.
    static CURRENT: Cell<Option<(*const Shared, usize)>> = const { Cell::new(None) };
}

/// The id of the pool worker running this thread, less than its pool's thread count.
pub fn current_worker() -> Option<usize> {
    CURRENT.get().map(|(_, id)| id)
}

impl Shared {
    /// Runs `change` on the state, and wakes a worker for every task it made ready.
    fn update<R>(
        &self,
        change: impl FnOnce(&mut SchedulerState<Task>, &mut VecDeque<DispatchTask<Task>>) -> R,
    ) -> R {
        let mut state = self.state.lock();
        let PoolState {
            dispatch, ready, ..
        } = &mut *state;
        let before = ready.len();
        let result = change(dispatch, ready);
        let added = ready.len() - before;
        drop(state);
        self.wake(added);
        result
    }

    fn wake(&self, count: usize) {
        for _ in 0..count {
            self.work.notify_one();
        }
    }

    /// `OnTaskFinished`. The caller goes on to take a task itself, so it wakes one fewer.
    fn finished<'a>(&'a self, query_id: u64) -> MutexGuard<'a, PoolState> {
        let mut state = self.state.lock();
        let PoolState {
            dispatch, ready, ..
        } = &mut *state;
        let before = ready.len();
        dispatch.task_finished(query_id, ready);
        let added = ready.len() - before;
        self.wake(added.saturating_sub(1));
        if state.stop && state.dispatch.total_in_flight() == 0 {
            self.work.notify_all();
        }
        state
    }

    /// What a worker does until its pool is dropped and everything dispatched has run.
    fn work(&self, id: usize) {
        CURRENT.set(Some((self, id)));
        // The query whose entries the matcher cache of this thread may hold.
        let mut cached = None;
        let mut state = self.state.lock();
        loop {
            if let Some(DispatchTask { query_id, task }) = state.ready.pop_front() {
                drop(state);
                if cached.is_some_and(|query| query != query_id) {
                    detach_worker_cache();
                }
                cached = Some(query_id);
                task.run();
                state = self.finished(query_id);
            } else if cached.take().is_some() {
                drop(state);
                detach_worker_cache();
                state = self.state.lock();
            } else if state.stop && state.dispatch.total_in_flight() == 0 {
                return;
            } else {
                self.work.wait(&mut state);
            }
        }
    }

    /// Runs what is ready on the calling thread: the workers of a pool that has none.
    fn work_inline(&self) {
        struct Leave(Option<(*const Shared, usize)>);
        impl Drop for Leave {
            fn drop(&mut self) {
                CURRENT.set(self.0);
            }
        }
        let _leave = Leave(CURRENT.replace(Some((self, 0))));
        let mut ran = false;
        let mut state = self.state.lock();
        while let Some(DispatchTask { query_id, task }) = state.ready.pop_front() {
            drop(state);
            detach_worker_cache();
            ran = true;
            task.run();
            state = self.finished(query_id);
        }
        drop(state);
        if ran {
            detach_worker_cache();
        }
    }
}

/// The pool the queries of one engine share (`QueryScheduler`). See the module docs.
pub struct SharedScheduler {
    shared: Arc<Shared>,
    /// Empty if no thread could be started: then the threads that submit run the tasks.
    workers: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for SharedScheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedScheduler")
            .field("workers", &self.workers.len())
            .finish_non_exhaustive()
    }
}

impl SharedScheduler {
    /// A pool of `threads` workers (at least 1). If the system does not start them all, the
    /// pool works with those it has, down to none.
    pub fn new(threads: u32) -> Arc<Self> {
        Self::start(threads, |worker| worker.spawn())
    }

    fn start(threads: u32, spawn: impl Fn(Worker) -> std::io::Result<JoinHandle<()>>) -> Arc<Self> {
        let threads = usize::try_from(threads).unwrap_or(MAX_WORKERS);
        let threads = threads.clamp(1, MAX_WORKERS);
        let shared = Arc::new(Shared {
            state: Mutex::new(PoolState {
                dispatch: SchedulerState::new(threads),
                ready: VecDeque::new(),
                stop: false,
            }),
            work: Condvar::new(),
        });
        let workers: Vec<_> = (0..threads)
            .map_while(|id| {
                let shared = shared.clone();
                spawn(Worker { shared, id }).ok()
            })
            .collect();
        if workers.len() < threads {
            shared.state.lock().dispatch = SchedulerState::new(workers.len());
        }
        Arc::new(SharedScheduler { shared, workers })
    }

    /// The number of workers; 0 if none could be started.
    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    /// Whether the calling thread runs a task of this pool.
    fn is_current(&self) -> bool {
        CURRENT
            .get()
            .is_some_and(|(pool, _)| std::ptr::eq(pool, &*self.shared))
    }

    fn update<R>(
        &self,
        change: impl FnOnce(&mut SchedulerState<Task>, &mut VecDeque<DispatchTask<Task>>) -> R,
    ) -> R {
        let result = self.shared.update(change);
        if self.workers.is_empty() && !self.is_current() {
            self.shared.work_inline();
        }
        result
    }

    /// `AttachQuery`: query `id` is about to submit tasks.
    pub fn attach(&self, id: u64, priority: QueryPriority) {
        self.update(|state, _| state.attach(id, priority));
    }

    /// The `query_context` of `AttachQuery`: the dispatches of query `id` count in `metrics`.
    #[cfg(feature = "internal-metrics")]
    fn measure(&self, id: u64, metrics: Option<Arc<crate::metrics::QueryMetrics>>) {
        self.shared.state.lock().dispatch.measure(id, metrics);
    }

    /// `GetMetricsSnapshot`.
    #[cfg(feature = "internal-metrics")]
    pub fn metrics_snapshot(&self) -> crate::metrics::QuerySchedulerMetricsSnapshot {
        self.shared.state.lock().dispatch.metrics
    }

    /// `ResetMetrics`.
    #[cfg(feature = "internal-metrics")]
    pub fn reset_metrics(&self) {
        self.shared.state.lock().dispatch.metrics = Default::default();
    }

    /// `Submit`: queues a task, which starts after [`activate`](Self::activate).
    pub fn submit(&self, id: u64, task: Task) {
        self.update(|state, ready| state.submit(id, task, ready));
    }

    /// Submits `tasks` in order.
    fn submit_all(&self, id: u64, tasks: Vec<Task>) {
        self.update(|state, ready| {
            for task in tasks {
                state.submit(id, task, ready);
            }
        });
    }

    /// `ActivateQuery`: the tasks of query `id` may start.
    pub fn activate(&self, id: u64) {
        self.update(|state, ready| state.activate(id, ready));
    }

    /// `DetachQuery`: query `id` is over. Tasks it activated still run.
    pub fn detach(&self, id: u64) {
        self.update(|state, ready| state.detach(id, ready));
    }

    /// Takes the tasks of query `id` that were not dispatched back.
    fn withdraw(&self, id: u64) -> VecDeque<Task> {
        self.update(|state, ready| state.withdraw(id, ready))
    }
}

impl Drop for SharedScheduler {
    fn drop(&mut self) {
        self.shared.state.lock().stop = true;
        self.shared.work.notify_all();
        if current_worker().is_some() {
            return;
        }
        for worker in self.workers.drain(..) {
            // A worker catches the panics of its tasks, so there is none to report.
            let _ = worker.join();
        }
    }
}

/// A worker to start.
struct Worker {
    shared: Arc<Shared>,
    id: usize,
}

impl Worker {
    fn spawn(self) -> std::io::Result<JoinHandle<()>> {
        std::thread::Builder::new()
            .name(format!("dexkit-query-{}", self.id))
            // An explicit size: `RUST_MIN_STACK` must not shrink the stack the matchers were
            // measured against.
            .stack_size(WORKER_STACK_SIZE)
            .spawn(move || self.shared.work(self.id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{run_all, Executor};
    use crate::matcher::{next_query_id, with_worker_cache, worker_cache_len};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{channel, Sender};
    use std::time::Duration;

    const LIMIT: Duration = Duration::from_secs(60);

    fn executor(pool: &Arc<SharedScheduler>) -> QueryExecutor {
        QueryExecutor::new(pool.clone(), next_query_id(), QueryPriority::Normal, None)
    }

    /// A pool of `threads` of which only `limit` can be started.
    fn starved(threads: u32, limit: usize) -> Arc<SharedScheduler> {
        SharedScheduler::start(threads, |worker| match worker.id < limit {
            true => worker.spawn(),
            false => Err(std::io::ErrorKind::WouldBlock.into()),
        })
    }

    #[test]
    fn queries_complete_if_threads_cannot_be_started() {
        for limit in [0, 1, 3] {
            let pool = starved(8, limit);
            assert_eq!(pool.worker_count(), limit);
            let shares = pool.shared.state.lock().dispatch.worker_count();
            assert_eq!(shares, limit.max(1));
            std::thread::scope(|s| {
                for query in 0..6usize {
                    let pool = &pool;
                    s.spawn(move || {
                        for round in 0..50 {
                            let exec = executor(pool);
                            let tasks = (0..30).map(|i| move || i + query).collect();
                            let got = run_all(&exec, tasks);
                            assert_eq!(got, (query..query + 30).collect::<Vec<_>>());
                            let handle = exec.submit(move || round);
                            exec.activate();
                            assert_eq!(handle.join(), round);
                        }
                    });
                }
            });
            assert_eq!(current_worker(), None);
            assert_eq!(worker_cache_len(), 0);
        }
    }

    #[test]
    fn a_pool_without_workers_contains_panics_and_detects_nesting() {
        let pool = starved(2, 0);
        let exec = executor(&pool);
        let ran = AtomicUsize::new(0);
        let tasks: Vec<_> = (0..10)
            .map(|i| {
                let ran = &ran;
                move || {
                    ran.fetch_add(1, Ordering::SeqCst);
                    assert!(i != 2, "injected");
                }
            })
            .collect();
        let run = || run_all(&exec, tasks);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).is_err());
        assert_eq!(ran.load(Ordering::SeqCst), 10);
        let seen = run_all(&exec, vec![|| pool.is_current()]);
        assert_eq!((seen, pool.is_current()), (vec![true], false));
    }

    /// A value that says when it is dropped.
    struct Cached(Sender<()>);

    impl Drop for Cached {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    fn cache(query_id: u64, dropped: Sender<()>) {
        let buf = [0u8; 16];
        with_worker_cache(query_id, &buf, |cache| {
            let scope = crate::matcher::CacheScope::OpCodes;
            cache.get_or_insert(scope, buf.as_ptr() as usize, || Cached(dropped));
        });
        assert_eq!(worker_cache_len(), 1);
    }

    /// The only worker goes from a task of one query straight to a task of another, which
    /// finds the cache empty before it binds it. Two tasks of one query share it.
    #[test]
    fn a_cached_value_does_not_reach_the_next_query() {
        let pool = SharedScheduler::new(1);
        let (a, b) = (next_query_id(), next_query_id());
        let first = QueryExecutor::new(pool.clone(), a, QueryPriority::Normal, None);
        let second = QueryExecutor::new(pool.clone(), b, QueryPriority::Normal, None);
        let (dropped, drops) = channel();
        let (go, wait) = channel::<()>();
        let fills = first.submit(move || {
            wait.recv_timeout(LIMIT).expect("the queries are queued");
            cache(a, dropped);
        });
        first.activate();
        // Queued while the first task runs, so the worker is never idle in between.
        let same = first.submit(worker_cache_len);
        let other = second.submit(worker_cache_len);
        second.activate();
        go.send(()).expect("the first task waits");
        fills.join();
        let seen = other.join();
        assert_eq!(seen, 0, "the other query sees the cache of the first");
        drops.recv_timeout(LIMIT).expect("the value was dropped");
        let _ = same.join();
    }

    /// An idle worker holds nothing, though its thread lives on.
    #[test]
    fn an_idle_worker_drops_the_cache() {
        let pool = SharedScheduler::new(1);
        let id = next_query_id();
        let exec = QueryExecutor::new(pool.clone(), id, QueryPriority::Normal, None);
        let (dropped, drops) = channel();
        let tasks: Vec<Box<dyn FnOnce() -> usize + Send>> = vec![
            Box::new(|| {
                cache(id, dropped);
                worker_cache_len()
            }),
            Box::new(worker_cache_len),
        ];
        // The second task of the query still finds what the first cached.
        assert_eq!(run_all(&exec, tasks), vec![1, 1]);
        drop(exec);
        drops
            .recv_timeout(LIMIT)
            .expect("the worker dropped it, without another query");
        assert_eq!(pool.worker_count(), 1);
    }

    #[test]
    fn withdrawn_tasks_are_accounted_for() {
        let pool = SharedScheduler::new(2);
        let exec = executor(&pool);
        let handles: Vec<TaskHandle<u32>> = (0..4).map(|i| exec.submit(move || i)).collect();
        let pending = pool.withdraw(exec.query_id());
        assert_eq!(pending.len(), 4);
        drop(pending);
        for handle in handles {
            let join = std::panic::AssertUnwindSafe(|| handle.join());
            assert!(std::panic::catch_unwind(join).is_err());
        }
        // The query goes on.
        assert_eq!(run_all(&exec, vec![|| 1, || 2]), vec![1, 2]);
        assert!(!exec.should_skip());
    }

    /// A dropped executor leaves no slot behind, whether it ran tasks, ran none, or had tasks
    /// that run only now.
    #[test]
    fn a_dropped_executor_detaches_its_query() {
        let pool = SharedScheduler::new(2);
        let slots = || pool.shared.state.lock().dispatch.slot_count();
        drop(executor(&pool));
        assert_eq!(slots(), 0, "nothing was submitted");
        let exec = executor(&pool);
        assert_eq!(slots(), 1);
        assert_eq!(run_all(&exec, vec![|| 1, || 2, || 3]), vec![1, 2, 3]);
        drop(exec);
        let exec = executor(&pool);
        let handles: Vec<TaskHandle<u32>> = (0..5).map(|i| exec.submit(move || i)).collect();
        drop(exec);
        for (i, handle) in handles.into_iter().enumerate() {
            assert_eq!(handle.join() as usize, i);
        }
        // A worker takes a task off the books after it has told its result.
        let start = std::time::Instant::now();
        while slots() != 0 {
            assert!(start.elapsed() < LIMIT, "{} slots are left", slots());
            std::thread::yield_now();
        }
    }

    #[test]
    fn workers_are_named_and_have_the_measured_stack() {
        let pool = SharedScheduler::new(1);
        let exec = executor(&pool);
        let name = run_all(
            &exec,
            vec![|| std::thread::current().name().map(String::from)],
        );
        assert_eq!(name, vec![Some("dexkit-query-0".to_owned())]);
        // There is room for what the deepest matchers take.
        fn use_stack(top: usize) -> usize {
            let block = std::hint::black_box([0u8; 1024]);
            let used = top.abs_diff(block.as_ptr() as usize);
            match used >= WORKER_STACK_SIZE / 2 {
                true => used,
                false => use_stack(top).max(std::hint::black_box(&block).len()),
            }
        }
        let used = run_all(&exec, vec![|| use_stack(&0u8 as *const u8 as usize)]);
        assert!(used[0] >= WORKER_STACK_SIZE / 2);
    }
}
