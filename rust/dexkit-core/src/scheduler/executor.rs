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

//! The executor of one query on the shared pool (`SharedThreadPoolQueryExecutor` in
//! `query_executor.h`).

use std::any::Any;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use parking_lot::{Condvar, Mutex};

use super::task::{discard, packaged};
use super::{QueryPriority, SharedScheduler, Task, TaskHandle};
use crate::exec::{Executor, Job, SerialExecutor};
use crate::trace::QueryTrace;

/// `should_skip_task`.
pub type ShouldSkip = Arc<dyn Fn() -> bool + Send + Sync>;

/// A query attached to a pool, until it is dropped. Dropping activates the query, so what was
/// submitted runs even if nobody waits for it.
///
/// The find and batch queries make one without a `should_skip`, also for `find_first` (R38,
/// see [`crate::exec`]).
pub struct QueryExecutor {
    scheduler: Arc<SharedScheduler>,
    query_id: u64,
    should_skip: Option<ShouldSkip>,
    /// `submission_completed_`.
    activated: AtomicBool,
    trace: QueryTrace,
}

impl std::fmt::Debug for QueryExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryExecutor")
            .field("query_id", &self.query_id)
            .finish_non_exhaustive()
    }
}

impl QueryExecutor {
    /// Attaches query `query_id` (from [`crate::matcher::next_query_id`]; one executor per id).
    pub fn new(
        scheduler: Arc<SharedScheduler>,
        query_id: u64,
        priority: QueryPriority,
        should_skip: Option<ShouldSkip>,
    ) -> Self {
        scheduler.attach(query_id, priority);
        QueryExecutor {
            scheduler,
            query_id,
            should_skip,
            activated: AtomicBool::new(false),
            trace: QueryTrace::default(),
        }
    }

    /// Has `trace` measure the query. Called before anything is submitted.
    pub(crate) fn traced(mut self, trace: &QueryTrace) -> Self {
        #[cfg(feature = "internal-metrics")]
        self.scheduler.measure(self.query_id, trace.metrics());
        self.trace = trace.clone();
        self
    }

    pub fn query_id(&self) -> u64 {
        self.query_id
    }

    /// `SubmitQueryTask`: queues `task`, which runs once the query is activated. If
    /// `should_skip` says so when it would start, the result is `T::default()` instead.
    pub fn submit<T: Send + Default + 'static>(
        &self,
        task: impl FnOnce() -> T + Send + 'static,
    ) -> TaskHandle<T> {
        let should_skip = self.should_skip.clone();
        let (task, handle) = packaged(move || match should_skip {
            Some(skip) if skip() => T::default(),
            _ => task(),
        });
        self.scheduler.submit(self.query_id, task);
        handle
    }

    /// `OnSubmissionComplete`: the submitted tasks may run, and those submitted later.
    pub fn activate(&self) {
        if !self.activated.swap(true, Ordering::AcqRel) {
            self.scheduler.activate(self.query_id);
        }
    }
}

impl Drop for QueryExecutor {
    fn drop(&mut self) {
        self.activate();
        self.scheduler.detach(self.query_id);
    }
}

/// Counts the jobs of one `execute` call that still exist, and keeps the panic to re-raise.
#[derive(Default)]
struct Latch {
    state: Mutex<LatchState>,
    done: Condvar,
}

#[derive(Default)]
struct LatchState {
    /// [`ErasedJob`]s that exist: queued, running or being dropped.
    live: usize,
    /// The panic of the first job (in submission order) that panicked.
    panic: Option<(usize, Box<dyn Any + Send>)>,
}

impl Latch {
    fn report(&self, index: usize, panic: Box<dyn Any + Send>) {
        let mut state = self.state.lock();
        let dropped = match &state.panic {
            Some((first, _)) if *first < index => Some(panic),
            _ => state.panic.replace((index, panic)).map(|(_, old)| old),
        };
        drop(state);
        dropped.into_iter().for_each(discard);
    }

    fn wait(&self) {
        let mut state = self.state.lock();
        while state.live != 0 {
            self.done.wait(&mut state);
        }
    }
}

/// A job whose `'scope` the types no longer show. Wherever it ends, run or dropped, its latch
/// is told, and only after the job with all it captured is gone.
struct ErasedJob {
    job: Option<Job<'static>>,
    index: usize,
    latch: Arc<Latch>,
}

impl ErasedJob {
    fn new(job: Job<'static>, index: usize, latch: &Arc<Latch>) -> Self {
        latch.state.lock().live += 1;
        ErasedJob {
            job: Some(job),
            index,
            latch: latch.clone(),
        }
    }

    fn end(&mut self, how: impl FnOnce(Job<'static>)) {
        if let Some(job) = self.job.take() {
            if let Err(panic) = catch_unwind(AssertUnwindSafe(|| how(job))) {
                self.latch.report(self.index, panic);
            }
        }
    }

    fn run(mut self) {
        self.end(|job| job());
    }
}

impl Drop for ErasedJob {
    fn drop(&mut self) {
        // Un-run, if it is still there.
        self.end(drop);
        let mut state = self.latch.state.lock();
        state.live -= 1;
        if state.live == 0 {
            self.latch.done.notify_all();
        }
    }
}

/// Keeps `execute` from leaving, by return or by unwinding, while one of its jobs exists.
struct WaitForJobs<'a> {
    exec: &'a QueryExecutor,
    latch: &'a Latch,
    /// Whether every job was submitted and the query activated, so each will run.
    activated: bool,
}

impl Drop for WaitForJobs<'_> {
    fn drop(&mut self) {
        if !self.activated {
            // Unwinding: what is queued may never be dispatched. Take it back and drop it.
            drop(self.exec.scheduler.withdraw(self.exec.query_id));
        }
        self.latch.wait();
    }
}

impl Executor for QueryExecutor {
    /// A hint for the tasks (`ShouldSkipTask`). `execute` runs every job whatever it says;
    /// [`run_all_skippable`](crate::exec::run_all_skippable) asks it when a task starts.
    fn should_skip(&self) -> bool {
        self.should_skip.as_ref().is_some_and(|skip| skip())
    }

    /// Runs the jobs on the pool's workers and returns when all have finished. Then re-raises
    /// the panic of the first job (in order) that panicked, the one a serial executor raises.
    ///
    /// Must not be called by a job of the same pool, which would wait for a worker while it
    /// occupies one. Debug builds panic, release builds run the jobs inline.
    fn execute<'scope>(&self, jobs: Vec<Job<'scope>>) {
        if self.scheduler.is_current() {
            debug_assert!(false, "nested execute on a pool by one of its own jobs");
            return SerialExecutor::new().execute(jobs);
        }
        if jobs.is_empty() {
            return;
        }
        let latch = Arc::new(Latch::default());
        // Declared before anything that holds an erased job, so it is dropped after them.
        let mut wait = WaitForJobs {
            exec: self,
            latch: &latch,
            activated: false,
        };
        let mut tasks = Vec::with_capacity(jobs.len());
        for (index, job) in jobs.into_iter().enumerate() {
            // SAFETY: only the lifetime bound of the trait object changes, so the layout and
            // the vtable are the same. What makes it sound is that this call does not leave,
            // by return or by unwinding, before the job is gone: it goes straight into an
            // `ErasedJob`, which counts in `latch` until after the job, with everything it
            // captured, was run or dropped; and `wait`, dropped on every path, blocks until
            // that count is 0. Until then the jobs' `'scope` borrows are alive, as `'scope`
            // outlives this call. (An `ErasedJob` that leaks makes the wait endless, which is
            // sound.)
            let job = unsafe { std::mem::transmute::<Job<'scope>, Job<'static>>(job) };
            let job = ErasedJob::new(job, index, &latch);
            tasks.push(Task::new(move || job.run()));
        }
        self.scheduler.submit_all(self.query_id, tasks);
        self.activate();
        wait.activated = true;
        self.trace.submission_completed();
        drop(wait);
        let panic = latch.state.lock().panic.take();
        if let Some((_, panic)) = panic {
            resume_unwind(panic);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matcher::next_query_id;
    use std::sync::atomic::AtomicUsize;

    /// While the captures of a job are dropped, its latch still counts it: whoever waits for the
    /// latch may free what they borrow. Of a job that is run, and of one that is dropped un-run.
    #[test]
    fn a_job_is_counted_until_its_captures_are_gone() {
        struct Spy {
            latch: Arc<Latch>,
            live_at_drop: Arc<AtomicUsize>,
        }
        impl Drop for Spy {
            fn drop(&mut self) {
                // Nothing of a job is dropped under the lock of the latch.
                let live = self.latch.state.try_lock().map_or(99, |state| state.live);
                self.live_at_drop.store(live, Ordering::SeqCst);
            }
        }
        for run in [false, true] {
            let latch = Arc::new(Latch::default());
            let live_at_drop = Arc::new(AtomicUsize::new(77));
            let spy = Spy {
                latch: latch.clone(),
                live_at_drop: live_at_drop.clone(),
            };
            let job = ErasedJob::new(Box::new(move || drop(spy)), 0, &latch);
            assert_eq!(live_at_drop.load(Ordering::SeqCst), 77);
            match run {
                true => job.run(),
                false => drop(job),
            }
            assert_eq!(live_at_drop.load(Ordering::SeqCst), 1, "run: {run}");
            assert_eq!(latch.state.lock().live, 0);
        }
    }

    /// What `execute` does if it unwinds between two submissions: the queued jobs, which no
    /// activation will start, are taken back and dropped, the others are dropped too, and
    /// nothing blocks.
    #[test]
    fn unwinding_while_submitting_takes_the_jobs_back() {
        struct Counted(Arc<AtomicUsize>);
        impl Drop for Counted {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let pool = SharedScheduler::new(2);
        let exec = QueryExecutor::new(pool, next_query_id(), QueryPriority::Normal, None);
        let (ran, dropped) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let result = catch_unwind(AssertUnwindSafe(|| {
            let latch = Arc::new(Latch::default());
            let _wait = WaitForJobs {
                exec: &exec,
                latch: &latch,
                activated: false,
            };
            let mut tasks: Vec<Task> = (0..5)
                .map(|index| {
                    let (ran, counted) = (ran.clone(), Counted(dropped.clone()));
                    let job = Box::new(move || {
                        let _counted = counted;
                        ran.fetch_add(1, Ordering::SeqCst);
                    });
                    let job = ErasedJob::new(job, index, &latch);
                    Task::new(move || job.run())
                })
                .collect();
            exec.scheduler.submit_all(exec.query_id, tasks.split_off(2));
            panic!("between two submissions");
        }));
        assert!(result.is_err());
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        assert_eq!(dropped.load(Ordering::SeqCst), 5);
    }
}
