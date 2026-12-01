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

//! Task execution for queries (`IQueryExecutor` / `SubmitQueryTask` in
//! `query_executor.h`).
//!
//! Query code splits its work into tasks and calls [`run_all`], which hands
//! them to an [`Executor`] as type-erased [`Job`]s and returns their results
//! in submission order. Tasks may borrow query-local data: a job's lifetime
//! is the `'scope` of the `execute` call, which does not return before every
//! job has finished.
//!
//! # Executor contract
//!
//! An implementation of [`Executor::execute`] must:
//!
//! 1. Run every job exactly once. Jobs may run on any thread, in any order
//!    and concurrently with each other.
//! 2. Return only after every job has finished. If a job panics, keep that
//!    rule (every other job still finishes or is dropped before `execute`
//!    leaves), then propagate the panic to the caller.
//!
//! Rule 2 is what lets a thread pool run non-`'static` jobs soundly: a pool
//! that erases the `'scope` lifetime to queue a job on a long-lived worker
//! relies on `execute` outliving every job, exactly like
//! `std::thread::scope`.
//!
//! [`Executor::should_skip`] is the cancellation hint of `ShouldSkipTask`
//! (find-unique queries that stop early). It must be cheap and callable from
//! any thread. [`run_all`] itself never skips; tasks consult the hint, or use
//! [`run_all_skippable`], which mirrors `BuildPackagedQueryTask` by turning a
//! task that starts after the hint fires into `T::default()`.
//!
//! The find queries do not use the hint: `find_first` must return the first match in
//! submission order (R38), so `find.rs` skips a task itself, and only once an *earlier* one
//! matched. An executor that drops the tasks of a `find_first` query after any match, as the
//! C++ scheduler does, returns wrong rows.
//!
//! A job must not call `execute` on the executor running it: a bounded pool
//! may deadlock. [`SerialExecutor`] runs everything inline and allows it.
//!
//! # Implementations
//!
//! Queries run on [`QueryExecutor`](crate::scheduler::QueryExecutor), the shared pool of their
//! engine. Loading and table builds run on [`ScopedExecutor`], like the per-call `ThreadPool`s
//! of C++. A one-thread [`ScopedExecutor`] and tests use [`SerialExecutor`].

use parking_lot::Mutex;

/// A type-erased task borrowing data that lives for `'scope`.
pub type Job<'scope> = Box<dyn FnOnce() + Send + 'scope>;

/// Runs the tasks of one query. Object-safe; see the module docs for the
/// contract.
pub trait Executor: Sync {
    /// Whether remaining tasks should be skipped.
    fn should_skip(&self) -> bool;

    /// Runs every job and returns once all have finished.
    fn execute<'scope>(&self, jobs: Vec<Job<'scope>>);
}

impl<E: Executor + ?Sized> Executor for &E {
    fn should_skip(&self) -> bool {
        (**self).should_skip()
    }

    fn execute<'scope>(&self, jobs: Vec<Job<'scope>>) {
        (**self).execute(jobs);
    }
}

/// Runs `tasks` on `exec` and returns their results in submission order.
pub fn run_all<T: Send, F: FnOnce() -> T + Send>(exec: &dyn Executor, tasks: Vec<F>) -> Vec<T> {
    let mut slots: Vec<Option<T>> = Vec::with_capacity(tasks.len());
    slots.resize_with(tasks.len(), || None);
    let jobs: Vec<Job<'_>> = slots
        .iter_mut()
        .zip(tasks)
        .map(|(slot, task)| Box::new(move || *slot = Some(task())) as Job<'_>)
        .collect();
    exec.execute(jobs);
    slots
        .into_iter()
        .map(|slot| slot.expect("Executor::execute must run every job"))
        .collect()
}

/// [`run_all`], where a task that starts after `exec.should_skip()` turned
/// true yields `T::default()` instead of running (`BuildPackagedQueryTask`).
pub fn run_all_skippable<T: Send + Default, F: FnOnce() -> T + Send>(
    exec: &dyn Executor,
    tasks: Vec<F>,
) -> Vec<T> {
    let tasks: Vec<_> = tasks
        .into_iter()
        .map(|task| {
            move || {
                if exec.should_skip() {
                    T::default()
                } else {
                    task()
                }
            }
        })
        .collect();
    run_all(exec, tasks)
}

/// Runs every job inline on the calling thread, in order.
#[derive(Clone, Copy, Default)]
pub struct SerialExecutor<'a> {
    skip: Option<&'a (dyn Fn() -> bool + Sync)>,
}

impl SerialExecutor<'static> {
    /// An executor that never asks to skip.
    pub fn new() -> Self {
        SerialExecutor { skip: None }
    }
}

impl<'a> SerialExecutor<'a> {
    /// An executor whose [`Executor::should_skip`] is `skip`.
    pub fn with_skip(skip: &'a (dyn Fn() -> bool + Sync)) -> Self {
        SerialExecutor { skip: Some(skip) }
    }
}

impl Executor for SerialExecutor<'_> {
    fn should_skip(&self) -> bool {
        self.skip.is_some_and(|f| f())
    }

    fn execute<'scope>(&self, jobs: Vec<Job<'scope>>) {
        for job in jobs {
            job();
        }
    }
}

/// The stack of a worker of the query pool and of a [`ScopedExecutor`] helper thread: the std
/// default, fixed. The deepest
/// matchers the depth bound allows take about 330 KB in release builds and 1.7 MB in debug
/// builds (`matcher::stack_tests`).
pub const WORKER_STACK_SIZE: usize = 2 << 20;

/// Runs jobs on up to `threads` threads (the caller plus scoped helpers)
/// started for each `execute` call, like the per-call `ThreadPool` the C++
/// core uses to build dex caches. Never skips.
#[derive(Debug, Clone, Copy)]
pub struct ScopedExecutor {
    threads: usize,
}

impl ScopedExecutor {
    /// `threads == 0` behaves like 1.
    pub fn new(threads: usize) -> Self {
        ScopedExecutor {
            threads: threads.max(1),
        }
    }
}

impl Executor for ScopedExecutor {
    fn should_skip(&self) -> bool {
        false
    }

    fn execute<'scope>(&self, jobs: Vec<Job<'scope>>) {
        let workers = self.threads.min(jobs.len());
        if workers <= 1 {
            return SerialExecutor::new().execute(jobs);
        }
        let queue = Mutex::new(jobs.into_iter());
        let drain = || loop {
            // Take the next job and release the lock before running it.
            let job = queue.lock().next();
            match job {
                Some(job) => job(),
                None => break,
            }
        };
        // `scope` joins every helper and re-raises a panic only after all of
        // them finished, which is rule 2 of the contract.
        std::thread::scope(|s| {
            for _ in 1..workers {
                // An explicit size: `RUST_MIN_STACK` must not shrink the stack the matchers
                // were measured against. A failed spawn only reduces parallelism.
                let _ = std::thread::Builder::new()
                    .stack_size(WORKER_STACK_SIZE)
                    .spawn_scoped(s, drain);
            }
            drain();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn executor_is_object_safe() {
        let execs: [&dyn Executor; 2] = [&SerialExecutor::new(), &ScopedExecutor::new(3)];
        for exec in execs {
            let data = [1, 2, 3];
            let out = run_all(exec, data.iter().map(|x| move || x * 10).collect());
            assert_eq!(out, vec![10, 20, 30]);
        }
    }

    #[test]
    fn skippable_tasks_default_after_the_hint() {
        let stop = AtomicBool::new(false);
        let check = || stop.load(Ordering::SeqCst);
        let exec = SerialExecutor::with_skip(&check);
        let tasks: Vec<Box<dyn FnOnce() -> Vec<u32> + Send>> = vec![
            Box::new(|| vec![1]),
            Box::new(|| {
                stop.store(true, Ordering::SeqCst);
                vec![2]
            }),
            Box::new(|| vec![3]),
        ];
        assert_eq!(
            run_all_skippable(&exec, tasks),
            vec![vec![1], vec![2], vec![]]
        );
    }

    #[test]
    fn scoped_executor_finishes_all_jobs_before_propagating_a_panic() {
        let done = AtomicUsize::new(0);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let tasks: Vec<Box<dyn FnOnce() + Send>> = (0..16)
                .map(|i| {
                    let done = &done;
                    Box::new(move || {
                        if i == 3 {
                            panic!("task 3");
                        }
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        done.fetch_add(1, Ordering::SeqCst);
                    }) as Box<dyn FnOnce() + Send>
                })
                .collect();
            run_all(&ScopedExecutor::new(4), tasks);
        }));
        assert!(result.is_err());
        assert_eq!(done.load(Ordering::SeqCst), 15);
    }
}
