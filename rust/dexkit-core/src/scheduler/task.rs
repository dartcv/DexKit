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

//! Tasks and their results (`std::packaged_task` and `std::future` in `query_executor.h`).

use std::any::Any;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::Arc;

use parking_lot::{Condvar, Mutex};

/// A task of a query, as the scheduler queues it.
pub struct Task(Box<dyn FnOnce() + Send + 'static>);

impl std::fmt::Debug for Task {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Task")
    }
}

impl Task {
    pub fn new(run: impl FnOnce() + Send + 'static) -> Self {
        Task(Box::new(run))
    }

    /// Runs the task. A panic ends here: tasks that have someone to tell catch their own.
    pub(super) fn run(self) {
        if let Err(panic) = catch_unwind(AssertUnwindSafe(self.0)) {
            discard(panic);
        }
    }
}

/// Drops a panic payload. One whose drop panics too is leaked.
pub(super) fn discard(panic: Box<dyn Any + Send>) {
    if let Err(panic) = catch_unwind(AssertUnwindSafe(|| drop(panic))) {
        std::mem::forget(panic);
    }
}

enum Outcome<T> {
    Done(T),
    Panicked(Box<dyn Any + Send>),
    /// The task was dropped before it ran.
    Lost,
}

struct Oneshot<T> {
    outcome: Mutex<Option<Outcome<T>>>,
    ready: Condvar,
}

/// The result of a submitted task (`std::future`).
#[must_use = "a panic of the task is only seen by join"]
pub struct TaskHandle<T>(Arc<Oneshot<T>>);

impl<T> std::fmt::Debug for TaskHandle<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TaskHandle")
    }
}

impl<T> TaskHandle<T> {
    /// Waits for the task. Re-raises its panic, and panics if it was dropped before it ran
    /// (`std::future_error`, broken promise).
    pub fn join(self) -> T {
        let mut outcome = self.0.outcome.lock();
        let result = loop {
            match outcome.take() {
                Some(result) => break result,
                None => self.0.ready.wait(&mut outcome),
            }
        };
        drop(outcome);
        match result {
            Outcome::Done(value) => value,
            Outcome::Panicked(panic) => resume_unwind(panic),
            Outcome::Lost => panic!("the task was dropped before it ran"),
        }
    }
}

/// The task's end of the handle: tells it something even when the task is dropped un-run.
struct Promise<T> {
    oneshot: Arc<Oneshot<T>>,
    kept: bool,
}

impl<T> Promise<T> {
    fn set(&mut self, outcome: Outcome<T>) {
        self.kept = true;
        *self.oneshot.outcome.lock() = Some(outcome);
        self.oneshot.ready.notify_one();
    }
}

impl<T> Drop for Promise<T> {
    fn drop(&mut self) {
        if !self.kept {
            self.set(Outcome::Lost);
        }
    }
}

/// A task running `run`, and the handle to its result (`std::packaged_task`).
pub(super) fn packaged<T: Send + 'static>(
    run: impl FnOnce() -> T + Send + 'static,
) -> (Task, TaskHandle<T>) {
    let oneshot = Arc::new(Oneshot {
        outcome: Mutex::new(None),
        ready: Condvar::new(),
    });
    let mut promise = Promise {
        oneshot: oneshot.clone(),
        kept: false,
    };
    let task = Task::new(move || {
        promise.set(match catch_unwind(AssertUnwindSafe(run)) {
            Ok(value) => Outcome::Done(value),
            Err(panic) => Outcome::Panicked(panic),
        });
    });
    (task, TaskHandle(oneshot))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dropped_task_fails_its_handle() {
        let (task, handle) = packaged(|| 1);
        drop(task);
        let panic = catch_unwind(AssertUnwindSafe(|| handle.join())).unwrap_err();
        let text = panic.downcast_ref::<&str>().unwrap();
        assert_eq!(*text, "the task was dropped before it ran");
    }

    #[test]
    fn a_handle_gets_the_value_or_the_panic() {
        let (task, handle) = packaged(|| 7);
        task.run();
        assert_eq!(handle.join(), 7);
        let (task, handle) = packaged(|| -> u8 { panic!("no") });
        task.run();
        let panic = catch_unwind(AssertUnwindSafe(|| handle.join())).unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"no"));
    }

    #[test]
    fn a_payload_that_panics_on_drop_is_contained() {
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) {
                panic!("again");
            }
        }
        Task::new(|| std::panic::panic_any(Bomb)).run();
    }
}
