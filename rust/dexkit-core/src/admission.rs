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
//! Admission of queries: a port of `EnterQueryExecution` and `LeaveQueryExecution`
//! (`Core/dexkit/dexkit.cpp`), without what a query enters with ([`Entrant`]).
//!
//! - **Warm-ups.** A query whose tables are missing asks for a warm-up. All that is asked for is
//!   merged into one warm-up, which a waiting query runs when no query is active. While one is
//!   asked for or runs, no query enters. So tables are only built while no query reads them.
//! - **The limit.** With a limit of concurrent queries, a query that cannot enter at once takes
//!   a ticket. Tickets enter in order, and nothing overtakes them.
//!
//! One lock guards all of it. Nothing is built, and no other lock is taken, while it is held:
//! [`Entrant::refresh`] and [`Entrant::warm_up`] run without it.
//!
//! # Differences from C++
//!
//! - **Panics.** A warm-up of C++ cannot fail. Here one that panics is over like any other: it is
//!   no longer in flight and the waiters look again, so whoever still needs tables asks for them
//!   again. The query that ran it re-raises the panic, unless the warm-up was also for flags of
//!   other queries: then it looks again too, as the panic may not concern it, and fails only of
//!   a warm-up of nothing but its own flags. A query that unwinds gives its ticket back.
//! - **Lost wakeups.** C++ waits behind a pending warm-up until one is in flight or no query is
//!   active. A waiter that wakes after the warm-up has run and its runner has entered sees
//!   neither, and sleeps until the next time no query is active. Here it also ends its wait when
//!   nothing is pending any more. And C++ changes the limit without the lock, so a waiter that
//!   is about to sleep can miss it; here the change is made under the lock.
//! - **Dex files added meanwhile.** C++ reads the list of dex files while another thread may
//!   change it. Here a query enters with the list as of its entry; if dex files were added while
//!   it waited, it takes the new list and looks again whether something must be warmed up.

use std::collections::VecDeque;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU32, Ordering};

use parking_lot::{Condvar, Mutex, MutexGuard};

use crate::scheduler::discard;

/// What a query enters with.
pub(crate) trait Entrant {
    /// Whether it is up to date. Called under the lock: must not wait.
    fn is_current(&self) -> bool;

    /// Brings it up to date. May wait.
    fn refresh(&mut self);

    /// `NeedWarmUp`. Called under the lock: must not wait.
    fn needs_warm_up(&self) -> bool;

    /// `InitDexCache(flags)`. May wait, and take long.
    fn warm_up(&mut self, flags: u32);
}

#[derive(Default)]
struct State {
    /// `active_query_count`.
    active: usize,
    /// `pending_warmup_flags`.
    pending_flags: u32,
    /// `warmup_inflight`.
    inflight: bool,
    /// `next_shared_pool_admission_ticket_`, less 1.
    last_ticket: u64,
    /// `shared_pool_admission_wait_queue_`.
    queue: VecDeque<u64>,
    /// Threads in [`Admission::wait_until`].
    waiting: usize,
}

/// What [`DexKit::admission`](crate::DexKit::admission) shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionState {
    /// Queries that entered and did not leave.
    pub active: usize,
    /// Queries with a ticket.
    pub queued: usize,
    /// Queries that wait, for their turn or for a warm-up.
    pub waiting: usize,
    /// Flags a warm-up was asked for, and has not started.
    pub pending_flags: u32,
    /// Whether a warm-up runs.
    pub inflight: bool,
}

#[derive(Default)]
pub(crate) struct Admission {
    state: Mutex<State>,
    /// `query_execution_cv`.
    changed: Condvar,
    /// `max_concurrent_queries_`; written under the lock.
    max_concurrent: AtomicU32,
}

/// The ticket of a query, if it has one; given back when the query unwinds.
struct Ticket<'a> {
    admission: &'a Admission,
    number: Option<u64>,
}

impl Ticket<'_> {
    /// `enqueue_shared_pool_admission_ticket`.
    fn join(&mut self, state: &mut State) {
        if self.number.is_none() {
            state.last_ticket += 1;
            state.queue.push_back(state.last_ticket);
            self.number = Some(state.last_ticket);
        }
    }

    /// `dequeue_shared_pool_admission_ticket`: whether it had one.
    fn give_back(&mut self, state: &mut State) -> bool {
        let Some(number) = self.number.take() else {
            return false;
        };
        state.queue.retain(|&other| other != number);
        true
    }

    fn is_first(&self, state: &State) -> bool {
        self.number.is_some() && state.queue.front() == self.number.as_ref()
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        // Only when unwinding: a query that enters has none any more.
        if self.number.is_some() {
            self.give_back(&mut self.admission.state.lock());
            self.admission.changed.notify_all();
        }
    }
}

impl Admission {
    pub(crate) fn max_concurrent(&self) -> u32 {
        self.max_concurrent.load(Ordering::Acquire)
    }

    /// `SetMaxConcurrentQueries`.
    pub(crate) fn set_max_concurrent(&self, n: u32) {
        let state = self.state.lock();
        self.max_concurrent.store(n, Ordering::Release);
        drop(state);
        self.changed.notify_all();
    }

    pub(crate) fn state(&self) -> AdmissionState {
        let state = self.state.lock();
        AdmissionState {
            active: state.active,
            queued: state.queue.len(),
            waiting: state.waiting,
            pending_flags: state.pending_flags,
            inflight: state.inflight,
        }
    }

    fn wait_until(&self, state: &mut MutexGuard<'_, State>, cond: impl Fn(&State) -> bool) {
        while !cond(state) {
            state.waiting += 1;
            self.changed.wait(state);
            state.waiting -= 1;
        }
    }

    /// Whether `entrant` needs a warm-up; asks for it if so (`refresh_required_warmup_state`,
    /// `track_required_warmup_request`).
    fn look(state: &mut MutexGuard<'_, State>, required: u32, entrant: &mut impl Entrant) -> bool {
        while !entrant.is_current() {
            MutexGuard::unlocked(state, || entrant.refresh());
        }
        let needed = entrant.needs_warm_up();
        if needed {
            state.pending_flags |= required;
        }
        needed
    }

    /// `EnterQueryExecution` of a query that needs `required` (normalized init flags). A call
    /// of [`leave`](Self::leave) must follow.
    pub(crate) fn enter(&self, required: u32, entrant: &mut impl Entrant) {
        // Declared before the lock guard, so it is dropped after it.
        let mut ticket = Ticket {
            admission: self,
            number: None,
        };
        let mut state = self.state.lock();
        let mut warm_up_needed = Self::look(&mut state, required, entrant);
        loop {
            if state.inflight {
                self.wait_until(&mut state, |s| !s.inflight);
                warm_up_needed = Self::look(&mut state, required, entrant);
                continue;
            }

            if state.pending_flags != 0 {
                if state.active == 0 {
                    let flags = std::mem::take(&mut state.pending_flags);
                    state.inflight = true;
                    let result = MutexGuard::unlocked(&mut state, || {
                        catch_unwind(AssertUnwindSafe(|| entrant.warm_up(flags)))
                    });
                    state.inflight = false;
                    self.changed.notify_all();
                    if let Err(panic) = result {
                        if flags & !required == 0 {
                            drop(state);
                            resume_unwind(panic);
                        }
                        MutexGuard::unlocked(&mut state, || discard(panic));
                    }
                } else {
                    self.wait_until(&mut state, |s| {
                        s.inflight || s.active == 0 || s.pending_flags == 0
                    });
                }
                warm_up_needed = Self::look(&mut state, required, entrant);
                continue;
            }

            if warm_up_needed || !entrant.is_current() {
                warm_up_needed = Self::look(&mut state, required, entrant);
                continue;
            }

            let max = self.max_concurrent();
            if max == 0 {
                if ticket.give_back(&mut state) {
                    self.changed.notify_all();
                }
            } else {
                let full = |s: &State, max: u32| s.active >= usize::try_from(max).unwrap_or(!0);
                if ticket.number.is_some() || full(&state, max) || !state.queue.is_empty() {
                    ticket.join(&mut state);
                    if full(&state, max) || !ticket.is_first(&state) {
                        self.wait_until(&mut state, |s| {
                            let current = self.max_concurrent();
                            s.inflight
                                || s.pending_flags != 0
                                || current != max
                                || (ticket.is_first(s) && !full(s, current))
                        });
                        continue;
                    }
                }
            }

            state.active += 1;
            // It is the first in the queue, if it is there.
            if ticket.give_back(&mut state) {
                self.changed.notify_all();
            }
            return;
        }
    }

    /// `LeaveQueryExecution`.
    pub(crate) fn leave(&self) {
        let mut state = self.state.lock();
        debug_assert!(state.active > 0, "a query leaves once");
        state.active = state.active.saturating_sub(1);
        drop(state);
        self.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    struct Warm;

    impl Entrant for Warm {
        fn is_current(&self) -> bool {
            true
        }
        fn refresh(&mut self) {}
        fn needs_warm_up(&self) -> bool {
            false
        }
        fn warm_up(&mut self, _: u32) {}
    }

    fn until(cond: impl Fn() -> bool) {
        let start = Instant::now();
        while !cond() {
            assert!(start.elapsed() < Duration::from_secs(60));
            std::thread::yield_now();
        }
    }

    /// A place is free, but someone who has a ticket did not wake up yet: a new query does not
    /// take the place, and does when the ticket is gone.
    #[test]
    fn a_free_place_belongs_to_the_first_ticket() {
        let admission = Arc::new(Admission::default());
        admission.set_max_concurrent(1);
        admission.state.lock().queue.push_back(u64::MAX);
        let late = {
            let admission = admission.clone();
            std::thread::spawn(move || admission.enter(0, &mut Warm))
        };
        until(|| admission.state().waiting == 1);
        assert_eq!((admission.state().active, admission.state().queued), (0, 2));
        admission.state.lock().queue.pop_front();
        admission.changed.notify_all();
        late.join().unwrap();
        assert_eq!((admission.state().active, admission.state().queued), (1, 0));
    }
}
