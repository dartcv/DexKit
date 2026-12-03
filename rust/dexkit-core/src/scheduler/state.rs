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

//! The dispatch policy: a port of `QueryScheduler` (`query_scheduler.h`) without its pool.
//!
//! Every query has a slot with its pending tasks and dispatch budgets. With one visible query
//! it may use every worker. With several, each gets an equal share: a limit on its tasks in
//! flight, and a base budget of as many dispatches per round; a latency sensitive query gets
//! one bonus dispatch more, after the base budgets of the round are used up. A round ends when
//! nothing with a budget can run; then the budgets are refilled. Queries of one phase take
//! turns: the one dispatched longest ago goes first.
//!
//! The calls only move tasks: they append the tasks to start now to `out`, in order. They
//! neither run nor drop a task, so they cannot panic because of one.

use std::collections::VecDeque;
#[cfg(feature = "internal-metrics")]
use std::sync::Arc;

use hashbrown::HashMap;

use super::QueryPriority;
#[cfg(feature = "internal-metrics")]
use crate::metrics::{QueryMetrics, QuerySchedulerMetricsSnapshot};

/// `DispatchTask`: a task to run now. [`SchedulerState::task_finished`] must follow.
pub(super) struct DispatchTask<T> {
    pub query_id: u64,
    pub task: T,
}

/// `QuerySlot`.
struct QuerySlot<T> {
    priority: QueryPriority,
    activation_sequence: u64,
    last_base_dispatch_sequence: u64,
    last_bonus_dispatch_sequence: u64,
    attached: bool,
    activated: bool,
    submission_started: bool,
    queued: bool,
    in_flight: usize,
    base_dispatch_budget: usize,
    bonus_dispatch_budget: usize,
    pending_tasks: VecDeque<T>,
    /// `query_context`, as far as the dispatch uses it.
    #[cfg(feature = "internal-metrics")]
    query_metrics: Option<Arc<QueryMetrics>>,
}

impl<T> Default for QuerySlot<T> {
    fn default() -> Self {
        QuerySlot {
            priority: QueryPriority::Normal,
            activation_sequence: 0,
            last_base_dispatch_sequence: 0,
            last_bonus_dispatch_sequence: 0,
            attached: true,
            activated: false,
            submission_started: false,
            queued: false,
            in_flight: 0,
            base_dispatch_budget: 0,
            bonus_dispatch_budget: 0,
            pending_tasks: VecDeque::new(),
            #[cfg(feature = "internal-metrics")]
            query_metrics: None,
        }
    }
}

impl<T> QuerySlot<T> {
    fn total_dispatch_budget(&self) -> usize {
        self.base_dispatch_budget + self.bonus_dispatch_budget
    }

    fn assign_budgets(&mut self, policy: DispatchRoundPolicy) {
        self.base_dispatch_budget = policy.base_dispatch_budget_cap;
        self.bonus_dispatch_budget = policy.bonus_cap(self.priority);
    }

    /// `IsRunnableCandidateLocked`.
    fn is_candidate(&self, query_in_flight_limit: usize) -> bool {
        self.activated
            && !self.queued
            && !self.pending_tasks.is_empty()
            && self.in_flight < query_in_flight_limit
            && self.total_dispatch_budget() != 0
    }

    /// Whether the query takes a share of the workers (`VisibleQueryShareCountLocked`).
    fn is_visible(&self) -> bool {
        self.attached
            && match self.activated {
                true => !self.pending_tasks.is_empty() || self.in_flight != 0,
                false => self.submission_started,
            }
    }
}

/// `DispatchRoundPolicy`.
#[derive(Clone, Copy)]
struct DispatchRoundPolicy {
    query_in_flight_limit: usize,
    base_dispatch_budget_cap: usize,
    latency_sensitive_bonus_phase_enabled: bool,
}

impl DispatchRoundPolicy {
    /// `BonusDispatchBudgetCap`.
    fn bonus_cap(self, priority: QueryPriority) -> usize {
        usize::from(
            self.latency_sensitive_bonus_phase_enabled
                && priority == QueryPriority::LatencySensitive,
        )
    }
}

pub(super) struct SchedulerState<T> {
    worker_count: usize,
    query_slots: HashMap<u64, QuerySlot<T>>,
    /// Ids of slots whose `queued` is set, each in one of the two queues. They have pending
    /// tasks, so their slots exist.
    base_runnable_queries: VecDeque<u64>,
    latency_sensitive_bonus_runnable_queries: VecDeque<u64>,
    next_activation_sequence: u64,
    next_dispatch_sequence: u64,
    last_query_share_count: usize,
    total_in_flight: usize,
    #[cfg(feature = "internal-metrics")]
    pub(super) metrics: QuerySchedulerMetricsSnapshot,
}

type Out<T> = VecDeque<DispatchTask<T>>;

impl<T> SchedulerState<T> {
    pub(super) fn new(worker_count: usize) -> Self {
        SchedulerState {
            worker_count: worker_count.max(1),
            query_slots: HashMap::new(),
            base_runnable_queries: VecDeque::new(),
            latency_sensitive_bonus_runnable_queries: VecDeque::new(),
            next_activation_sequence: 1,
            next_dispatch_sequence: 1,
            last_query_share_count: 1,
            total_in_flight: 0,
            #[cfg(feature = "internal-metrics")]
            metrics: Default::default(),
        }
    }

    #[cfg(test)]
    pub(super) fn worker_count(&self) -> usize {
        self.worker_count
    }

    /// Queries the state still knows.
    #[cfg(test)]
    pub(super) fn slot_count(&self) -> usize {
        self.query_slots.len()
    }

    /// Tasks dispatched and not finished, of every query.
    pub(super) fn total_in_flight(&self) -> usize {
        self.total_in_flight
    }

    /// `AttachQuery`.
    pub(super) fn attach(&mut self, query_id: u64, priority: QueryPriority) {
        let slot = self.query_slots.entry(query_id).or_default();
        slot.priority = priority;
        slot.attached = true;
    }

    /// The `query_context` of `AttachQuery`.
    #[cfg(feature = "internal-metrics")]
    pub(super) fn measure(&mut self, query_id: u64, metrics: Option<Arc<QueryMetrics>>) {
        if let Some(slot) = self.query_slots.get_mut(&query_id) {
            slot.query_metrics = metrics;
        }
    }

    /// `UpdateMaxRunnableQueueSizeLocked`.
    #[cfg(feature = "internal-metrics")]
    fn update_max_runnable_queue_size(&mut self) {
        let size =
            self.base_runnable_queries.len() + self.latency_sensitive_bonus_runnable_queries.len();
        let max = &mut self.metrics.max_runnable_queue_size;
        *max = size.max(*max);
    }

    /// `ActivateQuery`: the query has submitted its tasks, they may run.
    pub(super) fn activate(&mut self, query_id: u64, out: &mut Out<T>) {
        let slot = self.query_slots.entry(query_id).or_default();
        slot.attached = true;
        if !slot.activated {
            slot.activated = true;
            slot.activation_sequence = self.next_activation_sequence;
            self.next_activation_sequence += 1;
        }
        let policy = self.sync_query_share_count();
        if let Some(slot) = self.query_slots.get_mut(&query_id) {
            if !slot.pending_tasks.is_empty() && slot.total_dispatch_budget() == 0 {
                slot.assign_budgets(policy);
            }
        }
        self.try_enqueue_runnable(query_id);
        self.dispatch_ready_tasks(out);
    }

    /// `DetachQuery`: the query is over; what it submitted still runs.
    pub(super) fn detach(&mut self, query_id: u64, out: &mut Out<T>) {
        let Some(slot) = self.query_slots.get_mut(&query_id) else {
            return;
        };
        slot.attached = false;
        #[cfg(feature = "internal-metrics")]
        {
            slot.query_metrics = None;
        }
        self.sync_query_share_count();
        self.try_erase_slot(query_id);
        self.dispatch_ready_tasks(out);
    }

    /// `Submit`. Runs once the query is activated.
    pub(super) fn submit(&mut self, query_id: u64, task: T, out: &mut Out<T>) {
        let slot = self.query_slots.entry(query_id).or_default();
        slot.attached = true;
        slot.submission_started = true;
        let policy = self.sync_query_share_count();
        if let Some(slot) = self.query_slots.get_mut(&query_id) {
            let was_idle = slot.pending_tasks.is_empty() && slot.in_flight == 0;
            slot.pending_tasks.push_back(task);
            if slot.activated && was_idle && slot.total_dispatch_budget() == 0 {
                slot.assign_budgets(policy);
            }
        }
        self.try_enqueue_runnable(query_id);
        self.dispatch_ready_tasks(out);
    }

    /// `OnTaskFinished`.
    pub(super) fn task_finished(&mut self, query_id: u64, out: &mut Out<T>) {
        self.total_in_flight = self.total_in_flight.saturating_sub(1);
        if let Some(slot) = self.query_slots.get_mut(&query_id) {
            slot.in_flight = slot.in_flight.saturating_sub(1);
            self.sync_query_share_count();
            self.try_enqueue_runnable(query_id);
            self.try_erase_slot(query_id);
        }
        self.dispatch_ready_tasks(out);
    }

    /// Takes the pending tasks of a query back. Not in C++: for a caller that must leave and
    /// cannot wait for tasks that may never start.
    pub(super) fn withdraw(&mut self, query_id: u64, out: &mut Out<T>) -> VecDeque<T> {
        let Some(slot) = self.query_slots.get_mut(&query_id) else {
            return VecDeque::new();
        };
        let tasks = std::mem::take(&mut slot.pending_tasks);
        slot.queued = false;
        self.base_runnable_queries.retain(|&id| id != query_id);
        self.latency_sensitive_bonus_runnable_queries
            .retain(|&id| id != query_id);
        self.sync_query_share_count();
        self.try_erase_slot(query_id);
        self.dispatch_ready_tasks(out);
        tasks
    }

    /// `VisibleQueryShareCountLocked`.
    fn visible_query_share_count(&self) -> usize {
        self.query_slots
            .values()
            .filter(|slot| slot.is_visible())
            .count()
    }

    /// `QueryShareCountLocked`.
    fn query_share_count(&self) -> usize {
        self.visible_query_share_count().max(1)
    }

    /// `ComputeDispatchRoundPolicy`.
    fn policy(&self, query_share_count: usize) -> DispatchRoundPolicy {
        let limit = self.worker_count.div_ceil(query_share_count).max(1);
        DispatchRoundPolicy {
            query_in_flight_limit: limit,
            base_dispatch_budget_cap: limit,
            latency_sensitive_bonus_phase_enabled: query_share_count > 1
                && limit < self.worker_count,
        }
    }

    /// `QueryInFlightLimitLocked`.
    fn query_in_flight_limit(&self) -> usize {
        self.policy(self.query_share_count()).query_in_flight_limit
    }

    /// `SyncQueryShareCountLocked`: when the number of queries that share the workers changed,
    /// cuts the budgets to the new shares and rebuilds the queues. The policy to use.
    fn sync_query_share_count(&mut self) -> DispatchRoundPolicy {
        let query_share_count = self.query_share_count();
        let policy = self.policy(query_share_count);
        #[cfg(feature = "internal-metrics")]
        {
            self.metrics.share_count_syncs += 1;
            let max = &mut self.metrics.max_visible_query_share_count;
            *max = query_share_count.max(*max);
        }
        if query_share_count != self.last_query_share_count {
            #[cfg(feature = "internal-metrics")]
            {
                self.metrics.share_count_changes += 1;
            }
            self.last_query_share_count = query_share_count;
            self.rebalance_dispatch_budgets(policy);
            self.rebuild_runnable_queues(policy);
        }
        policy
    }

    fn rebalance_dispatch_budgets(&mut self, policy: DispatchRoundPolicy) {
        #[cfg(feature = "internal-metrics")]
        {
            self.metrics.budget_rebalances += 1;
        }
        for slot in self.query_slots.values_mut().filter(|s| s.activated) {
            slot.base_dispatch_budget = slot
                .base_dispatch_budget
                .min(policy.base_dispatch_budget_cap);
            slot.bonus_dispatch_budget = slot
                .bonus_dispatch_budget
                .min(policy.bonus_cap(slot.priority));
        }
    }

    fn rebuild_runnable_queues(&mut self, policy: DispatchRoundPolicy) {
        self.base_runnable_queries.clear();
        self.latency_sensitive_bonus_runnable_queries.clear();
        for slot in self.query_slots.values_mut() {
            slot.queued = false;
        }
        self.enqueue_candidates(policy.query_in_flight_limit);
        #[cfg(feature = "internal-metrics")]
        {
            self.metrics.runnable_queue_rebuilds += 1;
        }
    }

    /// The order of the queries in a queue (`RunnableQueryLessLocked`).
    fn rank(&self, query_id: u64, bonus_phase: bool) -> (u64, u64, u64) {
        let Some(slot) = self.query_slots.get(&query_id) else {
            return (u64::MAX, u64::MAX, query_id);
        };
        let dispatched = match bonus_phase {
            true => slot.last_bonus_dispatch_sequence,
            false => slot.last_base_dispatch_sequence,
        };
        (dispatched, slot.activation_sequence, query_id)
    }

    /// `CollectAndEnqueueRunnableCandidatesLocked`: whether there was any.
    fn enqueue_candidates(&mut self, query_in_flight_limit: usize) -> bool {
        let candidates = |bonus_phase: bool| {
            let mut ids: Vec<u64> = self
                .query_slots
                .iter()
                .filter(|(_, slot)| {
                    slot.is_candidate(query_in_flight_limit)
                        && (slot.base_dispatch_budget == 0) == bonus_phase
                })
                .map(|(&id, _)| id)
                .collect();
            ids.sort_unstable_by_key(|&id| self.rank(id, bonus_phase));
            ids
        };
        let (base, bonus) = (candidates(false), candidates(true));
        for id in base.iter().chain(&bonus) {
            if let Some(slot) = self.query_slots.get_mut(id) {
                slot.queued = true;
            }
        }
        let any = !base.is_empty() || !bonus.is_empty();
        self.base_runnable_queries.extend(base);
        self.latency_sensitive_bonus_runnable_queries.extend(bonus);
        #[cfg(feature = "internal-metrics")]
        self.update_max_runnable_queue_size();
        any
    }

    /// `RefillDispatchBudgetsLocked`: a new round. Whether anything can run in it.
    fn refill_dispatch_budgets(&mut self) -> bool {
        #[cfg(feature = "internal-metrics")]
        {
            self.metrics.refill_rounds += 1;
        }
        let policy = self.sync_query_share_count();
        for slot in self.query_slots.values_mut() {
            if slot.activated
                && !slot.pending_tasks.is_empty()
                && slot.in_flight < policy.query_in_flight_limit
                && slot.total_dispatch_budget() == 0
            {
                slot.assign_budgets(policy);
            }
        }
        self.enqueue_candidates(policy.query_in_flight_limit)
    }

    /// `TryEnqueueRunnableLocked` with `InsertRunnableQueryOrderedLocked`.
    fn try_enqueue_runnable(&mut self, query_id: u64) {
        let limit = self.query_in_flight_limit();
        let Some(slot) = self.query_slots.get_mut(&query_id) else {
            return;
        };
        if !slot.is_candidate(limit) {
            return;
        }
        slot.queued = true;
        let bonus_phase = slot.base_dispatch_budget == 0;
        let queue = match bonus_phase {
            true => &self.latency_sensitive_bonus_runnable_queries,
            false => &self.base_runnable_queries,
        };
        let rank = self.rank(query_id, bonus_phase);
        let position = queue
            .iter()
            .position(|&other| rank < self.rank(other, bonus_phase))
            .unwrap_or(queue.len());
        match bonus_phase {
            true => &mut self.latency_sensitive_bonus_runnable_queries,
            false => &mut self.base_runnable_queries,
        }
        .insert(position, query_id);
        #[cfg(feature = "internal-metrics")]
        self.update_max_runnable_queue_size();
    }

    fn try_erase_slot(&mut self, query_id: u64) {
        let over = self.query_slots.get(&query_id).is_some_and(|slot| {
            !slot.attached && slot.pending_tasks.is_empty() && slot.in_flight == 0
        });
        if over {
            self.query_slots.remove(&query_id);
        }
    }

    fn has_runnable_queries(&self) -> bool {
        !self.base_runnable_queries.is_empty()
            || !self.latency_sensitive_bonus_runnable_queries.is_empty()
    }

    /// `DispatchReadyTasksLocked`.
    fn dispatch_ready_tasks(&mut self, out: &mut Out<T>) {
        while self.total_in_flight < self.worker_count {
            if !self.has_runnable_queries() && !self.refill_dispatch_budgets() {
                break;
            }
            let next = self
                .base_runnable_queries
                .pop_front()
                .or_else(|| self.latency_sensitive_bonus_runnable_queries.pop_front());
            let Some(query_id) = next else {
                break;
            };
            let limit = self.query_in_flight_limit();
            let Some(slot) = self.query_slots.get_mut(&query_id) else {
                continue;
            };
            slot.queued = false;
            let runnable = slot.in_flight < limit && slot.total_dispatch_budget() != 0;
            let task = match runnable {
                true => slot.pending_tasks.pop_front(),
                false => None,
            };
            let Some(task) = task else {
                self.try_enqueue_runnable(query_id);
                self.try_erase_slot(query_id);
                continue;
            };
            let sequence = self.next_dispatch_sequence;
            self.next_dispatch_sequence += 1;
            #[cfg(feature = "internal-metrics")]
            let bonus = slot.base_dispatch_budget == 0;
            if slot.base_dispatch_budget != 0 {
                slot.base_dispatch_budget -= 1;
                slot.last_base_dispatch_sequence = sequence;
            } else {
                slot.bonus_dispatch_budget -= 1;
                slot.last_bonus_dispatch_sequence = sequence;
            }
            slot.in_flight += 1;
            #[cfg(feature = "internal-metrics")]
            let measured = slot.query_metrics.clone().map(|metrics| {
                // C++ counts the shares before the task is in flight: a query whose only
                // task this is takes none.
                let alone = slot.pending_tasks.is_empty() && slot.in_flight == 1;
                (metrics, slot.in_flight, usize::from(slot.attached && alone))
            });
            self.total_in_flight += 1;
            #[cfg(feature = "internal-metrics")]
            {
                self.metrics.dispatched_tasks += 1;
                match bonus {
                    true => self.metrics.bonus_dispatched_tasks += 1,
                    false => self.metrics.base_dispatched_tasks += 1,
                }
                let max = &mut self.metrics.max_total_in_flight;
                *max = self.total_in_flight.max(*max);
                if let Some((metrics, in_flight, hidden)) = measured {
                    let visible = self.visible_query_share_count().saturating_sub(hidden);
                    metrics.mark_task_dispatched(bonus, in_flight, visible.max(1));
                }
            }
            self.try_enqueue_runnable(query_id);
            out.push_back(DispatchTask { query_id, task });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use QueryPriority::{LatencySensitive, Normal};

    /// A scheduler whose tasks are named by the test, which also plays the workers.
    struct Sim {
        state: SchedulerState<&'static str>,
        running: VecDeque<DispatchTask<&'static str>>,
    }

    impl Sim {
        fn new(workers: usize) -> Self {
            Sim {
                state: SchedulerState::new(workers),
                running: VecDeque::new(),
            }
        }

        fn query(&mut self, id: u64, priority: QueryPriority, name: &'static str, tasks: usize) {
            self.state.attach(id, priority);
            for _ in 0..tasks {
                self.state.submit(id, name, &mut self.running);
            }
        }

        fn activate(&mut self, id: u64) {
            self.state.activate(id, &mut self.running);
        }

        /// Finishes the running task at `index`.
        fn finish(&mut self, index: usize) {
            let task = self.running.remove(index).expect("it runs");
            self.state.task_finished(task.query_id, &mut self.running);
        }

        fn running(&self) -> String {
            self.running.iter().map(|t| t.task).collect()
        }

        /// Finishes the oldest running task until nothing runs. The tasks in order.
        fn drain(&mut self) -> String {
            let mut order = String::new();
            while let Some(task) = self.running.front() {
                order += task.task;
                self.finish(0);
            }
            assert_eq!(self.state.total_in_flight(), 0);
            order
        }
    }

    #[test]
    fn one_query_uses_every_worker_after_activation() {
        let mut sim = Sim::new(4);
        sim.query(1, Normal, "a", 6);
        assert_eq!(sim.running(), "", "nothing runs before activation");
        sim.activate(1);
        assert_eq!(sim.running(), "aaaa");
        sim.finish(0);
        assert_eq!(sim.running(), "aaaa");
        sim.finish(3);
        sim.finish(3);
        assert_eq!(sim.running(), "aaa");
        // A task submitted to an active query starts at once.
        sim.state.submit(1, "b", &mut sim.running);
        assert_eq!(sim.running(), "aaab");
        sim.drain();
        sim.state.detach(1, &mut sim.running);
        assert!(sim.state.query_slots.is_empty());
    }

    #[test]
    fn a_query_that_submits_takes_its_share_before_activation() {
        let mut sim = Sim::new(4);
        sim.query(1, Normal, "a", 10);
        sim.query(2, Normal, "b", 1);
        sim.activate(1);
        assert_eq!(sim.running(), "aa");
        sim.activate(2);
        assert_eq!(sim.running(), "aab");
        // b is over: a gets everything.
        sim.finish(2);
        assert_eq!(sim.running(), "aaaa");
    }

    #[test]
    fn shares_are_rounded_up_and_turns_are_taken() {
        let mut sim = Sim::new(4);
        for (id, name) in [(1, "a"), (2, "b"), (3, "c")] {
            sim.query(id, Normal, name, 4);
        }
        for id in [1, 2, 3] {
            sim.activate(id);
        }
        // Limit ceil(4 / 3) = 2.
        assert_eq!(sim.running(), "aabb");
        sim.finish(0);
        assert_eq!(sim.running(), "abbc");
        sim.finish(0);
        assert_eq!(sim.running(), "bbcc");
        assert_eq!(sim.drain().len(), 10);
    }

    #[test]
    fn only_latency_sensitive_queries_get_a_bonus() {
        let order = |priority, workers| {
            let mut sim = Sim::new(workers);
            // All workers but one are busy with a detached query.
            sim.query(9, Normal, "x", workers);
            sim.activate(9);
            sim.state.detach(9, &mut sim.running);
            sim.query(1, Normal, "a", 4);
            sim.query(2, priority, "b", 6);
            sim.activate(1);
            sim.activate(2);
            let mut order = String::new();
            for _ in 0..10 {
                sim.finish(sim.running.len() - 1);
                order += sim.running.back().expect("one runs").task;
            }
            order
        };
        assert_eq!(order(LatencySensitive, 4), "ababbababb");
        assert_eq!(order(Normal, 4), "ababababbb");
        // One worker has no bonus phase.
        assert_eq!(order(LatencySensitive, 1), "ababababbb");
    }

    #[test]
    fn detach_keeps_the_slot_until_its_tasks_are_done() {
        let mut sim = Sim::new(1);
        sim.query(1, Normal, "a", 2);
        sim.activate(1);
        sim.state.detach(1, &mut sim.running);
        assert_eq!(sim.drain(), "aa");
        assert!(sim.state.query_slots.is_empty());
        sim.state.detach(1, &mut sim.running);
        sim.state.task_finished(1, &mut sim.running);
        assert!(sim.state.query_slots.is_empty());
    }

    #[test]
    fn withdraw_returns_what_is_pending_and_gives_the_share_up() {
        let mut sim = Sim::new(2);
        sim.query(1, Normal, "a", 5);
        sim.query(2, Normal, "b", 5);
        sim.activate(1);
        sim.activate(2);
        assert_eq!(sim.running(), "ab");
        assert_eq!(sim.state.withdraw(1, &mut sim.running).len(), 4);
        sim.state.detach(1, &mut sim.running);
        assert_eq!(sim.drain(), "abbbbb");
        sim.state.detach(2, &mut sim.running);
        assert!(sim.state.query_slots.is_empty());
        assert!(!sim.state.has_runnable_queries());
        assert!(sim.state.withdraw(7, &mut sim.running).is_empty());
    }

    /// Random histories: the limits hold, nothing is lost, nothing stays behind.
    #[test]
    fn random_histories_run_every_task() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        for _ in 0..300 {
            let workers = 1 + next(8);
            let mut sim = Sim::new(workers);
            let (mut submitted, mut finished, mut withdrawn) = (0, 0, 0);
            let mut live: Vec<u64> = Vec::new();
            for step in 0..200u64 {
                match next(6) {
                    0 => {
                        let priority = [Normal, LatencySensitive][next(2)];
                        let tasks = next(20);
                        sim.query(step + 1, priority, "t", tasks);
                        submitted += tasks;
                        live.push(step + 1);
                    }
                    1 if !live.is_empty() => {
                        let id = live[next(live.len())];
                        sim.activate(id);
                    }
                    2 if !live.is_empty() => {
                        let id = live.swap_remove(next(live.len()));
                        // What the executor does on drop.
                        sim.activate(id);
                        if next(4) == 0 {
                            withdrawn += sim.state.withdraw(id, &mut sim.running).len();
                        }
                        sim.state.detach(id, &mut sim.running);
                    }
                    _ if !sim.running.is_empty() => {
                        let index = next(sim.running.len());
                        sim.finish(index);
                        finished += 1;
                    }
                    _ => {}
                }
                assert!(sim.running.len() <= workers);
                assert_eq!(sim.running.len(), sim.state.total_in_flight());
                // No worker is idle while an active query below its limit has tasks.
                let limit = sim.state.query_in_flight_limit();
                let waiting = sim
                    .state
                    .query_slots
                    .values()
                    .any(|s| s.activated && !s.pending_tasks.is_empty() && s.in_flight < limit);
                assert!(!waiting || sim.running.len() == workers);
            }
            for id in live {
                sim.activate(id);
                sim.state.detach(id, &mut sim.running);
            }
            finished += sim.drain().len();
            assert_eq!(submitted, finished + withdrawn);
            assert!(sim.state.query_slots.is_empty());
        }
    }

    /// The numbers are what the unmodified `query_scheduler.h` counts for the same calls.
    #[cfg(feature = "internal-metrics")]
    #[test]
    fn counters_are_those_of_cpp() {
        let mut sim = Sim::new(4);
        let metrics = [Arc::new(QueryMetrics::new()), Arc::new(QueryMetrics::new())];
        sim.state.attach(1, Normal);
        sim.state.attach(2, LatencySensitive);
        for (id, metrics) in [1, 2].into_iter().zip(&metrics) {
            sim.state.measure(id, Some(metrics.clone()));
        }
        for id in [1, 2] {
            for _ in 0..8 {
                sim.state.submit(id, "t", &mut sim.running);
            }
        }
        sim.activate(1);
        sim.activate(2);
        sim.drain();
        sim.state.detach(1, &mut sim.running);
        sim.state.detach(2, &mut sim.running);
        let want = QuerySchedulerMetricsSnapshot {
            share_count_syncs: 64,
            share_count_changes: 2,
            budget_rebalances: 2,
            runnable_queue_rebuilds: 2,
            refill_rounds: 28,
            dispatched_tasks: 16,
            base_dispatched_tasks: 14,
            bonus_dispatched_tasks: 2,
            max_total_in_flight: 4,
            max_visible_query_share_count: 2,
            max_runnable_queue_size: 1,
        };
        assert_eq!(sim.state.metrics, want);
        let counts = |metrics: &[Arc<QueryMetrics>; 2]| {
            metrics.each_ref().map(|metrics| {
                let m = metrics.snapshot();
                assert!(m.first_dispatch_delay_ns >= 0);
                assert_eq!(
                    m.first_bonus_dispatch_delay_ns >= 0,
                    m.bonus_dispatched_tasks != 0
                );
                let (base, bonus) = (m.base_dispatched_tasks, m.bonus_dispatched_tasks);
                assert_eq!(m.dispatched_tasks, base + bonus);
                (base, bonus, m.max_in_flight, m.max_query_share_count)
            })
        };
        assert_eq!(counts(&metrics), [(8, 0, 2, 2), (6, 2, 2, 2)]);

        // A query whose only task is dispatched while another one is visible: C++ counts the
        // shares before the task is in flight, when the query has nothing pending or running and
        // so is not visible itself. It counts one share, not two.
        let mut sim = Sim::new(4);
        let metrics = [Arc::new(QueryMetrics::new()), Arc::new(QueryMetrics::new())];
        for (id, tasks) in [(1, 8), (2, 1)] {
            sim.state.attach(id, Normal);
            sim.state
                .measure(id, Some(metrics[id as usize - 1].clone()));
            for _ in 0..tasks {
                sim.state.submit(id, "t", &mut sim.running);
            }
            sim.activate(id);
        }
        sim.drain();
        sim.state.detach(1, &mut sim.running);
        sim.state.detach(2, &mut sim.running);
        assert_eq!(counts(&metrics)[1], (1, 0, 1, 1));
    }
}
