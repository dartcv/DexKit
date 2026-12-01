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

//! The shared query scheduler (`query_scheduler.h`, `query_executor.h`): sharing, priority,
//! cancellation, panics, resizing, and queries of several engines and threads at once.
//!
//! No test depends on how long anything takes. Where an order matters, the workers are held at
//! a gate until everything that should compete is queued. Every wait has a limit, so a broken
//! scheduler fails a test instead of hanging it.

use std::collections::BTreeSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use dexkit_core::exec::{run_all, run_all_skippable, Executor, SerialExecutor};
use dexkit_core::matcher::next_query_id;
use dexkit_core::scheduler::{
    current_worker, QueryExecutor, QueryPriority, SharedScheduler, Task, TaskHandle,
};
use dexkit_core::schema::*;
use dexkit_core::DexKit;
use flatbuffers::{root, FlatBufferBuilder};

const LIMIT: Duration = Duration::from_secs(60);

/// Runs `f` on its own thread and fails if it takes longer than [`LIMIT`].
fn timeboxed(f: impl FnOnce() + Send + 'static) {
    let (done, finished) = channel();
    let thread = std::thread::spawn(move || {
        let result = catch_unwind(AssertUnwindSafe(f));
        let _ = done.send(());
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    });
    finished.recv_timeout(LIMIT * 2).expect("the test hangs");
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}

/// Holds `count` workers of a pool, each in a task of its own query, until told to let go.
struct Held {
    go: Vec<Sender<()>>,
}

impl Held {
    fn new(pool: &Arc<SharedScheduler>, count: usize) -> Self {
        let id = next_query_id();
        let (held, started) = channel();
        let mut go = Vec::new();
        pool.attach(id, QueryPriority::Normal);
        for _ in 0..count {
            let (sender, wait): (_, Receiver<()>) = channel();
            let held = held.clone();
            go.push(sender);
            pool.submit(
                id,
                Task::new(move || {
                    held.send(()).expect("the test waits");
                    let _ = wait.recv_timeout(LIMIT);
                }),
            );
        }
        pool.activate(id);
        for _ in 0..count {
            started.recv_timeout(LIMIT).expect("a worker is held");
        }
        // Detached, the query no longer takes a share; its running tasks still hold workers.
        pool.detach(id);
        Held { go }
    }

    /// Lets `count` workers go.
    fn release(&mut self, count: usize) {
        self.go.truncate(self.go.len() - count);
    }
}

/// A barrier that fails instead of blocking forever. Records who met.
struct Meeting {
    size: usize,
    state: Mutex<(usize, Vec<Vec<usize>>)>,
    cv: Condvar,
}

impl Meeting {
    fn new(size: usize) -> Arc<Self> {
        Arc::new(Meeting {
            size,
            state: Mutex::new((0, vec![Vec::new()])),
            cv: Condvar::new(),
        })
    }

    /// Waits until `size` callers are here; `who` is recorded.
    fn meet(&self, who: usize) {
        let mut state = self.state.lock().unwrap();
        let round = state.0;
        state.1[round].push(who);
        if state.1[round].len() == self.size {
            state.0 += 1;
            state.1.push(Vec::new());
            self.cv.notify_all();
            return;
        }
        let (_state, timeout) = self
            .cv
            .wait_timeout_while(state, LIMIT, |s| s.0 == round)
            .unwrap();
        assert!(!timeout.timed_out(), "nobody else came");
    }

    fn rounds(&self) -> Vec<Vec<usize>> {
        let mut rounds = self.state.lock().unwrap().1.clone();
        assert_eq!(rounds.pop(), Some(Vec::new()), "a round is incomplete");
        rounds
    }
}

fn executor(pool: &Arc<SharedScheduler>, priority: QueryPriority) -> QueryExecutor {
    QueryExecutor::new(pool.clone(), next_query_id(), priority, None)
}

/// Two queries share 4 workers, then one ends: the other gets all 4. Its tasks wait until 4 of
/// them run, so a worker that sleeps through the end of the other query is missed. Whether it
/// sleeps by then is not up to the test, so it tries often.
#[test]
fn the_end_of_a_query_wakes_workers_for_the_other() {
    timeboxed(|| {
        for _ in 0..100 {
            let pool = SharedScheduler::new(4);
            let meeting = Meeting::new(4);
            let ends = executor(&pool, QueryPriority::Normal);
            let stays = executor(&pool, QueryPriority::Normal);
            let (started, running) = channel();
            let mut go = Vec::new();
            let ending: Vec<TaskHandle<()>> = (0..2)
                .map(|_| {
                    let (release, wait) = channel::<()>();
                    go.push(release);
                    let started = started.clone();
                    ends.submit(move || {
                        started.send(()).expect("the test waits");
                        let _ = wait.recv_timeout(LIMIT);
                    })
                })
                .collect();
            let staying: Vec<TaskHandle<()>> = (0..8)
                .map(|_| {
                    let meeting = meeting.clone();
                    stays.submit(move || meeting.meet(1))
                })
                .collect();
            ends.activate();
            stays.activate();
            for _ in 0..2 {
                running.recv_timeout(LIMIT).expect("both run");
            }
            for (release, task) in go.into_iter().zip(ending) {
                drop(release);
                task.join();
            }
            for task in staying {
                task.join();
            }
            assert_eq!(meeting.rounds(), vec![vec![1; 4]; 2]);
        }
    });
}

/// Two queries of 1,000 equal tasks on 4 threads. Each task waits until 4 tasks run, so the
/// rounds show what runs together: always two tasks of each query. Both then end together,
/// which is stronger than completion times within 25% of each other, and needs no clock.
#[test]
fn two_queries_share_workers_fairly() {
    timeboxed(|| {
        let pool = SharedScheduler::new(4);
        let mut held = Held::new(&pool, 4);
        let meeting = Meeting::new(4);
        let queries = [0, 1].map(|query| {
            let exec = executor(&pool, QueryPriority::Normal);
            let handles: Vec<TaskHandle<()>> = (0..1000)
                .map(|_| {
                    let meeting = meeting.clone();
                    exec.submit(move || meeting.meet(query))
                })
                .collect();
            exec.activate();
            (exec, handles)
        });
        held.release(4);
        for (_exec, handles) in queries {
            handles.into_iter().for_each(TaskHandle::join);
        }
        let rounds = meeting.rounds();
        assert_eq!(rounds.len(), 500);
        for (i, round) in rounds.iter().enumerate() {
            let first = round.iter().filter(|&&q| q == 0).count();
            assert_eq!(first, 2, "round {i}: {round:?}");
        }
    });
}

/// A query of tasks that take forever cannot take more than its share of the workers, though it
/// starts first: the tasks of `long` only end once every task of `short` did.
#[test]
fn long_tasks_leave_workers_to_other_queries() {
    timeboxed(|| {
        let pool = SharedScheduler::new(4);
        let long = executor(&pool, QueryPriority::Normal);
        let short = executor(&pool, QueryPriority::Normal);
        let over = Arc::new(AtomicBool::new(false));
        let long_tasks: Vec<TaskHandle<()>> = (0..8)
            .map(|_| {
                let over = over.clone();
                long.submit(move || {
                    let start = std::time::Instant::now();
                    while !over.load(Ordering::SeqCst) {
                        assert!(start.elapsed() < LIMIT, "the short tasks do not run");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                })
            })
            .collect();
        let short_tasks: Vec<TaskHandle<usize>> =
            (0..100).map(|i| short.submit(move || i)).collect();
        long.activate();
        short.activate();
        for (i, task) in short_tasks.into_iter().enumerate() {
            assert_eq!(task.join(), i);
        }
        over.store(true, Ordering::SeqCst);
        long_tasks.into_iter().for_each(TaskHandle::join);
    });
}

/// The order in which one free worker of a 4 thread pool runs 6 tasks of a normal query `N`
/// and 9 of query `P`.
fn order_of(priority: QueryPriority) -> String {
    let pool = SharedScheduler::new(4);
    let mut held = Held::new(&pool, 4);
    let order = Arc::new(Mutex::new(String::new()));
    let queries =
        [('N', QueryPriority::Normal, 6), ('P', priority, 9)].map(|(name, priority, tasks)| {
            let exec = executor(&pool, priority);
            let handles: Vec<TaskHandle<()>> = (0..tasks)
                .map(|_| {
                    let order = order.clone();
                    exec.submit(move || order.lock().unwrap().push(name))
                })
                .collect();
            exec.activate();
            (exec, handles)
        });
    held.release(1);
    for (_exec, handles) in queries {
        handles.into_iter().for_each(TaskHandle::join);
    }
    let order = order.lock().unwrap().clone();
    order
}

/// Priority as C++ defines it: in every round each query gets its equal share (two tasks of 4
/// threads), and then the latency sensitive one gets another task before the next round, so it
/// finishes first. Two normal queries alternate.
#[test]
fn high_priority_runs_first() {
    timeboxed(|| {
        assert_eq!(order_of(QueryPriority::LatencySensitive), "NPNPPNPNPPNPNPP");
        assert_eq!(order_of(QueryPriority::Normal), "NPNPNPNPNPNPPPP");
    });
}

/// Explicit cancellation, which `find_first` does not use (R38).
#[test]
fn should_skip_cancels_remaining_tasks() {
    timeboxed(|| {
        for threads in [1, 4] {
            let pool = SharedScheduler::new(threads);
            // Through `submit`.
            let hit = Arc::new(AtomicBool::new(false));
            let ran = Arc::new(AtomicUsize::new(0));
            let skip = {
                let hit = hit.clone();
                Arc::new(move || hit.load(Ordering::SeqCst))
            };
            let exec = QueryExecutor::new(
                pool.clone(),
                next_query_id(),
                QueryPriority::LatencySensitive,
                Some(skip),
            );
            let handles: Vec<TaskHandle<u32>> = (0..1000)
                .map(|i| {
                    let (hit, ran) = (hit.clone(), ran.clone());
                    exec.submit(move || {
                        ran.fetch_add(1, Ordering::SeqCst);
                        hit.store(true, Ordering::SeqCst);
                        i + 1
                    })
                })
                .collect();
            exec.activate();
            let results: Vec<u32> = handles.into_iter().map(TaskHandle::join).collect();
            let started = ran.load(Ordering::SeqCst);
            assert!((1..500).contains(&started), "{started} of 1000 ran");
            // A skipped task has an empty result, and no task is lost.
            assert_eq!(results.len(), 1000);
            assert_eq!(results.iter().filter(|&&r| r != 0).count(), started);

            // Through `execute`, whose jobs ask themselves.
            assert!(exec.should_skip());
            hit.store(false, Ordering::SeqCst);
            assert!(!exec.should_skip());
            let ran = AtomicUsize::new(0);
            let tasks: Vec<_> = (0..1000)
                .map(|_| {
                    || {
                        hit.store(true, Ordering::SeqCst);
                        ran.fetch_add(1, Ordering::SeqCst) + 1
                    }
                })
                .collect();
            let results = run_all_skippable(&exec, tasks);
            let started = ran.load(Ordering::SeqCst);
            assert!((1..500).contains(&started), "{started} of 1000 ran");
            assert_eq!(results.iter().filter(|&&r| r != 0).count(), started);
        }
    });
}

#[test]
fn task_panic_reaches_join() {
    timeboxed(|| {
        let pool = SharedScheduler::new(2);
        let exec = executor(&pool, QueryPriority::Normal);
        let bad: TaskHandle<u32> = exec.submit(|| panic!("task 1"));
        let good: TaskHandle<u32> = exec.submit(|| 2);
        exec.activate();
        assert_eq!(good.join(), 2);
        let panic = catch_unwind(AssertUnwindSafe(|| bad.join())).unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"task 1"));
        // The workers survive it.
        assert_eq!(run_all(&exec, (0..8).map(|i| move || i).collect()).len(), 8);
        drop(exec);
        let exec = executor(&pool, QueryPriority::Normal);
        assert_eq!(run_all(&exec, vec![|| 1, || 2]), vec![1, 2]);
    });
}

/// `execute` re-raises a panic only after every other job finished, running or queued, and it
/// is the panic of the first job that panicked, as on one thread.
#[test]
fn a_panic_waits_for_running_and_queued_jobs() {
    timeboxed(|| {
        // Owned counters: were `execute` to leave early, the jobs must not use a dead stack.
        let pool = SharedScheduler::new(4);
        let exec = executor(&pool, QueryPriority::Normal);
        let (running, finished) = (Meeting::new(4), Arc::new(AtomicUsize::new(0)));
        let tasks: Vec<_> = (0..64usize)
            .map(|i| {
                let (running, finished) = (running.clone(), finished.clone());
                move || {
                    if i < 4 {
                        running.meet(i);
                    }
                    if i == 1 {
                        panic!("job {i}");
                    }
                    // The panic is well under way while these run.
                    std::thread::sleep(Duration::from_millis(5));
                    finished.fetch_add(1, Ordering::SeqCst);
                    if i == 40 {
                        panic!("job {i}");
                    }
                }
            })
            .collect();
        let panic = catch_unwind(AssertUnwindSafe(|| run_all(&exec, tasks))).unwrap_err();
        assert_eq!(finished.load(Ordering::SeqCst), 63);
        assert_eq!(panic.downcast_ref::<String>().unwrap(), "job 1");
    });
}

/// A panicking query does not disturb another one on the same pool.
#[test]
fn a_panic_stays_in_its_query() {
    timeboxed(|| {
        let pool = SharedScheduler::new(4);
        std::thread::scope(|s| {
            for query in 0..6usize {
                let pool = &pool;
                s.spawn(move || {
                    for _ in 0..50 {
                        let exec = executor(pool, QueryPriority::Normal);
                        let tasks = (0..20usize)
                            .map(|i| {
                                move || {
                                    assert!(query % 2 == 0 || i != 7, "injected");
                                    i + query
                                }
                            })
                            .collect();
                        let got = catch_unwind(AssertUnwindSafe(|| run_all(&exec, tasks)));
                        let want: Vec<usize> = (query..query + 20).collect();
                        assert_eq!(got.ok(), (query % 2 == 0).then_some(want));
                    }
                });
            }
        });
    });
}

#[test]
fn one_thread_runs_in_submission_order() {
    timeboxed(|| {
        let pool = SharedScheduler::new(0); // raised to 1
        assert_eq!(pool.worker_count(), 1);
        let exec = executor(&pool, QueryPriority::Normal);
        let order = Mutex::new(Vec::new());
        let tasks: Vec<_> = (0..100)
            .map(|i| {
                let order = &order;
                move || order.lock().unwrap().push(i)
            })
            .collect();
        run_all(&exec, tasks);
        assert_eq!(*order.lock().unwrap(), (0..100).collect::<Vec<_>>());
        let none: Vec<fn() -> u8> = Vec::new();
        assert!(run_all(&exec, none).is_empty());
    });
}

/// The workers that ran `tasks` tasks which had to meet in groups of `together`.
fn workers_of(exec: &dyn Executor, tasks: usize, together: usize) -> BTreeSet<usize> {
    let meeting = Meeting::new(together);
    let tasks = (0..tasks)
        .map(|i| {
            let meeting = meeting.clone();
            move || {
                meeting.meet(i);
                current_worker().expect("a job runs on a worker")
            }
        })
        .collect();
    run_all(exec, tasks).into_iter().collect()
}

#[test]
fn resize_between_queries() {
    timeboxed(|| {
        let kit = DexKit::new();
        assert_eq!(kit.query_pool_threads(), 0, "the pool is made by a query");
        for n in [2, 8, 2] {
            kit.set_thread_num(n as u32);
            assert_eq!(kit.query_pool_threads(), 0);
            for _ in 0..3 {
                let guard = kit.enter_query(0);
                let exec = guard.executor(next_query_id(), QueryPriority::Normal);
                // All workers run at once, so the ids are exactly 0..n.
                assert_eq!(workers_of(&*exec, n * 4, n), (0..n).collect());
                assert_eq!(kit.query_pool_threads(), n);
            }
        }
        assert_eq!(current_worker(), None);
    });
}

/// A query that entered on the old pool finishes there, at the old size.
#[test]
fn an_old_pool_finishes_its_query() {
    timeboxed(|| {
        let kit = DexKit::new();
        kit.set_thread_num(2);
        let old_guard = kit.enter_query(0);
        let old = old_guard.executor(next_query_id(), QueryPriority::Normal);
        let old = &*old;
        let (started, running) = channel();
        let (go, wait) = channel::<()>();
        std::thread::scope(|s| {
            let query = s.spawn(move || {
                let first = move || {
                    started.send(()).expect("the test waits");
                    wait.recv_timeout(LIMIT).expect("the pool was resized");
                    0
                };
                let tasks: Vec<Box<dyn FnOnce() -> usize + Send>> =
                    vec![Box::new(first), Box::new(|| 1), Box::new(|| 2)];
                assert_eq!(run_all(old, tasks), vec![0, 1, 2]);
                assert_eq!(workers_of(old, 8, 2), [0, 1].into());
            });
            running.recv_timeout(LIMIT).expect("the query runs");
            kit.set_thread_num(8);
            let guard = kit.enter_query(0);
            let new = guard.executor(next_query_id(), QueryPriority::Normal);
            assert_eq!(workers_of(&*new, 32, 8), (0..8).collect());
            assert_eq!(kit.query_pool_threads(), 8);
            go.send(()).expect("the old query waits");
            query.join().expect("the old query finishes");
        });
    });
}

/// The last handle of a pool is dropped by one of its own tasks, also while others are queued.
#[test]
fn a_worker_may_drop_the_last_handle_of_its_pool() {
    timeboxed(|| {
        for threads in [1, 4] {
            let pool = SharedScheduler::new(threads);
            let id = next_query_id();
            let (go, wait) = channel::<()>();
            let (done, finished) = channel();
            let own = pool.clone();
            pool.attach(id, QueryPriority::Normal);
            let last = done.clone();
            pool.submit(
                id,
                Task::new(move || {
                    wait.recv_timeout(LIMIT).expect("the test lets go");
                    drop(own);
                    last.send(()).expect("the test waits");
                }),
            );
            for _ in 0..20 {
                let done = done.clone();
                pool.submit(id, Task::new(move || done.send(()).expect("it waits")));
            }
            pool.activate(id);
            pool.detach(id);
            drop(pool);
            go.send(()).expect("the task waits");
            for _ in 0..21 {
                finished.recv_timeout(LIMIT).expect("every task runs");
            }
        }
    });
}

/// Dropping a pool runs what is queued, and waits for it.
#[test]
fn dropping_the_pool_drains_it() {
    timeboxed(|| {
        let pool = SharedScheduler::new(2);
        let ran = Arc::new(AtomicUsize::new(0));
        let exec = executor(&pool, QueryPriority::Normal);
        for _ in 0..200 {
            let ran = ran.clone();
            // The handle is not joined.
            let _: TaskHandle<()> = exec.submit(move || {
                std::thread::yield_now();
                ran.fetch_add(1, Ordering::SeqCst);
            });
        }
        drop(exec);
        drop(pool);
        assert_eq!(ran.load(Ordering::SeqCst), 200);
    });
}

/// The contract forbids a job to call `execute` on its own executor. Debug builds panic in the
/// job (which reaches the caller); release builds run the jobs inline.
#[test]
fn nested_execute() {
    timeboxed(|| {
        let pool = SharedScheduler::new(1);
        let exec = executor(&pool, QueryPriority::Normal);
        let nested = || run_all(&exec, vec![|| 1, || 2]);
        let got = catch_unwind(AssertUnwindSafe(|| run_all(&exec, vec![nested])));
        if cfg!(debug_assertions) {
            let panic = got.unwrap_err();
            let text = panic.downcast_ref::<&str>().expect("a message");
            assert!(text.contains("nested execute"), "{text}");
        } else {
            assert_eq!(got.unwrap(), vec![vec![1, 2]]);
        }
    });
}

// ---- engines ---------------------------------------------------------------------------------

fn demo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk")
}

fn multidex() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../dexkit-diff/fixtures/multidex/multidex.apk")
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Class,
    Method,
    Field,
}

/// A query for the classes, methods or fields with `text` in their name.
fn query(kind: Kind, text: &str, find_first: bool) -> Vec<u8> {
    let b = &mut FlatBufferBuilder::new();
    let args = StringMatcherArgs {
        value: Some(b.create_string(text)),
        match_type: StringMatchType::Contains,
        ignore_case: false,
    };
    let name = Some(StringMatcher::create(b, &args));
    match kind {
        Kind::Class => {
            let args = ClassMatcherArgs {
                class_name: name,
                ..Default::default()
            };
            let args = FindClassArgs {
                matcher: Some(ClassMatcher::create(b, &args)),
                find_first,
                ..Default::default()
            };
            let root = FindClass::create(b, &args);
            b.finish(root, None);
        }
        Kind::Method => {
            let args = MethodMatcherArgs {
                method_name: name,
                ..Default::default()
            };
            let args = FindMethodArgs {
                matcher: Some(MethodMatcher::create(b, &args)),
                find_first,
                ..Default::default()
            };
            let root = FindMethod::create(b, &args);
            b.finish(root, None);
        }
        Kind::Field => {
            let args = FieldMatcherArgs {
                field_name: name,
                ..Default::default()
            };
            let args = FindFieldArgs {
                matcher: Some(FieldMatcher::create(b, &args)),
                find_first,
                ..Default::default()
            };
            let root = FindField::create(b, &args);
            b.finish(root, None);
        }
    }
    b.finished_data().to_vec()
}

/// Two groups of one string each.
fn batch_query() -> Vec<u8> {
    let b = &mut FlatBufferBuilder::new();
    let groups: Vec<_> = ["a", "onC"]
        .iter()
        .map(|text| {
            let args = StringMatcherArgs {
                value: Some(b.create_string(text)),
                match_type: StringMatchType::Contains,
                ignore_case: false,
            };
            let string = StringMatcher::create(b, &args);
            let args = BatchUsingStringsMatcherArgs {
                union_key: Some(b.create_string(text)),
                using_strings: Some(b.create_vector(&[string])),
            };
            BatchUsingStringsMatcher::create(b, &args)
        })
        .collect();
    let args = BatchFindMethodUsingStringsArgs {
        matchers: Some(b.create_vector(&groups)),
        ..Default::default()
    };
    let root = BatchFindMethodUsingStrings::create(b, &args);
    b.finish(root, None);
    b.finished_data().to_vec()
}

fn ask(kit: &DexKit, kind: Kind, query: &[u8]) -> Vec<u8> {
    match kind {
        Kind::Class => kit.find_class(root::<FindClass>(query).unwrap()),
        Kind::Method => kit.find_method(root::<FindMethod>(query).unwrap()),
        Kind::Field => kit.find_field(root::<FindField>(query).unwrap()),
    }
    .expect("the query is valid")
}

/// Every answer of one engine, in order.
fn answers(kit: &DexKit) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for kind in [Kind::Class, Kind::Method, Kind::Field] {
        for text in ["a", "on", "Fragment", "nothing is called this"] {
            for find_first in [false, true] {
                out.push(ask(kit, kind, &query(kind, text, find_first)));
            }
        }
    }
    let batch = batch_query();
    let batch = flatbuffers::root::<BatchFindMethodUsingStrings>(&batch).unwrap();
    out.push(kit.batch_find_method_using_strings(batch).unwrap());
    out
}

fn serial(path: &std::path::Path, longer_than: usize) -> Vec<Vec<u8>> {
    let kit = DexKit::open(path, 0).expect("the apk opens");
    kit.set_test_executor(Some(Arc::new(SerialExecutor::new())));
    let out = answers(&kit);
    assert_eq!(kit.query_pool_threads(), 0, "the test executor ran them");
    let bytes: usize = out.iter().map(Vec::len).sum();
    assert!(bytes > longer_than, "{bytes} bytes of answers");
    out
}

/// Several engines of several sizes, each asked by several threads at once, find_first and
/// full queries mixed, while their thread count changes: every answer is the serial one.
#[test]
fn engines_and_threads_at_once_answer_like_serial() {
    timeboxed(|| {
        let want = [(demo(), 100_000), (multidex(), 2_000)].map(|(path, longer_than)| {
            let answers = serial(&path, longer_than);
            (path, answers)
        });
        std::thread::scope(|s| {
            for threads in [1, 2, 3, 24] {
                for (path, want) in &want {
                    s.spawn(move || {
                        let kit = DexKit::open(path, 0).expect("the apk opens");
                        kit.set_thread_num(threads);
                        std::thread::scope(|s| {
                            for resizes in [false, false, false, true] {
                                let kit = &kit;
                                s.spawn(move || {
                                    for round in 0..4 {
                                        if resizes {
                                            kit.set_thread_num(threads + round % 2);
                                        }
                                        assert!(answers(kit) == *want, "{threads} threads");
                                    }
                                });
                            }
                        });
                        assert!(kit.query_pool_threads() >= threads as usize);
                    });
                }
            }
        });
    });
}

/// Two queries in the same buffer, one after the other on the same (only) worker: the second
/// must not see what the first derived from the bytes at the same addresses.
#[test]
fn a_worker_forgets_the_query_before() {
    timeboxed(|| {
        let kit = DexKit::open(&demo(), 0).expect("demo.apk opens");
        kit.set_thread_num(1);
        let texts = ["aa", "on"];
        let buffers = texts.map(|t| query(Kind::Class, t, false));
        let want = [0, 1].map(|i| ask(&kit, Kind::Class, &buffers[i]));
        assert!(want[0] != want[1]);
        assert_eq!(buffers[0].len(), buffers[1].len());
        let mut buffer = buffers[0].clone();
        for i in [0, 1, 0, 1] {
            buffer.copy_from_slice(&buffers[i]);
            assert!(ask(&kit, Kind::Class, &buffer) == want[i]);
        }
    });
}
