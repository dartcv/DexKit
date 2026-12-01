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

//! The threads of query pools end with their pools. This file has one test, so no other test
//! of the process has workers.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dexkit_core::exec::run_all;
use dexkit_core::matcher::next_query_id;
use dexkit_core::scheduler::{QueryExecutor, QueryPriority, SharedScheduler, Task};
use dexkit_core::schema::*;
use dexkit_core::DexKit;

/// The names of the pool workers of this process.
fn workers() -> Vec<String> {
    let mut names = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").expect("Linux") {
        let comm = task.expect("a thread").path().join("comm");
        // A thread may end between the two reads.
        let name = std::fs::read_to_string(comm).unwrap_or_default();
        if name.starts_with("dexkit-query") {
            names.push(name.trim().to_owned());
        }
    }
    names.sort();
    names
}

/// A joined thread may stay in /proc for a moment.
fn none_left(what: &str) {
    let start = Instant::now();
    while !workers().is_empty() {
        let left = workers();
        assert!(start.elapsed().as_secs() < 30, "{what}: {left:?} are left");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn run(pool: &Arc<SharedScheduler>) {
    let exec = QueryExecutor::new(pool.clone(), next_query_id(), QueryPriority::Normal, None);
    let tasks = (0..10).map(|i| move || i).collect();
    assert_eq!(run_all(&exec, tasks), (0..10).collect::<Vec<_>>());
}

#[test]
fn threads_end_with_their_pool() {
    let pool = SharedScheduler::new(3);
    let want = ["dexkit-query-0", "dexkit-query-1", "dexkit-query-2"];
    let start = Instant::now();
    // A thread names itself once it runs.
    while workers() != want && start.elapsed().as_secs() < 30 {
        std::thread::yield_now();
    }
    assert_eq!(workers(), want);
    drop(pool);
    none_left("an unused pool");

    for threads in 0..200 {
        let pool = SharedScheduler::new(threads % 9);
        if threads % 4 != 0 {
            run(&pool);
        }
        drop(pool);
    }
    none_left("pools");

    // The last handle of a pool is dropped by its own worker.
    for _ in 0..50 {
        let pool = SharedScheduler::new(4);
        let (id, own) = (next_query_id(), pool.clone());
        pool.attach(id, QueryPriority::Normal);
        pool.submit(id, Task::new(move || drop(own)));
        pool.activate(id);
        pool.detach(id);
        drop(pool);
    }
    none_left("pools dropped by a worker");

    // A panicking query, a resized engine, and engines in general.
    let apk = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk");
    let mut b = flatbuffers::FlatBufferBuilder::new();
    let root = FindClass::create(&mut b, &FindClassArgs::default());
    b.finish(root, None);
    for round in 0..40 {
        let kit = DexKit::open(&apk, 0).expect("demo.apk opens");
        kit.set_thread_num(1 + round % 8);
        kit.find_class(flatbuffers::root::<FindClass>(b.finished_data()).expect("a query"))
            .expect("every class");
        assert_eq!(kit.query_pool_threads(), 1 + round as usize % 8);
        if round % 2 == 0 {
            kit.set_thread_num(5);
            let guard = kit.enter_query(0);
            let exec = guard.executor(next_query_id(), QueryPriority::Normal);
            let panics = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_all(&*exec, vec![|| (), || panic!("injected")]);
            }));
            assert!(panics.is_err());
        }
    }
    none_left("engines");
}
