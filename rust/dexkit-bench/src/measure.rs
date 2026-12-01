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

//! What the child processes do: run one side and time it. One engine of one side lives at a time.

use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use dexkit_diff::{Backend, CppBackend, CppQuery, Op, RustBackend};

use crate::args::{Block, Side};
use crate::digest::{digest, Hash};
use crate::queries::{Case, Work};

/// Samples shorter than this are made of several iterations.
const SAMPLE: Duration = Duration::from_millis(20);
/// A block warms up for this long and this many iterations, but not longer than `WARM_UP_MAX`
/// (of which there is always one iteration).
const WARM_UP: Duration = Duration::from_millis(200);
const WARM_UP_ITERATIONS: usize = 3;
const WARM_UP_MAX: Duration = Duration::from_secs(1);

/// A core, driven the way its JNI bridge drives it, without the copies to and from Java arrays.
/// What differs between the bridges stays in: Rust verifies the query bytes, C++ does not.
trait Engine: Sized {
    fn open(apk: &Path, threads: u32) -> Result<Self, String>;
    fn backend(&self) -> &dyn Backend;
    fn is_warm(&mut self) -> bool;
    /// Thread number and workers of the query pool.
    fn threads(&self) -> (u32, u32);
    /// Runs a query and shows the result before it is freed.
    fn ask<R>(&self, query: &CppQuery, show: impl FnOnce(&[u8]) -> R) -> R;
    fn ask_id<R>(&self, op: Op, id: i64, show: impl FnOnce(&[u8]) -> R) -> R;
}

impl Engine for CppBackend {
    fn open(apk: &Path, threads: u32) -> Result<Self, String> {
        CppBackend::open_on(apk, threads)
            .map_err(|code| format!("the C++ core does not open the APK, error {code}"))
    }

    fn backend(&self) -> &dyn Backend {
        self
    }

    fn is_warm(&mut self) -> bool {
        CppBackend::is_warm(self)
    }

    fn threads(&self) -> (u32, u32) {
        CppBackend::threads(self)
    }

    fn ask<R>(&self, query: &CppQuery, show: impl FnOnce(&[u8]) -> R) -> R {
        let result = self.run(query);
        show(result.unwrap_or_else(|e| panic!("C++: {e}")).bytes())
    }

    fn ask_id<R>(&self, op: Op, id: i64, show: impl FnOnce(&[u8]) -> R) -> R {
        let result = self.run_id(op, id);
        show(result.unwrap_or_else(|e| panic!("C++: {e}")).bytes())
    }
}

impl Engine for RustBackend {
    fn open(apk: &Path, threads: u32) -> Result<Self, String> {
        RustBackend::open_on(apk, threads)
            .map_err(|e| format!("the Rust core does not open the APK: {e}"))
    }

    fn backend(&self) -> &dyn Backend {
        self
    }

    fn is_warm(&mut self) -> bool {
        RustBackend::is_warm(self)
    }

    fn threads(&self) -> (u32, u32) {
        RustBackend::threads(self)
    }

    fn ask<R>(&self, query: &CppQuery, show: impl FnOnce(&[u8]) -> R) -> R {
        show(&self.query(query.op(), query.bytes()))
    }

    fn ask_id<R>(&self, op: Op, id: i64, show: impl FnOnce(&[u8]) -> R) -> R {
        show(&self.query(op, &id.to_le_bytes()))
    }
}

/// What a side answers to a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub rows: u64,
    pub hash: u64,
    /// The size of all results of an iteration.
    pub bytes: u64,
}

/// What a block of samples gives.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Measured {
    pub loops: usize,
    /// Nanoseconds per sample, of `loops` iterations each.
    pub samples: Vec<u64>,
    pub peak_kb: u64,
}

/// `VmHWM` of this process.
pub fn peak_kb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    let number = line.and_then(|l| l.split_whitespace().next()?.parse().ok());
    number.unwrap_or(0)
}

pub fn max_threads() -> u32 {
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    u32::try_from(n).expect("few threads")
}

pub fn answers(
    side: Side,
    apk: &Path,
    threads: u32,
    cases: &[Case],
) -> Result<Vec<(&'static str, Answer)>, String> {
    match side {
        Side::Cpp => answers_of::<CppBackend>(apk, threads, cases),
        Side::Rust => answers_of::<RustBackend>(apk, threads, cases),
    }
}

fn answers_of<E: Engine>(
    apk: &Path,
    threads: u32,
    cases: &[Case],
) -> Result<Vec<(&'static str, Answer)>, String> {
    let mut engine = E::open(apk, max_threads())?;
    let mut full = false;
    let mut out = vec![];
    for case in cases {
        if !full && !matches!(case.work, Work::Open) {
            engine.backend().init_full_cache();
            engine.backend().set_thread_num(threads);
            full = true;
            if !engine.is_warm() {
                return Err("init_full_cache did not build every table".to_owned());
            }
        }
        let answer = answer(&engine, &case.work).map_err(|e| format!("{}: {e}", case.name))?;
        out.push((case.name, answer));
    }
    Ok(out)
}

fn answer<E: Engine>(engine: &E, work: &Work) -> Result<Answer, String> {
    let mut hash = Hash::new();
    let (mut rows, mut bytes) = (0, 0);
    match work {
        Work::Open => {
            let backend = engine.backend();
            for i in 0..backend.dex_num() {
                let info = backend.dex_item_info(i).expect("a dex file");
                rows += u64::from(info.class_def_count);
                bytes += 1;
                hash.block(format!("{info:?}").as_bytes());
            }
        }
        Work::FullCache { methods, fields } => {
            // Every kind of table that a getter reads, on some methods and fields.
            let of_methods = [Op::GetCallMethods, Op::GetInvokeMethods];
            let of_fields = [Op::FieldGetMethods, Op::FieldPutMethods];
            let backend = engine.backend();
            for (ops, ids) in [(of_methods, methods), (of_fields, fields)] {
                for (op, id) in ids.iter().flat_map(|&id| ops.map(|op| (op, id))) {
                    let result = backend.query(op, &id.to_le_bytes());
                    rows += digest(op, &result, &mut hash)?.0;
                }
            }
            for (op, id) in methods.iter().flat_map(|&id| {
                // These are no FlatBuffers: equal results have equal bytes.
                [Op::GetMethodUsingStrings, Op::GetMethodOpCodes].map(|op| (op, id))
            }) {
                hash.block(&backend.query(op, &id.to_le_bytes()));
            }
            bytes = backend.dex_num() as u64;
        }
        Work::Queries(queries) => {
            for (i, query) in verified(queries)?.iter().enumerate() {
                let found = engine.ask(query, |result| {
                    bytes += result.len() as u64;
                    digest(query.op(), result, &mut hash)
                });
                let (found, fewest) = found?;
                if fewest == 0 {
                    return Err(format!("query {i} finds nothing (or nothing for a group)"));
                }
                rows += found;
            }
        }
        Work::Ids(op, ids) => {
            for &id in ids {
                let found = engine.ask_id(*op, id, |result| {
                    bytes += result.len() as u64;
                    digest(*op, result, &mut hash)
                });
                rows += found?.0;
            }
        }
    }
    if rows == 0 {
        return Err("the answer is empty".to_owned());
    }
    Ok(Answer {
        rows,
        hash: hash.0,
        bytes,
    })
}

fn verified(queries: &[(Op, Vec<u8>)]) -> Result<Vec<CppQuery>, String> {
    let query = |(op, bytes): &(Op, Vec<u8>)| {
        CppQuery::new(*op, bytes).ok_or("a query does not verify".to_owned())
    };
    queries.iter().map(query).collect()
}

pub fn block(
    side: Side,
    apk: &Path,
    threads: u32,
    case: &Case,
    plan: Block,
) -> Result<Measured, String> {
    match side {
        Side::Cpp => Bench::<CppBackend>::new(apk, threads, &case.work)?.block(plan),
        Side::Rust => Bench::<RustBackend>::new(apk, threads, &case.work)?.block(plan),
    }
}

enum Task<'a, E> {
    Open,
    FullCache,
    Queries(E, Vec<CppQuery>),
    Ids(E, Op, &'a [i64]),
}

struct Bench<'a, E> {
    apk: PathBuf,
    threads: u32,
    task: Task<'a, E>,
}

impl<'a, E: Engine> Bench<'a, E> {
    fn new(apk: &Path, threads: u32, work: &'a Work) -> Result<Self, String> {
        // Not timed, so it may use every thread.
        let warm = || {
            let mut engine = E::open(apk, max_threads())?;
            engine.backend().init_full_cache();
            engine.backend().set_thread_num(threads);
            match engine.is_warm() {
                true => Ok(engine),
                false => Err("init_full_cache did not build every table".to_owned()),
            }
        };
        Ok(Bench {
            apk: apk.to_owned(),
            threads,
            task: match work {
                Work::Open => Task::Open,
                Work::FullCache { .. } => Task::FullCache,
                Work::Queries(queries) => Task::Queries(warm()?, verified(queries)?),
                Work::Ids(op, ids) => Task::Ids(warm()?, *op, ids),
            },
        })
    }

    /// One iteration: the time of its timed part, and a number that is the same for both sides.
    fn iteration(&self) -> Result<(Duration, u64), String> {
        Ok(match &self.task {
            Task::Open => {
                let start = Instant::now();
                let engine = E::open(&self.apk, self.threads)?;
                let dex_files = engine.backend().dex_num() as u64;
                drop(engine);
                (start.elapsed(), dex_files)
            }
            Task::FullCache => {
                let engine = E::open(&self.apk, self.threads)?;
                let start = Instant::now();
                engine.backend().init_full_cache();
                let time = start.elapsed();
                (time, engine.backend().dex_num() as u64)
            }
            Task::Queries(engine, queries) => {
                let start = Instant::now();
                let mut bytes = 0;
                for query in queries {
                    bytes += engine.ask(query, |result| black_box(result).len() as u64);
                }
                (start.elapsed(), bytes)
            }
            Task::Ids(engine, op, ids) => {
                let start = Instant::now();
                let mut bytes = 0;
                for &id in *ids {
                    bytes += engine.ask_id(*op, id, |result| black_box(result).len() as u64);
                }
                (start.elapsed(), bytes)
            }
        })
    }

    fn block(&self, plan: Block) -> Result<Measured, String> {
        let begin = Instant::now();
        let mut expected = plan.bytes;
        let mut checked = || {
            let (time, bytes) = self.iteration()?;
            if expected == 0 {
                expected = bytes;
            }
            match bytes == expected {
                true => Ok(time),
                false => Err(format!("an answer of {bytes} bytes, not of {expected}")),
            }
        };
        let (mut count, mut last) = (0, Duration::ZERO);
        while count == 0
            || (begin.elapsed() < WARM_UP_MAX
                && (count < WARM_UP_ITERATIONS || begin.elapsed() < WARM_UP))
        {
            last = checked()?;
            count += 1;
        }
        self.check_threads()?;
        let loops = match plan.loops {
            0 => loops(last),
            n => n,
        };
        let mut samples = vec![];
        while samples.len() < plan.samples
            && (samples.len() < plan.min || begin.elapsed() < plan.budget)
        {
            let mut time = Duration::ZERO;
            for _ in 0..loops {
                time += checked()?;
            }
            samples.push(time.as_nanos() as u64);
        }
        Ok(Measured {
            loops,
            samples,
            peak_kb: peak_kb(),
        })
    }

    /// The queries ran on the threads they should run on.
    fn check_threads(&self) -> Result<(), String> {
        let (engine, pool) = match &self.task {
            Task::Queries(engine, _) => (engine, self.threads),
            // The getters need no pool.
            Task::Ids(engine, ..) => (engine, 0),
            _ => return Ok(()),
        };
        match engine.threads() == (self.threads, pool) {
            true => Ok(()),
            false => Err(format!(
                "threads and workers are {:?}, not {:?}",
                engine.threads(),
                (self.threads, pool)
            )),
        }
    }
}

/// How many iterations of this time make a sample.
fn loops(iteration: Duration) -> usize {
    let n = SAMPLE.as_nanos().div_ceil(iteration.as_nanos().max(1));
    usize::try_from(n).unwrap_or(1).clamp(1, 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_iterations_loop() {
        assert_eq!(loops(Duration::from_millis(500)), 1);
        assert_eq!(loops(Duration::from_millis(20)), 1);
        assert_eq!(loops(Duration::from_millis(1)), 20);
        assert_eq!(loops(Duration::from_micros(300)), 67);
        assert_eq!(loops(Duration::ZERO), 1_000_000);
    }
}
