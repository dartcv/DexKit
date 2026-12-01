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

//! The parent process: starts the children, alternates the sides and compares the answers. It
//! never loads an engine itself.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::args::{child_args, Args, Block, Job, Side};
use crate::measure::{max_threads, Answer, Measured};
use crate::memory;
use crate::queries::{decode_discovered, encode, Case, Discovered, CASES};
use crate::report::{CaseResult, Stats};

/// How often the memory is looked at while a child runs.
const WATCH: Duration = Duration::from_millis(5);

pub fn bench(args: &Args) -> Result<(Discovered, Vec<CaseResult>), String> {
    let size = match std::fs::metadata(&args.apk) {
        Ok(file) if file.is_file() => file.len(),
        Ok(_) => return Err(format!("{} is not a file", args.label)),
        Err(e) => return Err(format!("{}: {e}", args.label)),
    };
    let parent = Parent {
        args,
        threads: if args.one_thread { 1 } else { max_threads() },
    };
    eprintln!("{}: looking for queries", args.label);
    // The size of the dex files is not known yet; deflated they are about half of it.
    let guess = memory::guess_kb(2 * size);
    let job = Job::Discover(args.cases.clone());
    let found = parent.run(&job, vec![], Need::Guess(guess))?;
    let found = decode_discovered(&found)?;

    let mut needs = Needs::new(memory::guess_kb(found.dex_bytes));
    let answers = match args.side {
        Some(_) => vec![],
        None => parent.answers(&found.cases, &mut needs)?,
    };
    let mut results = vec![];
    for (i, case) in found.cases.iter().enumerate() {
        eprintln!("[{}/{}] {}", i + 1, found.cases.len(), case.name);
        let answer = answers.get(i);
        results.push(parent.case(case, answer, &mut needs)?);
    }
    Ok((found, results))
}

#[derive(Clone, Copy)]
enum Need {
    Guess(u64),
    Measured(u64),
}

/// The memory that a child needs, in kB: the peak of an earlier child with the same side and case,
/// else the highest of the earlier children of the side, else that of both sides, else a guess.
struct Needs {
    guess: u64,
    of_side: Vec<(Side, u64)>,
    of_case: Vec<(Side, &'static str, u64)>,
}

impl Needs {
    fn new(guess: u64) -> Needs {
        Needs {
            guess,
            of_side: vec![],
            of_case: vec![],
        }
    }

    fn of(&self, side: Side, case: Option<&str>) -> Need {
        let same = self
            .of_case
            .iter()
            .filter(|x| x.0 == side && Some(x.1) == case);
        let any = self.of_side.iter().filter(|x| x.0 == side).map(|x| x.1);
        if let Some(kb) = same.map(|x| x.2).max().or(any.max()) {
            return Need::Measured(kb);
        }
        // Nothing of this side yet: never expect less than the other side needed.
        let of_sides = self.of_side.iter().map(|x| x.1);
        let of_cases = self.of_case.iter().map(|x| x.2);
        Need::Guess(of_sides.chain(of_cases).fold(self.guess, u64::max))
    }

    fn measured(&mut self, side: Side, case: Option<&'static str>, kb: u64) {
        match case {
            Some(case) => self.of_case.push((side, case, kb)),
            None => self.of_side.push((side, kb)),
        }
    }
}

/// The sides of the blocks of a case: C++, Rust, Rust, C++, C++, Rust and so on.
fn order(blocks: usize) -> Vec<Side> {
    let pair = |i| match i % 2 {
        0 => [Side::Cpp, Side::Rust],
        _ => [Side::Rust, Side::Cpp],
    };
    (0..blocks).flat_map(pair).collect()
}

/// The part of `total` that block `i` of `blocks` takes.
fn part(total: usize, blocks: usize, i: usize) -> usize {
    total / blocks + usize::from(i < total % blocks)
}

struct Parent<'a> {
    args: &'a Args,
    threads: u32,
}

impl Parent<'_> {
    /// What both sides answer to the cases, once it is known to be the same.
    fn answers(&self, cases: &[Case], needs: &mut Needs) -> Result<Vec<Both>, String> {
        let input = encode(cases);
        let mut of = |side: Side| {
            eprintln!("{}: answering every case once", side.name());
            let job = Job::Answers(side, self.threads);
            let out = self.run(&job, input.clone(), needs.of(side, None))?;
            let (answers, peak) = decode_answers(&out)?;
            needs.measured(side, None, peak);
            let names = answers.iter().map(|a| a.0);
            match names.eq(cases.iter().map(|case| case.name)) {
                true => Ok(answers),
                false => Err(format!("{}: not every case was answered", side.name())),
            }
        };
        let (cpp, rust) = (of(Side::Cpp)?, of(Side::Rust)?);
        compare(&cpp, &rust)
    }

    fn case(
        &self,
        case: &Case,
        answer: Option<&Both>,
        needs: &mut Needs,
    ) -> Result<CaseResult, String> {
        let args = self.args;
        let input = encode(std::slice::from_ref(case));
        let order: Vec<Side> = match args.side {
            Some(side) => vec![side; args.blocks],
            None => order(args.blocks),
        };
        // Blocks of a case that run one after the other and take the same samples.
        let group = order.len() / args.blocks;
        let budget = args.budget / u32::try_from(order.len()).expect("few blocks");
        let (mut loops, mut taken) = (0, 0);
        let mut blocks: Vec<(Side, Measured)> = vec![];
        for (i, side) in order.into_iter().enumerate() {
            let first = i % group == 0;
            let min = part(args.min_samples, args.blocks, i / group).max(1);
            let planned = part(args.iters, args.blocks, i / group);
            let block = Block {
                samples: if first { planned } else { taken },
                min: if first { min } else { taken },
                budget,
                loops,
                bytes: answer.map_or(0, |both| both.of(side).bytes),
            };
            let job = Job::Block(side, self.threads, block);
            let out = self.run(&job, input.clone(), needs.of(side, Some(case.name)))?;
            let measured = decode_measured(&out)?;
            eprintln!(
                "  {:<4} {} samples of {} iterations, peak {} MB",
                side.name(),
                measured.samples.len(),
                measured.loops,
                measured.peak_kb >> 10
            );
            needs.measured(side, Some(case.name), measured.peak_kb);
            (loops, taken) = (measured.loops, measured.samples.len());
            blocks.push((side, measured));
        }
        let stats = |side: Side| {
            let of_side = blocks.iter().filter(|b| b.0 == side);
            Stats::of(&of_side.map(|b| b.1.clone()).collect::<Vec<_>>())
        };
        Ok(CaseResult {
            name: case.name,
            cold: !case.work.is_warm(),
            questions: case.work.len(),
            query_hash: case.hash(),
            answer: answer.map(|both| both.cpp),
            loops,
            cpp: stats(Side::Cpp),
            rust: stats(Side::Rust),
        })
    }

    /// Runs a child to its end and returns what it writes, if there is the memory for it.
    fn run(&self, job: &Job, input: Vec<u8>, need: Need) -> Result<Vec<u8>, String> {
        if let Some(available) = memory::available_kb() {
            let (kb, measured) = match need {
                Need::Guess(kb) => (kb, false),
                Need::Measured(kb) => (kb, true),
            };
            memory::check(kb, available, measured)?;
        }
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let mut child = Command::new(exe)
            .arg("--child")
            .arg(&self.args.apk)
            .args(child_args(job))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("a child process: {e}"))?;
        let mut stdin = child.stdin.take().expect("piped");
        let mut stdout = child.stdout.take().expect("piped");
        let child = Arc::new(Mutex::new(child));
        let (done, watched) = channel::<()>();
        let (out, starved) = std::thread::scope(|scope| {
            let watcher = {
                let child = child.clone();
                scope.spawn(move || loop {
                    match watched.recv_timeout(WATCH) {
                        Err(RecvTimeoutError::Timeout) => {}
                        _ => return false,
                    }
                    // Half of what a start needs to be free: a child may need a bit more than
                    // before, but must not make the machine swap.
                    let available = memory::available_kb();
                    if available.is_some_and(|kb| kb < memory::RESERVE_KB / 2) {
                        let mut child = child.lock().unwrap_or_else(PoisonError::into_inner);
                        let _ = child.kill();
                        return true;
                    }
                })
            };
            // A child that fails before it has read everything says why itself.
            scope.spawn(move || {
                let _ = stdin.write_all(&input);
            });
            let mut out = vec![];
            let read = stdout.read_to_end(&mut out).map(|_| out);
            drop(done);
            (read, watcher.join().unwrap_or(true))
        });
        let mut child = child.lock().unwrap_or_else(PoisonError::into_inner);
        let status = child.wait().map_err(|e| format!("a child process: {e}"))?;
        if starved {
            return Err(format!(
                "stopped: less than {} MB of memory left",
                memory::RESERVE_KB >> 11
            ));
        }
        match status.success() {
            true => out.map_err(|e| format!("a child process: {e}")),
            false => Err(format!("the child process for {job:?} failed ({status})")),
        }
    }
}

/// The answers of both sides to a case: the same rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Both {
    cpp: Answer,
    rust: Answer,
}

impl Both {
    fn of(&self, side: Side) -> &Answer {
        match side {
            Side::Cpp => &self.cpp,
            Side::Rust => &self.rust,
        }
    }
}

/// The answers of both sides are the same and not empty.
fn compare(
    cpp: &[(&'static str, Answer)],
    rust: &[(&'static str, Answer)],
) -> Result<Vec<Both>, String> {
    let same = |(a, b): (&(&'static str, Answer), &(&'static str, Answer))| {
        // Equal rows, but the two cores may lay them out in different numbers of bytes.
        let rows = |answer: &Answer| (answer.rows, answer.hash);
        if a.0 != b.0 || rows(&a.1) != rows(&b.1) || a.1.rows == 0 {
            return Err(format!(
                "{}: the answers differ or are empty: C++ {} rows, hash {:016x}; \
                 Rust {} rows, hash {:016x}",
                a.0, a.1.rows, a.1.hash, b.1.rows, b.1.hash
            ));
        }
        Ok(Both {
            cpp: a.1,
            rust: b.1,
        })
    };
    match cpp.len() == rust.len() {
        true => cpp.iter().zip(rust).map(same).collect(),
        false => Err("the sides answered different cases".to_owned()),
    }
}

// ---- pipes -------------------------------------------------------------------------------------

pub fn encode_answers(answers: &[(&'static str, Answer)], peak_kb: u64) -> String {
    let line = |(name, a): &(&str, Answer)| format!("{name} {} {} {}\n", a.rows, a.hash, a.bytes);
    answers.iter().map(line).collect::<String>() + &format!("peak {peak_kb}\n")
}

#[allow(clippy::type_complexity)]
fn decode_answers(bytes: &[u8]) -> Result<(Vec<(&'static str, Answer)>, u64), String> {
    let bad = || "bad answers from a child process".to_owned();
    let text = std::str::from_utf8(bytes).map_err(|_| bad())?;
    let (mut answers, mut peak) = (vec![], None);
    for line in text.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        let number = |i: usize| words[i].parse::<u64>().map_err(|_| bad());
        match (words[0], words.len()) {
            ("peak", 2) => peak = Some(number(1)?),
            (name, 4) => {
                let name = CASES.iter().find(|case| **case == name).ok_or_else(bad)?;
                let answer = Answer {
                    rows: number(1)?,
                    hash: number(2)?,
                    bytes: number(3)?,
                };
                answers.push((*name, answer));
            }
            _ => return Err(bad()),
        }
    }
    Ok((answers, peak.ok_or_else(bad)?))
}

pub fn encode_measured(m: &Measured) -> String {
    let samples: String = m.samples.iter().map(|ns| format!(" {ns}")).collect();
    format!("{} {}{samples}\n", m.loops, m.peak_kb)
}

fn decode_measured(bytes: &[u8]) -> Result<Measured, String> {
    let bad = || "bad samples from a child process".to_owned();
    let text = std::str::from_utf8(bytes).map_err(|_| bad())?;
    let numbers = text
        .split_whitespace()
        .map(|x| x.parse().map_err(|_| bad()));
    match numbers.collect::<Result<Vec<u64>, String>>()?[..] {
        [loops, peak_kb, ref samples @ ..] if loops > 0 && !samples.is_empty() => Ok(Measured {
            loops: usize::try_from(loops).map_err(|_| bad())?,
            samples: samples.to_vec(),
            peak_kb,
        }),
        _ => Err(bad()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sides_alternate() {
        use Side::{Cpp, Rust};
        assert_eq!(order(1), [Cpp, Rust]);
        assert_eq!(order(4), [Cpp, Rust, Rust, Cpp, Cpp, Rust, Rust, Cpp]);
    }

    #[test]
    fn the_samples_are_split_over_the_blocks() {
        let parts = |total, blocks| {
            (0..blocks)
                .map(|i| part(total, blocks, i))
                .collect::<Vec<_>>()
        };
        assert_eq!(parts(10, 4), [3, 3, 2, 2]);
        assert_eq!(parts(4, 4), [1, 1, 1, 1]);
        assert_eq!(parts(3, 1), [3]);
    }

    #[test]
    fn answers_must_be_the_same_and_not_empty() {
        let answer = |rows, hash, bytes| vec![("init_path", Answer { rows, hash, bytes })];
        let good = answer(3, 7, 100);
        let same = answer(3, 7, 90);
        let both = compare(&good, &same).unwrap();
        assert_eq!(both[0].of(Side::Cpp), &good[0].1);
        assert_eq!(both[0].of(Side::Rust), &same[0].1);
        assert!(compare(&good, &answer(3, 8, 100)).is_err());
        assert!(compare(&good, &answer(4, 7, 100)).is_err());
        assert!(compare(&answer(0, 7, 0), &answer(0, 7, 0)).is_err());
        assert!(compare(&good, &[]).is_err());
    }

    #[test]
    fn pipes_are_read_back() {
        let answers = [(
            "init_path",
            Answer {
                rows: 1,
                hash: u64::MAX,
                bytes: 2,
            },
        )];
        let text = encode_answers(&answers, 77);
        assert_eq!(decode_answers(text.as_bytes()), Ok((answers.to_vec(), 77)));
        assert!(decode_answers(b"init_path 1 2\n").is_err());
        assert!(decode_answers(b"").is_err());
        let measured = Measured {
            loops: 3,
            samples: vec![5, 6],
            peak_kb: 9,
        };
        let text = encode_measured(&measured);
        assert_eq!(decode_measured(text.as_bytes()), Ok(measured));
        assert!(decode_measured(b"3 9\n").is_err());
    }

    #[test]
    fn the_need_is_the_peak_that_was_measured() {
        let mut needs = Needs::new(5);
        assert!(matches!(
            needs.of(Side::Cpp, Some("init_path")),
            Need::Guess(5)
        ));
        needs.measured(Side::Cpp, None, 100);
        assert!(matches!(
            needs.of(Side::Cpp, Some("init_path")),
            Need::Measured(100)
        ));
        // The other side's peak counts until this one has its own.
        assert!(matches!(
            needs.of(Side::Rust, Some("init_path")),
            Need::Guess(100)
        ));
        needs.measured(Side::Cpp, Some("init_path"), 30);
        assert!(matches!(
            needs.of(Side::Cpp, Some("init_path")),
            Need::Measured(30)
        ));
        assert!(matches!(needs.of(Side::Cpp, None), Need::Measured(100)));
    }
}
