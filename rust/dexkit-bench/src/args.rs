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

//! The command line, of the benchmark itself and of the child processes it starts.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use crate::queries::CASES;

pub const HELP: &str = "\
Compares the C++ core, built as it ships, with the Rust core.

usage: dexkit-bench --apk <path> [options]

  --threads 1|max     threads of both engines (default max: the available parallelism)
  --iters <n>         samples per side and case (default 10)
  --budget <s>        time per case for the samples of both sides, warm-ups included but not
                      the loading (default 120)
  --min-samples <n>   samples per side that are taken even over the budget (default 4)
  --blocks <n>        processes per side that the samples of a case are split over (default 4)
  --case <name>       only this case; may be repeated
  --side cpp|rust     only this side, for a profiler: nothing is compared and nothing can fail
  --label <text>      name of the APK in the table and the JSON (default: its file name)
  --json <file>       write the results there too
  --help

Method. Every block of samples is a child process of its own that loads one engine of one side;
two engines never live at the same time. The blocks of the sides alternate: C++, Rust, Rust, C++,
C++, Rust and so on, and both sides take the same number of samples and of iterations per sample.
Every block warms up before it measures. Before any of that, one child per side answers every
case, and row counts, hashes and byte totals of the two must be equal and not empty.

Cold cases: every iteration has an engine of its own.
  init_path             opening and closing an engine (both timed)
  init_full_cache       building every table of an engine that was just opened (only this timed)
Warm cases: one engine per block with every table built. Nothing but the queries is timed; every
iteration asks all queries of the case.
  find_class_by_name    find_class_using_strings  find_method_invokes
  find_method_using_numbers  find_method_op_seq   find_field_get_put
  batch_class_100       batch_method_100
  call_methods_all      invoke_methods_all

A sample loops over an iteration that is faster than 20 ms, and times are per iteration. `spread`
is (max - min) / median. The peak RSS (VmHWM) of a side is that of its largest process.

A child starts only if its need fits into the memory, and is stopped when the memory runs out. The
need is a guess until something was measured: on a large APK, also set a hard limit, for example
  systemd-run --user --scope -p MemoryMax=8G -p MemorySwapMax=0 dexkit-bench --apk <path>
A run with --case or --side is no verdict on the gate, whatever its exit code.

exit code: 0, 1 if a Rust median exceeds 1.10 times the C++ one, 2 for errors: a bad APK, answers
that differ or are empty, not enough memory.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Cpp,
    Rust,
}

impl Side {
    pub fn name(self) -> &'static str {
        match self {
            Side::Cpp => "cpp",
            Side::Rust => "rust",
        }
    }

    fn parse(text: &str) -> Result<Side, String> {
        [Side::Cpp, Side::Rust]
            .into_iter()
            .find(|side| side.name() == text)
            .ok_or_else(|| format!("no side '{text}', only cpp and rust"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub apk: PathBuf,
    /// One thread, or else the available parallelism.
    pub one_thread: bool,
    pub iters: usize,
    pub budget: Duration,
    pub min_samples: usize,
    pub blocks: usize,
    /// In the order of [`CASES`].
    pub cases: Vec<&'static str>,
    pub side: Option<Side>,
    pub label: String,
    pub json: Option<PathBuf>,
}

/// What a child process does. Its other inputs come from stdin, its results go to stdout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Job {
    /// Find the queries of these cases.
    Discover(Vec<&'static str>),
    /// Answer every case once.
    Answers(Side, u32),
    /// Measure a block of samples of one case.
    Block(Side, u32, Block),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub samples: usize,
    /// Samples taken even over the budget.
    pub min: usize,
    pub budget: Duration,
    /// Iterations per sample, 0 to choose them.
    pub loops: usize,
    /// The bytes an iteration answers, 0 if that is not known.
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Bench(Args),
    Child(PathBuf, Job),
}

pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut args = args.into_iter().peekable();
    if args.peek().is_some_and(|arg| arg == "--child") {
        return child(args.skip(1).collect());
    }
    let mut apk = None;
    let (mut one_thread, mut side, mut label, mut json) = (false, None, None, None);
    let (mut iters, mut min_samples, mut blocks, mut budget) = (10, 4, 4, 120);
    let mut wanted: Vec<String> = vec![];
    while let Some(arg) = args.next() {
        let arg = text(arg)?;
        if arg == "--help" || arg == "-h" {
            return Ok(Command::Help);
        }
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--apk" => apk = Some(PathBuf::from(value()?)),
            "--json" => json = Some(PathBuf::from(value()?)),
            "--label" => label = Some(text(value()?)?),
            "--case" => wanted.push(text(value()?)?),
            "--side" => side = Some(Side::parse(&text(value()?)?)?),
            "--iters" => iters = positive(&arg, value()?)?,
            "--min-samples" => min_samples = positive(&arg, value()?)?,
            "--blocks" => blocks = positive(&arg, value()?)?,
            "--budget" => budget = positive(&arg, value()?)?,
            "--threads" => {
                one_thread = match text(value()?)?.as_str() {
                    "1" => true,
                    "max" => false,
                    other => return Err(format!("--threads is 1 or max, not '{other}'")),
                }
            }
            _ => return Err(format!("unknown option '{arg}'")),
        }
    }
    let apk = apk.ok_or("--apk is missing")?;
    let file_name = apk.file_name().map(|n| n.to_string_lossy().into_owned());
    Ok(Command::Bench(Args {
        one_thread,
        iters,
        budget: Duration::from_secs(budget as u64),
        min_samples: min_samples.min(iters),
        blocks: blocks.min(iters),
        cases: cases(&wanted)?,
        side,
        label: label.or(file_name).ok_or("--apk is not a file")?,
        json,
        apk,
    }))
}

fn text(arg: OsString) -> Result<String, String> {
    arg.into_string()
        .map_err(|arg| format!("not UTF-8: {}", arg.to_string_lossy()))
}

fn positive(option: &str, arg: OsString) -> Result<usize, String> {
    let arg = text(arg)?;
    match arg.parse() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(format!("{option} is a number above 0, not '{arg}'")),
    }
}

fn cases(wanted: &[String]) -> Result<Vec<&'static str>, String> {
    if let Some(name) = wanted.iter().find(|name| !CASES.contains(&name.as_str())) {
        return Err(format!("no case '{name}'; there are {}", CASES.join(", ")));
    }
    let all = CASES.iter().copied();
    Ok(all
        .filter(|case| wanted.is_empty() || wanted.iter().any(|name| name == case))
        .collect())
}

/// The arguments of a child process, after `--child <apk>`.
pub fn child_args(job: &Job) -> Vec<String> {
    match job {
        Job::Discover(cases) => vec!["discover".to_owned(), cases.join(",")],
        Job::Answers(side, threads) => {
            vec![
                "answers".to_owned(),
                side.name().to_owned(),
                threads.to_string(),
            ]
        }
        Job::Block(side, threads, block) => vec![
            "block".to_owned(),
            side.name().to_owned(),
            threads.to_string(),
            block.samples.to_string(),
            block.min.to_string(),
            block.budget.as_millis().to_string(),
            block.loops.to_string(),
            block.bytes.to_string(),
        ],
    }
}

fn child(args: Vec<OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();
    let apk = args.next().ok_or("--child needs an APK")?;
    let args = args.map(text).collect::<Result<Vec<_>, _>>()?;
    fn number<T: std::str::FromStr>(arg: &str) -> Result<T, String> {
        arg.parse().map_err(|_| format!("not a number: '{arg}'"))
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let job = match args[..] {
        ["discover", names] => {
            let names: Vec<String> = names.split(',').map(str::to_owned).collect();
            Job::Discover(cases(&names)?)
        }
        ["answers", side, threads] => Job::Answers(Side::parse(side)?, number(threads)?),
        ["block", side, threads, samples, min, budget, loops, bytes] => Job::Block(
            Side::parse(side)?,
            number(threads)?,
            Block {
                samples: number(samples)?,
                min: number(min)?,
                budget: Duration::from_millis(number(budget)?),
                loops: number(loops)?,
                bytes: number(bytes)?,
            },
        ),
        _ => return Err("bad arguments of a child process".to_owned()),
    };
    Ok(Command::Child(PathBuf::from(apk), job))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(args: &str) -> Result<Command, String> {
        parse(args.split_whitespace().map(OsString::from))
    }

    fn bench(args: &str) -> Args {
        match parsed(args) {
            Ok(Command::Bench(args)) => args,
            other => panic!("{args}: {other:?}"),
        }
    }

    #[test]
    fn defaults() {
        let args = bench("--apk some/dir/x.apk");
        assert_eq!(args.apk, PathBuf::from("some/dir/x.apk"));
        assert_eq!((args.iters, args.min_samples, args.blocks), (10, 4, 4));
        assert_eq!(args.label, "x.apk");
        assert_eq!(args.cases, CASES);
        assert!(!args.one_thread && args.side.is_none() && args.json.is_none());
    }

    #[test]
    fn options() {
        let args = bench(
            "--apk x.apk --threads 1 --iters 2 --side rust --json o.json --label big \
             --case batch_class_100 --case init_path --budget 7",
        );
        assert!(args.one_thread);
        assert_eq!(args.side, Some(Side::Rust));
        assert_eq!(args.json, Some(PathBuf::from("o.json")));
        assert_eq!(args.label, "big");
        assert_eq!(args.cases, ["init_path", "batch_class_100"]);
        assert_eq!(args.budget, Duration::from_secs(7));
        // No more blocks, and no larger minimum, than there are samples.
        assert_eq!((args.min_samples, args.blocks), (2, 2));
    }

    #[test]
    fn bad_arguments_are_errors() {
        for bad in [
            "",
            "--apk",
            "--apk x --threads 2",
            "--apk x --iters 0",
            "--apk x --iters ten",
            "--apk x --side java",
            "--apk x --case find_nothing",
            "--apk x --verbose",
            "--apk /",
        ] {
            assert!(parsed(bad).is_err(), "{bad}");
        }
        assert_eq!(parsed("--apk x --help"), Ok(Command::Help));
    }

    #[test]
    fn child_jobs_survive_the_command_line() {
        let block = Block {
            samples: 3,
            min: 1,
            budget: Duration::from_millis(1500),
            loops: 7,
            bytes: 1 << 40,
        };
        for job in [
            Job::Discover(CASES.to_vec()),
            Job::Discover(vec!["init_path"]),
            Job::Answers(Side::Cpp, 24),
            Job::Block(Side::Rust, 1, block),
        ] {
            let mut args = vec![OsString::from("--child"), OsString::from("x.apk")];
            args.extend(child_args(&job).into_iter().map(OsString::from));
            assert_eq!(parse(args), Ok(Command::Child("x.apk".into(), job)));
        }
    }
}
