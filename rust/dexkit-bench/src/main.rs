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

//! C++ core vs Rust core. [`args::HELP`] describes the method, the cases and the exit codes.
//!
//! The C++ core is linked from `dexkit-diff`, whose `build.rs` compiles it with the flags the
//! desktop library shipped it with. The Rust core has the release profile of the workspace, so build
//! this with `--release`. To profile one side, whose functions need symbols:
//!
//! ```sh
//! CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=1 cargo build --release -p dexkit-bench
//! perf record -g target/release/dexkit-bench --apk x.apk --side rust --case init_full_cache --blocks 1
//! ```

mod args;
mod digest;
mod measure;
mod memory;
mod queries;
mod report;
mod run;

use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use args::{Args, Command, Job};
use report::Header;

fn main() -> ExitCode {
    // A core that panics is an error, not a verdict.
    let code = std::panic::catch_unwind(|| match command() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    });
    ExitCode::from(code.unwrap_or(2))
}

fn command() -> Result<u8, String> {
    match args::parse(std::env::args_os().skip(1))? {
        Command::Help => {
            println!("{}", args::HELP);
            Ok(0)
        }
        Command::Bench(args) => bench(&args),
        Command::Child(apk, job) => child(&apk, &job).map(|()| 0),
    }
}

fn bench(args: &Args) -> Result<u8, String> {
    if cfg!(debug_assertions) {
        eprintln!("warning: a build with debug assertions, its numbers mean nothing");
    }
    let (found, results) = run::bench(args)?;
    let header = Header {
        label: args.label.clone(),
        dex_count: found.dex_count,
        dex_bytes: found.dex_bytes,
        threads: if args.one_thread { "1" } else { "max" },
        blocks: args.blocks,
    };
    print!("{}", report::table(&header, &results));
    if let Some(path) = &args.json {
        std::fs::write(path, report::json(&header, &results))
            .map_err(|e| format!("--json: {e}"))?;
    }
    Ok(report::exit_code(&results))
}

fn child(apk: &Path, job: &Job) -> Result<(), String> {
    let cases = || {
        let mut bytes = vec![];
        let read = std::io::stdin().lock().read_to_end(&mut bytes);
        read.map_err(|e| format!("stdin: {e}"))?;
        queries::decode(&bytes)
    };
    let out = match job {
        Job::Discover(names) => queries::encode_discovered(&queries::discover(apk, names)?),
        Job::Answers(side, threads) => {
            let answers = measure::answers(*side, apk, *threads, &cases()?)?;
            run::encode_answers(&answers, measure::peak_kb()).into_bytes()
        }
        Job::Block(side, threads, block) => {
            let cases = cases()?;
            let case = cases.first().ok_or("no case to measure")?;
            let measured = measure::block(*side, apk, *threads, case, *block)
                .map_err(|e| format!("{}: {}: {e}", side.name(), case.name))?;
            run::encode_measured(&measured).into_bytes()
        }
    };
    let mut stdout = std::io::stdout().lock();
    let written = stdout.write_all(&out).and_then(|()| stdout.flush());
    written.map_err(|e| format!("stdout: {e}"))
}
