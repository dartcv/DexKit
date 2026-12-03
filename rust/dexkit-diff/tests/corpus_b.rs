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

//! Corpus B: generated queries ([`dexkit_diff::gen`]) and getter inputs, answered by both cores.
//!
//! `DEXKIT_DIFF_SEED` (default 20261128) and `DEXKIT_DIFF_N` (default 5000) choose the corpus. It
//! has `n` queries on `demo.apk`, `4 * n` on each of the annotation and the multi-dex fixture and
//! `n` on `$DEXKIT_BENCH_APK`, when that is set. An entry the cores answer differently is saved to
//! `corpus/b-fail/<apk>/<seed>-<i>-<op>.bin` (git-ignored), next to what went wrong in a `.txt`. Once
//! fixed, it becomes a permanent case in `corpus/b` (see `regressions_match_cpp`).
//!
//! Every entry runs on C++ and on Rust, at one thread and in parallel. The oracle is C++ at one
//! thread; the parallel C++ result must be the same, rows in order, so an op that is not
//! deterministic in C++ shows up (`UNORDERED_OPS` is empty). The rules below are the only things
//! that are not compared like that; the test prints how many entries each one concerns.
//!
//! - **R35** (`target_element_types`): Rust is compared on the query itself, but with what C++
//!   answers to the equivalent query where each target matcher is replaced by what it answers
//!   from the real `@Target` ([`dexkit_diff::gen::Query::reference`]). Nothing is left out of the
//!   comparison: a wrong answer of the rest of the query shows.
//! - **R38** (`find_first`): the parallel C++ result may be another row than the one of one
//!   thread, if that row is in the full result. Rust must give the row of one thread, always.
//! - **R30** (a class defined twice): C++ depends on its threads then. No APK here has any, which
//!   is checked. **R25** (dex files added after a cross-ref build) and **R27** (inputs C++ is
//!   undefined on) do not come up: nothing is added, and the generator does not produce the
//!   latter (see `gen::matchers`). **R37** and **R39** are equal to C++ and so not excluded.
//! - **method values** (ruling R40): `Analyze` of C++ does not look into a `MethodMatcher` that is
//!   an annotation value, so it may read tables that were not built, and crashes on a fresh engine.
//!   Rust asks for them. Queries with such a matcher that needs a table are answered by C++ engines
//!   on which every table was built ([`dexkit_diff::gen::warming_queries`]) and by Rust engines
//!   that are fresh for each query. The engines of the other entries are not used for them, so
//!   that both cores have answered the same queries before every other entry.
//! - **char values**: the annotation getters of C++ throw `std::bad_variant_access` on an
//!   annotation with a `char` value (`beans.cpp` reads an `int16_t` where `dex_item.cpp` stored
//!   the `uint16_t`, which the variant keeps as an `int32_t`), so there is no result to compare
//!   (ruling R41). Only an entry whose annotations have a `char` and on which C++ throws is
//!   concerned. Rust must give exactly the `char` values of the dex, and the rest of its result
//!   is compared with what C++ answers on the same images where each `char` value is a `short` of
//!   the same bytes: only a `char` of Rust may be a `short` of C++. The demo APK has none.
//!
//! The entries run in child processes (this test binary again, see `worker`), which take turns:
//! an entry that brings a core down is reported like any other failure, and the rest still runs.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use dexkit_core::dex::leb::read_uleb128;
use dexkit_diff::backend::{fnv1a64, Backend};
use dexkit_diff::determinism::{corpus_files, parallelism, row_count};
use dexkit_diff::gen::spec::Coverage;
use dexkit_diff::gen::{generate, getter_ops, getters_per_op, warming_queries, Corpus};
use dexkit_diff::normalize::decode;
use dexkit_diff::{
    annotations_dex, assert_same, bench_apk, demo_apk, find_mismatch, multidex_apk, CppBackend,
    CppError, Op, RustBackend, Value, UNORDERED_OPS,
};

const DEFAULT_SEED: u64 = 20_261_128;
const DEFAULT_N: usize = 5000;

/// What the parent hands a worker: `<progress file>;<failure directory>;<apk>;<seed>;<n>;<first>;
/// <step>;<fault>`. The fault is for the controls of the harness, see [`Fault`].
const WORKER_ENV: &str = "DEXKIT_DIFF_B_WORKER";

/// An entry that takes longer than this counts as a hang of the core that runs.
const HANG: Duration = Duration::from_secs(180);

/// Workers that died are replaced this many times per worker.
const MAX_DEATHS: usize = 20;

fn env_number(name: &str, default: u64) -> u64 {
    match std::env::var(name) {
        Err(_) => default,
        Ok(text) => text
            .parse()
            .unwrap_or_else(|e| panic!("{name}={text}: {e}")),
    }
}

fn seed() -> u64 {
    env_number("DEXKIT_DIFF_SEED", DEFAULT_SEED)
}

fn n() -> usize {
    usize::try_from(env_number("DEXKIT_DIFF_N", DEFAULT_N as u64)).unwrap()
}

fn fail_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/b-fail")
}

fn schema(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schema/fbs")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

// ---- one entry --------------------------------------------------------------------------------

/// Both cores on one APK, each at one thread and in parallel.
struct Engines {
    cpp: [CppBackend; 2],
    rust: [RustBackend; 2],
    apk: PathBuf,
    /// C++ at one thread on the images of `apk` with `short` values for `char` ones (see
    /// [`chars_as_shorts`]), opened by the first entry that needs it.
    shorts: OnceCell<CppBackend>,
    /// The fault of the entry that runs.
    fault: Option<Fault>,
}

/// A fault that a control of the harness puts into one entry.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// The process dies.
    Death,
    /// It does not continue.
    Hang,
    /// Rust gives another result.
    Rust,
    /// Parallel Rust does.
    ParallelRust,
    /// Parallel C++ does.
    ParallelCpp,
}

const FAULTS: [Fault; 5] = [
    Fault::Death,
    Fault::Hang,
    Fault::Rust,
    Fault::ParallelRust,
    Fault::ParallelCpp,
];

/// What an entry gave when both cores agree.
struct Outcome {
    rows: usize,
    /// The result of one-threaded C++.
    value: Value,
    /// The entry's rows in parallel C++ are others, as R38 allows.
    raced: bool,
    /// C++ threw on a `char` value of an annotation.
    threw: bool,
}

impl Engines {
    fn open(apk: &Path) -> Engines {
        Engines {
            cpp: [1, parallelism()].map(|n| {
                let cpp = CppBackend::open(apk);
                cpp.set_thread_num(n);
                cpp
            }),
            rust: Engines::open_rust(apk),
            apk: apk.to_owned(),
            shorts: OnceCell::new(),
            fault: None,
        }
    }

    fn open_rust(apk: &Path) -> [RustBackend; 2] {
        [1, parallelism()].map(|n| {
            let rust = RustBackend::open(apk);
            rust.run_on_threads(n);
            rust
        })
    }

    /// Engines for method values: every table of the C++ ones is built.
    fn open_warmed(apk: &Path) -> Engines {
        let engines = Engines::open(apk);
        for spec in warming_queries() {
            let (query, _) = spec.encode();
            for cpp in &engines.cpp {
                cpp.query(spec.op(), &query);
            }
        }
        engines
    }

    /// The result, or nothing when the entry has this fault.
    fn or_fault(&self, fault: Fault, result: Vec<u8>) -> Vec<u8> {
        match self.fault == Some(fault) {
            true => vec![],
            false => result,
        }
    }

    /// Runs an entry on both cores. `reference` is what C++ is asked instead, `full` the same
    /// without `find_first` when that is set, `chars` the `char` values in the annotations the
    /// entry is about; `phase` is told which core runs.
    fn check(
        &self,
        op: Op,
        input: &[u8],
        reference: Option<&[u8]>,
        full: Option<&[u8]>,
        chars: &[u16],
        mut phase: impl FnMut(&str),
    ) -> Result<Outcome, String> {
        let [serial, parallel] = &self.cpp;
        let asked = reference.unwrap_or(input);
        let ask = |cpp: &CppBackend, query: &[u8]| {
            cpp.try_query(op, query)
                .map_err(|e| format!("{}: C++: {e}", op.name()))
        };
        phase("C++");
        let want = match (serial.try_query(op, asked), chars) {
            (Err(CppError::Exception), chars @ [_, ..]) => {
                return self.check_chars(op, input, chars)
            }
            (result, _) => result.map_err(|e| format!("{}: C++: {e}", op.name()))?,
        };
        phase("C++ in parallel");
        let other = self.or_fault(Fault::ParallelCpp, ask(parallel, asked)?);
        phase("C++ (decoding)");
        let value = decode(op, &want).map_err(|e| format!("{}: C++: {e}", op.name()))?;
        let mut raced = false;
        if other != want {
            let other = decode(op, &other).map_err(|e| format!("{}: C++: {e}", op.name()))?;
            if other != value {
                let full = full.ok_or_else(|| nondeterministic(op))?;
                let full = decode(op, &ask(serial, full)?).map_err(|e| e.to_string())?;
                let (rows, all) = (rows(&other), rows(&full));
                if rows.len() != row_count(&value) || !rows.iter().all(|r| all.contains(r)) {
                    return Err(format!(
                        "{}: parallel C++ with find_first found {rows:?}, not in its full result",
                        op.name()
                    ));
                }
                raced = true;
            }
        }
        let mut last: Option<Vec<u8>> = None;
        for (rust, threads) in self.rust.iter().zip([1, parallelism()]) {
            phase(if threads == 1 {
                "Rust"
            } else {
                "Rust in parallel"
            });
            let failed = |why: String| format!("Rust at {threads} threads: {why}");
            let got = caught(|| rust.query(op, input)).map_err(failed)?;
            let got = match threads {
                1 => self.or_fault(Fault::Rust, got),
                _ => self.or_fault(Fault::ParallelRust, got),
            };
            // Equal bytes are equal results.
            if got == want || last.as_ref() == Some(&got) {
                continue;
            }
            let same = decode(op, &got).is_ok_and(|v| find_mismatch(op, &value, &v).is_none());
            if !same {
                caught(|| assert_same(op, input, &want, &got)).map_err(failed)?;
                return Err(failed("the results differ".to_owned()));
            }
            last = Some(got);
        }
        Ok(Outcome {
            rows: row_count(&value),
            value,
            raced,
            threw: false,
        })
    }

    /// The getter on annotations with these `char` values, on which C++ throws: Rust gives them,
    /// and everything else as C++ gives it where the dex has `short` values in their place.
    fn check_chars(&self, op: Op, input: &[u8], chars: &[u16]) -> Result<Outcome, String> {
        let failed = |why: String| format!("Rust, where C++ throws: {why}");
        let [serial, parallel] = &self.rust;
        let got = caught(|| serial.query(op, input)).map_err(failed)?;
        if caught(|| parallel.query(op, input)).map_err(failed)? != got {
            return Err(failed("the thread number matters".to_owned()));
        }
        let value = decode(op, &got).map_err(|e| failed(e.to_string()))?;
        let mut found = vec![];
        char_values(&value, &mut found);
        let want: Vec<String> = chars.iter().map(|&c| (c as i16).to_string()).collect();
        if found != want {
            return Err(failed(format!("chars {found:?}, want {want:?}")));
        }
        let shorts = self.shorts.get_or_init(|| {
            let images = chars_as_shorts(&self.apk);
            let images: Vec<&[u8]> = images.iter().map(Vec::as_slice).collect();
            let cpp = CppBackend::open_images(&images)
                .unwrap_or_else(|code| panic!("C++: load error {code}"));
            cpp.set_thread_num(1);
            cpp
        });
        let cpp = shorts
            .try_query(op, input)
            .map_err(|e| format!("{}: C++ with shorts for chars: {e}", op.name()))?;
        let cpp = decode(op, &cpp).map_err(|e| format!("{}: C++: {e}", op.name()))?;
        let mut excused = 0;
        if let Some(why) = differs_but_chars(&value, &cpp, &mut excused, op.name()) {
            return Err(failed(why));
        }
        if excused != chars.len() {
            return Err(failed(format!(
                "{excused} short values for {} chars",
                chars.len()
            )));
        }
        Ok(Outcome {
            rows: row_count(&value),
            value,
            raced: false,
            threw: true,
        })
    }
}

/// Where `rust` is not `cpp`, the result of C++ on [`chars_as_shorts`]: only a `char` value of
/// Rust may be a `short` value of C++ (counted in `excused`), its number is checked apart.
fn differs_but_chars(rust: &Value, cpp: &Value, excused: &mut usize, at: &str) -> Option<String> {
    let type_is = |fields: &BTreeMap<String, Value>, name: &str| {
        fields.get("type") == Some(&Value::Scalar(name.to_owned()))
    };
    match (rust, cpp) {
        (Value::Table(r), Value::Table(c)) if r.keys().eq(c.keys()) => {
            if type_is(r, "CharValue") && type_is(c, "ShortValue") {
                *excused += 1;
                return None;
            }
            r.iter().zip(c.values()).find_map(|((name, r), c)| {
                differs_but_chars(r, c, excused, &format!("{at}.{name}"))
            })
        }
        (Value::List(r), Value::List(c)) if r.len() == c.len() => r
            .iter()
            .zip(c)
            .enumerate()
            .find_map(|(i, (r, c))| differs_but_chars(r, c, excused, &format!("{at}[{i}]"))),
        _ => (rust != cpp).then(|| format!("{at}: Rust {rust:?}, C++ {cpp:?}")),
    }
}

/// The images of `apk` as both cores load them, with each `char` value of an annotation turned
/// into a `short` of the same bytes (value type 0x03 into 0x02, the size unchanged), which C++
/// answers. Only the annotation items change: every id stays.
fn chars_as_shorts(apk: &Path) -> Vec<Vec<u8>> {
    let rust = RustBackend::open(apk);
    let mut images: Vec<(*const (), Vec<u8>)> = vec![];
    for item in rust.kit().dex_items() {
        let image = std::sync::Arc::as_ptr(item.image()).cast::<()>();
        let at = match images.iter().position(|(seen, _)| *seen == image) {
            Some(at) => at,
            None => {
                images.push((image, item.image().bytes().to_vec()));
                images.len() - 1
            }
        };
        let dex = &mut images[at].1[item.header_offset()..];
        for value in annotation_chars(dex) {
            dex[value] = dex[value] & 0xe0 | 0x02;
        }
    }
    images.into_iter().map(|(_, bytes)| bytes).collect()
}

/// The offsets of the `char` values in the annotation items of the dex at the start of `dex`
/// (`TYPE_ANNOTATION_ITEM` of the map list), nested ones included.
fn annotation_chars(dex: &[u8]) -> Vec<usize> {
    let u32_at = |at: usize| u32::from_le_bytes(dex[at..at + 4].try_into().unwrap()) as usize;
    let (map, mut out) = (u32_at(52), vec![]);
    for entry in (0..u32_at(map)).map(|i| map + 4 + 12 * i) {
        if dex[entry..entry + 2] == 0x2004u16.to_le_bytes() {
            let mut pos = u32_at(entry + 8);
            for _ in 0..u32_at(entry + 4) {
                // The visibility.
                pos += 1;
                chars_in_annotation(dex, &mut pos, &mut out);
            }
        }
    }
    out
}

fn uleb(dex: &[u8], pos: &mut usize) -> usize {
    read_uleb128(dex, pos).expect("uleb128") as usize
}

/// An `encoded_annotation`.
fn chars_in_annotation(dex: &[u8], pos: &mut usize, out: &mut Vec<usize>) {
    uleb(dex, pos);
    for _ in 0..uleb(dex, pos) {
        uleb(dex, pos);
        chars_in_value(dex, pos, out);
    }
}

/// An `encoded_value`.
fn chars_in_value(dex: &[u8], pos: &mut usize, out: &mut Vec<usize>) {
    let (arg, kind) = (usize::from(dex[*pos] >> 5), dex[*pos] & 0x1f);
    if kind == 0x03 {
        out.push(*pos);
    }
    *pos += 1;
    match kind {
        0x1c => (0..uleb(dex, pos)).for_each(|_| chars_in_value(dex, pos, out)),
        0x1d => chars_in_annotation(dex, pos, out),
        0x1e | 0x1f => {}
        _ => *pos += arg + 1,
    }
}

/// The `char` values of an annotation getter's result, in document order.
fn char_values(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::List(items) => items.iter().for_each(|v| char_values(v, out)),
        Value::Table(fields) => {
            let is_char = fields.get("type") == Some(&Value::Scalar("CharValue".to_owned()));
            if let (true, Some(Value::Scalar(c))) = (is_char, fields.get("value")) {
                out.push(c.clone());
            }
            fields.values().for_each(|v| char_values(v, out));
        }
        Value::Scalar(_) | Value::Null => {}
    }
}

fn nondeterministic(op: Op) -> String {
    assert!(UNORDERED_OPS.is_empty(), "the comparison here is ordered");
    format!(
        "{} is not deterministic in C++: one thread and several give different results; a human \
         decides whether it belongs in UNORDERED_OPS",
        op.name()
    )
}

/// The rows of a find result.
fn rows(value: &Value) -> Vec<Value> {
    match value {
        Value::Table(fields) => match fields.values().next() {
            Some(Value::List(rows)) => rows.clone(),
            _ => vec![],
        },
        _ => vec![],
    }
}

/// The result of `f`, or its panic message.
fn caught<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(|why| {
        match (why.downcast_ref::<String>(), why.downcast_ref::<&str>()) {
            (Some(text), _) => text.clone(),
            (_, Some(text)) => (*text).to_owned(),
            _ => "a panic".to_owned(),
        }
    })
}

/// Entry `i` of the corpus as `check` takes it.
struct Entry {
    op: Op,
    input: Vec<u8>,
    reference: Option<Vec<u8>>,
    full: Option<Vec<u8>>,
    chars: Vec<u16>,
    warm: bool,
}

fn entry(corpus: &Corpus, i: usize) -> Entry {
    if i >= corpus.queries() {
        let (op, input) = corpus.getter(i);
        return Entry {
            op,
            chars: corpus.char_values(i),
            input,
            reference: None,
            full: None,
            warm: false,
        };
    }
    let q = corpus.query(i);
    Entry {
        op: q.op,
        full: q.spec.scope.find_first.then(|| q.spec.without_find_first()),
        input: q.bytes,
        reference: q.reference,
        chars: vec![],
        warm: q.spec.warm,
    }
}

/// Saves a failing entry, and returns the failure text for the report.
fn save_failure(dir: &Path, seed: u64, i: usize, entry: &Entry, why: &str) -> String {
    std::fs::create_dir_all(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let name = format!("{seed}-{i}-{}", entry.op.name());
    let write = |suffix: &str, bytes: &[u8]| {
        let path = dir.join(format!("{name}{suffix}"));
        std::fs::write(&path, bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    };
    write(".bin", &entry.input);
    if let Some(reference) = &entry.reference {
        write(".reference", reference);
    }
    write(".txt", why.as_bytes());
    let first = why.lines().next().unwrap_or_default();
    format!("{name}: {first}")
}

// ---- the worker process ------------------------------------------------------------------------

/// Runs the entries `first`, `first + step`, ... and writes a line about each into the progress
/// file. Only does something when `corpus_b_matches_cpp` started it.
#[test]
#[ignore = "a child process of corpus_b_matches_cpp"]
fn worker() {
    let Ok(args) = std::env::var(WORKER_ENV) else {
        return;
    };
    let args: Vec<&str> = args.split(';').collect();
    let [progress, fail_dir, apk, seed, n, first, step, fault] = args[..] else {
        panic!("{WORKER_ENV}: {args:?}");
    };
    let number = |text: &str| text.parse::<usize>().unwrap();
    let seed = seed.parse::<u64>().unwrap();
    let mut log = std::fs::File::create(progress).expect("progress file");
    let mut say = |line: String| log.write_all((line + "\n").as_bytes()).expect("progress");
    let corpus = Corpus::open(Path::new(apk), seed, number(n));
    let mut engines = Engines::open(Path::new(apk));
    let (fault_at, fault) = fault.split_once(':').unwrap_or_default();
    let fault = FAULTS.into_iter().find(|f| format!("{f:?}") == fault);
    let mut warmed: Option<Engines> = None;
    let mut seen = BTreeSet::new();
    for i in (number(first)..corpus.entries()).step_by(number(step)) {
        let entry = entry(&corpus, i);
        say(format!("start {i} {}", entry.op.name()));
        engines.fault = fault.filter(|_| fault_at == i.to_string());
        match engines.fault {
            // Not a signal, which would leave a core dump every time.
            Some(Fault::Death) => std::process::exit(3),
            Some(Fault::Hang) => std::thread::sleep(Duration::from_secs(3600)),
            _ => {}
        }
        let engines = if entry.warm {
            say("phase opening engines".to_owned());
            let warmed = warmed.get_or_insert_with(|| Engines::open_warmed(Path::new(apk)));
            warmed.rust = Engines::open_rust(Path::new(apk));
            warmed
        } else {
            &engines
        };
        let started = Instant::now();
        let (reference, full) = (entry.reference.as_deref(), entry.full.as_deref());
        let result = engines.check(entry.op, &entry.input, reference, full, &entry.chars, |p| {
            say(format!("phase {p}"))
        });
        match result {
            Ok(outcome) => {
                result_enums(&outcome.value, &mut seen);
                say(format!(
                    "done {i} {} {} {} {}",
                    outcome.rows,
                    started.elapsed().as_millis(),
                    u8::from(outcome.raced),
                    u8::from(outcome.threw),
                ));
            }
            Err(why) => {
                let line = save_failure(Path::new(fail_dir), seed, i, &entry, &why);
                say(format!("fail {line}"));
            }
        }
    }
    for (name, value) in seen {
        say(format!("seen {name} {value}"));
    }
    let [(serial, _), (parallel, pool)] = engines.cpp.each_ref().map(CppBackend::threads);
    say(format!("threads {serial} {parallel} {pool}"));
    let [(serial, _), (parallel, pool)] = engines.rust.each_ref().map(RustBackend::threads);
    say(format!("rust-threads {serial} {parallel} {pool}"));
    say("end".to_owned());
}

/// The values of the enums only results have.
fn result_enums(value: &Value, seen: &mut BTreeSet<(&'static str, String)>) {
    match value {
        Value::List(items) => items.iter().for_each(|v| result_enums(v, seen)),
        Value::Table(fields) => {
            for (name, v) in fields {
                match (name.as_str(), v) {
                    ("visibility", Value::Scalar(v)) => {
                        seen.insert(("AnnotationVisibilityType", v.clone()));
                    }
                    ("type", Value::Scalar(v)) if v.ends_with("Value") => {
                        seen.insert(("AnnotationEncodeValueType", v.clone()));
                    }
                    _ => {}
                }
                result_enums(v, seen);
            }
        }
        Value::Scalar(_) | Value::Null => {}
    }
}

// ---- the parent --------------------------------------------------------------------------------

#[derive(Default)]
struct Run {
    /// Rows per entry that both cores agree on.
    rows: BTreeMap<usize, usize>,
    raced: usize,
    threw: usize,
    failures: Vec<String>,
    seen: BTreeSet<(String, String)>,
    /// `(thread number, pool size)` of the parallel C++ engine of each worker that finished.
    threads: Vec<(u32, u32, u32)>,
    /// The same of the Rust engines.
    rust_threads: Vec<(u32, u32, u32)>,
    /// The slowest entries, in milliseconds.
    slow: Vec<(u64, usize)>,
}

/// One worker process and what it has to do.
struct Worker {
    child: Child,
    progress: PathBuf,
    first: usize,
    deaths: usize,
    /// The size of the progress file, and since when.
    size: u64,
    since: Instant,
}

struct Job<'a> {
    apk: &'a Path,
    seed: u64,
    n: usize,
    step: usize,
    dir: &'a Path,
    fail_dir: &'a Path,
    /// An entry that takes longer counts as a hang.
    patience: Duration,
    /// `<entry>:<fault>`.
    fault: &'a str,
}

impl Job<'_> {
    fn start(&self, first: usize, deaths: usize) -> Worker {
        let progress = self.dir.join(format!("{first}-{deaths}.log"));
        std::fs::write(&progress, "").expect("progress file");
        let args = format!(
            "{};{};{};{};{};{first};{};{}",
            progress.display(),
            self.fail_dir.display(),
            self.apk.display(),
            self.seed,
            self.n,
            self.step,
            self.fault
        );
        let log = std::fs::File::create(progress.with_extension("out")).expect("log");
        let child = Command::new(std::env::current_exe().expect("this test binary"))
            .args(["worker", "--exact", "--ignored", "--nocapture"])
            .env(WORKER_ENV, args)
            .stdin(Stdio::null())
            .stdout(log.try_clone().expect("log"))
            .stderr(log)
            .spawn()
            .expect("start a worker");
        Worker {
            child,
            progress,
            first,
            deaths,
            size: 0,
            since: Instant::now(),
        }
    }

    /// Adds what a worker that is gone wrote, and says where to continue: `None` when it finished.
    fn collect(&self, w: &Worker, why: &str, run: &mut Run, corpus: &Corpus) -> Option<usize> {
        let text = std::fs::read_to_string(&w.progress).expect("progress file");
        let (mut running, mut phase, mut ended) = (None, "", false);
        for line in text.lines() {
            let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
            let words: Vec<&str> = rest.split(' ').collect();
            match word {
                "start" => {
                    running = Some(words[0].parse::<usize>().unwrap());
                    phase = "before any core ran";
                }
                "phase" => phase = rest,
                "done" => {
                    let at = running.take().expect("started");
                    run.rows.insert(at, words[1].parse().unwrap());
                    run.slow.push((words[2].parse().unwrap(), at));
                    run.raced += usize::from(words[3] == "1");
                    run.threw += usize::from(words[4] == "1");
                }
                "fail" => {
                    running = None;
                    run.failures.push(rest.to_owned());
                }
                "seen" => {
                    run.seen.insert((words[0].to_owned(), words[1].to_owned()));
                }
                "threads" => {
                    let t: Vec<u32> = words.iter().map(|w| w.parse().unwrap()).collect();
                    run.threads.push((t[0], t[1], t[2]));
                }
                "rust-threads" => {
                    let t: Vec<u32> = words.iter().map(|w| w.parse().unwrap()).collect();
                    run.rust_threads.push((t[0], t[1], t[2]));
                }
                "end" => ended = true,
                _ => panic!("{}: {line:?}", w.progress.display()),
            }
        }
        if ended {
            return None;
        }
        let out = std::fs::read_to_string(w.progress.with_extension("out")).unwrap_or_default();
        let Some(i) = running else {
            run.failures.push(format!(
                "the worker of entries {}, +{}: {why} outside an entry\n{out}",
                w.first, self.step
            ));
            return None;
        };
        let text = format!("{phase}: {why}\n{out}");
        let entry = entry(corpus, i);
        run.failures
            .push(save_failure(self.fail_dir, self.seed, i, &entry, &text));
        Some(i + self.step)
    }
}

/// How many workers run. Each opens four engines and runs them on every core one after another;
/// more than a few only wait for each other.
fn workers() -> usize {
    (parallelism() as usize / 4).clamp(1, 6)
}

/// A directory for the files of this process and `name`.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dexkit-corpus-b-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    dir
}

/// Runs the whole corpus of a job in child processes.
fn run(job: &Job, corpus: &Corpus) -> Run {
    let mut run = Run::default();
    let mut workers: Vec<Worker> = (0..job.step).map(|first| job.start(first, 0)).collect();
    while !workers.is_empty() {
        std::thread::sleep(Duration::from_millis(20));
        let mut still = vec![];
        for mut w in workers {
            let size = std::fs::metadata(&w.progress).map_or(0, |m| m.len());
            if size != w.size {
                (w.size, w.since) = (size, Instant::now());
            }
            let hung = w.since.elapsed() > job.patience;
            if hung {
                // This child only, by its handle.
                w.child.kill().expect("kill a hung worker");
            }
            let status = match w.child.try_wait().expect("wait for a worker") {
                None if !hung => {
                    still.push(w);
                    continue;
                }
                None => w.child.wait().expect("wait for a worker"),
                Some(status) => status,
            };
            let why = match hung {
                true => format!("no progress for {:?}", job.patience),
                false => format!("the process ended with {status}"),
            };
            if let Some(next) = job.collect(&w, &why, &mut run, corpus) {
                match w.deaths < MAX_DEATHS {
                    true => still.push(job.start(next, w.deaths + 1)),
                    false => run.failures.push(format!("gave up at entry {next}")),
                }
            }
        }
        workers = still;
    }
    run.failures.sort();
    run.slow.sort_unstable_by(|a, b| b.cmp(a));
    run
}

// ---- floors --------------------------------------------------------------------------------

/// `(entries, non-empty, rows)`.
type Count = (usize, usize, usize);

/// The least percentage of the entries of an op that must find something, on `demo.apk`.
#[rustfmt::skip]
const NON_EMPTY: &[(Op, usize)] = &[
    (Op::FindClass, 60),
    (Op::FindMethod, 50),
    (Op::FindField, 60),
    (Op::BatchFindClassUsingStrings, 60),
    (Op::BatchFindMethodUsingStrings, 60),
    (Op::GetClassData, 50),
    (Op::GetMethodData, 80),
    (Op::GetFieldData, 80),
    (Op::GetClassByIds, 70),
    (Op::GetMethodByIds, 70),
    (Op::GetFieldByIds, 70),
    (Op::GetClassAnnotations, 50),
    (Op::GetFieldAnnotations, 50),
    (Op::GetMethodAnnotations, 50),
    (Op::GetParameterNames, 10),
    (Op::GetParameterAnnotations, 50),
    (Op::GetMethodOpCodes, 70),
    (Op::GetCallMethods, 60),
    (Op::GetInvokeMethods, 40),
    (Op::GetMethodUsingStrings, 60),
    (Op::GetMethodUsingNumbers, 60),
    (Op::GetMethodUsingFields, 60),
    (Op::FieldGetMethods, 60),
    (Op::FieldPutMethods, 60),
];

/// The percentage of the queries each op has, see [`generate`].
const MIX: &[(&[Op], usize)] = &[
    (&[Op::FindClass], 30),
    (&[Op::FindMethod], 35),
    (&[Op::FindField], 20),
    (
        &[
            Op::BatchFindClassUsingStrings,
            Op::BatchFindMethodUsingStrings,
        ],
        15,
    ),
];

/// Every entry of the corpus was answered, every op often enough, and often with something.
fn check_floors(corpus: &Corpus, counts: &BTreeMap<Op, Count>, strict: bool) -> Vec<String> {
    let n = corpus.queries();
    let count = |op: &Op| counts.get(op).copied().unwrap_or_default();
    let mut problems = vec![];
    for (ops, percent) in MIX {
        let got: usize = ops.iter().map(|op| count(op).0).sum();
        // Within a fifth of the share, and a few more or less when that is small.
        let want = percent * n / 100;
        if got.abs_diff(want) > want / 5 + 10 {
            problems.push(format!("{ops:?}: {got} of {n} entries, want {percent}%"));
        }
    }
    for op in getter_ops() {
        let (entries, want) = (count(&op).0, getters_per_op(n));
        if entries != want {
            problems.push(format!("{op:?}: {entries} entries, want {want}"));
        }
    }
    assert_eq!(NON_EMPTY.len(), Op::ALL.len());
    for (op, percent) in NON_EMPTY {
        let (entries, non_empty, _) = count(op);
        if entries == 0 || non_empty == 0 || (strict && non_empty * 100 < entries * percent) {
            problems.push(format!(
                "{op:?}: {non_empty} of {entries} entries found something, want {percent}%"
            ));
        }
    }
    problems
}

/// The percentage of the queries with a matcher table that must find something.
const TABLE_NON_EMPTY: usize = 20;

/// What the runs on all APKs add up to.
#[derive(Default)]
struct Total {
    problems: Vec<String>,
    /// Queries per table, field, enum value and union member they have.
    matched: BTreeMap<(&'static str, &'static str), Count>,
    /// Values of result enums seen.
    seen: BTreeSet<(String, String)>,
}

/// Runs the corpus on an APK, prints what it did and adds it to `total`.
fn check_apk(name: &str, apk: &Path, seed: u64, n: usize, strict: bool, total: &mut Total) {
    assert!(apk.is_file(), "{}: missing", apk.display());
    let started = Instant::now();
    let corpus = Corpus::open(apk, seed, n);
    assert_eq!(corpus.sampler.duplicates, 0, "{name}: ruling R30 applies");
    assert_eq!(
        corpus.sampler.rootless, 0,
        "{name}: C++ reads past its tables for a class without a superclass"
    );
    let dir = scratch(name);
    let job = Job {
        apk,
        seed,
        n,
        step: workers(),
        dir: &dir,
        fail_dir: &fail_dir().join(name),
        patience: HANG,
        fault: "",
    };
    let run = run(&job, &corpus);
    std::fs::remove_dir_all(&dir).expect("temporary directory");
    let mut counts: BTreeMap<Op, Count> = BTreeMap::new();
    let mut matched: BTreeMap<(&'static str, &'static str), Count> = BTreeMap::new();
    let (mut r35, mut r35_hits, mut r38) = (0, 0, 0);
    let (mut warm, mut warm_hits) = (0, 0);
    for (&i, &rows) in &run.rows {
        let hit = usize::from(rows > 0);
        let add = |c: &mut Count| *c = (c.0 + 1, c.1 + hit, c.2 + rows);
        if i >= n {
            add(counts.entry(corpus.getter(i).0).or_default());
            continue;
        }
        let q = corpus.query(i);
        add(counts.entry(q.op).or_default());
        for part in q.coverage {
            add(matched.entry(part).or_default());
        }
        r35 += usize::from(q.reference.is_some());
        r35_hits += usize::from(q.reference.is_some() && rows > 0);
        warm += usize::from(q.spec.warm);
        warm_hits += usize::from(q.spec.warm && rows > 0);
        r38 += usize::from(q.spec.scope.find_first);
    }
    let mut out = format!(
        "{name}: seed {seed}, n {n}: {} of {} entries agree, {} failures, {:.1} s\n",
        run.rows.len(),
        corpus.entries(),
        run.failures.len(),
        started.elapsed().as_secs_f32()
    );
    for (op, (entries, non_empty, rows)) in &counts {
        let op = op.name();
        writeln!(
            out,
            "  {op}: {entries} entries, {non_empty} non-empty, {rows} rows"
        )
        .unwrap();
    }
    for ((table, _), (entries, hits, _)) in matched.iter().filter(|((_, f), _)| f.is_empty()) {
        writeln!(out, "  {table}: in {entries} queries, {hits} non-empty").unwrap();
    }
    writeln!(
        out,
        "  R35: {r35} queries with target element types ({r35_hits} non-empty); C++ answered the \
         equivalent query instead\n  R38: {r38} queries with find_first, of which parallel C++ \
         found another row in {}\n  char values: {} annotation getters on which C++ throws\n  \
         method values: {warm} queries ({warm_hits} non-empty) asked of C++ with every table \
         and of fresh Rust engines",
        run.raced, run.threw
    )
    .unwrap();
    writeln!(
        out,
        "  slowest (ms, entry): {:?}",
        &run.slow[..run.slow.len().min(5)]
    )
    .unwrap();
    writeln!(
        out,
        "  threads (serial, parallel, pool) of C++: {:?}, of Rust: {:?}",
        run.threads, run.rust_threads
    )
    .unwrap();
    println!("{out}");

    let mut problems: Vec<String> = run.failures;
    if run.rows.len() + problems.len() != corpus.entries() {
        problems.push(format!("only {} entries ran", run.rows.len()));
    }
    problems.extend(check_floors(&corpus, &counts, strict));
    let n_threads = parallelism();
    for &(serial, parallel, _) in &run.threads {
        if serial != 1 || parallel != n_threads || n_threads < 2 {
            problems.push(format!("C++ ran on {serial} and {parallel} threads"));
        }
    }
    // The parallel Rust engine ran its queries on a pool of that many workers.
    for &(serial, parallel, pool) in &run.rust_threads {
        if (serial, parallel, pool) != (1, n_threads, n_threads) {
            problems.push(format!(
                "Rust ran on {serial} and {parallel} threads, with a pool of {pool}"
            ));
        }
    }
    if run.rust_threads.is_empty() {
        problems.push("no worker reports its Rust threads".to_owned());
    }
    for (part, (queries, hits, rows)) in matched {
        let c = total.matched.entry(part).or_default();
        *c = (c.0 + queries, c.1 + hits, c.2 + rows);
    }
    total.seen.extend(run.seen);
    let problems = problems.into_iter().map(|p| format!("{name}: {p}"));
    total.problems.extend(problems);
}

/// Values of the enums only results have that no APK has an instance of.
const NOT_IN_RESULTS: &[(&str, &str)] = &[];

/// Every value of the enums that only results have was seen in a result.
fn check_result_enums(seen: &BTreeSet<(String, String)>) -> Vec<String> {
    let names = matcher_names();
    let mut want = BTreeSet::new();
    for (name, values) in &parse(&schema("enums.fbs")).enums {
        if !names.enums.contains_key(name) {
            want.extend(values.iter().map(|v| (name.clone(), v.clone())));
        }
    }
    assert_eq!(
        want.len(),
        19,
        "AnnotationVisibilityType, AnnotationEncodeValueType"
    );
    let absent: BTreeSet<(String, String)> = NOT_IN_RESULTS
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let mut problems = vec![];
    for (name, value) in want.union(seen) {
        let key = (name.clone(), value.clone());
        if want.contains(&key) != (seen.contains(&key) ^ absent.contains(&key)) {
            problems.push(format!(
                "{name}::{value}: not (or unexpectedly) seen in a result"
            ));
        }
    }
    problems
}

/// Every generated entry gives the same result on both cores.
#[test]
fn corpus_b_matches_cpp() {
    let (seed, n) = (seed(), n());
    let strict = n >= DEFAULT_N;
    let mut total = Total::default();
    for (name, apk, n) in apks(n) {
        check_apk(name, &apk, seed, n, strict && name == "demo", &mut total);
    }
    if let Some(apk) = bench_apk() {
        check_apk("bench", &apk, seed, n, false, &mut total);
    }
    let mut problems = total.problems;
    if strict {
        for ((table, part), (queries, hits, _)) in &total.matched {
            let floor = match part.is_empty() {
                true => (queries * TABLE_NON_EMPTY / 100).max(50),
                false => 1,
            };
            if *hits < floor {
                problems.push(format!(
                    "{hits} of {queries} queries with {table} {part} matched, want {floor}"
                ));
            }
        }
        problems.extend(check_result_enums(&total.seen));
    }
    assert!(
        problems.is_empty(),
        "{} problems (failing entries are in {}):\n{}",
        problems.len(),
        fail_dir().display(),
        problems.join("\n")
    );
}

/// The entries of `corpus/b`: what the cores once answered differently. `REASONS` there lists
/// every file with the APK it is about and why it is kept.
#[test]
fn regressions_match_cpp() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/b");
    let reasons = std::fs::read_to_string(dir.join("REASONS")).expect("corpus/b/REASONS");
    let mut listed = BTreeMap::new();
    for line in reasons.lines().filter(|line| !line.starts_with('#')) {
        let [file, apk, why] = line.splitn(3, ' ').collect::<Vec<_>>()[..] else {
            panic!("REASONS: {line:?} has no reason");
        };
        assert!(!why.trim().is_empty(), "REASONS: {file} has no reason");
        listed.insert(file.to_owned(), apk.to_owned());
    }
    let files = corpus_files(&dir);
    let names: Vec<String> = files
        .iter()
        .map(|f| f.file_name().unwrap().to_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, listed.keys().cloned().collect::<Vec<_>>());
    println!("{} regressions", files.len());
    let apks = apks(0);
    for (apk, path, _) in &apks {
        let files: Vec<_> = files.iter().zip(&names).collect();
        let mut files = files
            .into_iter()
            .filter(|(_, name)| listed[*name] == *apk)
            .peekable();
        if files.peek().is_none() {
            continue;
        }
        let engines = Engines::open(path);
        for (file, name) in files {
            let stem = file.file_stem().unwrap().to_str().unwrap();
            let op = Op::ALL
                .iter()
                .find(|op| stem.ends_with(&format!("-{}", op.name())));
            let op = *op.unwrap_or_else(|| panic!("{name}: not <name>-<op>.bin"));
            let input = std::fs::read(file).expect("a regression");
            let reference = std::fs::read(file.with_extension("reference")).ok();
            if let Err(why) = engines.check(op, &input, reference.as_deref(), None, &[], |_| {}) {
                panic!("{name}: {why}");
            }
        }
    }
    for (name, apk) in listed {
        assert!(
            apks.iter().any(|(a, ..)| *a == apk),
            "{name}: unknown APK {apk}"
        );
    }
}

/// The APKs every corpus of `n` runs on, with how many queries each has. The fixtures are small:
/// their queries take no time, and more of them find what is rare.
fn apks(n: usize) -> [(&'static str, PathBuf, usize); 3] {
    [
        ("demo", demo_apk(), n),
        ("annotations", annotations_dex(), 4 * n),
        ("multidex", multidex_apk(), 4 * n),
    ]
}

// ---- what the generator covers -----------------------------------------------------------------

#[derive(Default)]
struct Schema {
    /// `(field, type)` per table.
    tables: BTreeMap<String, Vec<(String, String)>>,
    enums: BTreeMap<String, Vec<String>>,
    unions: BTreeMap<String, Vec<String>>,
}

/// The tables, enums and unions of a `.fbs` file.
fn parse(text: &str) -> Schema {
    let text: String = text
        .lines()
        .map(|line| line.split("//").next().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let mut schema = Schema::default();
    for block in text.split('}') {
        let Some((head, body)) = block.split_once('{') else {
            continue;
        };
        // What comes before the block is not part of its head (`include`, `namespace`).
        let head = head.rsplit(';').next().unwrap().trim();
        let (kind, name) = head.split_once(' ').unwrap_or((head, ""));
        let name = name.split(':').next().unwrap().trim().to_owned();
        let names = || {
            body.split(',')
                .map(|x| x.trim().to_owned())
                .filter(|x| !x.is_empty())
        };
        match kind {
            "table" => {
                let fields = body.split(';').filter_map(|field| {
                    let (name, ty) = field.split_once(':')?;
                    Some((name.trim().to_owned(), ty.trim().to_owned()))
                });
                schema.tables.insert(name, fields.collect());
            }
            "enum" => drop(schema.enums.insert(name, names().collect())),
            "union" => drop(schema.unions.insert(name, names().collect())),
            _ => panic!("schema: unknown declaration {head:?}"),
        }
    }
    schema
}

/// The matcher schema with the enums matchers use, and the tables of the queries.
fn matcher_names() -> Schema {
    let mut schema = parse(&schema("matchers.fbs"));
    let queries = parse(&self::schema("querys.fbs"));
    assert!(schema.tables.len() >= 19 && schema.unions.len() >= 2);
    assert!(queries.tables.len() >= 5);
    schema.tables.extend(queries.tables);
    let used = |name: &String| {
        let fields = schema.tables.values().flatten();
        fields
            .map(|(_, ty)| ty.trim_matches(['[', ']']))
            .any(|ty| ty == name)
    };
    let enums = parse(&self::schema("enums.fbs")).enums;
    let enums = enums.into_iter().filter(|(name, _)| used(name)).collect();
    schema.enums = enums;
    schema
}

/// Every table, field, enum value and union member a query can have, as the encoder names them.
fn expected_coverage() -> BTreeSet<(String, String)> {
    let schema = matcher_names();
    let mut want = BTreeSet::new();
    for (table, fields) in &schema.tables {
        want.insert((table.clone(), String::new()));
        for (field, ty) in fields {
            want.insert((table.clone(), field.clone()));
            if schema.unions.contains_key(ty.trim_matches(['[', ']'])) {
                want.insert((table.clone(), format!("{field}_type")));
            }
        }
    }
    for (name, values) in schema.enums.iter().chain(&schema.unions) {
        want.extend(values.iter().map(|v| (name.clone(), v.clone())));
    }
    want
}

/// The generator writes every matcher table, every field of them and of the queries, every union
/// member and every value of the enums they use.
#[test]
fn generator_covers_every_matcher_and_enum() {
    let enums = matcher_names().enums;
    let names: Vec<&str> = enums.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "MatchType",
            "OpCodeMatchType",
            "RetentionPolicyType",
            "StringMatchType",
            "TargetElementType",
            "UsingType"
        ]
    );
    let mut emitted = Coverage::new();
    for (_, apk, n) in apks(n().max(DEFAULT_N)) {
        let corpus = Corpus::open(&apk, seed(), n);
        for i in 0..corpus.queries() {
            emitted.extend(corpus.query(i).coverage);
        }
    }
    let emitted: BTreeSet<(String, String)> = emitted
        .into_iter()
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .collect();
    let want = expected_coverage();
    println!("{} names covered", emitted.len());
    let missing: Vec<_> = want.difference(&emitted).collect();
    let unknown: Vec<_> = emitted.difference(&want).collect();
    assert!(
        missing.is_empty() && unknown.is_empty(),
        "never generated: {missing:?}\nnot in the schema: {unknown:?}"
    );
}

/// The controls of the harness: what is wrong with one entry is reported, as a failure of that
/// entry, and all others still run.
#[test]
fn a_fault_is_reported() {
    let (apk, n) = (multidex_apk(), 40);
    let corpus = Corpus::open(&apk, 1, n);
    let at = (0..n).find(|&i| corpus.query(i).op == Op::FindClass && i > 10);
    let at = at.expect("a FindClass query");
    for fault in FAULTS {
        let dir = scratch(&format!("{fault:?}"));
        let job = Job {
            apk: &apk,
            seed: 1,
            n,
            step: 2,
            dir: &dir,
            fail_dir: &dir.join("fail"),
            patience: match fault {
                Fault::Hang => Duration::from_secs(3),
                _ => HANG,
            },
            fault: &format!("{at}:{fault:?}"),
        };
        let run = run(&job, &corpus);
        let name = format!("1-{at}-FindClass");
        let [failure] = &run.failures[..] else {
            panic!("{fault:?}: {:?}", run.failures);
        };
        println!("{fault:?}: {failure}");
        let says = match fault {
            Fault::Death => "before any core ran: the process ended with exit status: 3",
            Fault::Hang => "before any core ran: no progress for",
            Fault::Rust => "Rust at 1 threads: FindClass: results differ",
            Fault::ParallelRust => "FindClass: results differ",
            Fault::ParallelCpp => "FindClass is not deterministic in C++",
        };
        assert!(
            failure.starts_with(&format!("{name}: ")) && failure.contains(says),
            "{fault:?}: {failure}"
        );
        let saved = std::fs::read(job.fail_dir.join(format!("{name}.bin"))).expect("saved");
        assert_eq!(saved, corpus.query(at).bytes);
        let ran: Vec<usize> = run.rows.keys().copied().collect();
        let want: Vec<usize> = (0..corpus.entries()).filter(|&i| i != at).collect();
        assert_eq!(ran, want, "{fault:?}");
        std::fs::remove_dir_all(&dir).expect("temporary directory");
    }
}

/// The same seed, APK and `n` give the same bytes, and another seed others. The hash is of the
/// multi-dex fixture, which is in the repository: it changes when the generator does, and must
/// then be updated here.
#[test]
fn the_generator_is_deterministic() {
    let hash = |seed: u64, n: usize| {
        let mut bytes = vec![];
        for (op, input) in generate(&multidex_apk(), seed, n) {
            bytes.extend(op.name().bytes());
            bytes.extend((input.len() as u64).to_le_bytes());
            bytes.extend(input);
        }
        fnv1a64(&bytes)
    };
    assert_eq!(hash(1, 300), hash(1, 300));
    assert_ne!(hash(1, 300), hash(2, 300));
    assert_eq!(
        format!("{:016x}", hash(DEFAULT_SEED, 300)),
        "006eeda8cc1a23f8"
    );
    // A longer corpus starts with the shorter one.
    let (short, long) = (
        Corpus::open(&demo_apk(), 1, 100),
        Corpus::open(&demo_apk(), 1, 200),
    );
    for i in 0..100 {
        assert_eq!(short.query(i).bytes, long.query(i).bytes, "{i}");
    }
}
