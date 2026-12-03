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

//! Corpus A: the queries and getter calls of the Kotlin suite, replayed on both cores.
//!
//! Recorded with `sh ./gradlew :dexkit:test -Pdexkit.record=true` and
//! reduced by `import_recording` (one file per distinct input of the same images, the first one
//! recorded), which also writes `MANIFEST`. The corpus must match it file by file. `corpus/a/<set>/` holds the inputs that belong to one set of images:
//! `<seq>-<op>.bin` (see `dexkit-jni/src/record.rs`) and the images as `image-<n>.dex`, except
//! `demo-<identity>`, whose image is `dexkit/apk/demo.apk`. That file is git-ignored and
//! rebuilt, so a build other than the recorded one is reported and then only half of the
//! recorded counts are required; nothing here asserts what is in it: both cores answer the same input on whatever
//! was built. Ids recorded from another build may not exist in this one; a getter taking such an
//! id is skipped and counted, and nothing is skipped when the identity is the recorded one.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use dexkit_diff::backend::{Backend, InputKind};
use dexkit_diff::corpus::{import, problems};
use dexkit_diff::determinism::{
    corpus_files, image_problem, images_identity, load_corpus, parallelism, row_count,
    stored_images, Cores, Source,
};
use dexkit_diff::normalize::decode;
use dexkit_diff::{assert_same, demo_apk, DexItemInfo, Op, RustBackend, UNORDERED_OPS};

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/a")
}

/// Whether every id of a getter's input exists in the loaded images. C++ reads past the end of
/// its tables for others.
fn ids_exist(op: Op, input: &[u8], infos: &[DexItemInfo]) -> bool {
    let ids = input
        .as_chunks::<8>()
        .0
        .iter()
        .copied()
        .map(i64::from_le_bytes);
    ids.into_iter().all(|id| {
        let count = |info: &DexItemInfo| match op {
            Op::GetClassByIds | Op::GetClassAnnotations => info.type_count,
            Op::GetFieldByIds
            | Op::GetFieldAnnotations
            | Op::FieldGetMethods
            | Op::FieldPutMethods => info.field_count,
            _ => info.method_count,
        };
        u32::try_from(id >> 32).is_ok_and(|dex| {
            infos
                .iter()
                .find(|info| info.dex_id == dex)
                .is_some_and(|info| (id as u32) < count(info))
        })
    })
}

#[derive(Default)]
struct Counts {
    entries: usize,
    non_empty: usize,
    rows: usize,
}

/// The identity of the `demo.apk` that `EXPECTED` was counted on. Changed by hand, with
/// `EXPECTED`, when another build is recorded.
const DEMO_IDENTITY: &str = "2f66ef87b18a3a1d";

/// `(set, op, entries, non-empty)`, exactly as recorded. A demo.apk other than the recorded one
/// must give at least half of its numbers.
#[rustfmt::skip]
const EXPECTED: &[(&str, Op, usize, usize)] = &[
    ("118e625d7bbafb9b", Op::FindClass, 11, 10),
    ("118e625d7bbafb9b", Op::FindMethod, 33, 32),
    ("118e625d7bbafb9b", Op::FindField, 8, 8),
    ("118e625d7bbafb9b", Op::GetClassData, 9, 9),
    ("118e625d7bbafb9b", Op::GetMethodData, 25, 25),
    ("118e625d7bbafb9b", Op::GetFieldData, 7, 7),
    ("3380619435b02c88", Op::FindClass, 3, 3),
    ("3380619435b02c88", Op::FindMethod, 26, 23),
    ("3380619435b02c88", Op::FindField, 3, 3),
    ("3380619435b02c88", Op::GetClassData, 6, 4),
    ("3380619435b02c88", Op::GetClassByIds, 5, 5),
    ("3380619435b02c88", Op::GetMethodByIds, 1, 1),
    ("3380619435b02c88", Op::GetCallMethods, 1, 1),
    ("3380619435b02c88", Op::GetInvokeMethods, 1, 1),
    ("5ee5ef4ddd0f17f0", Op::GetMethodData, 4, 4),
    ("5ee5ef4ddd0f17f0", Op::GetParameterAnnotations, 4, 4),
    ("a6cfb2fbd7b0de79", Op::GetMethodData, 2, 2),
    ("a6cfb2fbd7b0de79", Op::GetMethodUsingNumbers, 2, 2),
    ("b9afc0de4128614e", Op::GetMethodData, 1, 1),
    ("b9afc0de4128614e", Op::GetMethodUsingNumbers, 1, 1),
    ("cd0ccab60405a847", Op::FindMethod, 188, 140),
    ("cd0ccab60405a847", Op::GetMethodData, 1, 1),
    ("cd0ccab60405a847", Op::GetMethodUsingNumbers, 51, 47),
    ("demo", Op::BatchFindClassUsingStrings, 4, 3),
    ("demo", Op::BatchFindMethodUsingStrings, 16, 14),
    ("demo", Op::FindClass, 67, 48),
    ("demo", Op::FindMethod, 143, 103),
    ("demo", Op::FindField, 4, 4),
    ("demo", Op::GetClassData, 3, 3),
    ("demo", Op::GetMethodData, 4, 4),
    ("demo", Op::GetFieldData, 1, 1),
    ("demo", Op::GetClassByIds, 2, 2),
    ("demo", Op::GetMethodByIds, 2, 2),
    ("demo", Op::GetFieldByIds, 1, 1),
    ("demo", Op::GetClassAnnotations, 2, 2),
    ("demo", Op::GetParameterNames, 5, 3),
    ("demo", Op::GetMethodOpCodes, 126, 125),
    ("demo", Op::GetCallMethods, 126, 39),
    ("demo", Op::GetInvokeMethods, 126, 122),
    ("demo", Op::GetMethodUsingStrings, 126, 29),
    ("demo", Op::GetMethodUsingFields, 125, 79),
    ("demo", Op::FieldGetMethods, 55, 35),
    ("demo", Op::FieldPutMethods, 55, 31),
];

struct SetReport {
    counts: BTreeMap<Op, Counts>,
    /// Entries that C++ answers differently at 1 thread and in parallel: `(op, file)`.
    nondeterministic: Vec<(Op, String)>,
    /// The thread numbers of the serial and the parallel C++ engine after the replay
    /// (`Cores::cpp_threads`).
    threads: [(u32, u32); 2],
    /// The same of the Rust engines.
    rust_threads: [(u32, u32); 2],
    /// Entries that C++ and Rust answer differently: the failure text.
    mismatches: Vec<String>,
    /// Entries whose recorded id does not exist in these images.
    skipped: usize,
    /// Whether the images are the recorded ones.
    recorded_images: bool,
}

fn replay(dir: &Path) -> SetReport {
    let name = dir.file_name().unwrap().to_str().unwrap();
    let images = stored_images(dir);
    let apk = demo_apk();
    let source = match (&images, name.strip_prefix("demo-")) {
        (Some(images), None) => Source::Images(images),
        (None, Some(_)) => Source::Path(&apk),
        _ => panic!("{name}: needs either image-<n>.dex files or the name demo-<identity>"),
    };
    let cores = Cores::open(&source);
    let infos: Vec<DexItemInfo> = (0..).map_while(|i| cores.dex_item_info(i)).collect();
    let identity = cores
        .rust()
        .next()
        .map(|(_, rust)| images_identity(rust.kit()))
        .unwrap();
    let recorded = name.trim_start_matches("demo-");
    println!(
        "{name}: {} dex files, identity {identity:016x} (recorded {recorded})",
        infos.len()
    );
    if format!("{identity:016x}") != recorded {
        println!(
            "{name}: NOT the recorded demo.apk: it was rebuilt since, so ids may be different \
             and only half of the recorded counts are required"
        );
    }

    let mut report = SetReport {
        counts: BTreeMap::new(),
        nondeterministic: vec![],
        threads: [(0, 0); 2],
        rust_threads: [(0, 0); 2],
        mismatches: vec![],
        skipped: 0,
        recorded_images: format!("{identity:016x}") == recorded,
    };
    for (file, (op, input)) in corpus_files(dir).iter().zip(load_corpus(dir)) {
        let file = file.file_name().unwrap().to_str().unwrap().to_owned();
        if matches!(op.input_kind(), InputKind::Id | InputKind::Ids)
            && !ids_exist(op, &input, &infos)
        {
            println!("{name}/{file}: skipped, the id does not exist");
            report.skipped += 1;
            continue;
        }
        if !cores.cpp_is_deterministic(op, &input) {
            report.nondeterministic.push((op, file.clone()));
        }
        let cpp = cores.cpp(op, &input);
        for (threads, rust) in cores.rust() {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_same(op, &input, &cpp, &rust.query(op, &input));
            }));
            if let Err(why) = outcome {
                let why = why
                    .downcast_ref::<String>()
                    .map_or("panic".to_owned(), String::clone);
                report
                    .mismatches
                    .push(format!("{name}/{file}, Rust at {threads} threads: {why}"));
            }
        }
        let rows = row_count(&decode(op, &cpp).expect("C++ result"));
        let counts = report.counts.entry(op).or_default();
        counts.entries += 1;
        counts.non_empty += usize::from(rows > 0);
        counts.rows += rows;
    }
    report.threads = cores.cpp_threads();
    report.rust_threads = cores.rust_threads();
    report
}

fn sets() -> Vec<PathBuf> {
    let mut sets: Vec<PathBuf> = std::fs::read_dir(corpus_dir())
        .expect("corpus/a")
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_dir())
        .collect();
    sets.sort();
    sets
}

/// Why the corpus is not the one `MANIFEST` describes, or an image is not the one its set is named
/// after, or the demo set is not [`DEMO_IDENTITY`]; empty when it is.
fn corpus_problems() -> Vec<String> {
    let mut found = problems(&corpus_dir());
    found.extend(sets().iter().filter_map(|dir| image_problem(dir)));
    let demo: Vec<String> = sets()
        .iter()
        .map(|dir| dir.file_name().unwrap().to_str().unwrap().to_owned())
        .filter(|set| set.starts_with("demo"))
        .collect();
    if demo != [format!("demo-{DEMO_IDENTITY}")] {
        found.push(format!(
            "the demo sets are {demo:?}, EXPECTED is of demo-{DEMO_IDENTITY}"
        ));
    }
    found
}

/// Every file of the corpus, and nothing else, is there as imported.
#[test]
fn corpus_a_is_complete() {
    let found = corpus_problems();
    assert!(
        found.is_empty(),
        "{} problems:\n{}",
        found.len(),
        found.join("\n")
    );
}

/// What to report when C++ does not answer an entry of `op` the same way every time.
fn nondeterminism(set: &str, file: &str, op: Op) -> Option<String> {
    let listed = UNORDERED_OPS.iter().any(|(o, _)| *o == op);
    (!listed).then(|| {
        format!(
            "{set}/{file}: {} is not deterministic in C++; a human decides whether it belongs in \
             UNORDERED_OPS",
            op.name()
        )
    })
}

/// Every recorded entry gives the same result on C++ and Rust, and C++ itself gives the same at
/// any thread count unless the op is listed in `UNORDERED_OPS`.
#[test]
fn corpus_a_matches_cpp() {
    let found = corpus_problems();
    assert!(
        found.is_empty(),
        "the corpus is not as imported:\n{}",
        found.join("\n")
    );
    let mut total = 0;
    let mut failures = vec![];
    for dir in sets() {
        let report = replay(&dir);
        let name = dir.file_name().unwrap().to_str().unwrap().to_owned();
        for (op, c) in &report.counts {
            println!(
                "{name} {}: {} entries, {} non-empty, {} rows",
                op.name(),
                c.entries,
                c.non_empty,
                c.rows
            );
            total += c.entries;
        }
        println!("{name}: {} skipped", report.skipped);
        if report.recorded_images && report.skipped > 0 {
            failures.push(format!("{name}: {} entries skipped", report.skipped));
        }
        let varies = report.nondeterministic.iter();
        failures.extend(varies.filter_map(|(op, file)| nondeterminism(&name, file, *op)));
        failures.extend(report.mismatches);
        // The parallel engines were really set to more than one thread. Not every set makes
        // them create the query pool (a declared class needs none): the demo set does, with
        // that many workers. `parallelism()` is at least 2; on one CPU those threads take turns.
        let n = parallelism();
        if std::thread::available_parallelism().map_or(1, usize::from) < 2 {
            println!(
                "{name}: one CPU: the parallel engines run {n} threads by turns, so C++ \
                 nondeterminism that needs threads running at once may not show"
            );
        }
        for (core, [serial, parallel]) in [("C++", report.threads), ("Rust", report.rust_threads)] {
            println!("{name}: {core} threads (set, pool) {serial:?} and {parallel:?}");
            let pool_ok = |pool: u32| pool == n || (pool == 0 && !name.starts_with("demo-"));
            if serial.0 != 1 || serial.1 > 1 || parallel.0 != n || !pool_ok(parallel.1) {
                failures.push(format!(
                    "{name}: the {core} engines ran on {serial:?} and {parallel:?} threads, \
                     want 1 and {n}"
                ));
            }
        }
        // Every op of the set is expected with exactly the recorded counts; a demo.apk that is
        // not the recorded one must give at least half of them.
        let set = name.split_once('-').map_or(name.as_str(), |(set, _)| set);
        let exact = report.recorded_images;
        let expected: BTreeMap<Op, (usize, usize)> = EXPECTED
            .iter()
            .filter(|(s, ..)| *s == set)
            .map(|&(_, op, entries, non_empty)| (op, (entries, non_empty)))
            .collect();
        for op in expected
            .keys()
            .chain(report.counts.keys())
            .collect::<BTreeSet<_>>()
        {
            let (entries, non_empty) = expected.get(op).copied().unwrap_or((0, 0));
            let got = report
                .counts
                .get(op)
                .map_or((0, 0), |c| (c.entries, c.non_empty));
            let wanted = (entries.div_ceil(2), non_empty.div_ceil(2));
            let enough = match exact {
                true => got == (entries, non_empty),
                false => got.0 >= wanted.0 && got.1 >= wanted.1,
            };
            if !enough || !expected.contains_key(op) {
                failures.push(format!(
                    "{name} {}: {got:?} (entries, non-empty), expected {}{:?}",
                    op.name(),
                    if exact { "" } else { "at least " },
                    if exact { (entries, non_empty) } else { wanted },
                ));
            }
        }
    }
    println!("{total} entries replayed");
    if total <= 300 {
        failures.push(format!("only {total} entries replayed"));
    }
    let names: BTreeSet<String> = sets()
        .iter()
        .map(|dir| dir.file_name().unwrap().to_str().unwrap().to_owned())
        .collect();
    for (set, ..) in EXPECTED {
        if !names
            .iter()
            .any(|n| n == set || n.starts_with(&format!("{set}-")))
        {
            failures.push(format!("set {set} is missing"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Copies a recording into `corpus/a` (see `dexkit_diff::corpus::import`). Run with `--ignored`
/// after recording.
#[test]
#[ignore = "imports dexkit/build/dexkit-record into corpus/a"]
fn import_recording() {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/build/dexkit-record");
    assert!(from.is_dir(), "record first: {}", from.display());
    let demo = images_identity(RustBackend::open(demo_apk()).kit());
    let added = import(&from, &corpus_dir(), demo).unwrap_or_else(|e| panic!("{e}"));
    println!("{added} inputs added");
}

/// The report of a set whose C++ answer varies names the op and the file; an op that is listed
/// in `UNORDERED_OPS` is not reported, and no op is.
#[test]
fn a_nondeterministic_answer_is_reported() {
    assert!(UNORDERED_OPS.is_empty(), "nothing is unordered yet");
    let report = nondeterminism("set", "000001-FindClass.bin", Op::FindClass).unwrap();
    assert!(report.contains("set/000001-FindClass.bin"), "{report}");
    assert!(report.contains("FindClass"), "{report}");
}
