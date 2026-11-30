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
//! Recorded with `sh ./gradlew :dexkit:test -Pdexkit.native=rust -Pdexkit.record=true` and
//! reduced by `import_recording` (one file per distinct input of the same images, the first one
//! recorded). `corpus/a/<set>/` holds the inputs that belong to one set of images:
//! `<seq>-<op>.bin` (see `dexkit-jni/src/record.rs`) and the images as `image-<n>.dex`, except
//! `demo-<identity>`, whose image is `dexkit/apk/demo.apk`. That file is git-ignored and
//! rebuilt, so nothing here asserts what is in it: both cores answer the same input on whatever
//! was built. Ids recorded from another build may not exist in this one; a getter taking such an
//! id is skipped and counted, and nothing is skipped when the identity is the recorded one.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use dexkit_diff::backend::{Backend, InputKind};
use dexkit_diff::determinism::{
    corpus_files, images_identity, load_corpus, row_count, stored_images, Cores, Source,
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

/// `(set, op, entries, non-empty)`: the sets whose images are stored are replayed exactly as
/// recorded. For `demo`, whose image is rebuilt, about half of what was recorded must be there
/// and answer with rows.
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
    ("demo", Op::BatchFindClassUsingStrings, 2, 2),
    ("demo", Op::BatchFindMethodUsingStrings, 8, 7),
    ("demo", Op::FindClass, 34, 24),
    ("demo", Op::FindMethod, 72, 52),
    ("demo", Op::FindField, 2, 2),
    ("demo", Op::GetClassData, 2, 2),
    ("demo", Op::GetMethodData, 2, 2),
    ("demo", Op::GetFieldData, 1, 1),
    ("demo", Op::GetClassByIds, 1, 1),
    ("demo", Op::GetMethodByIds, 1, 1),
    ("demo", Op::GetFieldByIds, 1, 1),
    ("demo", Op::GetClassAnnotations, 1, 1),
    ("demo", Op::GetParameterNames, 3, 2),
    ("demo", Op::GetMethodOpCodes, 63, 63),
    ("demo", Op::GetCallMethods, 63, 20),
    ("demo", Op::GetInvokeMethods, 63, 61),
    ("demo", Op::GetMethodUsingStrings, 63, 15),
];

struct SetReport {
    counts: BTreeMap<Op, Counts>,
    /// Entries that C++ answers differently at 1 thread and in parallel: `(op, file)`.
    nondeterministic: Vec<(Op, String)>,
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

    let mut report = SetReport {
        counts: BTreeMap::new(),
        nondeterministic: vec![],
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

/// Every recorded entry gives the same result on C++ and Rust, and C++ itself gives the same at
/// any thread count unless the op is listed in `UNORDERED_OPS`.
#[test]
fn corpus_a_matches_cpp() {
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
        for (op, file) in &report.nondeterministic {
            if !UNORDERED_OPS.iter().any(|(o, _)| o == op) {
                failures.push(format!(
                    "{name}/{file}: {} is not deterministic in C++; a human decides whether it \
                     belongs in UNORDERED_OPS",
                    op.name()
                ));
            }
        }
        failures.extend(report.mismatches);
        // Every op of the set is expected, and answers with at least what is expected.
        let set = name.split_once('-').map_or(name.as_str(), |(set, _)| set);
        let expected: BTreeMap<Op, (usize, usize)> = EXPECTED
            .iter()
            .filter(|(s, ..)| *s == set)
            .map(|&(_, op, entries, non_empty)| (op, (entries, non_empty)))
            .collect();
        let replayed: BTreeSet<Op> = report.counts.keys().copied().collect();
        let mut wanted: BTreeSet<Op> = expected.keys().copied().collect();
        wanted.extend(&replayed);
        for op in wanted {
            let (entries, non_empty) = expected.get(&op).copied().unwrap_or((usize::MAX, 0));
            let got = report
                .counts
                .get(&op)
                .map_or((0, 0), |c| (c.entries, c.non_empty));
            let exact = set != "demo";
            if got.0 < entries || got.1 < non_empty || (exact && got != (entries, non_empty)) {
                failures.push(format!(
                    "{name} {}: {got:?} (entries, non-empty), expected {}{:?}",
                    op.name(),
                    if exact { "" } else { "at least " },
                    (entries, non_empty)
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

/// Copies a recording into `corpus/a`: one file per distinct `(op, input)` of the same images.
/// Never overwrites or deletes anything. Run with `--ignored` after recording.
#[test]
#[ignore = "imports dexkit/build/dexkit-record into corpus/a"]
fn import_recording() {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/build/dexkit-record");
    let mut engines: Vec<PathBuf> = std::fs::read_dir(&from)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    engines.sort();
    let demo = format!(
        "{:016x}",
        images_identity(RustBackend::open(demo_apk()).kit())
    );
    let mut files = vec![];
    for engine in &engines {
        let (_, identity) = engine
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .split_once('-')
            .unwrap();
        let name = match stored_images(engine) {
            Some(_) => identity.to_owned(),
            None => {
                assert_eq!(identity, demo, "{}: not demo.apk", engine.display());
                format!("demo-{identity}")
            }
        };
        let to = corpus_dir().join(name);
        std::fs::create_dir_all(&to).unwrap();
        for (i, image) in stored_images(engine).into_iter().flatten().enumerate() {
            std::fs::write(to.join(format!("image-{i}.dex")), image).unwrap();
        }
        files.extend(
            corpus_files(engine)
                .into_iter()
                .map(|file| (to.clone(), file)),
        );
    }
    // The order of the recording, across the engines.
    files.sort_by_key(|(_, file)| file.file_name().unwrap().to_owned());
    let mut seen = std::collections::HashSet::new();
    for (to, file) in files {
        let bytes = std::fs::read(&file).unwrap();
        let name = file.file_name().unwrap().to_str().unwrap().to_owned();
        let op = name.split_once('-').unwrap().1.to_owned();
        if seen.insert((to.clone(), op, bytes.clone())) {
            assert!(!to.join(&name).exists(), "{}", to.join(&name).display());
            std::fs::write(to.join(name), bytes).unwrap();
        }
    }
    println!("{} distinct inputs", seen.len());
}
