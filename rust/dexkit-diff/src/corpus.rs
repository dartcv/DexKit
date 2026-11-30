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

//! The files of a recorded corpus: its `MANIFEST`, and the importer that writes both.
//!
//! `MANIFEST` lists every file of every set with its size and [`fnv1a64`] of its content, and the
//! number of files per set, one line each:
//!
//! ```text
//! set <set> <files>
//! file <set> <file> <size> <hash>
//! ```
//!
//! It is written by [`import`] only. A corpus that differs from it in any file is an error, so a
//! deleted, added, renamed, truncated or edited file is noticed without the images.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::backend::fnv1a64;
use crate::determinism::stored_images;

pub const MANIFEST: &str = "MANIFEST";

/// `(size, hash)` of every `(set, file)`.
type Files = BTreeMap<(String, String), (usize, u64)>;

/// Every file of every set on disk, and the problems of the layout itself.
fn disk(corpus: &Path) -> (Files, Vec<String>) {
    let mut files = Files::new();
    let mut problems = vec![];
    for entry in list(corpus) {
        let set = name(&entry);
        if !entry.is_dir() {
            if set != MANIFEST {
                problems.push(format!("{set}: not a set directory"));
            }
            continue;
        }
        let names = list(&entry);
        if names.is_empty() {
            problems.push(format!("set {set} is empty"));
        }
        for path in names {
            if !path.is_file() {
                problems.push(format!("{set}/{}: not a regular file", name(&path)));
                continue;
            }
            let bytes = read(&path);
            files.insert((set.clone(), name(&path)), (bytes.len(), fnv1a64(&bytes)));
        }
    }
    (files, problems)
}

/// The text of `MANIFEST` for the files on disk.
pub fn manifest(corpus: &Path) -> String {
    let (files, _) = disk(corpus);
    let mut counts = BTreeMap::<&String, usize>::new();
    for (set, _) in files.keys() {
        *counts.entry(set).or_default() += 1;
    }
    let mut out = String::from("# Written by import_recording; never edited by hand.\n");
    for (set, n) in &counts {
        out += &format!("set {set} {n}\n");
    }
    for ((set, file), (size, hash)) in &files {
        out += &format!("file {set} {file} {size} {hash:016x}\n");
    }
    out
}

/// Every difference between `MANIFEST` and the files on disk: one message per file, naming it.
/// Empty when they agree.
pub fn problems(corpus: &Path) -> Vec<String> {
    let (disk, mut problems) = disk(corpus);
    let Ok(text) = fs::read_to_string(corpus.join(MANIFEST)) else {
        problems.push("MANIFEST is missing or unreadable".to_owned());
        return problems;
    };
    let mut listed = Files::new();
    let mut counts = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        match line.split_whitespace().collect::<Vec<_>>()[..] {
            ["#", ..] => {}
            ["set", set, n] if n.parse::<usize>().is_ok() => {
                counts.insert(set.to_owned(), n.parse::<usize>().unwrap());
            }
            ["file", set, file, size, hash]
                if size.parse::<usize>().is_ok() && u64::from_str_radix(hash, 16).is_ok() =>
            {
                let size = size.parse::<usize>().unwrap();
                let hash = u64::from_str_radix(hash, 16).unwrap();
                let old = listed.insert((set.to_owned(), file.to_owned()), (size, hash));
                if old.is_some() {
                    problems.push(format!("MANIFEST line {}: {set}/{file} twice", i + 1));
                }
            }
            _ => problems.push(format!("MANIFEST line {}: {line:?}", i + 1)),
        }
    }
    for key @ (set, file) in listed.keys().chain(disk.keys()).collect::<BTreeSet<_>>() {
        match (listed.get(key), disk.get(key)) {
            (Some(_), None) => problems.push(format!("{set}/{file}: missing")),
            (None, _) => problems.push(format!("{set}/{file}: not in MANIFEST")),
            (Some(l), Some(d)) if l != d => problems.push(format!(
                "{set}/{file}: modified ({} bytes, hash {:016x}; MANIFEST: {} bytes, hash {:016x})",
                d.0, d.1, l.0, l.1
            )),
            _ => {}
        }
    }
    let mut sets = BTreeMap::<&String, usize>::new();
    for (set, _) in listed.keys() {
        *sets.entry(set).or_default() += 1;
    }
    let names: BTreeSet<&String> = sets.keys().copied().chain(counts.keys()).collect();
    for set in names {
        let (has, says) = (sets.get(set).copied(), counts.get(set).copied());
        if has != says {
            problems.push(format!(
                "MANIFEST: set {set} says {says:?} files, lists {has:?}"
            ));
        }
    }
    problems
}

/// Adds the recording `from` (see `dexkit-jni/src/record.rs`) to `corpus`: one file per input
/// `(op, bytes)` that its set does not have yet, and the images of a new set. Files of the corpus
/// are never renamed, overwritten or removed, so importing a recording twice adds nothing the
/// second time. Afterwards `MANIFEST` is rewritten. `demo` is the identity of `demo.apk`.
///
/// Returns how many inputs were added.
///
/// # Errors
/// If the corpus does not match its `MANIFEST`, or the recording does not belong to `demo.apk` or
/// to the images the corpus has. Nothing is written then.
pub fn import(from: &Path, corpus: &Path, demo: u64) -> Result<usize, String> {
    if corpus.join(MANIFEST).exists() {
        let problems = problems(corpus);
        if !problems.is_empty() {
            return Err(format!(
                "the corpus differs from MANIFEST: {}",
                problems.join(", ")
            ));
        }
    }
    let mut sets = BTreeMap::<String, (Vec<PathBuf>, Vec<Vec<u8>>)>::new();
    for engine in list(from) {
        let engine_name = name(&engine);
        let (_, identity) = engine_name
            .split_once('-')
            .ok_or_else(|| format!("{engine_name}: not <engine>-<identity>"))?;
        let (set, images) = match stored_images(&engine) {
            Some(images) => (identity.to_owned(), images),
            None if identity == format!("{demo:016x}") => (format!("demo-{identity}"), vec![]),
            None => return Err(format!("{engine_name}: not the images of demo.apk")),
        };
        if set.starts_with("demo-") {
            for old in list(corpus).iter().map(|p| name(p)) {
                if old.starts_with("demo-") && old != set {
                    return Err(format!(
                        "the corpus has {old}; remove it before adding {set}"
                    ));
                }
            }
        }
        let entry = sets.entry(set).or_default();
        for file in list(&engine) {
            if file.extension().is_some_and(|x| x == "bin") {
                entry.0.push(file);
            }
        }
        if entry.1.is_empty() {
            entry.1 = images;
        }
    }
    for (set, (_, images)) in &sets {
        let dir = corpus.join(set);
        for (i, image) in images.iter().enumerate() {
            if dir.exists()
                && fs::read(dir.join(format!("image-{i}.dex"))).ok().as_ref() != Some(image)
            {
                return Err(format!(
                    "{set}: image-{i}.dex differs from the one recorded"
                ));
            }
        }
    }
    let mut added = 0;
    for (set, (mut files, images)) in sets {
        let dir = corpus.join(&set);
        let is_new = !dir.exists();
        let old: HashSet<(String, Vec<u8>)> = if is_new {
            HashSet::new()
        } else {
            list(&dir)
                .iter()
                .filter_map(|path| Some((operation(path)?, read(path))))
                .collect()
        };
        // Numbers of an existing set go on after its last one.
        let mut next = list(&dir)
            .iter()
            .filter_map(|path| name(path).split_once('-')?.0.parse::<u64>().ok())
            .max()
            .map(|last| last + 1);
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for (i, image) in images.iter().enumerate().filter(|_| is_new) {
            write(&dir.join(format!("image-{i}.dex")), image)?;
        }
        // The order of the recording, across the engines.
        files.sort_by_key(|file| name(file));
        let mut seen = old;
        for file in files {
            let op = operation(&file).ok_or_else(|| format!("{}: no op", file.display()))?;
            let bytes = read(&file);
            if seen.insert((op.clone(), bytes.clone())) {
                let file_name = match &mut next {
                    None => name(&file),
                    Some(seq) => {
                        let file_name = format!("{seq:06}-{op}.bin");
                        *seq += 1;
                        file_name
                    }
                };
                write(&dir.join(file_name), &bytes)?;
                added += 1;
            }
        }
    }
    fs::write(corpus.join(MANIFEST), manifest(corpus)).map_err(|e| e.to_string())?;
    Ok(added)
}

/// Writes a file that must not exist yet.
fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} exists", path.display()));
    }
    fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// `FindClass` of `<seq>-FindClass.bin`.
fn operation(path: &Path) -> Option<String> {
    let file = name(path);
    let (_, op) = file.strip_suffix(".bin")?.split_once('-')?;
    Some(op.to_owned())
}

fn name(path: &Path) -> String {
    path.file_name()
        .map_or(String::new(), |n| n.to_string_lossy().into_owned())
}

/// The entries of `dir` by name; nothing when there is none.
fn list(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .map(|entries| entries.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    out.sort();
    out
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A directory of this test process, removed when dropped.
    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("dexkit-corpus-{}-{n}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }
        fn put(&self, path: &str, bytes: &[u8]) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A recording of two engines: one of the demo apk (identity 7) and one of an image.
    fn recording() -> (Dir, String) {
        let images = vec![b"image".to_vec()];
        let id = format!("{:016x}", crate::determinism::identity(&images));
        let dir = Dir::new();
        dir.put("0001-0000000000000007/000003-FindClass.bin", b"c");
        dir.put("0001-0000000000000007/000001-FindClass.bin", b"a");
        dir.put(&format!("0002-{id}/000002-GetClassData.bin"), b"b");
        dir.put(&format!("0002-{id}/000004-FindClass.bin"), b"a");
        dir.put(&format!("0002-{id}/image-0.dex"), b"image");
        (dir, id)
    }

    /// The files of `dir`, by path relative to it.
    fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for set in list(dir) {
            if set.is_dir() {
                for file in list(&set) {
                    out.insert(format!("{}/{}", name(&set), name(&file)), read(&file));
                }
            } else {
                out.insert(name(&set), read(&set));
            }
        }
        out
    }

    #[test]
    fn a_second_import_adds_nothing() {
        let (from, id) = recording();
        let corpus = Dir::new();
        assert_eq!(import(&from.0, &corpus.0, 7), Ok(4));
        let first = tree(&corpus.0);
        // Sets are named by the images; names are the recorded ones.
        let names: Vec<String> = first.keys().cloned().collect();
        let mut expected = vec![
            format!("{id}/000002-GetClassData.bin"),
            format!("{id}/000004-FindClass.bin"),
            format!("{id}/image-0.dex"),
            "MANIFEST".to_owned(),
            "demo-0000000000000007/000001-FindClass.bin".to_owned(),
            "demo-0000000000000007/000003-FindClass.bin".to_owned(),
        ];
        expected.sort();
        assert_eq!(names, expected);
        assert_eq!(import(&from.0, &corpus.0, 7), Ok(0));
        assert_eq!(tree(&corpus.0), first);
        assert_eq!(problems(&corpus.0), Vec::<String>::new());
    }

    /// A later recording (Task 21 records the tests that failed) extends the corpus: old names stay,
    /// new inputs get the next numbers, and what the corpus has is not added again.
    #[test]
    fn a_later_recording_extends_the_corpus() {
        let (from, id) = recording();
        let corpus = Dir::new();
        import(&from.0, &corpus.0, 7).unwrap();
        let first = tree(&corpus.0);
        let later = Dir::new();
        later.put("0001-0000000000000007/000000-FindClass.bin", b"c"); // known input
        later.put("0001-0000000000000007/000001-FindMethod.bin", b"new");
        later.put(&format!("0002-{id}/000001-GetMethodData.bin"), b"new2");
        later.put(&format!("0002-{id}/image-0.dex"), b"image");
        assert_eq!(import(&later.0, &corpus.0, 7), Ok(2));
        let mut second = tree(&corpus.0);
        assert_eq!(
            second
                .remove("demo-0000000000000007/000004-FindMethod.bin")
                .unwrap(),
            b"new"
        );
        assert_eq!(
            second
                .remove(&format!("{id}/000005-GetMethodData.bin"))
                .unwrap(),
            b"new2"
        );
        second.remove("MANIFEST");
        let mut kept = first.clone();
        kept.remove("MANIFEST");
        assert_eq!(second, kept);
        assert_eq!(problems(&corpus.0), Vec::<String>::new());
        assert_eq!(import(&later.0, &corpus.0, 7), Ok(0));
    }

    #[test]
    fn an_import_refuses_a_changed_corpus_or_foreign_images() {
        let (from, id) = recording();
        let corpus = Dir::new();
        import(&from.0, &corpus.0, 7).unwrap();
        let files = tree(&corpus.0);
        corpus.put(&format!("{id}/000002-GetClassData.bin"), b"edited");
        let e = import(&from.0, &corpus.0, 7).unwrap_err();
        assert!(e.contains(&format!("{id}/000002-GetClassData.bin")), "{e}");
        corpus.put(&format!("{id}/000002-GetClassData.bin"), b"b");
        assert_eq!(tree(&corpus.0), files);
        // Not the demo.apk of the corpus.
        let e = import(&from.0, &corpus.0, 8).unwrap_err();
        assert!(e.contains("0001-0000000000000007"), "{e}");
        let other = Dir::new();
        other.put("0001-0000000000000009/000000-FindClass.bin", b"x");
        let e = import(&other.0, &corpus.0, 9).unwrap_err();
        assert!(e.contains("demo-0000000000000007"), "{e}");
        // An image that is not the recorded one, under the same identity.
        let forged = Dir::new();
        forged.put(&format!("0001-{id}/image-0.dex"), b"other");
        let e = import(&forged.0, &corpus.0, 7).unwrap_err();
        assert!(e.contains("image-0.dex"), "{e}");
        assert_eq!(tree(&corpus.0), files);
    }

    /// The problems of a fresh corpus after `change`, which gets its directory, a set with a file
    /// `demo-…/000001-FindClass.bin`, and the name of the other set.
    fn problems_after(change: impl FnOnce(&Path)) -> Vec<String> {
        let (from, _) = recording();
        let corpus = Dir::new();
        import(&from.0, &corpus.0, 7).unwrap();
        change(&corpus.0);
        problems(&corpus.0)
    }

    #[test]
    fn every_change_of_a_file_is_a_problem_naming_it() {
        const FILE: &str = "demo-0000000000000007/000001-FindClass.bin";
        let assert_names = |found: &[String], file: &str| {
            assert!(found.iter().any(|p| p.contains(file)), "{found:?}");
        };
        assert_eq!(problems_after(|_| ()), Vec::<String>::new());
        // Edited (same size), truncated, emptied, deleted.
        for bytes in [&b"A"[..], b"", b"ab"] {
            assert_names(
                &problems_after(|c| fs::write(c.join(FILE), bytes).unwrap()),
                FILE,
            );
        }
        let deleted = problems_after(|c| fs::remove_file(c.join(FILE)).unwrap());
        assert_names(&deleted, &format!("{FILE}: missing"));
        // Renamed: the old name is missing and the new one is not listed.
        let moved = "demo-0000000000000007/000009-FindClass.bin";
        let found = problems_after(|c| fs::rename(c.join(FILE), c.join(moved)).unwrap());
        assert_names(&found, FILE);
        assert_names(&found, &format!("{moved}: not in MANIFEST"));
        // Extra files, sets and stray files.
        let extra = "demo-0000000000000007/extra.bin";
        assert_names(
            &problems_after(|c| fs::write(c.join(extra), "x").unwrap()),
            extra,
        );
        let set = problems_after(|c| {
            fs::create_dir(c.join("more")).unwrap();
            fs::write(c.join("more/000000-FindClass.bin"), "x").unwrap();
        });
        assert_names(&set, "more/000000-FindClass.bin");
        assert_names(
            &problems_after(|c| fs::write(c.join("stray"), "x").unwrap()),
            "stray",
        );
        assert_names(
            &problems_after(|c| fs::create_dir(c.join("empty")).unwrap()),
            "empty",
        );
        // A directory where a file belongs.
        let found = problems_after(|c| {
            fs::remove_file(c.join(FILE)).unwrap();
            fs::create_dir(c.join(FILE)).unwrap();
        });
        assert_names(&found, FILE);
    }

    #[test]
    fn a_changed_manifest_is_a_problem() {
        let with_lines = |keep: &dyn Fn(&str) -> bool| {
            problems_after(|c| {
                let text = fs::read_to_string(c.join(MANIFEST)).unwrap();
                let kept: String = text
                    .lines()
                    .filter(|l| keep(l))
                    .map(|l| l.to_owned() + "\n")
                    .collect();
                assert_ne!(kept, text);
                fs::write(c.join(MANIFEST), kept).unwrap();
            })
        };
        let listed = with_lines(&|l| !l.contains("000001-FindClass"));
        assert!(listed
            .iter()
            .any(|p| p.contains("000001-FindClass.bin: not in MANIFEST")));
        assert!(
            listed.iter().any(|p| p.contains("set demo-")),
            "the count: {listed:?}"
        );
        let no_count = with_lines(&|l| !l.starts_with("set demo-"));
        assert!(
            no_count.iter().any(|p| p.contains("set demo-")),
            "{no_count:?}"
        );
        let no_lines = with_lines(&|l| l.starts_with('#'));
        assert!(no_lines.len() > 4, "{no_lines:?}");
        let gone = problems_after(|c| fs::remove_file(c.join(MANIFEST)).unwrap());
        assert!(gone.iter().any(|p| p.contains("MANIFEST is missing")));
    }
}
