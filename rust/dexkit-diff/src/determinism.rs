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

//! The recorded corpora (`corpus/`) and the determinism of the C++ core on their queries.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use dexkit_core::DexKit;

use crate::backend::{fnv1a64, Backend, Op};
use crate::cpp::CppBackend;
use crate::normalize::{decode, Value};
use crate::rust::RustBackend;

/// The recorded queries of `dir`, in the order the suite ran them. A file is named
/// `<seq>-<op>.bin` and holds the input of the operation.
///
/// # Panics
/// If a file cannot be read or is not named like that (`image-<n>.dex` files are skipped).
pub fn load_corpus(dir: &Path) -> Vec<(Op, Vec<u8>)> {
    corpus_files(dir)
        .iter()
        .map(|path| {
            let name = path.file_stem().unwrap().to_str().unwrap();
            let op = name.split_once('-').and_then(|(seq, op)| {
                let op = Op::ALL.iter().find(|o| o.name() == op)?;
                seq.parse::<u64>().ok().and(Some(*op))
            });
            let op = op.unwrap_or_else(|| panic!("{}: not <seq>-<op>.bin", path.display()));
            let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            (op, bytes)
        })
        .collect()
}

/// The `.bin` files of `dir` sorted by name, so by recording order.
pub fn corpus_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.extension().is_some_and(|x| x == "bin"))
        .collect();
    files.sort();
    files
}

/// The images of `dir` (`image-0.dex`, `image-1.dex`, ...) in load order, or `None` when the
/// directory records none.
pub fn stored_images(dir: &Path) -> Option<Vec<Vec<u8>>> {
    let images: Vec<Vec<u8>> = (0..)
        .map_while(|i| std::fs::read(dir.join(format!("image-{i}.dex"))).ok())
        .collect();
    (!images.is_empty()).then_some(images)
}

/// The identity the recorder gave the images of `kit` (`dexkit-jni/src/record.rs`): FNV-1a over
/// every image's length and bytes, in load order.
pub fn images_identity(kit: &DexKit) -> u64 {
    let mut seen = Vec::new();
    let mut images = Vec::new();
    for item in kit.dex_items() {
        let image = item.image();
        if !seen.contains(&Arc::as_ptr(image)) {
            seen.push(Arc::as_ptr(image));
            images.push(image.bytes().to_vec());
        }
    }
    identity(&images)
}

/// [`images_identity`] of images that are not loaded.
pub fn identity(images: &[Vec<u8>]) -> u64 {
    let mut bytes = Vec::new();
    for image in images {
        bytes.extend_from_slice(&(image.len() as u64).to_le_bytes());
        bytes.extend_from_slice(image);
    }
    fnv1a64(&bytes)
}

/// Why the images stored in `dir` are not the ones its name stands for: an `image-<n>.dex` that
/// leaves a gap or does not count up from 0, an identity other than the name, or no images in a
/// set that is not `demo-<identity>`. `None` when they are, or for a demo set without images.
pub fn image_problem(dir: &Path) -> Option<String> {
    let set = dir.file_name()?.to_str()?;
    let names: Vec<String> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("directory entry").file_name())
        .filter_map(|name| name.to_str().map(str::to_owned))
        .filter(|name| name.starts_with("image-"))
        .collect();
    let images = match stored_images(dir) {
        Some(images) => images,
        None if names.is_empty() && set.starts_with("demo-") => return None,
        None if names.is_empty() => return Some(format!("{set}: no images, and no demo set")),
        None => return Some(format!("{set}: image-0.dex is missing")),
    };
    let expected: Vec<String> = (0..images.len())
        .map(|i| format!("image-{i}.dex"))
        .collect();
    let extra: Vec<&String> = names.iter().filter(|n| !expected.contains(n)).collect();
    if !extra.is_empty() {
        return Some(format!("{set}: {extra:?} besides {} images", images.len()));
    }
    let actual = format!("{:016x}", identity(&images));
    (actual != set).then(|| format!("{set}: its images have identity {actual}"))
}

/// The C++ core twice on the same images: at one thread and at `available_parallelism()`
/// threads, as well as the same for Rust. Every query of a set runs on all of them, in order.
pub struct Cores {
    serial: CppBackend,
    parallel: CppBackend,
    /// `(threads, backend)`, at one thread and at `available_parallelism()` threads.
    rust: [(u32, RustBackend); 2],
    /// Which C++ engine `cpp_is_deterministic` asked, in order: `true` for the parallel one.
    #[cfg(test)]
    asked: std::sync::Mutex<Vec<bool>>,
}

/// The images of a corpus directory.
pub enum Source<'a> {
    Path(&'a Path),
    Images(&'a [Vec<u8>]),
}

impl Source<'_> {
    fn cpp(&self) -> CppBackend {
        match self {
            Source::Path(path) => CppBackend::open(path),
            Source::Images(images) => {
                let images: Vec<&[u8]> = images.iter().map(Vec::as_slice).collect();
                CppBackend::open_images(&images)
                    .unwrap_or_else(|code| panic!("C++: load error {code}"))
            }
        }
    }

    fn rust(&self) -> RustBackend {
        match self {
            Source::Path(path) => RustBackend::open(path),
            Source::Images(images) => {
                let images: Vec<&[u8]> = images.iter().map(Vec::as_slice).collect();
                RustBackend::open_images(&images).expect("Rust loads the images")
            }
        }
    }
}

/// `available_parallelism()`, at least 2: with one thread there is nothing to compare.
pub fn parallelism() -> u32 {
    let n = std::thread::available_parallelism().map_or(1, usize::from);
    u32::try_from(n).unwrap_or(u32::MAX).max(2)
}

impl Cores {
    pub fn open(source: &Source) -> Self {
        let cores = Self {
            serial: source.cpp(),
            parallel: source.cpp(),
            rust: [1, parallelism()].map(|n| {
                let rust = source.rust();
                rust.run_on_threads(n);
                (n, rust)
            }),
            #[cfg(test)]
            asked: Default::default(),
        };
        cores.serial.set_thread_num(1);
        cores.parallel.set_thread_num(parallelism());
        cores
    }

    /// The single-threaded C++ result.
    pub fn cpp(&self, op: Op, query: &[u8]) -> Vec<u8> {
        self.serial.query(op, query)
    }

    /// The Rust result at one thread and at `available_parallelism()` threads.
    pub fn rust(&self) -> impl Iterator<Item = (u32, &RustBackend)> {
        self.rust.iter().map(|(n, rust)| (*n, rust))
    }

    /// Runs C++ twice, at one thread and at `available_parallelism()` threads, and compares the
    /// decoded results in order, not as multisets. Each round repeats, so that a first run that
    /// differs from the next ones shows too.
    pub fn cpp_is_deterministic(&self, op: Op, query: &[u8]) -> bool {
        let engines = [&self.serial, &self.parallel, &self.serial, &self.parallel];
        is_deterministic(
            op,
            engines.into_iter().map(|cpp| {
                #[cfg(test)]
                self.asked
                    .lock()
                    .unwrap()
                    .push(std::ptr::eq(cpp, &self.parallel));
                cpp.query(op, query)
            }),
        )
    }

    /// `(set thread number, workers of the query pool)` of the serial and the parallel C++ engine.
    /// The pool exists once a query needed it, so the second number is 0 before.
    pub fn cpp_threads(&self) -> [(u32, u32); 2] {
        [&self.serial, &self.parallel].map(CppBackend::threads)
    }

    /// The same of the Rust engines.
    pub fn rust_threads(&self) -> [(u32, u32); 2] {
        [&self.rust[0].1, &self.rust[1].1].map(RustBackend::threads)
    }

    pub fn dex_item_info(&self, index: usize) -> Option<crate::DexItemInfo> {
        self.serial.dex_item_info(index)
    }
}

/// Whether every result of `op` decodes to the same tree as the first one, rows in order.
fn is_deterministic(op: Op, results: impl Iterator<Item = Vec<u8>>) -> bool {
    let results: Vec<Vec<u8>> = results.collect();
    results.iter().all(|r| same_tree(op, &results[0], r))
}

/// Whether two results of `op` decode to the same tree, rows in the same order.
fn same_tree(op: Op, a: &[u8], b: &[u8]) -> bool {
    tree(op, a) == tree(op, b)
}

fn tree(op: Op, bytes: &[u8]) -> Value {
    decode(op, bytes).unwrap_or_else(|e| panic!("C++: {e}"))
}

/// The number of result rows: list elements of a result list, the rows of every batch item, or
/// one for a present meta.
pub fn row_count(value: &Value) -> usize {
    match value {
        Value::Null => 0,
        Value::Scalar(_) => 1,
        Value::List(items) => items.len(),
        Value::Table(fields) => match fields.get("items") {
            Some(Value::List(items)) => items
                .iter()
                .map(|item| match item {
                    // A batch item is a key and its row list; other items have no list.
                    Value::Table(item) if item.values().any(|v| matches!(v, Value::List(_))) => {
                        item.values().map(list_len).sum()
                    }
                    _ => 1,
                })
                .sum(),
            _ if fields.len() == 1 => fields.values().map(list_len).sum(),
            _ => 1,
        },
    }
}

fn list_len(value: &Value) -> usize {
    match value {
        Value::List(items) => items.len(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The encoding of `GetMethodUsingStrings` in `cpp/shim.h`.
    fn strings(list: &[&str]) -> Vec<u8> {
        let mut out = (list.len() as u32).to_le_bytes().to_vec();
        for s in list {
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        out
    }

    #[test]
    fn the_determinism_check_compares_rows_in_order() {
        let op = Op::GetMethodUsingStrings;
        let ab = strings(&["a", "b"]);
        assert!(same_tree(op, &ab, &strings(&["a", "b"])));
        assert!(!same_tree(op, &ab, &strings(&["b", "a"])));
        assert!(!same_tree(op, &ab, &strings(&["a"])));
        assert!(!same_tree(op, &ab, &[]));
    }

    /// The positive control of the determinism check: one differing run, at any place, is seen.
    #[test]
    fn a_single_different_run_is_not_deterministic() {
        let op = Op::GetMethodUsingStrings;
        let (ab, ba) = (strings(&["a", "b"]), strings(&["b", "a"]));
        assert!(is_deterministic(op, vec![ab.clone(); 4].into_iter()));
        for at in 1..4 {
            let mut runs = vec![ab.clone(); 4];
            runs[at] = ba.clone();
            assert!(!is_deterministic(op, runs.into_iter()), "run {at}");
        }
    }

    /// The same through real engines: two engines loaded with different images answer the same
    /// query differently, and the check says so.
    #[test]
    fn engines_that_answer_differently_are_not_deterministic() {
        let fixture = |name: &str| {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("corpus/a")
                .join(name);
            stored_images(&dir).unwrap()
        };
        let (two, one) = (fixture("a6cfb2fbd7b0de79"), fixture("b9afc0de4128614e"));
        let descriptor = b"Lfixture/First;";
        let same = Cores::open(&Source::Images(&two));
        assert!(same.cpp_is_deterministic(Op::GetClassData, descriptor));
        let mixed = Cores {
            serial: Source::Images(&two).cpp(),
            ..Cores::open(&Source::Images(&one))
        };
        // The control needs a class of only one of the two.
        assert!(
            row_count(&tree(
                Op::GetClassData,
                &mixed.cpp(Op::GetClassData, descriptor)
            )) == 1
        );
        assert!(!mixed.cpp_is_deterministic(Op::GetClassData, descriptor));
    }

    /// Each engine answers twice, by turns, so that a first answer that differs from the next
    /// ones shows too.
    #[test]
    fn the_determinism_check_asks_each_engine_twice() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/a/a6cfb2fbd7b0de79");
        let images = stored_images(&dir).unwrap();
        let cores = Cores::open(&Source::Images(&images));
        assert!(cores.cpp_is_deterministic(Op::GetClassData, b"Lfixture/First;"));
        assert_eq!(*cores.asked.lock().unwrap(), [false, true, false, true]);
    }

    #[test]
    fn the_parallel_engine_runs_on_more_than_one_thread() {
        let images =
            stored_images(&Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/a/118e625d7bbafb9b"))
                .unwrap();
        let cores = Cores::open(&Source::Images(&images));
        let [serial, parallel] = cores.cpp_threads();
        assert_eq!((serial.0, parallel.0), (1, parallelism()));
        assert!(parallel.0 > 1);
        // The pools exist once a query needed them.
        assert_eq!((serial.1, parallel.1), (0, 0));
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/a/118e625d7bbafb9b");
        for (op, query) in load_corpus(&dir) {
            cores.cpp_is_deterministic(op, &query);
        }
        let [serial, parallel] = cores.cpp_threads();
        assert_eq!((serial.1, parallel.1), (1, parallelism()));
    }

    #[test]
    fn stored_images_are_checked_against_the_set_name() {
        let root = std::env::temp_dir().join(format!("dexkit-identity-{}", std::process::id()));
        let images: Vec<Vec<u8>> = vec![b"first".to_vec(), b"second".to_vec()];
        let dir = root.join(format!("{:016x}", identity(&images)));
        let put = |name: &str, bytes: &[u8]| std::fs::write(dir.join(name), bytes).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        put("image-0.dex", &images[0]);
        put("image-1.dex", &images[1]);
        let swapped = [images[1].clone(), images[0].clone()];
        let (a, b) = (dir.join("image-0.dex"), dir.join("image-1.dex"));
        let problem = || image_problem(&dir);
        assert_eq!(problem(), None);
        std::fs::write(&a, &swapped[0]).unwrap();
        std::fs::write(&b, &swapped[1]).unwrap();
        assert!(problem().unwrap().contains("identity"), "swapped");
        std::fs::write(&a, &images[0]).unwrap();
        std::fs::write(&b, &images[1]).unwrap();
        std::fs::write(&b, [&images[1][..], b"x"].concat()).unwrap();
        assert!(problem().unwrap().contains("identity"), "appended");
        std::fs::write(&b, &images[1]).unwrap();
        put("image-2.dex", b"extra");
        assert!(problem().unwrap().contains("identity"), "a third image");
        std::fs::remove_file(dir.join("image-2.dex")).unwrap();
        put("image-3.dex", b"gap");
        assert!(problem().unwrap().contains("image-3.dex"), "a gap");
        std::fs::remove_file(dir.join("image-3.dex")).unwrap();
        std::fs::rename(&a, dir.join("image-9.dex")).unwrap();
        assert!(
            problem().unwrap().contains("image-0.dex is missing"),
            "no first image"
        );
        // A set without images must be a demo set.
        let empty = root.join("0123456789abcdef");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(
            image_problem(&empty).unwrap().contains("no images"),
            "no images"
        );
        let demo = root.join("demo-0123456789abcdef");
        std::fs::create_dir_all(&demo).unwrap();
        assert_eq!(image_problem(&demo), None);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_corpus_loads_in_recording_order() {
        let dir = std::env::temp_dir().join(format!("dexkit-corpus-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in [
            ("000010-FindClass.bin", "c"),
            ("000002-GetMethodOpCodes.bin", "a"),
            ("000009-FindMethod.bin", "b"),
            ("image-0.dex", "dex"),
        ] {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        let loaded = load_corpus(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            loaded,
            [
                (Op::GetMethodOpCodes, b"a".to_vec()),
                (Op::FindMethod, b"b".to_vec()),
                (Op::FindClass, b"c".to_vec()),
            ]
        );
    }

    #[test]
    fn row_counts_count_rows_not_fields() {
        let scalar = || Value::Scalar("1".to_owned());
        let table = |fields: &[(&str, Value)]| {
            Value::Table(
                fields
                    .iter()
                    .map(|(n, v)| ((*n).to_owned(), v.clone()))
                    .collect(),
            )
        };
        let rows = |n| Value::List(vec![scalar(); n]);
        assert_eq!(row_count(&Value::Null), 0);
        assert_eq!(row_count(&table(&[("classes", rows(3))])), 3);
        // A meta: one row, whatever its lists hold.
        assert_eq!(
            row_count(&table(&[("id", scalar()), ("methods", rows(3))])),
            1
        );
        let batch = |n| table(&[("union_key", scalar()), ("classes", rows(n))]);
        let items = Value::List(vec![batch(2), batch(0), batch(1)]);
        assert_eq!(row_count(&table(&[("items", items)])), 3);
        let number = table(&[("type", scalar()), ("value", scalar())]);
        let items = Value::List(vec![number.clone(), number]);
        assert_eq!(row_count(&table(&[("items", items)])), 2);
    }
}
