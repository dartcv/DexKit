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

//! Feature `record` (off by default): writes the input of every query and getter that comes from
//! Java, so that the Kotlin suite becomes a query corpus (`rust/dexkit-diff/corpus/a`).
//!
//! With `DEXKIT_RECORD_DIR` set, each call is written to
//! `<dir>/<engine>-<images>/<seq>-<op>.bin`: `seq` counts the calls of the process, `engine` is
//! the token, and `images` is [`identity`], so a query can be matched to the images it belongs
//! to. Images small enough to be a test's own fixture are stored next to the queries. The file
//! holds what `rust/dexkit-diff` takes as the input of the operation: the query buffer, the
//! descriptor bytes, or the little-endian ids. No path and no result is recorded.
//!
//! Recording never changes or fails a call: every I/O error is dropped, and an engine whose
//! directory could not be created is not recorded. It does cost time: the first call of an engine
//! copies and hashes its images, and calls of the same engine wait for that; every call writes one
//! file. No lock is held during other file I/O.
//!
//! Tokens and sequence numbers count per process, so two JVMs must not record into the same
//! directory: their files overwrite each other.

use std::cell::Cell;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};

use dexkit_core::DexKit;
use jni::sys::jlong;

/// Engines whose images are larger than this in total record only the images' identity.
const MAX_STORED_IMAGES: usize = 64 * 1024;

const PREFIX: &str = "Java_org_luckypray_dexkit_DexKitBridge_native";

thread_local! {
    /// The operation of the entry point this thread is in.
    static OP: Cell<&'static str> = const { Cell::new("") };
}

static DIR: LazyLock<Option<PathBuf>> = LazyLock::new(|| {
    let dir = std::env::var_os("DEXKIT_RECORD_DIR").filter(|d| !d.is_empty())?;
    Some(PathBuf::from(dir))
});

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Per engine token, the directory its queries are written to: set once, to `None` when it could
/// not be created, so that a failure is not tried again for every call. The map lock is only held
/// to find an engine's cell.
type Engine = Arc<OnceLock<Option<Arc<Path>>>>;
static ENGINES: LazyLock<Mutex<HashMap<jlong, Engine>>> = LazyLock::new(Mutex::default);

/// Called by every entry point before its body.
pub(crate) fn enter(symbol: &'static str) {
    OP.set(symbol.strip_prefix(PREFIX).unwrap_or(""));
}

/// Records the input of the current entry point.
pub(crate) fn input(token: jlong, kit: &DexKit, bytes: &[u8]) {
    if let (Some(dir), op) = (&*DIR, OP.get()) {
        if !op.is_empty() {
            let _ = write(dir, token, kit, op, bytes);
        }
    }
}

/// [`input`] of a getter taking encoded ids.
pub(crate) fn ids(token: jlong, kit: &DexKit, ids: &[i64]) {
    let bytes: Vec<u8> = ids.iter().flat_map(|id| id.to_le_bytes()).collect();
    input(token, kit, &bytes);
}

fn write(dir: &Path, token: jlong, kit: &DexKit, op: &str, bytes: &[u8]) -> io::Result<()> {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = engine_dir(dir, token, kit)?;
    fs::write(dir.join(format!("{seq:06}-{op}.bin")), bytes)
}

/// The directory of the engine `token`, created with its stored images on first use.
fn engine_dir(root: &Path, token: jlong, kit: &DexKit) -> io::Result<Arc<Path>> {
    let cell = {
        let mut engines = ENGINES.lock().unwrap_or_else(PoisonError::into_inner);
        engines.entry(token).or_default().clone()
    };
    let dir = cell.get_or_init(|| create_dir(root, token, kit).ok());
    dir.clone()
        .ok_or_else(|| io::Error::other("this engine cannot be recorded"))
}

fn create_dir(root: &Path, token: jlong, kit: &DexKit) -> io::Result<Arc<Path>> {
    let images = images(kit);
    let dir = root.join(format!("{token:04}-{:016x}", identity(&images)));
    fs::create_dir_all(&dir)?;
    if images.iter().map(|i| i.len()).sum::<usize>() <= MAX_STORED_IMAGES {
        for (i, image) in images.iter().enumerate() {
            fs::write(dir.join(format!("image-{i}.dex")), image)?;
        }
    }
    Ok(dir.into())
}

/// The images of `kit` in load order; a container holding several dex files counts once.
fn images(kit: &DexKit) -> Vec<Vec<u8>> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for item in kit.dex_items() {
        let image = item.image();
        if !seen.contains(&Arc::as_ptr(image)) {
            seen.push(Arc::as_ptr(image));
            out.push(image.bytes().to_vec());
        }
    }
    out
}

/// FNV-1a over every image's length and bytes: the same images in the same order.
fn identity(images: &[Vec<u8>]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for image in images {
        let len = (image.len() as u64).to_le_bytes();
        for &b in len.iter().chain(image) {
            hash = (hash ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
        }
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_call_becomes_one_file_of_its_engine() {
        let root = std::env::temp_dir().join(format!("dexkit-record-{}", std::process::id()));
        let kit = DexKit::new();
        // Tokens no other test of this process uses.
        write(&root, -101, &kit, "FindClass", b"one").unwrap();
        write(&root, -101, &kit, "GetClassData", b"two").unwrap();
        write(&root, -102, &kit, "FindClass", b"three").unwrap();
        let mut found = Vec::new();
        for engine in fs::read_dir(&root).unwrap() {
            let engine = engine.unwrap().path();
            for file in fs::read_dir(&engine).unwrap() {
                let file = file.unwrap().path();
                let engine = engine.file_name().unwrap().to_str().unwrap().to_owned();
                let name = file.file_name().unwrap().to_str().unwrap().to_owned();
                let name = name.split_once('-').unwrap().1.to_owned();
                found.push((engine, name, fs::read(&file).unwrap()));
            }
        }
        fs::remove_dir_all(&root).unwrap();
        found.sort();
        let empty = format!("{:016x}", identity(&[]));
        let row = |token: &str, name: &str, bytes: &[u8]| {
            (format!("{token}-{empty}"), name.to_owned(), bytes.to_vec())
        };
        assert_eq!(
            found,
            [
                row("-101", "FindClass.bin", b"one"),
                row("-101", "GetClassData.bin", b"two"),
                row("-102", "FindClass.bin", b"three"),
            ]
        );
    }

    /// Calls of one engine may come from several threads at once; each gets its own number.
    #[test]
    fn calls_of_the_same_op_do_not_overwrite_each_other() {
        let root = std::env::temp_dir().join(format!("dexkit-record-seq-{}", std::process::id()));
        let kit = DexKit::new();
        write(&root, -104, &kit, "FindClass", b"first").unwrap();
        write(&root, -104, &kit, "FindClass", b"second").unwrap();
        std::thread::scope(|scope| {
            for t in 0..8 {
                let (root, kit) = (&root, &kit);
                scope.spawn(move || {
                    write(
                        root,
                        -105,
                        kit,
                        "FindMethod",
                        format!("thread {t}").as_bytes(),
                    )
                    .unwrap()
                });
            }
        });
        let mut found = Vec::new();
        for engine in fs::read_dir(&root).unwrap() {
            let engine = engine.unwrap().path();
            for file in fs::read_dir(&engine).unwrap() {
                found.push(fs::read(file.unwrap().path()).unwrap());
            }
        }
        fs::remove_dir_all(&root).unwrap();
        found.sort();
        let mut want = vec![b"first".to_vec(), b"second".to_vec()];
        want.extend((0..8).map(|t| format!("thread {t}").into_bytes()));
        want.sort();
        assert_eq!(found, want);
    }

    #[test]
    fn an_unwritable_directory_is_an_error_not_a_panic() {
        let root = Path::new("/dev/null/not-a-directory");
        let kit = DexKit::new();
        assert!(write(root, -103, &kit, "FindClass", b"x").is_err());
        // The failure is remembered: a directory that would work now is not even tried.
        let good = std::env::temp_dir().join(format!("dexkit-record-bad-{}", std::process::id()));
        assert!(write(&good, -103, &kit, "FindClass", b"x").is_err());
        assert!(!good.exists(), "a failed engine creates nothing");
    }

    #[test]
    fn identity_depends_on_bytes_and_bounds() {
        let image = |s: &str| s.as_bytes().to_vec();
        let one = identity(&[image("ab"), image("c")]);
        assert_eq!(one, identity(&[image("ab"), image("c")]));
        assert_ne!(one, identity(&[image("a"), image("bc")]));
        assert_ne!(one, identity(&[image("c"), image("ab")]));
        assert_ne!(one, identity(&[image("abc")]));
    }

    #[test]
    fn symbols_map_to_operation_names() {
        enter("Java_org_luckypray_dexkit_DexKitBridge_nativeGetClassData");
        assert_eq!(OP.get(), "GetClassData");
        enter("Java_org_luckypray_dexkit_util_NativeReflect_getReflectedField");
        assert_eq!(OP.get(), "");
    }
}
