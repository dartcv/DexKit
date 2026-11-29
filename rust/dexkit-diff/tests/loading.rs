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

//! Loading parity: the Rust core must load, number and export exactly what the C++ core does.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use dexkit_core::error::Error;
use dexkit_diff::{bench_apk, demo_apk, Backend, CppBackend, RustBackend};

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("diff-loading-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// Every APK the loading checks run on: always the demo, and the bench APK when it is set.
fn apks() -> Vec<(&'static str, PathBuf)> {
    let mut v = vec![("demo", demo_apk())];
    if let Some(bench) = bench_apk() {
        v.push(("bench", bench));
    }
    v
}

fn read_dir(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(dir)
        .expect("read export dir")
        .map(|e| {
            let e = e.expect("dir entry");
            (
                e.file_name().into_string().expect("utf-8 name"),
                fs::read(e.path()).expect("read exported file"),
            )
        })
        .collect()
}

#[test]
fn dex_num_matches_cpp() {
    for (name, apk) in apks() {
        let cpp = CppBackend::open(&apk);
        let rust = RustBackend::open(&apk);
        assert!(cpp.dex_num() >= 1, "{name}");
        assert_eq!(rust.dex_num(), cpp.dex_num(), "{name}");
    }
}

#[test]
fn exported_files_identical() {
    for (name, apk) in apks() {
        let cpp_dir = scratch(&format!("{name}-cpp"));
        let rust_dir = scratch(&format!("{name}-rust"));
        CppBackend::open(&apk)
            .export_dex_file(cpp_dir.to_str().unwrap())
            .expect("C++ export");
        RustBackend::open(&apk)
            .export_dex_file(&rust_dir)
            .expect("Rust export");
        let (cpp, rust) = (read_dir(&cpp_dir), read_dir(&rust_dir));
        assert!(!cpp.is_empty(), "{name}");
        assert_eq!(
            rust.keys().collect::<Vec<_>>(),
            cpp.keys().collect::<Vec<_>>(),
            "{name}: file lists"
        );
        for (file, bytes) in &cpp {
            // Not assert_eq!: a mismatch of megabytes must not be printed.
            assert!(rust[file] == *bytes, "{name}: {file} differs");
        }
    }
}

#[test]
fn export_with_trailing_slash_matches() {
    let apk = demo_apk();
    let cpp_dir = scratch("slash-cpp");
    let rust_dir = scratch("slash-rust");
    CppBackend::open(&apk)
        .export_dex_file(&format!("{}/", cpp_dir.display()))
        .unwrap();
    RustBackend::open(&apk)
        .export_dex_file(Path::new(&format!("{}/", rust_dir.display())))
        .unwrap();
    assert_eq!(
        read_dir(&rust_dir).keys().collect::<Vec<_>>(),
        read_dir(&cpp_dir).keys().collect::<Vec<_>>()
    );
}

#[test]
fn export_into_missing_dir_fails_alike() {
    let missing = scratch("missing").join("absent");
    let cpp = CppBackend::open(demo_apk())
        .export_dex_file(missing.to_str().unwrap())
        .unwrap_err();
    let rust = RustBackend::open(demo_apk())
        .export_dex_file(&missing)
        .unwrap_err();
    assert_eq!(rust as i32, cpp);
    assert_eq!(rust, Error::OpenFileFailed);
}

/// Files that either core must load or reject identically. Only inputs for which C++
/// fails inside `AddDexPath` (rather than aborting in the dex reader) are listed.
#[test]
fn load_errors_match_cpp() {
    let dir = scratch("errors");
    let demo_bytes = fs::read(demo_apk()).unwrap();
    let mut files: Vec<(&str, PathBuf)> = Vec::new();
    let mut add = |name: &'static str, bytes: &[u8]| {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        files.push((name, path));
    };
    add("empty", b"");
    add("text", b"this is neither a dex nor a zip");
    add("truncated_zip", &demo_bytes[..demo_bytes.len() / 2]);
    add("dex_magic_only", b"dex\n035\0");
    let mut short_header = b"dex\n035\0".to_vec();
    short_header.resize(0x70, 0);
    add("short_header", &short_header);
    let mut bad_endian = b"dex\n035\0".to_vec();
    bad_endian.resize(0x100, 0);
    bad_endian[36..40].copy_from_slice(&0x70u32.to_le_bytes());
    bad_endian[32..36].copy_from_slice(&0x100u32.to_le_bytes());
    add("bad_endian", &bad_endian);
    let mut bad_version = bad_endian.clone();
    bad_version[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    bad_version[5..7].copy_from_slice(b"34");
    add("bad_version", &bad_version);
    let mut bad_container = bad_endian.clone();
    bad_container[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    bad_container[36..40].copy_from_slice(&0x78u32.to_le_bytes());
    bad_container[5..7].copy_from_slice(b"41"); // version 041 needs the 0x78 header ...
    bad_container[0x70..0x74].copy_from_slice(&7u32.to_le_bytes()); // ... and the wrong container
    add("bad_container", &bad_container);

    for (name, path) in files.into_iter().chain([("missing", dir.join("absent"))]) {
        let cpp = CppBackend::open_status(&path).map(|b| b.dex_num());
        let rust = RustBackend::try_open(&path)
            .map(|b| b.dex_num())
            .map_err(|e| e as i32);
        assert_eq!(rust, cpp, "{name}");
        if name != "truncated_zip" {
            assert!(cpp.is_err(), "{name}: C++ should reject it");
        }
    }
}
