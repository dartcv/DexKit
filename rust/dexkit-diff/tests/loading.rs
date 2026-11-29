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
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dexkit_core::error::Error;
use dexkit_core::mmap::map_file;
use dexkit_core::zip::extract_dex_images;
use dexkit_diff::backend::fnv1a64;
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
        for i in 0..=cpp.dex_num() {
            assert_eq!(
                rust.dex_item_info(i),
                cpp.dex_item_info(i),
                "{name}: dex {i}"
            );
        }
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

// ---------------------------------------------------------------------------------------------
// Generated multi-dex fixtures. demo.apk holds a single classes.dex, so everything about several
// DexItems (ids, order, containers, gaps) is exercised here against the C++ core.
// ---------------------------------------------------------------------------------------------

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn get_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// The first dex of demo.apk: a plain version 35 dex.
fn plain_dex() -> Vec<u8> {
    let apk = Arc::new(map_file(&demo_apk()).expect("map demo.apk"));
    extract_dex_images(apk, 1)
        .expect("extract")
        .remove(0)
        .bytes()
        .to_vec()
}

/// A version 41 container holding two dex files, and the offset of the second one.
///
/// Dex "A" is `plain` upgraded to a 0x78 header: the container fields overlay the start of its
/// string id table, so the table is copied behind the dex and `string_ids_off` points at the
/// copy. Dex "B" is a tiny dex of its own (one string, `LB;`, and one type). Its offsets are
/// container-relative, and its string data lies behind its own header as the C++ reader
/// requires of every dex in a container.
fn v41_container(plain: &[u8]) -> (Vec<u8>, usize) {
    assert_eq!(plain.len() % 4, 0);
    let strings_len = get_u32(plain, 0x38) as usize * 4;
    let strings_off = get_u32(plain, 0x3c) as usize;
    let mut c = plain.to_vec();
    let moved_to = c.len();
    c.extend_from_slice(&plain[strings_off..strings_off + strings_len]);
    let a_len = c.len();
    // B, relative to its own start: header, string ids, type ids, string data, map list.
    const B_LEN: usize = 0x98;
    let total = a_len + B_LEN;
    c[..8].copy_from_slice(b"dex\n041\0");
    put_u32(&mut c, 32, a_len as u32); // file_size
    put_u32(&mut c, 36, 0x78); // header_size
    put_u32(&mut c, 0x3c, moved_to as u32); // string_ids_off
    put_u32(&mut c, 0x70, total as u32); // container_size
    put_u32(&mut c, 0x74, 0); // container_off

    let at = |rel: usize| (a_len + rel) as u32; // container-relative offset inside B
    let mut b = vec![0u8; B_LEN];
    b[..8].copy_from_slice(b"dex\n041\0");
    put_u32(&mut b, 32, B_LEN as u32); // file_size
    put_u32(&mut b, 36, 0x78); // header_size
    put_u32(&mut b, 40, 0x1234_5678); // endian_tag
    put_u32(&mut b, 52, at(0x88)); // map_off
    put_u32(&mut b, 56, 1); // string_ids_size
    put_u32(&mut b, 60, at(0x78)); // string_ids_off
    put_u32(&mut b, 64, 1); // type_ids_size
    put_u32(&mut b, 68, at(0x7c)); // type_ids_off
    put_u32(&mut b, 104, 0x18); // data_size
    put_u32(&mut b, 108, at(0x80)); // data_off
    put_u32(&mut b, 0x70, total as u32); // container_size
    put_u32(&mut b, 0x74, a_len as u32); // container_off
    put_u32(&mut b, 0x78, at(0x80)); // string id 0 -> its data
    put_u32(&mut b, 0x7c, 0); // type id 0 -> string 0
    b[0x80..0x85].copy_from_slice(&[3, b'L', b'B', b';', 0]); // uleb length, MUTF-8, NUL
    put_u32(&mut b, 0x88, 1); // map list: one item,
    put_u32(&mut b, 0x8c, 0); // type 0 (header item), unused,
    put_u32(&mut b, 0x90, 1); // size 1,
    put_u32(&mut b, 0x94, 0); // offset 0
    c.extend_from_slice(&b);
    (c, a_len)
}

fn zip_of(entries: &[(&str, &[u8], zip::CompressionMethod)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes, method) in entries {
        let opts = zip::write::SimpleFileOptions::default().compression_method(*method);
        w.start_file(*name, opts).expect("start zip entry");
        w.write_all(bytes).expect("write zip entry");
    }
    w.finish().expect("finish zip").into_inner()
}

/// Both cores must agree on the number of dex files, on id order and on the image each id lives
/// in, and must export identical files. Returns the dex count.
fn assert_parity(name: &str, cpp: &CppBackend, rust: &RustBackend) -> usize {
    let n = cpp.dex_num();
    assert_eq!(rust.dex_num(), n, "{name}: dex_num");
    for i in 0..n {
        let (c, r) = (cpp.dex_item_info(i), rust.dex_item_info(i));
        assert!(c.is_some(), "{name}: C++ has no dex {i}");
        assert_eq!(r, c, "{name}: dex {i}");
        assert_eq!(c.unwrap().dex_id as usize, i, "{name}: ids are dense");
    }
    assert_eq!(cpp.dex_item_info(n), None, "{name}: C++ past the end");
    assert_eq!(rust.dex_item_info(n), None, "{name}: Rust past the end");

    let cpp_dir = scratch(&format!("{name}-export-cpp"));
    let rust_dir = scratch(&format!("{name}-export-rust"));
    cpp.export_dex_file(cpp_dir.to_str().unwrap())
        .expect("C++ export");
    rust.export_dex_file(&rust_dir).expect("Rust export");
    let (cpp_files, rust_files) = (read_dir(&cpp_dir), read_dir(&rust_dir));
    assert_eq!(
        rust_files.keys().collect::<Vec<_>>(),
        cpp_files.keys().collect::<Vec<_>>(),
        "{name}: exported file names"
    );
    for (file, bytes) in &cpp_files {
        assert!(rust_files[file] == *bytes, "{name}: {file} differs");
    }
    n
}

fn header_offsets(rust: &RustBackend) -> Vec<usize> {
    (0..rust.dex_num())
        .map(|i| rust.dex_item_info(i).unwrap().header_off)
        .collect()
}

fn infos(rust: &RustBackend) -> Vec<(u32, usize)> {
    (0..rust.dex_num())
        .map(|i| {
            let info = rust.dex_item_info(i).unwrap();
            (info.dex_id, info.image_len)
        })
        .collect()
}

/// (a) A two-dex v41 container loaded by path: the by-path check accepts every header of it.
#[test]
fn v41_container_file_by_path_matches_cpp() {
    let plain = plain_dex();
    let (container, b_off) = v41_container(&plain);
    let dir = scratch("fixture-container");
    let path = dir.join("container.dex");
    fs::write(&path, &container).unwrap();

    let cpp = CppBackend::open_status(&path).expect("C++ accepts the container");
    let rust = RustBackend::try_open(&path).expect("Rust accepts the container");
    assert_eq!(assert_parity("container", &cpp, &rust), 2);
    assert_eq!(infos(&rust), [(0, container.len()), (1, container.len())]);
    assert_eq!(header_offsets(&rust), [0, b_off]);
    let items = rust.kit().dex_items();
    assert_eq!(items[0].dex().header().container_off(), 0);
    assert_eq!(items[1].dex().header().container_off() as usize, b_off);
    assert_eq!(items[0].dex().version(), 41);
    assert_eq!(items[1].dex().string_count(), 1);
    assert_eq!(items[1].dex().string(0), b"LB;");
    assert_eq!(items[1].dex().type_desc(0), b"LB;");
    assert!(items[0].dex().string_count() > 1);
}

/// The by-path loop rejects a container whose headers disagree with the file, exactly as C++.
#[test]
fn broken_v41_containers_by_path_fail_like_cpp() {
    let (container, b_off) = v41_container(&plain_dex());
    let dir = scratch("fixture-container-broken");
    type Patch = fn(&mut [u8], usize);
    let cases: &[(&str, Patch)] = &[
        ("B container_off", |c, b| put_u32(c, b + 0x74, 4)),
        ("B container_size", |c, b| put_u32(c, b + 0x70, 0x1000)),
        ("A container_size", |c, _| put_u32(c, 0x70, 0x1000)),
        ("B magic", |c, b| c[b..b + 4].copy_from_slice(b"cdex")),
        // Only the version tells this header from a valid one.
        ("B version 42", |c, b| {
            c[b..b + 8].copy_from_slice(b"dex\n042\0")
        }),
        ("B header_size", |c, b| put_u32(c, b + 36, 0x70)),
        ("B file_size beyond file", |c, b| put_u32(c, b + 32, 0x1000)),
    ];
    for (name, patch) in cases {
        let mut bytes = container.clone();
        patch(&mut bytes, b_off);
        let path = dir.join("broken.dex");
        fs::write(&path, &bytes).unwrap();
        let cpp = CppBackend::open_status(&path).map(|b| b.dex_num());
        let rust = RustBackend::try_open(&path)
            .map(|b| b.dex_num())
            .map_err(|e| e as i32);
        assert!(cpp.is_err(), "{name}: C++ should reject it");
        assert_eq!(rust, cpp, "{name}");
    }
}

/// (b) A zip with plain, container, plain, then a gap: `classes5.dex` follows the missing
/// `classes4.dex` and must be ignored.
#[test]
fn zip_with_container_and_gap_matches_cpp() {
    use zip::CompressionMethod::{Deflated, Stored};
    let plain = plain_dex();
    let (container, b_off) = v41_container(&plain);
    let archive = zip_of(&[
        ("classes.dex", &plain, Stored),
        ("classes2.dex", &container, Deflated),
        ("classes3.dex", &plain, Stored),
        ("classes5.dex", &plain, Stored),
    ]);
    let dir = scratch("fixture-zip");
    let path = dir.join("multi.apk");
    fs::write(&path, &archive).unwrap();

    let cpp = CppBackend::open_status(&path).expect("C++ opens the zip");
    let rust = RustBackend::try_open(&path).expect("Rust opens the zip");
    assert_eq!(assert_parity("zip", &cpp, &rust), 4);
    let (p, c) = (plain.len(), container.len());
    assert_eq!(infos(&rust), [(0, p), (1, c), (2, c), (3, p)]);
    assert_eq!(header_offsets(&rust), [0, 0, b_off, 0]);
}

/// (c) Byte images added with `AddImage(vector)`, as `nativeInitDexKitByBytesArray` does: two
/// concatenated plain dex, a container, an image without any dex and a plain dex.
#[test]
fn byte_images_match_cpp() {
    let plain = plain_dex();
    let (container, b_off) = v41_container(&plain);
    let twice = [plain.clone(), plain.clone()].concat();
    let junk = vec![0xA5u8; 200];
    let images: [&[u8]; 5] = [&twice, &container, &junk, &[], &plain];

    let cpp = CppBackend::open_images(&images).expect("C++ loads the images");
    let rust = RustBackend::open_images(&images).expect("Rust loads the images");
    assert_eq!(assert_parity("bytes", &cpp, &rust), 5);
    let (t, c, p) = (twice.len(), container.len(), plain.len());
    assert_eq!(infos(&rust), [(0, t), (1, t), (2, c), (3, c), (4, p)]);
    assert_eq!(header_offsets(&rust), [0, p, 0, b_off, 0]);
    // The image hash really identifies the image.
    assert_eq!(rust.dex_item_info(0).unwrap().image_hash, fnv1a64(&twice));
}

/// `GetVersion` reads the magic with `strtol`; both cores must accept and reject the same
/// magics when loading a complete dex file by path.
#[test]
fn magic_version_parsing_matches_cpp() {
    let plain = plain_dex();
    let dir = scratch("fixture-magic");
    let cases: &[(&[u8; 8], bool)] = &[
        (b"dex\n035\0", true),
        (b"dex\n+35\0", true),
        (b"dex\n 35\0", true),
        (b"dex\n35\0\0", true),
        (b"dex\n35a\0", true),
        (b"dex\n\t36\0", true),
        (b"dex\n-35\0", false),
        (b"dex\n 34\0", false),
        (b"dex\n 42\0", false),
        (b"dex\n35\0x", false),
        // Version 41 needs the 0x78 header that this dex does not have.
        (b"dex\n+41\0", false),
    ];
    for (magic, accepted) in cases {
        let mut bytes = plain.clone();
        bytes[..8].copy_from_slice(&magic[..]);
        let path = dir.join("magic.dex");
        fs::write(&path, &bytes).unwrap();
        let cpp = CppBackend::open_status(&path).map(|b| b.dex_num());
        let rust = RustBackend::try_open(&path)
            .map(|b| b.dex_num())
            .map_err(|e| e as i32);
        assert_eq!(cpp.is_ok(), *accepted, "{magic:?}: C++");
        assert_eq!(rust, cpp, "{magic:?}");
    }
}
