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

//! Loading rules of `DexKit`, ported from `DexKit::AddDexPath`, `AddZip`,
//! `AddImage`, `AddDex`, `ParseLogicalDexOffsets` and `ExportDexFile`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dexkit_core::error::Error;
use dexkit_core::mmap::{map_file, Image};
use dexkit_core::zip::extract_dex_images;
use dexkit_core::DexKit;

fn demo_apk() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk")
}

/// A fresh, empty directory under cargo's per-target scratch space.
fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("loading-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// The first dex of demo.apk, as plain bytes (version 35, one dex).
fn demo_dex() -> Vec<u8> {
    let apk = Arc::new(map_file(&demo_apk()).expect("map demo.apk"));
    extract_dex_images(apk, 1)
        .expect("extract")
        .remove(0)
        .bytes()
        .to_vec()
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write fixture");
    path
}

fn put_u32(bytes: &mut [u8], off: usize, v: u32) {
    bytes[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn open_err(path: &Path) -> Error {
    match DexKit::open(path, 0) {
        Ok(_) => panic!("{} should not load", path.display()),
        Err(e) => e,
    }
}

#[test]
fn dexkit_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<DexKit>();
}

#[test]
fn apk_loads_with_sequential_ids() {
    let kit = DexKit::open(&demo_apk(), 0).expect("open demo.apk");
    let n = kit.dex_num();
    assert!(n >= 1);
    for (i, item) in kit.dex_items().iter().enumerate() {
        assert_eq!(usize::from(item.id()), i);
        assert!(item.dex().string_count() > 0);
    }
    assert_eq!(kit.dex_items().len(), n);
    assert!(kit.dex_item(0).is_some());
    assert!(kit.dex_item(u16::try_from(n).unwrap()).is_none());
}

#[test]
fn apk_load_is_independent_of_unzip_threads() {
    let one = DexKit::open(&demo_apk(), 1).expect("1 thread");
    let many = DexKit::open(&demo_apk(), 4).expect("4 threads");
    assert_eq!(one.dex_num(), many.dex_num());
}

#[test]
fn single_dex_file_loads_by_path() {
    let dir = scratch("single");
    let path = write(&dir, "classes.dex", &demo_dex());
    let kit = DexKit::open(&path, 0).expect("open dex");
    assert_eq!(kit.dex_num(), 1);
    assert_eq!(kit.dex_item(0).unwrap().dex().version(), 35);
}

#[test]
fn missing_empty_and_non_archive_files_fail_like_cpp() {
    let dir = scratch("errors");
    assert_eq!(open_err(&dir.join("nope.dex")), Error::FileNotFound);
    assert_eq!(open_err(&write(&dir, "empty", b"")), Error::FileNotFound);
    // A directory cannot be mapped; C++ reports every unmappable path as FILE_NOT_FOUND.
    assert_eq!(open_err(&dir), Error::FileNotFound);
    // No dex magic: treated as a zip.
    assert_eq!(
        open_err(&write(&dir, "text", b"hello world, not a zip")),
        Error::OpenZipFileFailed
    );
    assert_eq!(
        open_err(&write(&dir, "tiny", b"de")),
        Error::OpenZipFileFailed
    );
}

#[test]
fn single_dex_header_checks_mirror_add_dex_path() {
    let dir = scratch("header-checks");
    let good = demo_dex();
    let len = good.len();
    type Patch = fn(&mut Vec<u8>);
    let cases: &[(&str, Patch)] = &[
        ("bad magic tail", |b| b[7] = b'1'),
        ("version 34", |b| b[6] = b'4'),
        ("version 42", |b| b[5..7].copy_from_slice(b"42")),
        ("v35 with header_size 0x78", |b| put_u32(b, 36, 0x78)),
        ("header_size 0x71", |b| put_u32(b, 36, 0x71)),
        ("bad endian", |b| put_u32(b, 40, 0x7856_3412)),
        ("file_size below header", |b| put_u32(b, 32, 0x77)),
        ("file_size beyond file", |b| {
            let n = b.len() as u32;
            put_u32(b, 32, n + 1)
        }),
        ("trailing bytes shorter than a header", |b| {
            b.extend([0; 16])
        }),
        ("truncated below a header", |b| b.truncate(0x70)),
    ];
    for (name, patch) in cases {
        let mut bytes = good.clone();
        patch(&mut bytes);
        let path = write(&dir, "case.dex", &bytes);
        assert_eq!(open_err(&path), Error::InvalidDexFile, "{name}");
    }
    assert_eq!(good.len(), len);

    // Compact dex does not start with `dex\n`, so C++ takes it for a zip.
    let mut cdex = good;
    cdex[..4].copy_from_slice(b"cdex");
    assert_eq!(
        open_err(&write(&dir, "cdex.dex", &cdex)),
        Error::OpenZipFileFailed
    );
}

#[test]
fn every_header_in_a_dex_file_is_checked() {
    // A second "dex" appended after the first: the C++ loop checks its magic,
    // and a v35 header must carry container_off 0, which cannot equal offset.
    let dir = scratch("second-header");
    let mut bytes = demo_dex();
    bytes.extend(demo_dex());
    assert_eq!(
        open_err(&write(&dir, "two.dex", &bytes)),
        Error::InvalidDexFile
    );
}

#[test]
fn concatenated_dex_bytes_yield_one_item_per_dex() {
    let one = demo_dex();
    let mut two = one.clone();
    two.extend(&one);
    let kit = DexKit::new();
    kit.add_dex_bytes(two).expect("add");
    assert_eq!(kit.dex_num(), 2);
    let items = kit.dex_items();
    assert_eq!([items[0].id(), items[1].id()], [0, 1]);
    assert_eq!(items[0].dex().string_count(), items[1].dex().string_count());
    // Ids continue from the number of items already loaded.
    kit.add_dex_bytes(one).expect("add again");
    assert_eq!(kit.dex_num(), 3);
    assert_eq!(kit.dex_item(2).unwrap().id(), 2);
}

#[test]
fn images_without_a_logical_dex_add_no_items() {
    let kit = DexKit::new();
    kit.add_dex_bytes(vec![0u8; 8]).expect("short image");
    kit.add_dex_bytes(Vec::new()).expect("empty image");
    kit.add_images(vec![Image::Owned(vec![1u8; 200]), Image::Owned(Vec::new())])
        .expect("garbage images");
    assert_eq!(kit.dex_num(), 0);
}

#[test]
fn malformed_logical_dex_is_an_error_and_leaves_the_kit_unchanged() {
    let good = demo_dex();
    let mut bad = good.clone();
    put_u32(&mut bad, 40, 0); // endian tag
    let kit = DexKit::new();
    kit.add_dex_bytes(good.clone()).expect("add good");
    assert_eq!(
        kit.add_images(vec![Image::Owned(good), Image::Owned(bad)]),
        Err(Error::InvalidDexFile)
    );
    assert_eq!(kit.dex_num(), 1);
}

#[test]
fn zip_and_byte_images_skip_the_magic_check() {
    // C++ checks the magic only for a dex file loaded by path.
    let mut bytes = demo_dex();
    bytes[..4].copy_from_slice(b"cdex");
    let kit = DexKit::new();
    kit.add_dex_bytes(bytes).expect("no magic check on bytes");
    assert_eq!(kit.dex_num(), 1);
}

#[test]
fn thread_settings_are_normalised() {
    let kit = DexKit::new();
    assert!(kit.thread_num() >= 1);
    kit.set_thread_num(0);
    assert_eq!(kit.thread_num(), 1);
    kit.set_thread_num(6);
    assert_eq!(kit.thread_num(), 6);
    assert_eq!(kit.max_concurrent_queries(), 0);
    kit.set_max_concurrent_queries(3);
    assert_eq!(kit.max_concurrent_queries(), 3);
}

#[test]
fn export_names_files_by_image_length() {
    let dir = scratch("export");
    let one = demo_dex();
    let kit = DexKit::new();
    kit.add_dex_bytes(one.clone()).unwrap();
    kit.add_dex_bytes(vec![7u8; 10]).unwrap(); // no logical dex, still exported
    kit.add_dex_bytes(Vec::new()).unwrap();

    // With and without the trailing slash.
    let out = dir.join("out");
    fs::create_dir_all(&out).unwrap();
    kit.export_dex_file(&out).expect("export");
    let with_slash = format!("{}/", out.display());
    kit.export_dex_file(Path::new(&with_slash)).expect("export");

    let mut names: Vec<String> = fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    let mut expected = vec![
        "classes_0.dex".to_owned(),
        "classes_10.dex".to_owned(),
        format!("classes_{}.dex", one.len()),
    ];
    expected.sort();
    assert_eq!(names, expected);
    assert_eq!(
        fs::read(out.join("classes_0.dex")).unwrap(),
        Vec::<u8>::new()
    );
    assert_eq!(fs::read(out.join("classes_10.dex")).unwrap(), vec![7u8; 10]);
    assert_eq!(fs::read(out.join(&expected[2])).unwrap(), one);
}

#[test]
fn export_of_equal_length_images_overwrites() {
    let dir = scratch("export-overwrite");
    let kit = DexKit::new();
    kit.add_dex_bytes(vec![1u8; 16]).unwrap();
    kit.add_dex_bytes(vec![2u8; 16]).unwrap();
    kit.export_dex_file(&dir).unwrap();
    assert_eq!(fs::read(dir.join("classes_16.dex")).unwrap(), vec![2u8; 16]);
}

#[test]
fn export_into_a_missing_directory_fails_to_open() {
    let dir = scratch("export-missing");
    let kit = DexKit::new();
    kit.add_dex_bytes(vec![1u8; 16]).unwrap();
    assert_eq!(
        kit.export_dex_file(&dir.join("absent")),
        Err(Error::OpenFileFailed)
    );
    // No images: nothing to write, so nothing can fail.
    assert_eq!(DexKit::new().export_dex_file(&dir.join("absent")), Ok(()));
}
