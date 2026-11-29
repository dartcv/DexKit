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

use std::io::{Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

use dexkit_core::error::Error;
use dexkit_core::mmap::{map_file, Image};
use dexkit_core::zip::{extract_dex_images, ZipArchive};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn demo_apk() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk")
}

fn find_last(bytes: &[u8], sig: [u8; 4]) -> usize {
    (0..=bytes.len() - 4)
        .rev()
        .find(|&i| bytes[i..i + 4] == sig)
        .expect("signature present")
}

fn patch_u32(bytes: &mut [u8], at: usize, v: u32) {
    bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn small_zip(method: CompressionMethod) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(method);
    w.start_file("classes.dex", opts).unwrap();
    w.write_all(&[7u8; 4096]).unwrap();
    w.start_file("res/a.txt", opts).unwrap();
    w.write_all(b"hello").unwrap();
    w.finish().unwrap().into_inner()
}

#[test]
fn lists_demo_entries_like_reference() {
    let img = map_file(&demo_apk()).expect("map demo.apk");
    let archive = ZipArchive::open(img.bytes()).expect("open demo.apk");

    let mut oracle = zip::ZipArchive::new(std::fs::File::open(demo_apk()).unwrap()).unwrap();
    let oracle_names: Vec<String> = (0..oracle.len())
        .map(|i| oracle.by_index_raw(i).unwrap().name().to_string())
        .collect();
    let names: Vec<String> = archive.entries().map(|e| e.name().into_owned()).collect();
    assert_eq!(names, oracle_names);

    let mut checked = 0;
    for entry in archive.entries() {
        let name = entry.name().into_owned();
        if !(name.starts_with("classes") && name.ends_with(".dex")) {
            continue;
        }
        let mut expected = Vec::new();
        oracle
            .by_name(&name)
            .unwrap()
            .read_to_end(&mut expected)
            .unwrap();
        assert_eq!(
            entry.read().expect("read entry").as_ref(),
            &expected[..],
            "{name}"
        );
        checked += 1;
    }
    assert!(checked >= 1, "demo.apk has at least classes.dex");
}

#[test]
fn extract_dex_images_orders_like_add_zip() {
    let img = Arc::new(map_file(&demo_apk()).unwrap());
    let mut oracle = zip::ZipArchive::new(std::fs::File::open(demo_apk()).unwrap()).unwrap();
    let mut expected: Vec<Vec<u8>> = Vec::new();
    for idx in 1.. {
        let name = if idx == 1 {
            "classes.dex".to_string()
        } else {
            format!("classes{idx}.dex")
        };
        let Ok(mut f) = oracle.by_name(&name) else {
            break;
        };
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).unwrap();
        expected.push(buf);
    }
    assert!(!expected.is_empty());
    for threads in [0, 1, 4] {
        let images = extract_dex_images(img.clone(), threads).unwrap();
        assert_eq!(images.len(), expected.len());
        for (got, want) in images.iter().zip(&expected) {
            assert_eq!(got.bytes(), &want[..]);
            assert_eq!(
                got.bytes().as_ptr() as usize % 4,
                0,
                "dex images are 4-aligned"
            );
        }
    }
}

#[test]
fn extract_skips_gaps_like_add_zip() {
    // classes.dex, classes3.dex: AddZip stops at the first missing index.
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for name in ["classes.dex", "classes3.dex"] {
        w.start_file(name, opts).unwrap();
        w.write_all(&[1u8; 64]).unwrap();
    }
    let bytes = w.finish().unwrap().into_inner();
    let images = extract_dex_images(Arc::new(Image::Owned(bytes)), 2).unwrap();
    assert_eq!(images.len(), 1);
}

fn cd_offset(zip: &[u8]) -> usize {
    let eocd = find_last(zip, *b"PK\x05\x06");
    u32::from_le_bytes(zip[eocd + 16..eocd + 20].try_into().unwrap()) as usize
}

fn sorted_names(archive: &ZipArchive) -> Vec<String> {
    let mut names: Vec<String> = archive.entries().map(|e| e.name().into_owned()).collect();
    names.sort();
    names
}

#[test]
fn truncated_central_directory_recovers_via_local_scan() {
    // Archives with and without data descriptors; cut the central directory
    // after its first 10 bytes, so no EOCD exists. (The first bytes of the
    // central directory stay as the "next header" that terminates the last
    // entry's data descriptor search, exactly as in the C++ scan.)
    let mut fixtures = vec![
        small_zip(CompressionMethod::Stored),
        small_zip(CompressionMethod::Deflated),
        hand_built_data_descriptor_zip(),
        std::fs::read(demo_apk()).unwrap(),
    ];
    // Also a damaged EOCD (central directory size lies) and a bad local header offset.
    let good = small_zip(CompressionMethod::Deflated);
    let eocd = find_last(&good, *b"PK\x05\x06");
    let mut lying_cd = good.clone();
    patch_u32(&mut lying_cd, eocd + 12, good.len() as u32 + 1);
    fixtures.push(lying_cd);
    let mut bad_lfh = good.clone();
    patch_u32(&mut bad_lfh, cd_offset(&good) + 42, good.len() as u32);
    fixtures.push(bad_lfh);

    for (n, full) in fixtures.iter().enumerate() {
        let intact = ZipArchive::open(full);
        // Damaged fixtures are compared against their pristine source.
        let reference_bytes = if n >= 4 { &good } else { full };
        let reference = ZipArchive::open(reference_bytes).expect("intact archive opens");
        let broken: Vec<u8> = if n < 4 {
            full[..cd_offset(full) + 10].to_vec()
        } else {
            drop(intact);
            full.clone()
        };
        let recovered = ZipArchive::open(&broken).unwrap_or_else(|e| panic!("fixture {n}: {e}"));
        assert_eq!(
            sorted_names(&recovered),
            sorted_names(&reference),
            "fixture {n}"
        );
        for entry in reference.entries() {
            let name = entry.name().into_owned();
            let want = entry.read().unwrap();
            let got = recovered
                .find(&name)
                .unwrap_or_else(|| panic!("{name} missing"));
            let data = got
                .read()
                .unwrap_or_else(|e| panic!("fixture {n}: {name}: {e}"));
            assert_eq!(data, want, "fixture {n}: {name}");
        }
    }

    // Dex extraction over a recovered demo.apk equals the intact result.
    let full = std::fs::read(demo_apk()).unwrap();
    let broken = full[..cd_offset(&full) + 10].to_vec();
    let want = extract_dex_images(Arc::new(Image::Owned(full)), 2).unwrap();
    let got = extract_dex_images(Arc::new(Image::Owned(broken)), 2).unwrap();
    assert!(!want.is_empty());
    assert_eq!(got.len(), want.len());
    for (g, w) in got.iter().zip(&want) {
        assert_eq!(g.bytes(), w.bytes());
    }
}

#[test]
fn zip_with_lying_sizes_is_rejected() {
    let good = small_zip(CompressionMethod::Stored);
    ZipArchive::open(&good).expect("baseline opens");
    let eocd = find_last(&good, *b"PK\x05\x06");
    let cd_off = cd_offset(&good);

    // No valid local header anywhere (first signature destroyed), central
    // directory cut off, and a central-directory size that lies: C++ finds no
    // entries through either path.
    let mut garbage = good[..cd_off + 30].to_vec();
    garbage[0] = b'X';
    patch_u32(&mut garbage, cd_off + 24, good.len() as u32 * 2);
    assert_eq!(
        ZipArchive::open(&garbage).err(),
        Some(Error::OpenZipFileFailed)
    );

    // Same, but the EOCD survives and claims a central directory larger than the file.
    let mut lying_eocd = good.clone();
    lying_eocd[0] = b'X';
    patch_u32(&mut lying_eocd, eocd + 12, good.len() as u32 + 1);
    patch_u32(&mut lying_eocd, cd_off + 24, good.len() as u32 * 2);
    assert_eq!(
        ZipArchive::open(&lying_eocd).err(),
        Some(Error::OpenZipFileFailed)
    );

    // Pure garbage and tiny inputs.
    assert_eq!(
        ZipArchive::open(&[0xAA; 300]).err(),
        Some(Error::OpenZipFileFailed)
    );
    assert_eq!(
        ZipArchive::open(b"nope").err(),
        Some(Error::OpenZipFileFailed)
    );
    assert_eq!(ZipArchive::open(&[]).err(), Some(Error::OpenZipFileFailed));

    // Encrypted first local header with no usable central directory: C++ gives up.
    let mut encrypted = good[..cd_off].to_vec();
    encrypted[6] |= 1;
    assert_eq!(
        ZipArchive::open(&encrypted).err(),
        Some(Error::OpenZipFileFailed)
    );
}

#[test]
fn lying_uncompressed_size_fails_the_entry_not_the_process() {
    for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
        let good = small_zip(method);
        let eocd = find_last(&good, *b"PK\x05\x06");
        let cd_off = u32::from_le_bytes(good[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        for lie in [1u32, 5000, u32::MAX - 1] {
            let mut bad = good.clone();
            patch_u32(&mut bad, cd_off + 24, lie);
            let archive = ZipArchive::open(&bad).expect("open still succeeds");
            let entry = archive.find("classes.dex").unwrap();
            assert_eq!(
                entry.read().err(),
                Some(Error::OpenZipFileFailed),
                "{method:?} {lie}"
            );
            // extract_dex_images must skip it without panicking or allocating the lie.
            let images = extract_dex_images(Arc::new(Image::Owned(bad)), 1).unwrap();
            assert!(images.is_empty());
        }
    }
}

#[test]
fn deflated_and_stored_roundtrip() {
    for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
        let bytes = small_zip(method);
        let archive = ZipArchive::open(&bytes).unwrap();
        assert_eq!(
            archive
                .find("classes.dex")
                .unwrap()
                .read()
                .unwrap()
                .as_ref(),
            &[7u8; 4096][..]
        );
        assert_eq!(
            archive.find("res/a.txt").unwrap().read().unwrap().as_ref(),
            b"hello"
        );
        assert!(archive.find("missing").is_none());
    }
    // Stored entries are borrowed, deflated ones are inflated.
    let stored = small_zip(CompressionMethod::Stored);
    let archive = ZipArchive::open(&stored).unwrap();
    assert!(matches!(
        archive.find("res/a.txt").unwrap().read().unwrap(),
        std::borrow::Cow::Borrowed(_)
    ));
}

#[test]
fn zip64_and_data_descriptor_entries_read() {
    // Data descriptors: local header carries zero sizes/crc, the real values follow the data.
    let bytes = hand_built_data_descriptor_zip();
    let lfh_flags = u16::from_le_bytes(bytes[6..8].try_into().unwrap());
    assert_ne!(lfh_flags & 0x8, 0, "fixture really uses a data descriptor");
    let archive = ZipArchive::open(&bytes).unwrap();
    assert_eq!(
        archive.find("stored.bin").unwrap().read().unwrap().as_ref(),
        &[3u8; 1000][..]
    );
    assert_eq!(
        archive
            .find("deflated.bin")
            .unwrap()
            .read()
            .unwrap()
            .as_ref(),
        &[9u8; 5000][..]
    );
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

    // ZIP64 extra fields written by the zip crate (large_file).
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    w.start_file("big.bin", stored.large_file(true)).unwrap();
    w.write_all(&[5u8; 300]).unwrap();
    let bytes = w.finish().unwrap().into_inner();
    let archive = ZipArchive::open(&bytes).unwrap();
    assert_eq!(
        archive.find("big.bin").unwrap().read().unwrap().as_ref(),
        &[5u8; 300][..]
    );

    // Hand-built archive with a full ZIP64 EOCD + locator and 0xFFFFFFFF sentinels.
    let bytes = hand_built_zip64(b"classes.dex", b"zip64 payload");
    let archive = ZipArchive::open(&bytes).unwrap();
    let names: Vec<_> = archive.entries().map(|e| e.name().into_owned()).collect();
    assert_eq!(names, ["classes.dex"]);
    assert_eq!(
        archive
            .find("classes.dex")
            .unwrap()
            .read()
            .unwrap()
            .as_ref(),
        b"zip64 payload"
    );
    // A damaged ZIP64 locator makes the central directory unusable, but the
    // local headers still carry the ZIP64 sizes, so the local scan recovers
    // the entry (as C++ does).
    let mut bad = bytes.clone();
    let loc = find_last(&bad, *b"PK\x06\x07");
    bad[loc] = b'X';
    let recovered = ZipArchive::open(&bad).unwrap();
    assert_eq!(
        recovered
            .find("classes.dex")
            .unwrap()
            .read()
            .unwrap()
            .as_ref(),
        b"zip64 payload"
    );
    // With the local header destroyed as well there is nothing to recover.
    bad[0] = b'X';
    assert_eq!(ZipArchive::open(&bad).err(), Some(Error::OpenZipFileFailed));
}

fn hand_built_data_descriptor_zip() -> Vec<u8> {
    let le16 = |o: &mut Vec<u8>, v: u16| o.extend_from_slice(&v.to_le_bytes());
    let le32 = |o: &mut Vec<u8>, v: u32| o.extend_from_slice(&v.to_le_bytes());
    let mut deflated =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    deflated.write_all(&[9u8; 5000]).unwrap();
    let deflated = deflated.finish().unwrap();
    let files: [(&str, u16, Vec<u8>, u32); 2] = [
        ("stored.bin", 0, vec![3u8; 1000], 1000),
        ("deflated.bin", 8, deflated, 5000),
    ];
    let mut out = Vec::new();
    let mut offsets = Vec::new();
    for (name, method, data, uncomp) in &files {
        offsets.push(out.len() as u32);
        le32(&mut out, 0x04034B50);
        le16(&mut out, 20);
        le16(&mut out, 0x0008);
        le16(&mut out, *method);
        le16(&mut out, 0);
        le16(&mut out, 0);
        le32(&mut out, 0);
        le32(&mut out, 0);
        le32(&mut out, 0);
        le16(&mut out, name.len() as u16);
        le16(&mut out, 0);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        le32(&mut out, 0x08074B50);
        le32(&mut out, 0);
        le32(&mut out, data.len() as u32);
        le32(&mut out, *uncomp);
    }
    let cd_off = out.len() as u32;
    for ((name, method, data, uncomp), off) in files.iter().zip(&offsets) {
        le32(&mut out, 0x02014B50);
        le16(&mut out, 20);
        le16(&mut out, 20);
        le16(&mut out, 0x0008);
        le16(&mut out, *method);
        le16(&mut out, 0);
        le16(&mut out, 0);
        le32(&mut out, 0);
        le32(&mut out, data.len() as u32);
        le32(&mut out, *uncomp);
        le16(&mut out, name.len() as u16);
        le16(&mut out, 0);
        le16(&mut out, 0);
        le16(&mut out, 0);
        le16(&mut out, 0);
        le32(&mut out, 0);
        le32(&mut out, *off);
        out.extend_from_slice(name.as_bytes());
    }
    let cd_size = out.len() as u32 - cd_off;
    le32(&mut out, 0x06054B50);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, 2);
    le16(&mut out, 2);
    le32(&mut out, cd_size);
    le32(&mut out, cd_off);
    le16(&mut out, 0);
    out
}

fn hand_built_zip64(name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let le16 = |o: &mut Vec<u8>, v: u16| o.extend_from_slice(&v.to_le_bytes());
    let le32 = |o: &mut Vec<u8>, v: u32| o.extend_from_slice(&v.to_le_bytes());
    let le64 = |o: &mut Vec<u8>, v: u64| o.extend_from_slice(&v.to_le_bytes());
    // Local file header.
    le32(&mut out, 0x04034B50);
    le16(&mut out, 45);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le32(&mut out, 0);
    le32(&mut out, u32::MAX);
    le32(&mut out, u32::MAX);
    le16(&mut out, name.len() as u16);
    le16(&mut out, 20);
    out.extend_from_slice(name);
    le16(&mut out, 1);
    le16(&mut out, 16);
    le64(&mut out, data.len() as u64);
    le64(&mut out, data.len() as u64);
    out.extend_from_slice(data);
    // Central directory.
    let cd_off = out.len() as u64;
    le32(&mut out, 0x02014B50);
    le16(&mut out, 45);
    le16(&mut out, 45);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le32(&mut out, 0);
    le32(&mut out, u32::MAX);
    le32(&mut out, u32::MAX);
    le16(&mut out, name.len() as u16);
    le16(&mut out, 28);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le32(&mut out, 0);
    le32(&mut out, u32::MAX);
    out.extend_from_slice(name);
    le16(&mut out, 1);
    le16(&mut out, 24);
    le64(&mut out, data.len() as u64);
    le64(&mut out, data.len() as u64);
    le64(&mut out, 0);
    let cd_size = out.len() as u64 - cd_off;
    // ZIP64 EOCD, locator, EOCD.
    let z64_off = out.len() as u64;
    le32(&mut out, 0x06064B50);
    le64(&mut out, 44);
    le16(&mut out, 45);
    le16(&mut out, 45);
    le32(&mut out, 0);
    le32(&mut out, 0);
    le64(&mut out, 1);
    le64(&mut out, 1);
    le64(&mut out, cd_size);
    le64(&mut out, cd_off);
    le32(&mut out, 0x07064B50);
    le32(&mut out, 0);
    le64(&mut out, z64_off);
    le32(&mut out, 1);
    le32(&mut out, 0x06054B50);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, 0xFFFF);
    le16(&mut out, 0xFFFF);
    le32(&mut out, u32::MAX);
    le32(&mut out, u32::MAX);
    le16(&mut out, 0);
    out
}

#[test]
fn map_file_reports_missing_and_maps_existing() {
    assert_eq!(
        map_file(std::path::Path::new("/definitely/not/here.apk")).err(),
        Some(Error::FileNotFound)
    );
    let img = map_file(&demo_apk()).unwrap();
    assert!(img.bytes().starts_with(b"PK"));
    assert!(matches!(img, Image::Mapped(_)));
}

#[test]
fn garbage_never_panics() {
    // Deterministic pseudo-random mutation of a valid archive.
    let good = small_zip(CompressionMethod::Deflated);
    let mut state = 0x1234_5678_u32;
    for _ in 0..2000 {
        let mut bytes = good.clone();
        for _ in 0..4 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let at = (state >> 8) as usize % bytes.len();
            bytes[at] = (state >> 24) as u8;
        }
        if let Ok(archive) = ZipArchive::open(&bytes) {
            for e in archive.entries() {
                let _ = e.read();
            }
        }
        let _ = extract_dex_images(Arc::new(Image::Owned(bytes)), 2);
    }
}

#[test]
fn borrowed_slice_of_out_of_bounds_is_rejected() {
    let parent = Arc::new(Image::Owned((0u8..100).collect()));
    let ok = Image::slice_of(parent.clone(), 10, 20).expect("in bounds");
    assert!(matches!(ok, Image::Borrowed(_)));
    assert_eq!(ok.bytes(), &(10u8..30).collect::<Vec<_>>()[..]);
    let empty = Image::slice_of(parent.clone(), 100, 0).expect("empty tail slice");
    assert!(empty.is_empty());
    for (off, len) in [
        (0, 101),
        (101, 0),
        (100, 1),
        (usize::MAX, 1),
        (1, usize::MAX),
        (usize::MAX, usize::MAX),
        (50, 51),
    ] {
        assert!(
            Image::slice_of(parent.clone(), off, len).is_none(),
            "{off} {len}"
        );
    }
    // The borrowed view keeps the parent alive.
    drop(parent);
    assert_eq!(ok.bytes()[0], 10);
}

#[test]
fn huge_declared_size_does_not_abort() {
    // A deflated ZIP64 entry with a few compressed bytes that declares ~100 GB.
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(b"tiny").unwrap();
    let compressed = enc.finish().unwrap();
    let name = b"classes.dex";
    let mut bytes = hand_built_zip64(name, &compressed);
    let huge: u64 = 100 * (1 << 30);
    // Local header: method at 8, ZIP64 extra (uncomp first) after the name.
    bytes[8..10].copy_from_slice(&8u16.to_le_bytes());
    let lfh_uncomp = 30 + name.len() + 4;
    bytes[lfh_uncomp..lfh_uncomp + 8].copy_from_slice(&huge.to_le_bytes());
    // Central directory: method at +10, ZIP64 extra after the name.
    let cd = find_last(&bytes, *b"PK\x01\x02");
    bytes[cd + 10..cd + 12].copy_from_slice(&8u16.to_le_bytes());
    let cd_uncomp = cd + 46 + name.len() + 4;
    bytes[cd_uncomp..cd_uncomp + 8].copy_from_slice(&huge.to_le_bytes());

    let archive = ZipArchive::open(&bytes).expect("directory parses");
    let entry = archive.find("classes.dex").unwrap();
    assert_eq!(entry.uncompressed_size(), huge);
    assert_eq!(entry.read().err(), Some(Error::OpenZipFileFailed));
    let images = extract_dex_images(Arc::new(Image::Owned(bytes)), 4).unwrap();
    assert!(images.is_empty());
}
