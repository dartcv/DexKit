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

//! Encoded values and annotations. The vectors follow slicer's
//! `ParseEncodedValue` (reader.cc): sign extension per type, zero extension
//! for char and index types, right zero extension for float and double.

use std::path::PathBuf;
use std::sync::Arc;

use dexkit_core::dex::encoded::MAX_DEPTH;
use dexkit_core::dex::{DexFile, EncodedAnnotation, EncodedArray, EncodedValue};
use dexkit_core::error::Error;
use dexkit_core::mmap::map_file;
use dexkit_core::zip::extract_dex_images;

fn demo_apk() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk")
}

/// Header byte: value type in the low five bits, `arg` (size - 1) above.
fn hdr(ty: u8, arg: u8) -> u8 {
    ty | (arg << 5)
}

fn parse(bytes: &[u8]) -> Result<EncodedValue<'_>, Error> {
    let mut pos = 0;
    let v = EncodedValue::parse(bytes, &mut pos)?;
    assert_eq!(pos, bytes.len(), "decoder must consume exactly the value");
    Ok(v)
}

#[test]
fn sign_extension_vectors() {
    // int in 1 byte 0xff sign-extends
    assert!(matches!(
        parse(&[hdr(0x04, 0), 0xff]),
        Ok(EncodedValue::Int(-1))
    ));
    // char in 1 byte 0xff zero-extends
    assert!(matches!(
        parse(&[hdr(0x03, 0), 0xff]),
        Ok(EncodedValue::Char(255))
    ));
    // float right-zero-extended: 1.0f is 0x3f800000, trimmed to its two
    // high-order bytes, which dex stores little-endian as [0x80, 0x3f].
    match parse(&[hdr(0x10, 1), 0x80, 0x3f]) {
        Ok(EncodedValue::Float(f)) => assert_eq!(f, 1.0),
        other => panic!("{other:?}"),
    }
    // The task brief wrote the same value as `[0x3f, 0x80]`. Slicer places the
    // first byte lowest, so that reads 0x803f0000 (a negative denormal).
    match parse(&[hdr(0x10, 1), 0x3f, 0x80]) {
        Ok(EncodedValue::Float(f)) => assert_eq!(f.to_bits(), 0x803f_0000),
        other => panic!("{other:?}"),
    }
    // double 1.0 = 0x3ff0_0000_0000_0000 -> [0xf0, 0x3f]
    match parse(&[hdr(0x11, 1), 0xf0, 0x3f]) {
        Ok(EncodedValue::Double(d)) => assert_eq!(d, 1.0),
        other => panic!("{other:?}"),
    }
    // full-width float / double
    match parse(&[hdr(0x10, 3), 0, 0, 0x80, 0x3f]) {
        Ok(EncodedValue::Float(f)) => assert_eq!(f, 1.0),
        other => panic!("{other:?}"),
    }
    match parse(&[hdr(0x11, 7), 0, 0, 0, 0, 0, 0, 0xf0, 0x3f]) {
        Ok(EncodedValue::Double(d)) => assert_eq!(d, 1.0),
        other => panic!("{other:?}"),
    }
    // byte and short sign-extend, short in one byte too
    assert!(matches!(
        parse(&[hdr(0x00, 0), 0xff]),
        Ok(EncodedValue::Byte(-1))
    ));
    assert!(matches!(
        parse(&[hdr(0x00, 0), 0x80]),
        Ok(EncodedValue::Byte(-128))
    ));
    assert!(matches!(
        parse(&[hdr(0x02, 0), 0x80]),
        Ok(EncodedValue::Short(-128))
    ));
    assert!(matches!(
        parse(&[hdr(0x02, 1), 0x00, 0x80]),
        Ok(EncodedValue::Short(i16::MIN))
    ));
    assert!(matches!(
        parse(&[hdr(0x02, 1), 0xff, 0x7f]),
        Ok(EncodedValue::Short(0x7fff))
    ));
    // char in 2 bytes
    assert!(matches!(
        parse(&[hdr(0x03, 1), 0xff, 0xff]),
        Ok(EncodedValue::Char(0xffff))
    ));
    // int of 3 bytes sign-extends from bit 23; of 2 bytes positive stays
    assert!(matches!(
        parse(&[hdr(0x04, 2), 0xff, 0xff, 0xff]),
        Ok(EncodedValue::Int(-1))
    ));
    assert!(matches!(
        parse(&[hdr(0x04, 2), 0x00, 0x00, 0x80]),
        Ok(EncodedValue::Int(-0x80_0000))
    ));
    assert!(matches!(
        parse(&[hdr(0x04, 1), 0xff, 0x7f]),
        Ok(EncodedValue::Int(0x7fff))
    ));
    assert!(matches!(
        parse(&[hdr(0x04, 3), 0x00, 0x00, 0x00, 0x80]),
        Ok(EncodedValue::Int(i32::MIN))
    ));
    // long: 1 byte, 5 bytes, 8 bytes
    assert!(matches!(
        parse(&[hdr(0x06, 0), 0xfe]),
        Ok(EncodedValue::Long(-2))
    ));
    assert!(matches!(
        parse(&[hdr(0x06, 4), 0, 0, 0, 0, 0x80]),
        Ok(EncodedValue::Long(-0x80_0000_0000))
    ));
    assert!(matches!(
        parse(&[hdr(0x06, 7), 1, 2, 3, 4, 5, 6, 7, 8]),
        Ok(EncodedValue::Long(0x0807_0605_0403_0201))
    ));
}

#[test]
fn index_types_zero_extend() {
    // method type, method handle, string, type, field, method, enum
    for ty in [0x15u8, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b] {
        let bytes = [hdr(ty, 0), 0xff];
        let v = parse(&bytes).unwrap();
        let idx = match v {
            EncodedValue::MethodType(i)
            | EncodedValue::MethodHandle(i)
            | EncodedValue::String(i)
            | EncodedValue::Type(i)
            | EncodedValue::Field(i)
            | EncodedValue::Method(i)
            | EncodedValue::Enum(i) => i,
            other => panic!("type {ty:#x}: {other:?}"),
        };
        assert_eq!(idx, 255, "type {ty:#x}");
    }
    assert!(matches!(
        parse(&[hdr(0x17, 3), 0xff, 0xff, 0xff, 0xff]),
        Ok(EncodedValue::String(0xffff_ffff))
    ));
    assert!(matches!(
        parse(&[hdr(0x18, 2), 0x01, 0x02, 0x03]),
        Ok(EncodedValue::Type(0x0003_0201))
    ));
}

#[test]
fn null_boolean_and_header_arguments() {
    assert!(matches!(parse(&[0x1e]), Ok(EncodedValue::Null)));
    assert!(matches!(
        parse(&[hdr(0x1f, 0)]),
        Ok(EncodedValue::Boolean(false))
    ));
    assert!(matches!(
        parse(&[hdr(0x1f, 1)]),
        Ok(EncodedValue::Boolean(true))
    ));
    // slicer SLICER_CHECK_LT(arg, 2) / CHECK_EQ(arg, 0)
    assert_eq!(parse(&[hdr(0x1f, 2)]).unwrap_err(), Error::InvalidDexFile);
    assert_eq!(parse(&[hdr(0x1e, 1)]).unwrap_err(), Error::InvalidDexFile);
    assert_eq!(
        parse(&[hdr(0x1c, 1), 0x00]).unwrap_err(),
        Error::InvalidDexFile
    );
    assert_eq!(
        parse(&[hdr(0x1d, 1), 0x00, 0x00]).unwrap_err(),
        Error::InvalidDexFile
    );
}

#[test]
fn rejects_oversized_unknown_and_truncated() {
    let bad: &[&[u8]] = &[
        &[hdr(0x00, 1), 1, 2],          // byte wider than 1
        &[hdr(0x02, 2), 1, 2, 3],       // short wider than 2
        &[hdr(0x03, 2), 1, 2, 3],       // char wider than 2
        &[hdr(0x04, 4), 1, 2, 3, 4, 5], // int wider than 4
        &[hdr(0x10, 4), 1, 2, 3, 4, 5], // float wider than 4
        &[hdr(0x17, 4), 1, 2, 3, 4, 5], // index wider than 4
        &[hdr(0x01, 0), 0],             // unassigned type 0x01
        &[hdr(0x05, 0), 0],
        &[hdr(0x07, 0), 0],
        &[hdr(0x14, 0), 0],
        &[],                                   // empty
        &[hdr(0x04, 3), 1, 2, 3],              // int truncated
        &[hdr(0x11, 7), 1, 2],                 // double truncated
        &[0x1c],                               // array without count
        &[0x1c, 0x02, 0x1e],                   // array count 2, one element
        &[0x1d, 0x00],                         // annotation without count
        &[0x1d, 0x00, 0x01, 0x00],             // annotation element without value
        &[0x1c, 0xff, 0xff, 0xff, 0xff, 0x0f], // absurd count
    ];
    for b in bad {
        let mut pos = 0;
        assert_eq!(
            EncodedValue::parse(b, &mut pos).err(),
            Some(Error::InvalidDexFile),
            "{b:02x?}"
        );
    }
}

/// `n` nested single-element arrays, the innermost empty.
fn nested_arrays(n: usize) -> Vec<u8> {
    let mut v = Vec::new();
    for _ in 1..n {
        v.extend_from_slice(&[0x1c, 0x01]);
    }
    v.extend_from_slice(&[0x1c, 0x00]);
    v
}

#[test]
fn nesting_depth_is_bounded() {
    assert_eq!(MAX_DEPTH, 512);
    // The outermost value is at depth 0; the limit is on the deepest value.
    let ok = nested_arrays(MAX_DEPTH + 1);
    let v = parse(&ok).expect("depth 512 is accepted");
    // Walk to the bottom through the public iterators.
    let mut depth = 0;
    let mut cur = v;
    while let EncodedValue::Array(a) = cur {
        match a.iter().next() {
            Some(inner) => {
                cur = inner;
                depth += 1;
            }
            None => break,
        }
    }
    assert_eq!(depth, MAX_DEPTH);
    let too_deep = nested_arrays(MAX_DEPTH + 2);
    assert_eq!(parse(&too_deep).unwrap_err(), Error::InvalidDexFile);
    // A hostile megabyte of nesting returns Err instead of overflowing.
    let mut huge = Vec::new();
    for _ in 0..500_000 {
        huge.extend_from_slice(&[0x1c, 0x01]);
    }
    let mut pos = 0;
    assert_eq!(
        EncodedValue::parse(&huge, &mut pos).err(),
        Some(Error::InvalidDexFile)
    );
    // Same through annotations: element value is an annotation, again.
    let mut ann = Vec::new();
    for _ in 0..500_000 {
        ann.extend_from_slice(&[0x1d, 0x00, 0x01, 0x00]);
    }
    let mut pos = 0;
    assert_eq!(
        EncodedValue::parse(&ann, &mut pos).err(),
        Some(Error::InvalidDexFile)
    );
}

#[test]
fn array_and_annotation_views() {
    // array [ int 7, string 3, null, annotation(type 5){ 2 = true, 9 = [byte -1] } ]
    let bytes = [
        0x1c,
        0x04, // array, 4 values
        hdr(0x04, 0),
        7, //
        hdr(0x17, 0),
        3,    //
        0x1e, //
        0x1d,
        0x05,
        0x02, // annotation type 5, 2 elements
        0x02,
        hdr(0x1f, 1), //
        0x09,
        0x1c,
        0x01,
        hdr(0x00, 0),
        0xff,
    ];
    let v = parse(&bytes).unwrap();
    let EncodedValue::Array(arr) = v else {
        panic!("{v:?}")
    };
    assert_eq!(arr.len(), 4);
    let items: Vec<_> = arr.iter().collect();
    assert_eq!(items.len(), 4);
    assert!(matches!(items[0], EncodedValue::Int(7)));
    assert!(matches!(items[1], EncodedValue::String(3)));
    assert!(matches!(items[2], EncodedValue::Null));
    let EncodedValue::Annotation(ann) = items[3] else {
        panic!()
    };
    assert_eq!(ann.type_idx, 5);
    let elems: Vec<_> = ann.elements().collect();
    assert_eq!(elems.len(), 2);
    assert_eq!(elems[0].name_idx, 2);
    assert!(matches!(elems[0].value, EncodedValue::Boolean(true)));
    assert_eq!(elems[1].name_idx, 9);
    let EncodedValue::Array(inner) = elems[1].value else {
        panic!()
    };
    assert!(matches!(inner.iter().next(), Some(EncodedValue::Byte(-1))));

    // Standalone parsers report the end position.
    // The array value starts after its 0x1c header byte.
    let mut pos = 0;
    let a = EncodedArray::parse(&bytes[1..], &mut pos).unwrap();
    assert_eq!(pos, bytes.len() - 1);
    assert_eq!(a.end_offset(), pos);
    assert_eq!(a.iter().count(), 4);
    // The annotation value starts after its 0x1d header byte, at index 8.
    let ann_bytes = &bytes[8..];
    let mut pos = 0;
    let a = EncodedAnnotation::parse(ann_bytes, &mut pos).unwrap();
    assert_eq!(pos, ann_bytes.len());
    assert_eq!(a.elements().count(), 2);
    // Equality compares decoded content.
    assert_eq!(parse(&bytes).unwrap(), parse(&bytes).unwrap());
}

#[test]
fn every_truncation_of_a_valid_value_is_err_not_panic() {
    let bytes = [
        0x1c,
        0x03,
        0x1d,
        0x05,
        0x01,
        0x02,
        hdr(0x06, 7),
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        hdr(0x17, 1),
        1,
        2,
        0x1e,
    ];
    assert!(parse(&bytes).is_ok());
    for n in 0..bytes.len() {
        let mut pos = 0;
        assert!(
            EncodedValue::parse(&bytes[..n], &mut pos).is_err(),
            "prefix {n}"
        );
    }
}

fn demo_dexes() -> Vec<dexkit_core::mmap::Image> {
    let apk = Arc::new(map_file(&demo_apk()).expect("map demo.apk"));
    extract_dex_images(apk, 1).expect("extract dex images")
}

/// `(type, size, offset)` map entries of a dex.
fn map_items(dex: &DexFile<'_>) -> Vec<(u16, u32, u32)> {
    let b = dex.bytes();
    let off = dex.header().map_off as usize;
    let n = u32::from_le_bytes(b[off..off + 4].try_into().unwrap()) as usize;
    (0..n)
        .map(|i| {
            let e = &b[off + 4 + i * 12..off + 16 + i * 12];
            (
                u16::from_le_bytes([e[0], e[1]]),
                u32::from_le_bytes(e[4..8].try_into().unwrap()),
                u32::from_le_bytes(e[8..12].try_into().unwrap()),
            )
        })
        .collect()
}

/// Every index the value carries must name something that exists.
fn check_value(dex: &DexFile<'_>, v: &EncodedValue<'_>, count: &mut usize) {
    *count += 1;
    match *v {
        EncodedValue::String(i) => assert!(dex.try_string(i).is_some()),
        EncodedValue::Type(i) => assert!(dex.try_type_desc(i).is_some()),
        EncodedValue::Field(i) | EncodedValue::Enum(i) => assert!(dex.try_field(i).is_some()),
        EncodedValue::Method(i) => assert!(dex.try_method(i).is_some()),
        EncodedValue::MethodType(i) => assert!(dex.try_proto(i).is_some()),
        EncodedValue::Array(a) => {
            let mut n = 0;
            for e in a.iter() {
                check_value(dex, &e, count);
                n += 1;
            }
            assert_eq!(n, a.len());
        }
        EncodedValue::Annotation(a) => check_annotation(dex, &a, count),
        _ => {}
    }
}

fn check_annotation(dex: &DexFile<'_>, a: &EncodedAnnotation<'_>, count: &mut usize) {
    assert!(dex.try_type_desc(a.type_idx).is_some());
    let mut n = 0;
    for e in a.elements() {
        assert!(dex.try_string(e.name_idx).is_some());
        check_value(dex, &e.value, count);
        n += 1;
    }
    assert_eq!(n, a.len());
}

#[test]
fn decodes_every_annotation_in_demo() {
    let images = demo_dexes();
    assert!(!images.is_empty());
    let (mut items_seen, mut values_seen, mut arrays_seen) = (0usize, 0usize, 0usize);
    let (mut set_entries, mut dir_count) = (0usize, 0usize);
    for img in &images {
        let dex = DexFile::parse(img.bytes()).expect("parse");
        let bytes = dex.bytes();
        let map = map_items(&dex);

        // Pass 1: walk the annotation_item (0x2004) and encoded_array_item
        // (0x2005) sections back to back. Each decode must end exactly where
        // the next item begins, and the section ends where the next one
        // starts (up to the next section's alignment padding).
        for (ty, what) in [
            (0x2004u16, "annotation_item"),
            (0x2005, "encoded_array_item"),
        ] {
            let Some(i) = map.iter().position(|e| e.0 == ty) else {
                continue;
            };
            let (_, size, off) = map[i];
            let next_off = map.get(i + 1).map_or(bytes.len() as u32, |e| e.2);
            let mut pos = off as usize;
            for k in 0..size {
                if ty == 0x2004 {
                    let vis = bytes[pos];
                    assert!(vis <= 2, "{what} #{k}: visibility {vis}");
                    pos += 1;
                    let start = pos;
                    let ann = EncodedAnnotation::parse(bytes, &mut pos)
                        .unwrap_or_else(|e| panic!("{what} #{k} at {start}: {e}"));
                    assert_eq!(ann.end_offset(), pos);
                    check_annotation(&dex, &ann, &mut values_seen);
                    items_seen += 1;
                } else {
                    let start = pos;
                    let arr = EncodedArray::parse(bytes, &mut pos)
                        .unwrap_or_else(|e| panic!("{what} #{k} at {start}: {e}"));
                    assert_eq!(arr.end_offset(), pos);
                    let mut v = 0;
                    for e in arr.iter() {
                        check_value(&dex, &e, &mut v);
                    }
                    arrays_seen += 1;
                }
            }
            assert!(
                pos <= next_off as usize && next_off as usize - pos < 4,
                "{what}: ended at {pos}, next section at {next_off}"
            );
            assert!(bytes[pos..next_off as usize].iter().all(|&b| b == 0));
        }

        // Pass 2: reach the same items through the directories.
        let mut touch_set = |set: dexkit_core::dex::AnnotationSet<'_>| {
            for (vis, ann) in set.iter() {
                assert!(vis <= 2);
                let mut n = 0;
                check_annotation(&dex, &ann, &mut n);
                set_entries += 1;
            }
        };
        for def in dex.class_defs().iter() {
            let Some(dir) = dex.annotations_directory(def.annotations_off) else {
                continue;
            };
            dir_count += 1;
            touch_set(dir.class_set().expect("class set"));
            for r in dir.fields() {
                let (idx, set) = r.expect("field set");
                assert!(dex.try_field(idx).is_some());
                touch_set(set);
            }
            for r in dir.methods() {
                let (idx, set) = r.expect("method set");
                assert!(dex.try_method(idx).is_some());
                touch_set(set);
            }
            for r in dir.parameters() {
                let (idx, list) = r.expect("parameter list");
                assert!(dex.try_method(idx).is_some());
                let mut n = 0;
                for set in list.iter() {
                    touch_set(set.expect("parameter set"));
                    n += 1;
                }
                assert_eq!(n, list.len());
            }
        }
    }
    eprintln!(
        "annotation items {items_seen}, nested values {values_seen}, encoded arrays {arrays_seen}, \
         directories {dir_count}, set entries {set_entries}"
    );
    assert!(items_seen > 1000, "{items_seen}");
    assert!(dir_count > 100);
    assert!(set_entries > 1000);
    assert!(values_seen > items_seen);
}

#[test]
fn annotation_set_entry_points_are_total() {
    let images = demo_dexes();
    let dex = DexFile::parse(images[0].bytes()).unwrap();
    assert_eq!(dex.annotation_set(0).unwrap().iter().count(), 0);
    assert_eq!(
        dex.annotation_set(u32::MAX).err(),
        Some(Error::InvalidDexFile)
    );
    assert_eq!(dex.annotation_set(5).err(), Some(Error::InvalidDexFile)); // unaligned
                                                                          // Garbage offsets anywhere in the file never panic.
    for off in (0..dex.bytes().len() as u32).step_by(4093) {
        if let Ok(set) = dex.annotation_set(off) {
            for (_, a) in set.iter() {
                let _ = a.elements().count();
            }
        }
    }
}
