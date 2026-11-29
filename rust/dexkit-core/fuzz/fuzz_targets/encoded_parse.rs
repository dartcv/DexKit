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

#![no_main]

use dexkit_core::dex::{
    AnnotationSet, DexFile, EncodedAnnotation, EncodedArray, EncodedValue,
};
use libfuzzer_sys::fuzz_target;

/// Visit every node reachable from `v`. Indices are only probed with the
/// `try_*` accessors, which do not `debug_assert` on bad input.
fn walk_value(dex: Option<&DexFile<'_>>, v: &EncodedValue<'_>, budget: &mut u32) {
    if *budget == 0 {
        return;
    }
    *budget -= 1;
    match *v {
        EncodedValue::String(i) => {
            if let Some(d) = dex {
                let _ = d.try_string(i);
            }
        }
        EncodedValue::Type(i) => {
            if let Some(d) = dex {
                let _ = d.try_type_desc(i);
            }
        }
        EncodedValue::Field(i) | EncodedValue::Enum(i) => {
            if let Some(d) = dex {
                let _ = d.try_field(i);
            }
        }
        EncodedValue::Method(i) => {
            if let Some(d) = dex {
                let _ = d.try_method(i);
            }
        }
        EncodedValue::Array(a) => walk_array(dex, &a, budget),
        EncodedValue::Annotation(a) => walk_annotation(dex, &a, budget),
        _ => {}
    }
}

fn walk_array(dex: Option<&DexFile<'_>>, a: &EncodedArray<'_>, budget: &mut u32) {
    let _ = a.end_offset();
    for e in a.iter() {
        walk_value(dex, &e, budget);
    }
}

fn walk_annotation(dex: Option<&DexFile<'_>>, a: &EncodedAnnotation<'_>, budget: &mut u32) {
    let _ = a.end_offset();
    if let Some(d) = dex {
        let _ = d.try_type_desc(a.type_idx);
    }
    for e in a.elements() {
        if let Some(d) = dex {
            let _ = d.try_string(e.name_idx);
        }
        walk_value(dex, &e.value, budget);
    }
}

fn walk_set(dex: &DexFile<'_>, set: &AnnotationSet<'_>, budget: &mut u32) {
    for (_vis, ann) in set.iter() {
        walk_annotation(Some(dex), &ann, budget);
    }
}

fuzz_target!(|data: &[u8]| {
    // Raw bytes as each of the three encodings, at a few start offsets.
    for start in [0usize, 1, 2, 3, data.len() / 2] {
        let mut budget = 100_000;
        let mut pos = start;
        if let Ok(v) = EncodedValue::parse(data, &mut pos) {
            assert!(pos <= data.len());
            walk_value(None, &v, &mut budget);
        }
        let mut pos = start;
        if let Ok(a) = EncodedArray::parse(data, &mut pos) {
            assert!(pos <= data.len());
            walk_array(None, &a, &mut budget);
        }
        let mut pos = start;
        if let Ok(a) = EncodedAnnotation::parse(data, &mut pos) {
            assert!(pos <= data.len());
            walk_annotation(None, &a, &mut budget);
        }
    }

    // As a dex: every annotation set reachable from the class directories,
    // plus sets at arbitrary offsets.
    let Ok(dex) = DexFile::parse(data) else {
        return;
    };
    let mut budget = 200_000;
    for def in dex.class_defs().iter().take(256) {
        let Some(dir) = dex.annotations_directory(def.annotations_off) else {
            continue;
        };
        if let Ok(set) = dir.class_set() {
            walk_set(&dex, &set, &mut budget);
        }
        for (idx, set) in dir.fields().take(1024).flatten() {
            let _ = dex.try_field(idx);
            walk_set(&dex, &set, &mut budget);
        }
        for (idx, set) in dir.methods().take(1024).flatten() {
            let _ = dex.try_method(idx);
            walk_set(&dex, &set, &mut budget);
        }
        for (idx, list) in dir.parameters().take(1024).flatten() {
            let _ = dex.try_method(idx);
            for set in list.iter().take(64).flatten() {
                walk_set(&dex, &set, &mut budget);
            }
        }
    }
    for off in [0u32, 4, 8, 64, data.len() as u32 / 2 & !3] {
        if let Ok(set) = dex.annotation_set(off) {
            walk_set(&dex, &set, &mut budget);
        }
    }
});
