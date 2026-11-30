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

//! A small dex writer: classes of static `()V` methods that load string literals. It makes a
//! second large dex for the tests that need two different ones, from the literals of another,
//! without an SDK, a network or a binary in the repository.

use std::collections::{BTreeMap, BTreeSet};

pub struct Class {
    /// `La/B;`
    pub descriptor: String,
    /// Name and literals.
    pub methods: Vec<(String, Vec<String>)>,
}

const NO_INDEX: u32 = u32::MAX;
const OBJECT: &str = "Ljava/lang/Object;";
const HEADER_SIZE: usize = 112;

fn put16(out: &mut Vec<u8>, n: usize) {
    out.extend(u16::try_from(n).expect("fits in 16 bits").to_le_bytes());
}

fn put32(out: &mut Vec<u8>, n: usize) {
    out.extend(u32::try_from(n).expect("fits in 32 bits").to_le_bytes());
}

fn uleb(out: &mut Vec<u8>, mut n: usize) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn align4(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(4), 0);
}

/// The dex file (version 035) of `classes` and of `extra_strings` nothing uses. The strings must
/// be in the BMP and without NUL, so that UTF-8 is MUTF-8 and byte order is UTF-16 order. The
/// checksum and the signature are left zero: neither core reads them.
pub fn write(classes: &[Class], extra_strings: &[String]) -> Vec<u8> {
    let classes: BTreeMap<&str, &Class> =
        classes.iter().map(|c| (c.descriptor.as_str(), c)).collect();
    let mut strings: BTreeSet<&str> = BTreeSet::from(["V", OBJECT]);
    strings.extend(extra_strings.iter().map(String::as_str));
    for c in classes.values() {
        strings.insert(&c.descriptor);
        for (name, literals) in &c.methods {
            strings.insert(name);
            strings.extend(literals.iter().map(String::as_str));
        }
    }
    let legal = |c: char| c != '\0' && u32::from(c) < 0x1_0000;
    assert!(strings.iter().all(|s| s.chars().all(legal)));
    let string_ids: BTreeMap<&str, usize> = strings.iter().copied().zip(0..).collect();

    let mut types: BTreeSet<&str> = classes.keys().copied().collect();
    types.extend(["V", OBJECT]);
    let type_ids: BTreeMap<&str, usize> = types.iter().copied().zip(0..).collect();

    // `method_ids`, sorted by class then name; every proto is `()V`.
    let mut methods: Vec<(&str, &str, &[String])> = Vec::new();
    for (descriptor, class) in &classes {
        let sorted: BTreeMap<&str, &[String]> = class
            .methods
            .iter()
            .map(|(name, literals)| (name.as_str(), literals.as_slice()))
            .collect();
        assert_eq!(sorted.len(), class.methods.len(), "unique names");
        methods.extend(sorted.into_iter().map(|(n, l)| (*descriptor, n, l)));
    }

    let string_ids_off = HEADER_SIZE;
    let type_ids_off = string_ids_off + 4 * strings.len();
    let proto_ids_off = type_ids_off + 4 * types.len();
    let method_ids_off = proto_ids_off + 12;
    let class_defs_off = method_ids_off + 8 * methods.len();
    let data_off = class_defs_off + 32 * classes.len();

    // The data section, from `data_off` on.
    let mut data = Vec::new();
    let mut code_offs = Vec::with_capacity(methods.len());
    for (_, _, literals) in &methods {
        align4(&mut data);
        code_offs.push(data_off + data.len());
        // One register, no arguments, no debug info.
        for n in [1, 0, 0, 0, 0, 0] {
            put16(&mut data, n);
        }
        put32(&mut data, 2 * literals.len() + 1);
        for literal in *literals {
            put16(&mut data, 0x1a); // const-string v0
            put16(&mut data, string_ids[literal.as_str()]);
        }
        put16(&mut data, 0x0e); // return-void
    }
    let class_data_off = data_off + data.len();
    let mut class_data_offs = Vec::with_capacity(classes.len());
    let mut method = 0;
    for class in classes.values() {
        class_data_offs.push(data_off + data.len());
        for n in [0, 0, class.methods.len(), 0] {
            uleb(&mut data, n);
        }
        for i in 0..class.methods.len() {
            uleb(&mut data, if i == 0 { method } else { 1 });
            uleb(&mut data, 0x9); // public static
            uleb(&mut data, code_offs[method + i]);
        }
        method += class.methods.len();
    }
    let string_data_off = data_off + data.len();
    let mut string_offs = Vec::with_capacity(strings.len());
    for s in &strings {
        string_offs.push(data_off + data.len());
        uleb(&mut data, s.chars().count());
        data.extend(s.as_bytes());
        data.push(0);
    }
    align4(&mut data);
    let map_off = data_off + data.len();
    let map = [
        (0x0000, 1, 0),
        (0x0001, strings.len(), string_ids_off),
        (0x0002, types.len(), type_ids_off),
        (0x0003, 1, proto_ids_off),
        (0x0005, methods.len(), method_ids_off),
        (0x0006, classes.len(), class_defs_off),
        (0x2001, methods.len(), data_off),
        (0x2000, classes.len(), class_data_off),
        (0x2002, strings.len(), string_data_off),
        (0x1000, 1, map_off),
    ];
    put32(&mut data, map.len());
    for (kind, count, off) in map {
        put16(&mut data, kind);
        put16(&mut data, 0);
        put32(&mut data, count);
        put32(&mut data, off);
    }

    let mut out = b"dex\n035\0".to_vec();
    out.resize(32, 0); // checksum, signature
    for n in [
        data_off + data.len(),
        HEADER_SIZE,
        0x1234_5678,
        0, // link
        0,
        map_off,
        strings.len(),
        string_ids_off,
        types.len(),
        type_ids_off,
        1,
        proto_ids_off,
        0, // fields
        0,
        methods.len(),
        method_ids_off,
        classes.len(),
        class_defs_off,
        data.len(),
        data_off,
    ] {
        put32(&mut out, n);
    }
    string_offs.iter().for_each(|&off| put32(&mut out, off));
    types.iter().for_each(|t| put32(&mut out, string_ids[t]));
    for n in [string_ids["V"], type_ids["V"], 0] {
        put32(&mut out, n);
    }
    for (class, name, _) in &methods {
        put16(&mut out, type_ids[class]);
        put16(&mut out, 0);
        put32(&mut out, string_ids[name]);
    }
    for (descriptor, data) in classes.keys().zip(class_data_offs) {
        for n in [type_ids[descriptor], 1, type_ids[OBJECT], 0] {
            put32(&mut out, n);
        }
        out.extend(NO_INDEX.to_le_bytes()); // source file
        for n in [0, data, 0] {
            put32(&mut out, n);
        }
    }
    assert_eq!(out.len(), data_off);
    out.extend(data);
    out
}
