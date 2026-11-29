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

use dexkit_core::dex::DexFile;
use libfuzzer_sys::fuzz_target;

/// Walk everything reachable from a parsed dex. Nothing here may panic or
/// loop for long, whatever the input.
fn walk(dex: &DexFile<'_>) {
    let _ = dex.header();
    let _ = dex.version();
    for i in 0..dex.string_count().min(64) as u32 {
        // `try_*` because the plain accessors debug_assert on bad indices.
        let _ = dex.try_string(i);
        let _ = dex.try_type_desc(i);
        let _ = dex.try_proto(i);
        let _ = dex.try_field(i);
        let _ = dex.try_method(i);
    }
    let _ = dex.string(u32::MAX);
    let _ = dex.code(u32::MAX);
    let _ = dex.type_list(u32::MAX);
    let _ = dex.annotations_directory(u32::MAX);
    // Bound the work per input: the class table can be large.
    for def in dex.class_defs().iter().take(256) {
        let _ = dex.try_type_desc(def.class_idx);
        let _ = dex.try_type_desc(def.superclass_idx);
        for t in dex.type_list(def.interfaces_off) {
            let _ = dex.try_type_desc(u32::from(t));
        }
        if let Some(dir) = dex.annotations_directory(def.annotations_off) {
            let _ = dir.fields().count() + dir.methods().count() + dir.parameters().count();
            let _ = dir.class_set();
        }
        let Some(data) = dex.class_data(&def) else {
            continue;
        };
        for f in data.static_fields().chain(data.instance_fields()).take(4096) {
            let _ = dex.try_field(f.field_idx);
        }
        for m in data.methods().take(4096) {
            if let Some(mid) = dex.try_method(m.method_idx) {
                let _ = dex.try_string(mid.name_idx);
                let _ = dex.try_proto(u32::from(mid.proto_idx));
            }
            if let Some(code) = dex.code(m.code_off) {
                let _ = code.insns().to_vec();
                let mut it = code.iter();
                for (_pc, _op, _units) in &mut it {}
                let _ = it.is_malformed();
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(dex) = DexFile::parse(data) {
        walk(&dex);
        // Rebuilding from the layout, over the right and over wrong bytes.
        let layout = dex.layout();
        walk(&DexFile::from_layout(data, layout));
        walk(&DexFile::from_layout(&data[..data.len() / 2], layout));
    }
    // Header offsets other than 0 (concatenated dex files).
    let _ = DexFile::parse_at(data, data.len() / 3);
    // Decoders on raw bytes.
    let _ = dexkit_core::dex::mutf8_to_string(data);
    let mut pos = 0;
    while dexkit_core::dex::leb::read_uleb128(data, &mut pos).is_some() {}
    pos = 0;
    while dexkit_core::dex::leb::read_sleb128(data, &mut pos).is_some() {}
    let mut it = dexkit_core::dex::InsnIter::new(dexkit_core::dex::Units::new(data));
    for _ in &mut it {}
});
