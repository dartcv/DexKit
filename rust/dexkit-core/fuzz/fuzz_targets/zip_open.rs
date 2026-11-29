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

use dexkit_core::zip::ZipArchive;
use libfuzzer_sys::fuzz_target;

/// Entries larger than this are listed but not inflated, so a zip bomb cannot
/// turn the fuzzer into an out-of-memory test.
const MAX_INFLATE: u64 = 1 << 24;

fuzz_target!(|data: &[u8]| {
    let Ok(archive) = ZipArchive::open(data) else {
        return;
    };
    for entry in archive.entries().take(256) {
        let _ = entry.name();
        let _ = entry.compressed_size();
        if entry.uncompressed_size() <= MAX_INFLATE {
            let _ = entry.read();
        }
        let _ = archive.find(&entry.name());
    }
    let _ = archive.find("classes.dex");
});
