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

//! Builds the C++ core (`Core/`) as a static library and compiles the small C shim that the
//! differential harness links against.

use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let core = manifest.join("../../Core");

    println!("cargo:rerun-if-changed=cpp/shim.h");
    println!("cargo:rerun-if-changed=cpp/shim.cpp");
    println!("cargo:rerun-if-changed=../../Core/CMakeLists.txt");
    println!("cargo:rerun-if-changed=../../Core/dexkit");
    println!("cargo:rerun-if-changed=../../Core/third_party");

    // The C++ core is always built optimised: debug builds of it are far too slow for the
    // differential and benchmark runs, and the harness only needs its results.
    let dst = cmake::Config::new(&core)
        .profile("Release")
        .define("DEXKIT_ENABLE_INTERNAL_METRICS", "OFF")
        .build_target("dexkit_static")
        .build();

    // Include paths mirror target_include_directories() in Core/CMakeLists.txt.
    let mut shim = cc::Build::new();
    shim.cpp(true)
        .std("c++20")
        .file("cpp/shim.cpp")
        .define("DEXKIT_ENABLE_INTERNAL_METRICS", "0")
        // Must match the Release build of the core above: several core headers change the
        // layout of their classes under NDEBUG (e.g. compact_method_index.h), so a shim built
        // without it would disagree with the library on the layout of `DexKit`.
        .define("NDEBUG", None)
        .opt_level(2)
        .flag_if_supported("-pthread")
        // The core headers are not warning-clean; the warnings are not ours to fix here.
        .warnings(false)
        .cargo_warnings(false);
    for dir in [
        "dexkit/include",
        "third_party/slicer/export",
        "third_party/thread_helper",
        "third_party/aho_corasick_trie",
        "third_party/parallel_hashmap",
        "third_party/flatbuffers/include",
    ] {
        shim.include(core.join(dir));
    }
    shim.compile("dexkit_shim");

    // cmake's `build_target` leaves the archive in `<out>/build`.
    println!(
        "cargo:rustc-link-search=native={}",
        dst.join("build").display()
    );
    println!("cargo:rustc-link-lib=static=dexkit_static");
    println!("cargo:rustc-link-lib=z");
    println!("cargo:rustc-link-lib=stdc++");
}
