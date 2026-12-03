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

    // The C++ core is always built as `:dexkit:cmakeBuild` shipped it (until commit 14166bb),
    // whatever the cargo profile: debug builds of it are far too slow for the differential runs,
    // and `dexkit-bench` compares against that code. The flags are those `dexkit/build.gradle.kts`
    // used, without the ones the `cmake` crate would add (`-ffunction-sections`,
    // `-fdata-sections`, `-march=...`).
    let flags = "-O3 -DNDEBUG";
    let dst = cmake::Config::new(&core)
        .profile("Release")
        .no_default_flags(true)
        .define("CMAKE_CXX_FLAGS_RELEASE", flags)
        .define("CMAKE_C_FLAGS_RELEASE", flags)
        .define("DEXKIT_ENABLE_INTERNAL_METRICS", "OFF")
        .build_target("dexkit_static")
        .build();

    // Include paths mirror target_include_directories() in Core/CMakeLists.txt.
    let mut shim = cc::Build::new();
    // The linker keeps one copy of an inline function or template that the shim and the core both
    // instantiate, maybe the shim's, so the shim has the flags of the core.
    shim.cpp(true)
        .no_default_flags(true)
        .std("gnu++20")
        .file("cpp/shim.cpp")
        .define("DEXKIT_ENABLE_INTERNAL_METRICS", "0")
        // Must match the Release build of the core above: several core headers change the
        // layout of their classes under NDEBUG (e.g. compact_method_index.h), so a shim built
        // without it would disagree with the library on the layout of `DexKit`.
        .define("NDEBUG", None)
        .flag("-O3")
        .flag("-fPIC")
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
