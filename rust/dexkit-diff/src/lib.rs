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

//! Differential harness: runs the C++ core (through a C shim) and the Rust core on the
//! same query, and compares the results structurally.

pub mod backend;
pub mod compare;
pub mod corpus;
pub mod cpp;
pub mod cpp_matcher;
pub mod cpp_strings;
pub mod determinism;
pub mod gen;
pub mod normalize;
pub mod rust;

use std::path::PathBuf;

pub use backend::{Backend, DexItemInfo, Op};
pub use compare::{assert_same, find_mismatch, Mismatch, UNORDERED_OPS};
pub use cpp::{cpp_analyze, cpp_verify, CppBackend, CppError, CppQuery, CppResult};
pub use normalize::Value;
pub use rust::RustBackend;

/// The demo APK fixture produced by `:dexkit:copyReleaseDemo`.
pub fn demo_apk() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk")
}

/// The three-dex fixture of `fixtures/multidex` (rebuilt by its `build.sh`), whose classes
/// call methods, use fields and extend classes of the other dex files.
pub fn multidex_apk() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/multidex/multidex.apk")
}

/// The dex of `fixtures/annotations` (rebuilt by its `build.sh`): annotations with every type of
/// value and every `@Target`, of which the demo APK has few.
pub fn annotations_dex() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/annotations/annotations.dex")
}

/// A larger APK for benchmarks, taken from `$DEXKIT_BENCH_APK`. A path that is set but wrong is
/// returned as is, so that opening it fails loudly instead of silently skipping the benchmark.
pub fn bench_apk() -> Option<PathBuf> {
    let path = std::env::var_os("DEXKIT_BENCH_APK").filter(|p| !p.is_empty())?;
    Some(PathBuf::from(path))
}
