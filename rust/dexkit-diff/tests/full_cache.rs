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

//! `InitFullCache` on both cores: every recorded query answers like C++ on engines that built
//! every table first. Rust runs at one thread and at `available_parallelism()` threads, C++ at
//! one (ruling R38).
//!
//! Of `demo.apk` this needs the recorded build (the ids of another one may not exist, and C++
//! reads past its tables for those), so a rebuilt one is reported and left out.

use std::path::Path;

use dexkit_diff::backend::{Backend, InputKind};
use dexkit_diff::determinism::{images_identity, load_corpus, parallelism, stored_images};
use dexkit_diff::{assert_same, demo_apk, CppBackend, RustBackend};

fn warm(threads: u32, cpp: &CppBackend, rust: &RustBackend) {
    cpp.set_thread_num(1);
    rust.run_on_threads(threads);
    cpp.init_full_cache();
    rust.init_full_cache();
    rust.init_full_cache();
    for item in rust.kit().dex_items() {
        assert!(item.method_op_seqs().is_some() && item.method_callers().is_some());
        assert!(item.class_annotations().is_some() && item.field_put_methods().is_some());
    }
}

#[test]
fn recorded_queries_match_cpp_on_a_full_cache() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/a");
    let mut compared = 0;
    for entry in std::fs::read_dir(corpus).expect("corpus/a") {
        let dir = entry.expect("directory entry").path();
        if !dir.is_dir() {
            continue;
        }
        let name = dir.file_name().unwrap().to_str().unwrap().to_owned();
        for threads in [1, parallelism()] {
            let (cpp, rust) = match stored_images(&dir) {
                Some(images) => {
                    let images: Vec<&[u8]> = images.iter().map(Vec::as_slice).collect();
                    let cpp = CppBackend::open_images(&images).expect("C++ loads the images");
                    (
                        cpp,
                        RustBackend::open_images(&images).expect("so does Rust"),
                    )
                }
                None => (CppBackend::open(demo_apk()), RustBackend::open(demo_apk())),
            };
            let identity = format!("{:016x}", images_identity(rust.kit()));
            let recorded = name.ends_with(&identity);
            if !recorded {
                println!("{name}: not the recorded images, so no ids are asked for");
            }
            warm(threads, &cpp, &rust);
            for (op, input) in load_corpus(&dir) {
                if !recorded && matches!(op.input_kind(), InputKind::Id | InputKind::Ids) {
                    continue;
                }
                assert_same(op, &input, &cpp.query(op, &input), &rust.query(op, &input));
                compared += 1;
            }
        }
    }
    assert!(compared > 600, "only {compared} answers compared");
}
