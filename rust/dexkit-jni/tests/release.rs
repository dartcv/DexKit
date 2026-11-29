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

//! A released handle must not pull the engine out from under a call that is
//! still using it.

use std::path::PathBuf;
use std::sync::{Arc, Barrier};

use dexkit::bridge::{handle, register, release};
use dexkit::exceptions::JniFail;
use dexkit_core::DexKit;

fn demo_kit() -> DexKit {
    let apk = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk");
    DexKit::open(&apk, 0).expect("open demo.apk")
}

#[test]
fn jni_release_while_query_inflight() {
    let kit = demo_kit();
    let expected = kit.dex_num();
    assert!(expected >= 1);
    let token = register(kit);

    // What a JNI entry point holds while it runs.
    let inflight = handle(token).expect("live token");
    release(token);

    assert!(matches!(
        handle(token),
        Err(JniFail::State("Invalid DexKit handle"))
    ));
    assert_eq!(inflight.dex_num(), expected);
    assert_eq!(inflight.dex_items().len(), expected);
    assert!(inflight.dex_item(0).unwrap().dex().string_count() > 0);
}

#[test]
fn release_races_with_a_running_call() {
    let kit = demo_kit();
    let expected = kit.dex_num();
    let token = register(kit);
    let start = Arc::new(Barrier::new(2));

    let inflight = handle(token).expect("live token");
    let worker = {
        let start = Arc::clone(&start);
        std::thread::spawn(move || {
            start.wait();
            // Keeps answering while (and after) the main thread releases.
            (0..2_000)
                .map(|_| inflight.dex_item(0).unwrap().dex().string_count())
                .all(|n| n > 0)
                && inflight.dex_num() == expected
        })
    };
    start.wait();
    release(token);
    assert!(worker.join().expect("worker panicked"));
}
