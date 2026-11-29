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

use dexkit_core::schema::{FindClass, FindClassArgs};
use flatbuffers::FlatBufferBuilder;

#[test]
fn find_class_roundtrip() {
    let mut fbb = FlatBufferBuilder::new();
    let pkg = fbb.create_string("org.luckypray");
    let packages = fbb.create_vector(&[pkg]);
    let root = FindClass::create(
        &mut fbb,
        &FindClassArgs {
            search_packages: Some(packages),
            find_first: true,
            ..Default::default()
        },
    );
    fbb.finish(root, None);

    let decoded = flatbuffers::root::<FindClass>(fbb.finished_data()).expect("verification");
    let packages = decoded.search_packages().expect("search_packages");
    assert_eq!(packages.len(), 1);
    assert_eq!(packages.get(0), "org.luckypray");
    assert!(decoded.find_first());
    assert!(!decoded.ignore_packages_case());
    assert!(decoded.matcher().is_none());
}
