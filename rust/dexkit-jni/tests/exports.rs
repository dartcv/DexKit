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

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const PREFIX: &str = "Java_org_luckypray_dexkit_DexKitBridge_";

/// Every `external fun nativeXxx` declared in `DexKitBridge.kt`.
fn kotlin_externals() -> BTreeSet<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../dexkit/src/main/java/org/luckypray/dexkit/DexKitBridge.kt");
    let src = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let marker = "external fun ";
    let mut out = BTreeSet::new();
    let mut rest = src.as_str();
    while let Some(pos) = rest.find(marker) {
        rest = &rest[pos + marker.len()..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.starts_with("native") {
            out.insert(name);
        }
    }
    out
}

#[test]
fn exports_match_kotlin() {
    let kotlin = kotlin_externals();
    let exported: BTreeSet<String> = dexkit::EXPORTED_JNI
        .iter()
        .map(|n| {
            n.strip_prefix(PREFIX)
                .unwrap_or_else(|| panic!("{n} lacks the DexKitBridge prefix"))
                .to_owned()
        })
        .collect();
    assert_eq!(
        dexkit::EXPORTED_JNI.len(),
        exported.len(),
        "duplicate exports"
    );
    assert_eq!(kotlin.len(), 33, "unexpected Kotlin external count");
    assert_eq!(exported, kotlin);
}

/// Every `external fun` of `NativeReflect.kt` is exported, under its JNI name.
#[test]
fn native_reflect_exports_match_kotlin() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../dexkit/src/main/java/org/luckypray/dexkit/util/NativeReflect.kt");
    let src = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let kotlin: BTreeSet<String> = src
        .split("external fun ")
        .skip(1)
        .map(|rest| {
            let name: String = rest
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            format!("Java_org_luckypray_dexkit_util_NativeReflect_{name}")
        })
        .collect();
    let exported: BTreeSet<String> = dexkit::EXPORTED_REFLECT_JNI
        .iter()
        .map(|n| (*n).to_owned())
        .collect();
    assert_eq!(kotlin.len(), 2, "unexpected Kotlin external count");
    assert_eq!(exported, kotlin);
}

/// Every `static native` of `InternalMetricsBridge.java` is exported, under its JNI name, with
/// the feature and only with it.
#[cfg(feature = "internal-metrics")]
#[test]
fn metrics_exports_match_java() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../dexkit/src/internalMetrics/java/org/luckypray/dexkit/InternalMetricsBridge.java",
    );
    let src = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let java: BTreeSet<String> = src
        .split("static native ")
        .skip(1)
        .map(|rest| {
            let (head, _) = rest.split_once('(').expect("a method");
            let name = head.split_whitespace().last().expect("a name");
            format!("Java_org_luckypray_dexkit_InternalMetricsBridge_{name}")
        })
        .collect();
    let exported: BTreeSet<String> = dexkit::EXPORTED_METRICS_JNI
        .iter()
        .map(|n| (*n).to_owned())
        .collect();
    assert_eq!(java.len(), 6, "unexpected Java native count");
    assert_eq!(exported, java);
}
