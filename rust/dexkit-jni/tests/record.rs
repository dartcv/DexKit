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

//! Feature `record`: every query and getter export records its input. The list of exports comes
//! from the same macro as the exports themselves, so a new one is covered without a change here.
//! Needs a JDK (`JAVA_HOME`, or `java` on the `PATH`).

#![cfg(feature = "record")]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs;
use std::path::Path;

use dexkit::bridge::{register, release, RECORD_EXPORTS};
use dexkit_core::DexKit;
use jni::objects::{JByteArray, JClass, JLongArray, JString};
use jni::sys::jlong;
use jni::{InitArgsBuilder, JNIEnv, JNIVersion, JavaVM};

/// An entry point taking a token and one more argument.
type Entry<T> = extern "system" fn(JNIEnv, JClass, jlong, T) -> *mut c_void;

const PREFIX: &str = "Java_org_luckypray_dexkit_DexKitBridge_native";

/// The contents of every recorded file, by operation.
fn recorded(dir: &Path) -> BTreeMap<String, Vec<Vec<u8>>> {
    let mut out: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    for engine in fs::read_dir(dir).expect("a recording") {
        for file in fs::read_dir(engine.unwrap().path()).unwrap() {
            let path = file.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            if let Some(op) = name.strip_suffix(".bin").and_then(|n| n.split_once('-')) {
                out.entry(op.1.to_owned())
                    .or_default()
                    .push(fs::read(&path).unwrap());
            }
        }
    }
    out
}

#[test]
fn every_query_and_getter_records_its_input() {
    let dir = std::env::temp_dir().join(format!("dexkit-record-jni-{}", std::process::id()));
    std::env::set_var("DEXKIT_RECORD_DIR", &dir);
    let args = InitArgsBuilder::new()
        .version(JNIVersion::V8)
        .build()
        .expect("valid JVM arguments");
    let vm = JavaVM::new(args).expect("JVM starts (set JAVA_HOME)");
    let env = vm.attach_current_thread().expect("attach");
    let apk =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../dexkit-diff/fixtures/multidex/multidex.apk");
    let token = register(DexKit::open(&apk, 0).expect("multidex.apk"));

    let mut want: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    for (i, &(kind, symbol, types, address)) in RECORD_EXPORTS.iter().enumerate() {
        // The `val` entries (init, release, configuration) take no query.
        if kind != "obj" {
            continue;
        }
        let op = symbol
            .strip_prefix(PREFIX)
            .expect("a DexKitBridge export")
            .to_owned();
        // Inputs no other operation uses. The query is garbage: it is recorded before it is verified.
        let text = format!("L{op};");
        let (id, ids) = (i as i64, vec![i as i64, 1]);
        let (expected, call): (Vec<u8>, _) = match types {
            ["jlong", "JByteArray"] => {
                let array = env.byte_array_from_slice(text.as_bytes()).unwrap();
                // SAFETY: the table says the entry takes a byte array; the array outlives the call.
                let f: Entry<JByteArray> = unsafe { std::mem::transmute(address) };
                // SAFETY: the class is never used and the other arguments are live.
                let call = unsafe {
                    let array = JByteArray::from_raw(array.as_raw());
                    f(
                        env.unsafe_clone(),
                        JClass::from_raw(std::ptr::null_mut()),
                        token,
                        array,
                    )
                };
                (text.into_bytes(), call)
            }
            ["jlong", "JString"] => {
                let string = env.new_string(&text).unwrap();
                // SAFETY: as above, with a string.
                let f: Entry<JString> = unsafe { std::mem::transmute(address) };
                // SAFETY: as above.
                let call = unsafe {
                    let string = JString::from_raw(string.as_raw());
                    f(
                        env.unsafe_clone(),
                        JClass::from_raw(std::ptr::null_mut()),
                        token,
                        string,
                    )
                };
                (text.into_bytes(), call)
            }
            ["jlong", "JLongArray"] => {
                let array = env.new_long_array(2).unwrap();
                env.set_long_array_region(&array, 0, &ids).unwrap();
                // SAFETY: as above, with a long array.
                let f: Entry<JLongArray> = unsafe { std::mem::transmute(address) };
                // SAFETY: as above.
                let call = unsafe {
                    let array = JLongArray::from_raw(array.as_raw());
                    f(
                        env.unsafe_clone(),
                        JClass::from_raw(std::ptr::null_mut()),
                        token,
                        array,
                    )
                };
                (ids.iter().flat_map(|id| id.to_le_bytes()).collect(), call)
            }
            ["jlong", "jlong"] => {
                // SAFETY: as above, with an id.
                let f: Entry<jlong> = unsafe { std::mem::transmute(address) };
                // SAFETY: as above.
                let call = unsafe {
                    f(
                        env.unsafe_clone(),
                        JClass::from_raw(std::ptr::null_mut()),
                        token,
                        id,
                    )
                };
                (id.to_le_bytes().to_vec(), call)
            }
            other => panic!("{symbol}: the test does not know the arguments {other:?}"),
        };
        // A result or an exception; only what was recorded matters.
        let _ = call;
        env.exception_clear().unwrap();
        want.entry(op).or_default().push(expected);
    }
    release(token);
    // Every `obj` entry was called; more than the 24 queries and getters of today is fine.
    assert!(want.len() >= 24, "{} queries and getters", want.len());
    let got = recorded(&dir);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(got, want);
}
