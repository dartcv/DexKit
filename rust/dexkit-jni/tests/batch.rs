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

//! The batch entry points in a real JVM, called by their exported symbol names. Needs a JDK
//! (`JAVA_HOME`, or `java` on the `PATH`).

use dexkit::bridge::{register, release};
use dexkit_core::schema::*;
use dexkit_core::DexKit;
use flatbuffers::FlatBufferBuilder;
use jni::objects::{JByteArray, JClass, JObject, JString};
use jni::sys::{jbyteArray, jlong};
use jni::{InitArgsBuilder, JNIEnv, JNIVersion, JavaVM};

type Batch = unsafe extern "system" fn(JNIEnv, JClass, jlong, JByteArray) -> jbyteArray;

#[allow(improper_ctypes)]
extern "system" {
    fn Java_org_luckypray_dexkit_DexKitBridge_nativeBatchFindClassUsingStrings(
        env: JNIEnv,
        class: JClass,
        token: jlong,
        bytes: JByteArray,
    ) -> jbyteArray;
    fn Java_org_luckypray_dexkit_DexKitBridge_nativeBatchFindMethodUsingStrings(
        env: JNIEnv,
        class: JClass,
        token: jlong,
        bytes: JByteArray,
    ) -> jbyteArray;
}

/// Calls `f`: the bytes it returned (`None` for null), or the class of what it threw.
fn call(
    env: &mut JNIEnv,
    f: Batch,
    token: jlong,
    query: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, String> {
    let bytes = match query {
        None => JByteArray::from(JObject::null()),
        Some(query) => env.byte_array_from_slice(query).expect("an array"),
    };
    // SAFETY: the pointers and references come from the live JNIEnv of this thread and stay
    // valid for the call; the copies are not used as owners.
    let raw = unsafe {
        let class = JClass::from_raw(std::ptr::null_mut());
        f(env.unsafe_clone(), class, token, bytes)
    };
    if env.exception_check().expect("check") {
        let thrown = env.exception_occurred().expect("pending");
        env.exception_clear().expect("clears");
        assert!(raw.is_null(), "a result and an exception");
        let class = env.get_object_class(&thrown).expect("class");
        let name = env
            .call_method(&class, "getName", "()Ljava/lang/String;", &[])
            .and_then(|v| v.l())
            .expect("a name");
        return Err(env.get_string(&JString::from(name)).expect("utf").into());
    }
    if raw.is_null() {
        return Ok(None);
    }
    // SAFETY: a local reference the call just returned.
    let array = unsafe { JByteArray::from_raw(raw) };
    Ok(Some(env.convert_byte_array(&array).expect("bytes")))
}

/// A query of one group `key` with one text; both tables have the same layout up to here.
fn query(class: bool, key: Option<&str>) -> Vec<u8> {
    let mut b = FlatBufferBuilder::new();
    let value = Some(b.create_string("x"));
    let text = StringMatcher::create(
        &mut b,
        &StringMatcherArgs {
            value,
            ..Default::default()
        },
    );
    let using_strings = Some(b.create_vector(&[text]));
    let union_key = key.map(|k| b.create_string(k));
    let group = BatchUsingStringsMatcher::create(
        &mut b,
        &BatchUsingStringsMatcherArgs {
            union_key,
            using_strings,
        },
    );
    let matchers = Some(b.create_vector(&[group]));
    if class {
        let args = BatchFindClassUsingStringsArgs {
            matchers,
            ..Default::default()
        };
        let root = BatchFindClassUsingStrings::create(&mut b, &args);
        b.finish(root, None);
    } else {
        let args = BatchFindMethodUsingStringsArgs {
            matchers,
            ..Default::default()
        };
        let root = BatchFindMethodUsingStrings::create(&mut b, &args);
        b.finish(root, None);
    }
    b.finished_data().to_vec()
}

#[test]
fn batch_entry_points_map_results_and_errors() {
    let args = InitArgsBuilder::new()
        .version(JNIVersion::V8)
        .option("-Xcheck:jni")
        .build()
        .expect("JVM arguments");
    let vm = JavaVM::new(args).expect("a JVM: set JAVA_HOME or put `java` on the PATH");
    let mut env = vm.attach_current_thread().expect("attaches");
    let token = register(DexKit::new());
    let (argument, state) = (
        Err("java.lang.IllegalArgumentException".to_owned()),
        Err("java.lang.IllegalStateException".to_owned()),
    );
    let entry_points: [(bool, Batch); 2] = [
        (
            true,
            Java_org_luckypray_dexkit_DexKitBridge_nativeBatchFindClassUsingStrings,
        ),
        (
            false,
            Java_org_luckypray_dexkit_DexKitBridge_nativeBatchFindMethodUsingStrings,
        ),
    ];
    for (class, f) in entry_points {
        let good = query(class, Some("k"));
        // Bytes that do not verify, a null array, a query C++ would dereference a null of.
        for bad in [&[][..], &[0xff; 7], &good[..good.len() / 2]] {
            assert_eq!(call(&mut env, f, token, Some(bad)), argument);
        }
        assert_eq!(call(&mut env, f, token, None), argument);
        let no_key = query(class, None);
        assert_eq!(call(&mut env, f, token, Some(&no_key)), argument);
        // No engine, and a released one.
        assert_eq!(call(&mut env, f, 0, Some(&good)), Ok(None));
        assert_eq!(call(&mut env, f, i64::MAX, Some(&good)), state);
        // One empty group: the engine has no dex.
        let result = call(&mut env, f, token, Some(&good))
            .expect("no exception")
            .expect("a result");
        let groups: Vec<_> = if class {
            let root = flatbuffers::root::<BatchClassMetaArrayHolder>(&result).expect("verifies");
            let items = root.items().expect("items");
            items
                .iter()
                .map(|i| (i.union_key().map(str::to_owned), i.classes().unwrap().len()))
                .collect()
        } else {
            let root = flatbuffers::root::<BatchMethodMetaArrayHolder>(&result).expect("verifies");
            let items = root.items().expect("items");
            items
                .iter()
                .map(|i| (i.union_key().map(str::to_owned), i.methods().unwrap().len()))
                .collect()
        };
        assert_eq!(groups, [(Some("k".to_owned()), 0)]);
    }
    release(token);
}
