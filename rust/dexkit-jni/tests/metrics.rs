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
//! The `InternalMetricsBridge` entry points in a real JVM, called by their exported symbol
//! names. Needs a JDK (`JAVA_HOME`, or `java` on the `PATH`).
#![cfg(feature = "internal-metrics")]

use std::path::Path;

use dexkit::bridge::{register, release};
use dexkit_core::schema::{FindMethod, FindMethodArgs};
use dexkit_core::DexKit;
use flatbuffers::FlatBufferBuilder;
use jni::objects::{JClass, JLongArray, JString};
use jni::sys::{jboolean, jlong, jlongArray};
use jni::{InitArgsBuilder, JNIEnv, JNIVersion, JavaVM};

type Get = unsafe extern "system" fn(JNIEnv, JClass, jlong) -> jlongArray;
type Reset = unsafe extern "system" fn(JNIEnv, JClass, jlong);

#[allow(improper_ctypes)]
extern "system" {
    fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeSetQueryMetricsEnabled(
        env: JNIEnv,
        class: JClass,
        token: jlong,
        enabled: jboolean,
    );
    fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeGetSchedulerMetrics(
        env: JNIEnv,
        class: JClass,
        token: jlong,
    ) -> jlongArray;
    fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeGetLastQueryMetrics(
        env: JNIEnv,
        class: JClass,
        token: jlong,
    ) -> jlongArray;
    fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeGetQueryMetricsHistory(
        env: JNIEnv,
        class: JClass,
        token: jlong,
    ) -> jlongArray;
    fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeResetSchedulerMetrics(
        env: JNIEnv,
        class: JClass,
        token: jlong,
    );
    fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeResetQueryMetricsHistory(
        env: JNIEnv,
        class: JClass,
        token: jlong,
    );
}

use Java_org_luckypray_dexkit_InternalMetricsBridge_nativeGetLastQueryMetrics as get_last;
use Java_org_luckypray_dexkit_InternalMetricsBridge_nativeGetQueryMetricsHistory as get_history;
use Java_org_luckypray_dexkit_InternalMetricsBridge_nativeGetSchedulerMetrics as get_scheduler;
use Java_org_luckypray_dexkit_InternalMetricsBridge_nativeResetQueryMetricsHistory as reset_history;
use Java_org_luckypray_dexkit_InternalMetricsBridge_nativeResetSchedulerMetrics as reset_scheduler;
use Java_org_luckypray_dexkit_InternalMetricsBridge_nativeSetQueryMetricsEnabled as set_enabled;

/// The class of the pending exception, which is cleared.
fn thrown(env: &mut JNIEnv) -> Option<String> {
    if !env.exception_check().expect("check") {
        return None;
    }
    let thrown = env.exception_occurred().expect("pending");
    env.exception_clear().expect("clears");
    let class = env.get_object_class(&thrown).expect("class");
    let name = env
        .call_method(&class, "getName", "()Ljava/lang/String;", &[])
        .and_then(|v| v.l())
        .expect("a name");
    Some(env.get_string(&JString::from(name)).expect("utf").into())
}

fn get(env: &mut JNIEnv, f: Get, token: jlong) -> Result<Vec<jlong>, String> {
    // SAFETY: the pointers and references come from the live JNIEnv of this thread and stay
    // valid for the call; the copies are not used as owners.
    let raw = unsafe {
        let class = JClass::from_raw(std::ptr::null_mut());
        f(env.unsafe_clone(), class, token)
    };
    if let Some(class) = thrown(env) {
        assert!(raw.is_null(), "a result and an exception");
        return Err(class);
    }
    // SAFETY: a local reference the call just returned.
    let array = unsafe { JLongArray::from_raw(raw) };
    let len = env.get_array_length(&array).expect("an array");
    let mut values = vec![0; usize::try_from(len).expect("a length")];
    env.get_long_array_region(&array, 0, &mut values)
        .expect("its values");
    Ok(values)
}

fn reset(env: &mut JNIEnv, f: Reset, token: jlong) -> Option<String> {
    // SAFETY: see `get`.
    unsafe {
        let class = JClass::from_raw(std::ptr::null_mut());
        f(env.unsafe_clone(), class, token);
    }
    thrown(env)
}

fn enable(env: &mut JNIEnv, token: jlong, enabled: jboolean) -> Option<String> {
    // SAFETY: see `get`.
    unsafe {
        let class = JClass::from_raw(std::ptr::null_mut());
        set_enabled(env.unsafe_clone(), class, token, enabled);
    }
    thrown(env)
}

fn find_method(kit: &DexKit) {
    let mut b = FlatBufferBuilder::new();
    let query = FindMethod::create(&mut b, &FindMethodArgs::default());
    b.finish(query, None);
    let query = flatbuffers::root::<FindMethod>(b.finished_data()).expect("a query");
    kit.find_method(query).expect("every method");
}

#[test]
fn metrics_entry_points() {
    let args = InitArgsBuilder::new()
        .version(JNIVersion::V8)
        .build()
        .expect("JVM arguments");
    let jvm = JavaVM::new(args).expect("a JVM");
    let mut env = jvm.attach_current_thread().expect("attached");
    let env = &mut env;
    let apk = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk");
    let token = register(DexKit::open(&apk, 2).expect("demo.apk opens"));
    let kit = dexkit::bridge::handle(token).expect("live");

    // The zero token, as in C++.
    assert_eq!(get(env, get_scheduler, 0), Ok(vec![0; 11]));
    assert_eq!(get(env, get_last, 0), Ok(vec![0; 17]));
    assert_eq!(get(env, get_history, 0), Ok(vec![0; 2]));
    assert_eq!(enable(env, 0, 1), None);
    assert_eq!(reset(env, reset_scheduler, 0), None);
    assert_eq!(reset(env, reset_history, 0), None);

    // Nothing measured yet: times that were not taken are -1.
    let unset = [vec![0; 7], vec![-1; 4], vec![0; 2], vec![-1; 4]].concat();
    find_method(&kit);
    assert_eq!(get(env, get_last, token), Ok(unset.clone()));
    assert_eq!(get(env, get_history, token), Ok(vec![0, 0]));
    let pool = get(env, get_scheduler, token).expect("values");
    assert_eq!((pool.len(), pool[5] > 0, pool[6]), (11, true, pool[5]));
    assert_eq!(reset(env, reset_scheduler, token), None);
    assert_eq!(get(env, get_scheduler, token).expect("values")[5], 0);

    // Only JNI_TRUE turns it on.
    assert_eq!(enable(env, token, 2), None);
    find_method(&kit);
    assert_eq!(get(env, get_last, token), Ok(unset));
    assert_eq!(enable(env, token, 1), None);
    find_method(&kit);
    find_method(&kit);
    let last = get(env, get_last, token).expect("values");
    assert_eq!((last.len(), last[0] > 0, last[4]), (17, true, last[0]));
    let history = get(env, get_history, token).expect("values");
    assert_eq!(history.len(), 2 + 2 * 19);
    assert_eq!(
        history[..4],
        [0, 2, 1, 0],
        "none dropped, 2 records, FindMethod, normal"
    );
    assert_eq!(history[2 + 19 + 2..], last);
    assert_eq!(reset(env, reset_history, token), None);
    assert_eq!(get(env, get_history, token), Ok(vec![0, 0]));
    find_method(&kit);
    assert_eq!(enable(env, token, 0), None);
    assert_eq!(get(env, get_history, token), Ok(vec![0, 0]));

    // A released engine.
    release(token);
    let state = "java.lang.IllegalStateException".to_owned();
    for f in [get_scheduler as Get, get_last, get_history] {
        assert_eq!(get(env, f, token), Err(state.clone()));
    }
    for f in [reset_scheduler as Reset, reset_history] {
        assert_eq!(reset(env, f, token), Some(state.clone()));
    }
    assert_eq!(enable(env, token, 1), Some(state));
}
