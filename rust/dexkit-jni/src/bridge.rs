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

//! `DexKitBridge` JNI entry points.
//!
//! Every symbol and Java signature mirrors `dexkit/src/main/cpp/native-bridge.cpp`
//! and the `external fun` declarations in `DexKitBridge.kt`. The bodies are
//! placeholders that throw `IllegalStateException("not implemented")`.

use std::sync::Arc;

use dexkit_core::DexKit;
use jni::objects::{JByteArray, JClass, JLongArray, JObject, JObjectArray, JString};
use jni::sys::{jboolean, jbyteArray, jint, jintArray, jlong, jobjectArray};
use jni::JNIEnv;

use crate::exceptions::{guard, guard_obj, JniFail};

/// Resolves a native token handed to Java back to the engine.
///
/// A token is `Box::into_raw(Box::new(Arc<DexKit>))` and stays valid until
/// `nativeRelease`; the returned clone keeps the engine alive for the duration
/// of a call even if another thread releases the token concurrently.
pub fn handle(ptr: jlong) -> Arc<DexKit> {
    // SAFETY: `ptr` is a token produced by `Box::into_raw(Box::new(Arc<DexKit>))`
    // and not yet released; the Java side only passes tokens it was given.
    let token = unsafe { &*(ptr as *const Arc<DexKit>) };
    Arc::clone(token)
}

fn not_implemented<R>() -> Result<R, JniFail> {
    Err(JniFail::State("not implemented"))
}

/// Defines each entry point and the `EXPORTED_JNI` table from one list.
/// `val` entries return a plain value, `obj` entries a raw object reference
/// (null once an exception is pending).
macro_rules! jni_exports {
    ($( $kind:ident fn $name:ident($($arg:ident : $ty:ty),*) -> $ret:ty; )*) => {
        $( jni_exports!(@one $kind $name ($($arg : $ty),*) $ret); )*

        /// Every JNI symbol exported for `DexKitBridge`.
        pub const EXPORTED_JNI: &[&str] = &[$( stringify!($name) ),*];
    };
    (@one val $name:ident ($($arg:ident : $ty:ty),*) $ret:ty) => {
        #[no_mangle]
        #[allow(non_snake_case, unused_variables, clippy::unused_unit)]
        pub extern "system" fn $name(mut env: JNIEnv, _class: JClass, $($arg: $ty),*) -> $ret {
            guard(&mut env, |_| not_implemented())
        }
    };
    (@one obj $name:ident ($($arg:ident : $ty:ty),*) $ret:ty) => {
        #[no_mangle]
        #[allow(non_snake_case, unused_variables)]
        pub extern "system" fn $name(mut env: JNIEnv, _class: JClass, $($arg: $ty),*) -> $ret {
            guard_obj(&mut env, |_| not_implemented())
        }
    };
}

jni_exports! {
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeInitDexKit(_apk_path: JString) -> jlong;
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeInitDexKitByBytesArray(_dex_bytes_array: JObjectArray) -> jlong;
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeInitDexKitByClassLoader(_loader: JObject, _use_memory_dex_file: jboolean) -> jlong;
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeSetThreadNum(_ptr: jlong, _thread_num: jint) -> ();
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeSetMaxConcurrentQueries(_ptr: jlong, _max_concurrent_queries: jint) -> ();
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeInitFullCache(_ptr: jlong) -> ();
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetDexNum(_ptr: jlong) -> jint;
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeRelease(_ptr: jlong) -> ();
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeExportDexFile(_ptr: jlong, _out_dir: JString) -> ();
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeBatchFindClassUsingStrings(_ptr: jlong, _bytes: JByteArray) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeBatchFindMethodUsingStrings(_ptr: jlong, _bytes: JByteArray) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeFindClass(_ptr: jlong, _bytes: JByteArray) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeFindMethod(_ptr: jlong, _bytes: JByteArray) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeFindField(_ptr: jlong, _bytes: JByteArray) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetClassData(_ptr: jlong, _dex_descriptor: JString) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetMethodData(_ptr: jlong, _dex_descriptor: JString) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetFieldData(_ptr: jlong, _dex_descriptor: JString) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetClassByIds(_ptr: jlong, _ids: JLongArray) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetMethodByIds(_ptr: jlong, _ids: JLongArray) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetFieldByIds(_ptr: jlong, _ids: JLongArray) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetClassAnnotations(_ptr: jlong, _class_id: jlong) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetFieldAnnotations(_ptr: jlong, _field_id: jlong) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetMethodAnnotations(_ptr: jlong, _method_id: jlong) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetParameterNames(_ptr: jlong, _method_id: jlong) -> jobjectArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetParameterAnnotations(_ptr: jlong, _method_id: jlong) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetMethodOpCodes(_ptr: jlong, _method_id: jlong) -> jintArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetCallMethods(_ptr: jlong, _encode_id: jlong) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetInvokeMethods(_ptr: jlong, _encode_id: jlong) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetMethodUsingStrings(_ptr: jlong, _encode_id: jlong) -> jobjectArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetMethodUsingNumbers(_ptr: jlong, _encode_id: jlong) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetMethodUsingFields(_ptr: jlong, _encode_id: jlong) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeFieldGetMethods(_ptr: jlong, _encode_id: jlong) -> jbyteArray;
    obj fn Java_org_luckypray_dexkit_DexKitBridge_nativeFieldPutMethods(_ptr: jlong, _encode_id: jlong) -> jbyteArray;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_clones_the_boxed_arc() {
        let token = Box::into_raw(Box::new(Arc::new(DexKit)));
        let a = handle(token as jlong);
        assert_eq!(Arc::strong_count(&a), 2);
        drop(handle(token as jlong));
        assert_eq!(Arc::strong_count(&a), 2);
        // SAFETY: `token` came from `Box::into_raw` above and is released once.
        drop(unsafe { Box::from_raw(token) });
        assert_eq!(Arc::strong_count(&a), 1);
    }
}
