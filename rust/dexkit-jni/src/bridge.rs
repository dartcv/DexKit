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

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use dexkit_core::DexKit;
use jni::objects::{JByteArray, JClass, JLongArray, JObject, JObjectArray, JString};
use jni::sys::{jboolean, jbyteArray, jint, jintArray, jlong, jobjectArray};
use jni::JNIEnv;

use crate::exceptions::{guard, guard_obj, JniFail};

/// Process-global table of live engines, keyed by the token handed to Java.
static REGISTRY: LazyLock<RwLock<HashMap<jlong, Arc<DexKit>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Next token to hand out. Tokens start at 1, are never reused and never 0.
static NEXT: AtomicI64 = AtomicI64::new(1);

fn read_registry() -> RwLockReadGuard<'static, HashMap<jlong, Arc<DexKit>>> {
    REGISTRY.read().unwrap_or_else(PoisonError::into_inner)
}

fn write_registry() -> RwLockWriteGuard<'static, HashMap<jlong, Arc<DexKit>>> {
    REGISTRY.write().unwrap_or_else(PoisonError::into_inner)
}

/// Stores `kit` and returns the token Java uses to refer to it.
///
/// The token is an opaque id, not a pointer: a wrong, stale or zero token can
/// only fail a lookup, it can never be dereferenced.
#[allow(dead_code)] // first caller arrives with the engine constructors
pub(crate) fn register(kit: DexKit) -> jlong {
    let token = NEXT.fetch_add(1, Ordering::Relaxed);
    write_registry().insert(token, Arc::new(kit));
    token
}

/// Looks `token` up and returns a clone of its engine.
///
/// A zero, unknown or already released token yields
/// `JniFail::State("Invalid DexKit handle")`. The clone keeps the engine alive
/// for as long as the caller holds it, even if another thread calls
/// [`release`] meanwhile.
#[allow(dead_code)] // first caller arrives with the engine queries
pub(crate) fn handle(token: jlong) -> Result<Arc<DexKit>, JniFail> {
    read_registry()
        .get(&token)
        .cloned()
        .ok_or(JniFail::State("Invalid DexKit handle"))
}

/// Removes `token` from the registry; an unknown token is a no-op.
///
/// Calls already in flight keep their own `Arc`, so the engine is freed only
/// when the last of them drops it.
#[allow(dead_code)] // first caller arrives with nativeRelease
pub(crate) fn release(token: jlong) {
    // Drop the engine after the write lock is gone: freeing it may be slow.
    let removed = write_registry().remove(&token);
    drop(removed);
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
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn handle_rejects_zero_and_unknown_tokens() {
        for token in [0, -1, i64::MAX] {
            assert!(matches!(
                handle(token),
                Err(JniFail::State("Invalid DexKit handle"))
            ));
        }
        release(0);
        release(i64::MAX);
    }

    #[test]
    fn release_while_clone_alive_keeps_engine() {
        let token = register(DexKit);
        let live = handle(token).expect("registered token resolves");
        assert_eq!(Arc::strong_count(&live), 2);
        release(token);
        assert_eq!(Arc::strong_count(&live), 1);
        assert!(matches!(
            handle(token),
            Err(JniFail::State("Invalid DexKit handle"))
        ));
        release(token); // double release is a no-op
        let _still_usable: &DexKit = &live;
    }

    #[test]
    fn tokens_are_unique_and_nonzero() {
        let tokens: Vec<jlong> = (0..64).map(|_| register(DexKit)).collect();
        let unique: HashSet<jlong> = tokens.iter().copied().collect();
        assert_eq!(unique.len(), tokens.len());
        assert!(tokens.iter().all(|&t| t > 0));
        for t in tokens {
            release(t);
        }
    }
}
