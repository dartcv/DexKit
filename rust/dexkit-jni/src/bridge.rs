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
//! and the `external fun` declarations in `DexKitBridge.kt`. The loading,
//! lifecycle, class-loader and configuration entry points are implemented; the rest still
//! throw `IllegalStateException("not implemented")`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use dexkit_core::mmap::Image;
use dexkit_core::DexKit;
use jni::objects::{JByteArray, JClass, JLongArray, JObject, JObjectArray, JString};
use jni::sys::{jboolean, jbyteArray, jint, jintArray, jlong, jobjectArray};
use jni::JNIEnv;

use crate::classloader::init_by_class_loader;
use crate::exceptions::{guard, guard_obj, jni_fail, JniFail};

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
pub fn register(kit: DexKit) -> jlong {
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
pub fn handle(token: jlong) -> Result<Arc<DexKit>, JniFail> {
    read_registry()
        .get(&token)
        .cloned()
        .ok_or(JniFail::State("Invalid DexKit handle"))
}

/// Removes `token` from the registry; an unknown token is a no-op.
///
/// Calls already in flight keep their own `Arc`, so the engine is freed only
/// when the last of them drops it.
pub fn release(token: jlong) {
    // Drop the engine after the write lock is gone: freeing it may be slow.
    let removed = write_registry().remove(&token);
    drop(removed);
}

/// `nativeInitDexKit`: a null path returns 0; everything else goes through
/// `AddDexPath`, whose failure is thrown as `IllegalStateException`.
///
/// Intentional divergence from C++: a path is read as a Rust `String`, which decodes
/// JNI modified UTF-8 correctly, including characters outside the BMP (stored as surrogate
/// pairs). C++ (`ScopedUtfChars`) hands the raw modified UTF-8 (CESU-8) bytes to `open(2)`,
/// which names a different file for such characters.
fn init_by_path(env: &mut JNIEnv, apk_path: &JString) -> Result<jlong, JniFail> {
    if apk_path.is_null() {
        return Ok(0);
    }
    // Like C++ (`ScopedUtfChars`), a string that cannot be read leaves the JNI
    // exception pending and returns 0.
    let Ok(path) = env.get_string(apk_path) else {
        return Ok(0);
    };
    let path = String::from(path);
    log::info!("dexPath -> {path}");
    let kit = DexKit::new();
    kit.add_dex_path(Path::new(&path), 0)?;
    Ok(register(kit))
}

/// `nativeInitDexKitByBytesArray`: every non-null element is copied into its
/// own image; a null array returns 0.
fn init_by_bytes_array(env: &mut JNIEnv, array: &JObjectArray) -> Result<jlong, JniFail> {
    if array.is_null() {
        return Ok(0);
    }
    let len = env.get_array_length(array).map_err(jni_fail)?;
    let mut images = Vec::new();
    for i in 0..len {
        let element = env.get_object_array_element(array, i).map_err(jni_fail)?;
        if element.is_null() {
            continue;
        }
        let bytes = JByteArray::from(element);
        let copy = env.convert_byte_array(&bytes).map_err(jni_fail)?;
        // Many large elements must not exhaust the local reference table.
        env.delete_local_ref(bytes).map_err(jni_fail)?;
        images.push(Image::Owned(copy));
    }
    let kit = DexKit::new();
    kit.add_images(images)?;
    Ok(register(kit))
}

fn set_thread_num(ptr: jlong, thread_num: jint) -> Result<(), JniFail> {
    let kit = handle(ptr)?;
    let n = u32::try_from(thread_num)
        .ok()
        .filter(|&n| n > 0)
        .ok_or(JniFail::State("threadNum must be > 0"))?;
    kit.set_thread_num(n);
    Ok(())
}

fn set_max_concurrent_queries(ptr: jlong, max_concurrent_queries: jint) -> Result<(), JniFail> {
    let kit = handle(ptr)?;
    let n = u32::try_from(max_concurrent_queries)
        .map_err(|_| JniFail::State("maxConcurrentQueries must be >= 0"))?;
    kit.set_max_concurrent_queries(n);
    Ok(())
}

fn get_dex_num(ptr: jlong) -> Result<jint, JniFail> {
    Ok(jint::try_from(handle(ptr)?.dex_num()).unwrap_or(jint::MAX))
}

/// `nativeExportDexFile`. The directory string is decoded like the path in [`init_by_path`], with
/// the same intentional divergence for non-BMP characters.
fn export_dex_file(env: &mut JNIEnv, ptr: jlong, out_dir: &JString) -> Result<(), JniFail> {
    let kit = handle(ptr)?;
    if out_dir.is_null() {
        return Err(JniFail::Arg("outDir must not be null".to_owned()));
    }
    let dir = String::from(env.get_string(out_dir).map_err(jni_fail)?);
    kit.export_dex_file(Path::new(&dir))?;
    Ok(())
}

fn not_implemented<R>() -> Result<R, JniFail> {
    Err(JniFail::State("not implemented"))
}

/// Defines each entry point and the `EXPORTED_JNI` table from one list.
/// `val` entries return a plain value, `obj` entries a raw object reference
/// (null once an exception is pending). An entry with `=> |env| body` runs
/// `body` under [`guard`]/[`guard_obj`]; the others throw "not implemented".
macro_rules! jni_exports {
    ($( $kind:ident fn $name:ident($($arg:ident : $ty:ty),*) -> $ret:ty $(=> $body:expr)?; )*) => {
        $( jni_exports!(@one $kind $name ($($arg : $ty),*) $ret [$($body)?]); )*

        /// Every JNI symbol exported for `DexKitBridge`.
        pub const EXPORTED_JNI: &[&str] = &[$( stringify!($name) ),*];
    };
    (@one val $name:ident ($($arg:ident : $ty:ty),*) $ret:ty []) => {
        #[no_mangle]
        #[allow(non_snake_case, unused_variables, clippy::unused_unit)]
        pub extern "system" fn $name(mut env: JNIEnv, _class: JClass, $($arg: $ty),*) -> $ret {
            guard(&mut env, |_| not_implemented())
        }
    };
    (@one val $name:ident ($($arg:ident : $ty:ty),*) $ret:ty [$body:expr]) => {
        #[no_mangle]
        #[allow(non_snake_case, clippy::unused_unit)]
        pub extern "system" fn $name(mut env: JNIEnv, _class: JClass, $($arg: $ty),*) -> $ret {
            guard(&mut env, $body)
        }
    };
    (@one obj $name:ident ($($arg:ident : $ty:ty),*) $ret:ty []) => {
        #[no_mangle]
        #[allow(non_snake_case, unused_variables)]
        pub extern "system" fn $name(mut env: JNIEnv, _class: JClass, $($arg: $ty),*) -> $ret {
            guard_obj(&mut env, |_| not_implemented())
        }
    };
}

jni_exports! {
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeInitDexKit(apk_path: JString) -> jlong
        => |env| init_by_path(env, &apk_path);
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeInitDexKitByBytesArray(dex_bytes_array: JObjectArray) -> jlong
        => |env| init_by_bytes_array(env, &dex_bytes_array);
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeInitDexKitByClassLoader(loader: JObject, use_memory_dex_file: jboolean) -> jlong
        => |env| init_by_class_loader(env, &loader, use_memory_dex_file != 0);
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeSetThreadNum(ptr: jlong, thread_num: jint) -> ()
        => |_| set_thread_num(ptr, thread_num);
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeSetMaxConcurrentQueries(ptr: jlong, max_concurrent_queries: jint) -> ()
        => |_| set_max_concurrent_queries(ptr, max_concurrent_queries);
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeInitFullCache(_ptr: jlong) -> ();
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeGetDexNum(ptr: jlong) -> jint
        => |_| get_dex_num(ptr);
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeRelease(ptr: jlong) -> ()
        => |_| {
            release(ptr);
            Ok(())
        };
    val fn Java_org_luckypray_dexkit_DexKitBridge_nativeExportDexFile(ptr: jlong, out_dir: JString) -> ()
        => |env| export_dex_file(env, ptr, &out_dir);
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
        let token = register(DexKit::new());
        let live = handle(token).expect("registered token resolves");
        assert_eq!(Arc::strong_count(&live), 2);
        release(token);
        assert_eq!(Arc::strong_count(&live), 1);
        assert!(matches!(
            handle(token),
            Err(JniFail::State("Invalid DexKit handle"))
        ));
        release(token); // double release is a no-op
        assert_eq!(live.dex_num(), 0);
    }

    #[test]
    fn tokens_are_unique_and_nonzero() {
        let tokens: Vec<jlong> = (0..64).map(|_| register(DexKit::new())).collect();
        let unique: HashSet<jlong> = tokens.iter().copied().collect();
        assert_eq!(unique.len(), tokens.len());
        assert!(tokens.iter().all(|&t| t > 0));
        for t in tokens {
            release(t);
        }
    }

    #[test]
    fn config_entry_points_check_arguments_like_cpp() {
        let token = register(DexKit::new());
        assert!(set_thread_num(token, 4).is_ok());
        assert_eq!(handle(token).unwrap().thread_num(), 4);
        for bad in [0, -1] {
            assert!(matches!(
                set_thread_num(token, bad),
                Err(JniFail::State("threadNum must be > 0"))
            ));
        }
        assert_eq!(handle(token).unwrap().thread_num(), 4);

        assert!(set_max_concurrent_queries(token, 0).is_ok());
        assert!(set_max_concurrent_queries(token, 7).is_ok());
        assert_eq!(handle(token).unwrap().max_concurrent_queries(), 7);
        assert!(matches!(
            set_max_concurrent_queries(token, -1),
            Err(JniFail::State("maxConcurrentQueries must be >= 0"))
        ));
        assert!(matches!(get_dex_num(token), Ok(0)));

        release(token);
        assert!(matches!(
            get_dex_num(token),
            Err(JniFail::State("Invalid DexKit handle"))
        ));
        assert!(matches!(
            set_thread_num(0, 1),
            Err(JniFail::State("Invalid DexKit handle"))
        ));
    }
}
