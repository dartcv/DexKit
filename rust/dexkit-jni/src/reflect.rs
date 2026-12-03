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

//! `org.luckypray.dexkit.util.NativeReflect`: reflected members looked up through JNI ids, a
//! port of the same entry points of `dexkit/src/main/cpp/native-bridge.cpp` (removed after
//! commit 14166bb).

use std::ffi::CStr;

use jni::objects::{JClass, JObject, JString};
use jni::sys::{jboolean, jobject, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;

use crate::exceptions::{guard_obj, jni_fail, JniFail};

/// What the lookups need of a member kind.
trait Member {
    /// The error `Get*ID` throws when there is no such member.
    const MISSING: &'static str;
    type Id: Copy;

    /// `GetStatic*ID` / `Get*ID`; null with an exception pending when there is none.
    fn id(env: &mut JNIEnv, class: &JClass, name: &CStr, sig: &CStr, is_static: bool) -> Self::Id;
    fn is_null(id: Self::Id) -> bool;
    /// `ToReflected*`.
    fn reflect(env: &mut JNIEnv, class: &JClass, id: Self::Id, is_static: bool) -> jobject;
}

macro_rules! member {
    ($ty:ident, $missing:literal, $id:ty, $get:ident, $get_static:ident, $reflect:ident) => {
        struct $ty;

        impl Member for $ty {
            const MISSING: &'static str = $missing;
            type Id = $id;

            fn id(
                env: &mut JNIEnv,
                class: &JClass,
                name: &CStr,
                sig: &CStr,
                is_static: bool,
            ) -> $id {
                let raw = env.get_raw();
                // SAFETY: `raw` is the live JNIEnv of this thread without a pending exception,
                // `class` is a non-null class reference and the strings are NUL-terminated
                // modified UTF-8 that outlive the call; both are mandatory table entries.
                unsafe {
                    let f = if is_static {
                        (**raw).$get_static
                    } else {
                        (**raw).$get
                    };
                    match f {
                        Some(f) => f(raw, class.as_raw(), name.as_ptr(), sig.as_ptr()),
                        None => std::ptr::null_mut(),
                    }
                }
            }

            fn is_null(id: $id) -> bool {
                id.is_null()
            }

            fn reflect(env: &mut JNIEnv, class: &JClass, id: $id, is_static: bool) -> jobject {
                let raw = env.get_raw();
                let is_static: jboolean = if is_static { JNI_TRUE } else { JNI_FALSE };
                // SAFETY: `raw` is the live JNIEnv of this thread, `class` a non-null class
                // reference and `id` a non-null id of that class just looked up; a mandatory
                // table entry.
                unsafe {
                    match (**raw).$reflect {
                        Some(f) => f(raw, class.as_raw(), id, is_static),
                        None => std::ptr::null_mut(),
                    }
                }
            }
        }
    };
}

member!(
    FieldMember,
    "java/lang/NoSuchFieldError",
    jni::sys::jfieldID,
    GetFieldID,
    GetStaticFieldID,
    ToReflectedField
);
member!(
    MethodMember,
    "java/lang/NoSuchMethodError",
    jni::sys::jmethodID,
    GetMethodID,
    GetStaticMethodID,
    ToReflectedMethod
);

/// The id, or `None` with the "missing" error of the failed lookup cleared. Any other pending
/// exception (a failed class initializer, say) is left pending and fails the call.
fn find<M: Member>(
    env: &mut JNIEnv,
    class: &JClass,
    name: &CStr,
    sig: &CStr,
    is_static: bool,
) -> Result<Option<M::Id>, JniFail> {
    let id = M::id(env, class, name, sig, is_static);
    if !M::is_null(id) {
        return Ok(Some(id));
    }
    let thrown = env.exception_occurred().map_err(jni_fail)?;
    // No JNI lookup is allowed while an exception is pending.
    env.exception_clear().map_err(jni_fail)?;
    if thrown.is_null() || env.is_instance_of(&thrown, M::MISSING).map_err(jni_fail)? {
        return Ok(None);
    }
    env.throw(thrown).map_err(jni_fail)?;
    Err(JniFail::Jni("the member lookup threw".to_owned()))
}

/// `getReflectedField` / `getReflectedMethod`: the member with the given staticness, or with
/// `is_static` null the instance member, else the static one. Null when there is none, except
/// that a field lookup with an explicit staticness (`keep_error`) throws, as C++ does.
fn reflected<M: Member>(
    env: &mut JNIEnv,
    class: &JClass,
    name: &JString,
    sig: &JString,
    is_static: &JObject,
    keep_error: bool,
) -> Result<jobject, JniFail> {
    if class.is_null() || name.is_null() || sig.is_null() {
        return Err(JniFail::Arg(
            "declaringClass, name and jniSig must not be null".to_owned(),
        ));
    }
    let name = env.get_string(name).map_err(jni_fail)?.to_owned();
    let sig = env.get_string(sig).map_err(jni_fail)?.to_owned();
    if !is_static.is_null() {
        let is_static = env
            .call_method(is_static, "booleanValue", "()Z", &[])
            .and_then(|v| v.z())
            .map_err(jni_fail)?;
        let id = M::id(env, class, &name, &sig, is_static);
        if !M::is_null(id) {
            return Ok(M::reflect(env, class, id, is_static));
        }
        if !keep_error {
            env.exception_clear().map_err(jni_fail)?;
        }
        return Ok(std::ptr::null_mut());
    }
    for is_static in [false, true] {
        if let Some(id) = find::<M>(env, class, &name, &sig, is_static)? {
            return Ok(M::reflect(env, class, id, is_static));
        }
    }
    Ok(std::ptr::null_mut())
}

/// Defines each entry point and the `EXPORTED_REFLECT_JNI` table from one list.
macro_rules! reflect_exports {
    ($( fn $name:ident => $member:ident, keep_error = $keep_error:literal; )*) => {
        $(
            #[no_mangle]
            #[allow(non_snake_case)]
            pub extern "system" fn $name(
                mut env: JNIEnv,
                _class: JClass,
                declaring_class: JClass,
                name: JString,
                jni_sig: JString,
                is_static: JObject,
            ) -> jobject {
                guard_obj(&mut env, |env| {
                    reflected::<$member>(
                        env,
                        &declaring_class,
                        &name,
                        &jni_sig,
                        &is_static,
                        $keep_error,
                    )
                })
            }
        )*

        /// Every JNI symbol exported for `NativeReflect`.
        pub const EXPORTED_REFLECT_JNI: &[&str] = &[$( stringify!($name) ),*];
    };
}

reflect_exports! {
    fn Java_org_luckypray_dexkit_util_NativeReflect_getReflectedField
        => FieldMember, keep_error = true;
    fn Java_org_luckypray_dexkit_util_NativeReflect_getReflectedMethod
        => MethodMember, keep_error = false;
}
