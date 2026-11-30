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

//! `NativeReflect` in a real JVM: the entry points are called by their exported symbol names,
//! so a missing or renamed export does not link. Needs a JDK (`JAVA_HOME`, or `java` on the
//! `PATH`).

use std::sync::OnceLock;

// The rlib holding the symbols below.
use dexkit as _;
use jni::objects::{JClass, JObject, JString};
use jni::sys::jobject;
use jni::{InitArgsBuilder, JNIEnv, JNIVersion, JavaVM};

type Lookup =
    unsafe extern "system" fn(JNIEnv, JClass, JClass, JString, JString, JObject) -> jobject;

#[allow(improper_ctypes)]
extern "system" {
    fn Java_org_luckypray_dexkit_util_NativeReflect_getReflectedField(
        env: JNIEnv,
        this: JClass,
        declaring_class: JClass,
        name: JString,
        jni_sig: JString,
        is_static: JObject,
    ) -> jobject;
    fn Java_org_luckypray_dexkit_util_NativeReflect_getReflectedMethod(
        env: JNIEnv,
        this: JClass,
        declaring_class: JClass,
        name: JString,
        jni_sig: JString,
        is_static: JObject,
    ) -> jobject;
}

/// `class Boom { static int f = Integer.parseInt("x"); static void m() {} }`, built with
/// `javac --release 8 -g:none`: its initializer fails.
const BOOM: &[u8] = &[
    0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34, 0x00, 0x18, 0x0a, 0x00, 0x02, 0x00, 0x03, 0x07,
    0x00, 0x04, 0x0c, 0x00, 0x05, 0x00, 0x06, 0x01, 0x00, 0x10, 0x6a, 0x61, 0x76, 0x61, 0x2f, 0x6c,
    0x61, 0x6e, 0x67, 0x2f, 0x4f, 0x62, 0x6a, 0x65, 0x63, 0x74, 0x01, 0x00, 0x06, 0x3c, 0x69, 0x6e,
    0x69, 0x74, 0x3e, 0x01, 0x00, 0x03, 0x28, 0x29, 0x56, 0x08, 0x00, 0x08, 0x01, 0x00, 0x01, 0x78,
    0x0a, 0x00, 0x0a, 0x00, 0x0b, 0x07, 0x00, 0x0c, 0x0c, 0x00, 0x0d, 0x00, 0x0e, 0x01, 0x00, 0x11,
    0x6a, 0x61, 0x76, 0x61, 0x2f, 0x6c, 0x61, 0x6e, 0x67, 0x2f, 0x49, 0x6e, 0x74, 0x65, 0x67, 0x65,
    0x72, 0x01, 0x00, 0x08, 0x70, 0x61, 0x72, 0x73, 0x65, 0x49, 0x6e, 0x74, 0x01, 0x00, 0x15, 0x28,
    0x4c, 0x6a, 0x61, 0x76, 0x61, 0x2f, 0x6c, 0x61, 0x6e, 0x67, 0x2f, 0x53, 0x74, 0x72, 0x69, 0x6e,
    0x67, 0x3b, 0x29, 0x49, 0x09, 0x00, 0x10, 0x00, 0x11, 0x07, 0x00, 0x12, 0x0c, 0x00, 0x13, 0x00,
    0x14, 0x01, 0x00, 0x04, 0x42, 0x6f, 0x6f, 0x6d, 0x01, 0x00, 0x01, 0x66, 0x01, 0x00, 0x01, 0x49,
    0x01, 0x00, 0x04, 0x43, 0x6f, 0x64, 0x65, 0x01, 0x00, 0x01, 0x6d, 0x01, 0x00, 0x08, 0x3c, 0x63,
    0x6c, 0x69, 0x6e, 0x69, 0x74, 0x3e, 0x00, 0x20, 0x00, 0x10, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x08, 0x00, 0x13, 0x00, 0x14, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06,
    0x00, 0x01, 0x00, 0x15, 0x00, 0x00, 0x00, 0x11, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05,
    0x2a, 0xb7, 0x00, 0x01, 0xb1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x16, 0x00, 0x06, 0x00,
    0x01, 0x00, 0x15, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xb1,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x17, 0x00, 0x06, 0x00, 0x01, 0x00, 0x15, 0x00, 0x00,
    0x00, 0x15, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x12, 0x07, 0xb8, 0x00, 0x09, 0xb3,
    0x00, 0x0f, 0xb1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// The one JVM a process may have.
fn vm() -> &'static JavaVM {
    static VM: OnceLock<JavaVM> = OnceLock::new();
    VM.get_or_init(|| {
        let args = InitArgsBuilder::new()
            .version(JNIVersion::V8)
            .option("-Xcheck:jni")
            .build()
            .expect("JVM arguments");
        JavaVM::new(args).expect("a JVM: set JAVA_HOME or put `java` on the PATH")
    })
}

/// What a lookup did: `Found` is the `toString()` of the member, `Threw` the exception class.
#[derive(Debug, PartialEq)]
enum Outcome {
    Found(String),
    Null,
    Threw(String),
}

fn found(s: &str) -> Outcome {
    Outcome::Found(s.to_owned())
}

fn threw(s: &str) -> Outcome {
    Outcome::Threw(s.to_owned())
}

fn to_string(env: &mut JNIEnv, obj: &JObject) -> String {
    let s = env
        .call_method(obj, "toString", "()Ljava/lang/String;", &[])
        .and_then(|v| v.l())
        .expect("toString");
    env.get_string(&JString::from(s)).expect("a string").into()
}

fn class_name(env: &mut JNIEnv, obj: &JObject) -> String {
    let class = env.get_object_class(obj).expect("class");
    to_string(env, &class).replace("class ", "")
}

fn look_up(
    env: &mut JNIEnv,
    f: Lookup,
    class: &JClass,
    name: &str,
    sig: &str,
    is_static: Option<bool>,
) -> Outcome {
    let boxed = match is_static {
        None => JObject::null(),
        Some(v) => env
            .call_static_method(
                "java/lang/Boolean",
                "valueOf",
                "(Z)Ljava/lang/Boolean;",
                &[v.into()],
            )
            .and_then(|v| v.l())
            .expect("boxes"),
    };
    let name = env.new_string(name).expect("name");
    let sig = env.new_string(sig).expect("sig");
    // SAFETY: the pointers and references come from the live JNIEnv of this thread and stay
    // valid for the call; the copies are not used as owners.
    let raw = unsafe {
        f(
            env.unsafe_clone(),
            JClass::from_raw(std::ptr::null_mut()),
            JClass::from_raw(class.as_raw()),
            name,
            sig,
            boxed,
        )
    };
    if env.exception_check().expect("check") {
        let thrown = env.exception_occurred().expect("pending");
        env.exception_clear().expect("clears");
        assert!(raw.is_null(), "a result and an exception");
        return Outcome::Threw(class_name(env, &thrown));
    }
    if raw.is_null() {
        return Outcome::Null;
    }
    // SAFETY: a local reference the call just returned.
    let member = unsafe { JObject::from_raw(raw) };
    Outcome::Found(to_string(env, &member))
}

#[test]
fn fields() {
    let f = Java_org_luckypray_dexkit_util_NativeReflect_getReflectedField;
    let mut env = vm().attach_current_thread().expect("attaches");
    let string = env.find_class("java/lang/String").expect("String");
    let list = env.find_class("java/util/ArrayList").expect("ArrayList");
    let (order, order_sig) = ("CASE_INSENSITIVE_ORDER", "Ljava/util/Comparator;");
    let value = found("private final byte[] java.lang.String.value");
    let comparator =
        found("public static final java.util.Comparator java.lang.String.CASE_INSENSITIVE_ORDER");
    let missing = "java.lang.NoSuchFieldError";
    for (class, name, sig, is_static, want) in [
        (&string, "value", "[B", None, value),
        (
            &string,
            "value",
            "[B",
            Some(false),
            found("private final byte[] java.lang.String.value"),
        ),
        (&string, order, order_sig, None, comparator),
        (
            &string,
            order,
            order_sig,
            Some(true),
            found(
                "public static final java.util.Comparator java.lang.String.CASE_INSENSITIVE_ORDER",
            ),
        ),
        // Inherited.
        (
            &list,
            "modCount",
            "I",
            None,
            found("protected transient int java.util.AbstractList.modCount"),
        ),
        // Missing: null when looked up both ways, the error when told which way.
        (&string, "nope", "I", None, Outcome::Null),
        (&string, "value", "I", None, Outcome::Null),
        (&string, "nope", "I", Some(false), threw(missing)),
        (&string, "nope", "I", Some(true), threw(missing)),
        (&string, "value", "[B", Some(true), threw(missing)),
        (&string, order, order_sig, Some(false), threw(missing)),
    ] {
        let got = look_up(&mut env, f, class, name, sig, is_static);
        assert_eq!(got, want, "{name}{sig} is_static={is_static:?}");
    }
}

#[test]
fn methods() {
    let m = Java_org_luckypray_dexkit_util_NativeReflect_getReflectedMethod;
    let mut env = vm().attach_current_thread().expect("attaches");
    let string = env.find_class("java/lang/String").expect("String");
    let list = env.find_class("java/util/ArrayList").expect("ArrayList");
    let sub = "(I)Ljava/lang/String;";
    let substring = "public java.lang.String java.lang.String.substring(int)";
    let value_of = "public static java.lang.String java.lang.String.valueOf(int)";
    for (class, name, sig, is_static, want) in [
        (&string, "substring", sub, None, found(substring)),
        (&string, "substring", sub, Some(false), found(substring)),
        (&string, "valueOf", sub, None, found(value_of)),
        (&string, "valueOf", sub, Some(true), found(value_of)),
        (
            &string,
            "<init>",
            "([C)V",
            Some(false),
            found("public java.lang.String(char[])"),
        ),
        // Inherited.
        (
            &list,
            "containsAll",
            "(Ljava/util/Collection;)Z",
            None,
            found("public boolean java.util.AbstractCollection.containsAll(java.util.Collection)"),
        ),
        // Missing: always null, unlike a field.
        (&string, "nope", "()V", None, Outcome::Null),
        (&string, "substring", "(J)V", None, Outcome::Null),
        (&string, "nope", "()V", Some(false), Outcome::Null),
        (&string, "nope", "()V", Some(true), Outcome::Null),
        (&string, "substring", sub, Some(true), Outcome::Null),
        (&string, "valueOf", sub, Some(false), Outcome::Null),
    ] {
        let got = look_up(&mut env, m, class, name, sig, is_static);
        assert_eq!(got, want, "{name}{sig} is_static={is_static:?}");
    }
}

/// An error other than "no such member" is not swallowed by the search for the other kind.
#[test]
fn a_failing_class_initializer_throws() {
    let mut env = vm().attach_current_thread().expect("attaches");
    let loader = env
        .call_static_method(
            "java/lang/ClassLoader",
            "getSystemClassLoader",
            "()Ljava/lang/ClassLoader;",
            &[],
        )
        .and_then(|v| v.l())
        .expect("loader");
    let boom = env.define_class("Boom", &loader, BOOM).expect("defines");
    let f = Java_org_luckypray_dexkit_util_NativeReflect_getReflectedField;
    let m = Java_org_luckypray_dexkit_util_NativeReflect_getReflectedMethod;
    assert_eq!(
        look_up(&mut env, f, &boom, "f", "I", None),
        threw("java.lang.ExceptionInInitializerError")
    );
    assert_eq!(
        look_up(&mut env, m, &boom, "m", "()V", None),
        threw("java.lang.NoClassDefFoundError")
    );
}

#[test]
fn null_arguments_throw() {
    let mut env = vm().attach_current_thread().expect("attaches");
    for f in [
        Java_org_luckypray_dexkit_util_NativeReflect_getReflectedField as Lookup,
        Java_org_luckypray_dexkit_util_NativeReflect_getReflectedMethod as Lookup,
    ] {
        let no_class = JClass::from(JObject::null());
        assert_eq!(
            look_up(&mut env, f, &no_class, "x", "I", None),
            threw("java.lang.IllegalArgumentException")
        );
    }
}
