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

//! Native Rust-side exception mapping for the JNI boundary.

use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};

use dexkit_core::error::Error;
use flatbuffers::{Follow, Verifiable};
use jni::JNIEnv;

const ILLEGAL_STATE: &str = "java/lang/IllegalStateException";
const ILLEGAL_ARGUMENT: &str = "java/lang/IllegalArgumentException";
const RUNTIME: &str = "java/lang/RuntimeException";

/// Everything that can go wrong inside a JNI entry point.
#[derive(Debug)]
pub enum JniFail {
    /// A core error; thrown as `IllegalStateException` with the C++ message.
    Core(Error),
    /// An invalid native state; thrown as `IllegalStateException`.
    State(&'static str),
    /// Like [`JniFail::State`] with a message built at run time.
    StateMsg(String),
    /// An invalid argument or malformed query; thrown as `IllegalArgumentException`.
    Arg(String),
    /// A failed JNI call; thrown as `RuntimeException` unless an exception is
    /// already pending, which then takes precedence.
    Jni(String),
    /// A caught panic; thrown as `RuntimeException`.
    Panic(String),
}

/// Converts a failed JNI call into a [`JniFail`].
pub fn jni_fail(e: jni::errors::Error) -> JniFail {
    JniFail::Jni(e.to_string())
}

impl From<Error> for JniFail {
    fn from(e: Error) -> Self {
        JniFail::Core(e)
    }
}

impl JniFail {
    fn class_and_message(&self) -> (&'static str, &str) {
        match self {
            JniFail::Core(e) => (ILLEGAL_STATE, e.message()),
            JniFail::State(m) => (ILLEGAL_STATE, m),
            JniFail::StateMsg(m) => (ILLEGAL_STATE, m),
            JniFail::Arg(m) => (ILLEGAL_ARGUMENT, m),
            JniFail::Jni(m) | JniFail::Panic(m) => (RUNTIME, m),
        }
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "native panic".to_owned()
    }
}

fn throw(env: &mut JNIEnv, fail: &JniFail) {
    // An exception that is already pending (for example thrown by a JNI call
    // that failed) takes precedence; throwing another one would be an error.
    if env.exception_check().unwrap_or(true) {
        return;
    }
    let (class, message) = fail.class_and_message();
    if let Err(e) = env.throw_new(class, message) {
        log::error!("failed to throw {class}: {e}");
    }
}

/// Runs `f`, converting every failure and panic into a pending Java exception
/// and returning `R::default()` in that case.
pub fn guard<R: Default>(env: &mut JNIEnv, f: impl FnOnce(&mut JNIEnv) -> Result<R, JniFail>) -> R {
    let outcome = catch_unwind(AssertUnwindSafe(|| f(&mut *env)));
    let fail = match outcome {
        Ok(Ok(v)) => return v,
        Ok(Err(fail)) => fail,
        Err(payload) => {
            let message = panic_message(payload.as_ref());
            log::error!("panic in JNI entry point: {message}");
            JniFail::Panic(message)
        }
    };
    throw(env, &fail);
    R::default()
}

/// Like [`guard`] for entry points returning a raw JNI object reference; a
/// failure yields a null reference.
pub fn guard_obj<T>(
    env: &mut JNIEnv,
    f: impl FnOnce(&mut JNIEnv) -> Result<*mut T, JniFail>,
) -> *mut T {
    guard(env, |env| f(env).map(Some)).unwrap_or(std::ptr::null_mut())
}

/// Verifies `bytes` as a FlatBuffers root of type `T` and returns its accessor.
///
/// The default verifier options (`max_depth` 64 nested tables) also bound how deep the query
/// matchers can nest from Java: every matcher level is at least one table, so a verified
/// query stays far below `MAX_MATCHER_DEPTH` (256), whose stack use the matcher stack tests
/// measured. Raising `max_depth` here requires re-measuring the matcher stack
/// (`dexkit-core/src/matcher/stack_tests.rs`) against the worker stacks.
pub fn verify_root<'a, T>(bytes: &'a [u8]) -> Result<T::Inner, JniFail>
where
    T: Follow<'a> + Verifiable + 'a,
{
    flatbuffers::root::<T>(bytes).map_err(|e| JniFail::Arg(format!("invalid query buffer: {e}")))
}

#[cfg(test)]
mod tests {
    use dexkit_core::schema::FindClass;

    use super::*;

    #[test]
    fn garbage_query_bytes_throw_iae() {
        let r = verify_root::<FindClass>(&[0xff; 7]);
        assert!(matches!(r, Err(JniFail::Arg(_))));
    }

    #[test]
    fn fail_kinds_map_to_exception_classes() {
        let cases = [
            (
                JniFail::Core(Error::InvalidDexFile),
                ILLEGAL_STATE,
                "Invalid DEX file",
            ),
            (
                JniFail::State("not implemented"),
                ILLEGAL_STATE,
                "not implemented",
            ),
            (JniFail::StateMsg("owned".into()), ILLEGAL_STATE, "owned"),
            (JniFail::Arg("bad".into()), ILLEGAL_ARGUMENT, "bad"),
            (JniFail::Jni("jni".into()), RUNTIME, "jni"),
            (JniFail::Panic("boom".into()), RUNTIME, "boom"),
        ];
        for (fail, class, msg) in cases {
            assert_eq!(fail.class_and_message(), (class, msg));
        }
    }

    #[test]
    fn panic_payloads_are_rendered() {
        let s = catch_unwind(|| panic!("static")).unwrap_err();
        assert_eq!(panic_message(s.as_ref()), "static");
        let s = catch_unwind(|| panic!("{}", String::from("owned"))).unwrap_err();
        assert_eq!(panic_message(s.as_ref()), "owned");
        let s = catch_unwind(|| std::panic::panic_any(5_u32)).unwrap_err();
        assert_eq!(panic_message(s.as_ref()), "native panic");
    }
}
