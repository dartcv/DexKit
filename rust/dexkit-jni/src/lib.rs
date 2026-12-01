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

//! JNI library backing `org.luckypray.dexkit.DexKitBridge`.

use std::ffi::c_void;

use jni::sys::{jint, JNI_VERSION_1_6};

pub mod bridge;
mod classloader;
pub mod exceptions;
mod logging;
#[cfg(feature = "internal-metrics")]
pub mod metrics;
#[cfg(feature = "record")]
mod record;
pub mod reflect;

pub use bridge::EXPORTED_JNI;
#[cfg(feature = "internal-metrics")]
pub use metrics::EXPORTED_METRICS_JNI;
pub use reflect::EXPORTED_REFLECT_JNI;

/// Called by the JVM when the library is loaded; sets up logging once.
#[no_mangle]
pub extern "system" fn JNI_OnLoad(_vm: *mut jni::sys::JavaVM, _reserved: *mut c_void) -> jint {
    logging::init();
    JNI_VERSION_1_6
}
