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

//! `nativeInitDexKitByClassLoader`: reads the ART dex cookies of a
//! `BaseDexClassLoader` and loads the in-memory dex images, falling back to
//! the file path (`DexFile.mFileName`) when memory images are unusable.
//!
//! This is a 1:1 port of the `__ANDROID__` block of `native-bridge.cpp` (see `bridge.rs`). The
//! C++ desktop build does not compile that block at all (the JNI symbol is
//! missing there, and `DexKitBridge.create(ClassLoader, Boolean)` fails with
//! "This method requires Android runtime" before reaching it), so the desktop
//! build here exports a stub that returns 0.

// The pure helpers below are exercised by unit tests on every platform but only
// used by the Android implementation.
#![cfg_attr(not(target_os = "android"), allow(dead_code))]

use std::ffi::c_void;

use dexkit_core::dex::header::Header;

/// `alignof(dex::Header)`: the header holds only `u1` arrays and `u4` fields.
const DEX_HEADER_ALIGN: usize = 4;

/// The C++ `DexFile` struct ART's `DexFile*` is cast to. The leading pointer is
/// the vtable pointer of the C++ `virtual ~DexFile()`.
#[repr(C)]
struct ArtDexFile {
    #[allow(dead_code)] // only fixes the offsets of the fields after it
    vtable: *const c_void,
    begin: *const u8,
    size: usize,
}

/// `IsCompactDexFile`: the magic starts with `cdex`.
fn is_compact_dex(header: &[u8]) -> bool {
    header.starts_with(b"cdex")
}

/// The container `[ptr - container_off, ptr - container_off + container_size)`
/// of a dex image at `image`, or `None` when the dex does not fit in it
/// (`"Invalid DEX container bounds"` in C++).
fn container_of(image: *const u8, header: &Header) -> Option<(*const u8, usize)> {
    let container_size = header.container_size();
    let container_offset = header.container_off();
    if container_offset > container_size || header.file_size > container_size - container_offset {
        return None;
    }
    // The container start is only an identity key and the base of the image,
    // and is not proven to be inside one allocation here: do not use `sub`.
    Some((
        image.wrapping_sub(container_offset as usize),
        container_size as usize,
    ))
}

#[cfg(not(target_os = "android"))]
pub fn init_by_class_loader(
    _env: &mut jni::JNIEnv,
    _class_loader: &jni::objects::JObject,
    _use_memory_dex_file: bool,
) -> Result<jni::sys::jlong, crate::exceptions::JniFail> {
    Ok(0)
}

#[cfg(target_os = "android")]
pub use android::init_by_class_loader;

#[cfg(target_os = "android")]
mod android {
    use std::collections::HashSet;
    use std::mem::offset_of;
    use std::path::Path;
    use std::ptr;
    use std::sync::{Arc, OnceLock};

    use dexkit_core::mmap::{BorrowedImage, Image};
    use dexkit_core::DexKit;
    use jni::errors::{Error as JniError, JniError as JniCode};
    use jni::objects::{JFieldID, JLongArray, JObject, JObjectArray, JString};
    use jni::signature::ReturnType;
    use jni::sys::{jlong, jobject};
    use jni::{JNIEnv, JavaVM};

    use dexkit_core::dex::header::HEADER_V41_SIZE;

    use super::{container_of, is_compact_dex, ArtDexFile, Header, DEX_HEADER_ALIGN};
    use crate::bridge::register;
    use crate::exceptions::{jni_fail, JniFail};

    /// Cached `jfieldID`s (the C++ statics set by `init`).
    struct Fields {
        path_list: JFieldID,
        elements: JFieldID,
        dex_file: JFieldID,
        cookie: JFieldID,
        file_name: JFieldID,
    }

    static FIELDS: OnceLock<Fields> = OnceLock::new();

    /// `init`: resolves the field IDs once. Unlike C++, a failed lookup is
    /// reported (its pending exception propagates) instead of being used.
    fn init(env: &mut JNIEnv) -> Result<&'static Fields, JniFail> {
        if let Some(fields) = FIELDS.get() {
            return Ok(fields);
        }
        let dex_class_loader = env
            .find_class("dalvik/system/BaseDexClassLoader")
            .map_err(jni_fail)?;
        let path_list = env
            .get_field_id(&dex_class_loader, "pathList", "Ldalvik/system/DexPathList;")
            .map_err(jni_fail)?;
        let dex_path_list = env
            .find_class("dalvik/system/DexPathList")
            .map_err(jni_fail)?;
        let elements = env
            .get_field_id(
                &dex_path_list,
                "dexElements",
                "[Ldalvik/system/DexPathList$Element;",
            )
            .map_err(jni_fail)?;
        let element = env
            .find_class("dalvik/system/DexPathList$Element")
            .map_err(jni_fail)?;
        let dex_file = env
            .get_field_id(&element, "dexFile", "Ldalvik/system/DexFile;")
            .map_err(jni_fail)?;
        let dex_file_class = env.find_class("dalvik/system/DexFile").map_err(jni_fail)?;
        let cookie = env
            .get_field_id(&dex_file_class, "mCookie", "Ljava/lang/Object;")
            .map_err(jni_fail)?;
        let file_name = env
            .get_field_id(&dex_file_class, "mFileName", "Ljava/lang/String;")
            .map_err(jni_fail)?;
        Ok(FIELDS.get_or_init(|| Fields {
            path_list,
            elements,
            dex_file,
            cookie,
            file_name,
        }))
    }

    /// `CheckPoint`: asks the kernel to read 8 bytes at `addr`; `write` to an
    /// eventfd fails with `EFAULT` instead of crashing when they are unmapped.
    fn check_point(addr: *const libc::c_void) -> bool {
        // SAFETY: `eventfd` has no memory preconditions.
        let fd = unsafe { libc::eventfd(0, 0) };
        if fd < 0 {
            log::error!("eventfd failed: {}", std::io::Error::last_os_error());
            return false;
        }
        // SAFETY: `write` only reads `addr..addr + 8` inside the kernel, which
        // reports unreadable memory as an error rather than faulting.
        let written = unsafe { libc::write(fd, addr, 8) };
        // SAFETY: `fd` is the descriptor opened above and is closed once.
        unsafe { libc::close(fd) };
        written >= 0
    }

    /// Each borrowed image retains both the loader and the exact Java DexFile.
    /// No `JNIEnv` is kept: the final image may be released on another thread.
    struct CookieDexOwner {
        vm: JavaVM,
        loader: jobject,
        dex_file: jobject,
    }

    // SAFETY: a JNI global reference is valid on every thread, and the raw
    // pointers are only used to delete it from `drop`.
    unsafe impl Send for CookieDexOwner {}
    // SAFETY: see the `Send` impl; the fields are never mutated after creation.
    unsafe impl Sync for CookieDexOwner {}

    fn new_global_ref(env: &mut JNIEnv, obj: &JObject) -> jobject {
        let raw = env.get_raw();
        // SAFETY: `raw` is the live JNIEnv of this thread and `obj` is a valid
        // reference; `NewGlobalRef` is a mandatory JNI function table entry.
        unsafe {
            match (**raw).NewGlobalRef {
                Some(f) => f(raw, obj.as_raw()),
                None => ptr::null_mut(),
            }
        }
    }

    impl CookieDexOwner {
        /// `CookieDexOwner::Create`. `Ok(None)` is C++'s `return {}` without a
        /// new exception of ours (a failed `NewGlobalRef` leaves the VM's own
        /// OutOfMemoryError pending).
        fn create(
            env: &mut JNIEnv,
            loader: &JObject,
            dex_file: &JObject,
        ) -> Result<Option<Arc<CookieDexOwner>>, JniFail> {
            let Ok(vm) = env.get_java_vm() else {
                return Err(JniFail::State("Cannot retain cookie DEX owner"));
            };
            // Filled step by step so that `drop` releases what was created.
            let mut owner = CookieDexOwner {
                vm,
                loader: ptr::null_mut(),
                dex_file: ptr::null_mut(),
            };
            owner.loader = new_global_ref(env, loader);
            if owner.loader.is_null() {
                return Ok(None);
            }
            owner.dex_file = new_global_ref(env, dex_file);
            if owner.dex_file.is_null() {
                return Ok(None);
            }
            Ok(Some(Arc::new(owner)))
        }

        fn delete_refs(&self, env: &mut JNIEnv) {
            let raw = env.get_raw();
            // SAFETY: `raw` is the live JNIEnv of this thread; both objects are
            // global references created by `new_global_ref` and deleted once.
            unsafe {
                if let Some(delete) = (**raw).DeleteGlobalRef {
                    if !self.dex_file.is_null() {
                        delete(raw, self.dex_file);
                    }
                    if !self.loader.is_null() {
                        delete(raw, self.loader);
                    }
                }
            }
        }
    }

    impl Drop for CookieDexOwner {
        fn drop(&mut self) {
            if self.loader.is_null() && self.dex_file.is_null() {
                return;
            }
            match self.vm.get_env() {
                Ok(mut env) => self.delete_refs(&mut env),
                Err(JniError::JniCall(JniCode::ThreadDetached)) => {
                    // Detaches again when the guard drops.
                    if let Ok(mut guard) = self.vm.attach_current_thread() {
                        self.delete_refs(&mut guard);
                    }
                }
                Err(_) => {}
            }
        }
    }

    /// One element's outcome: keep scanning, or give up with 0 (a Java
    /// exception is already pending).
    enum Step {
        Next,
        Abort,
    }

    /// Error type of the per-element local frame; any JNI error is
    /// reported like [`jni_fail`].
    struct FrameFail(JniFail);

    impl From<JniError> for FrameFail {
        fn from(e: JniError) -> Self {
            FrameFail(jni_fail(e))
        }
    }

    impl From<JniFail> for FrameFail {
        fn from(e: JniFail) -> Self {
            FrameFail(e)
        }
    }

    fn object_field<'l>(
        env: &mut JNIEnv<'l>,
        obj: &JObject,
        field: JFieldID,
    ) -> Result<JObject<'l>, JniError> {
        env.get_field_unchecked(obj, field, ReturnType::Object)?.l()
    }

    /// A standard dex image found in a cookie: its start and its header.
    struct CookieImage {
        begin: *const u8,
        header: Header,
    }

    /// Probes and filters the cookie entries `1..` into standard dex images.
    /// `None` when a compact dex was met (C++ `has_compact`, images dropped).
    ///
    /// Intentional divergence from C++ (ruling R28: never abort the process).
    /// C++ probes only the first 8 bytes at `DexFile*` and at `begin_`, then
    /// reads `begin_`, `size_`, `file_size` and the whole 0x78-byte header
    /// unprobed. Here every one of those reads is preceded by its own
    /// `check_point` over the exact bytes read (`begin`, `size`, `file_size`
    /// and the last 8 bytes of the header). A failed probe skips that cookie
    /// entry like the other "invalid" branches. A valid cookie behaves exactly
    /// as in C++.
    fn collect_images(dex_files: &[jlong]) -> Option<Vec<CookieImage>> {
        let mut dex_images = Vec::new();
        for (j, &cookie_entry) in dex_files.iter().enumerate().skip(1) {
            let dex_file = cookie_entry as usize as *const u8;
            // Addresses are computed with `wrapping_add`: the memory belongs
            // to no allocation known to Rust, and nothing is read before the
            // probe for it succeeded.
            let begin_addr = dex_file.wrapping_add(offset_of!(ArtDexFile, begin));
            let size_addr = dex_file.wrapping_add(offset_of!(ArtDexFile, size));
            if !check_point(dex_file.cast()) {
                log::debug!("dex_file {j} is invalid");
                continue;
            }
            // Probe (a): the `begin` field itself (not covered by the probe at
            // `dex_file`, which on 64-bit only spans the vtable pointer).
            if !check_point(begin_addr.cast()) {
                log::debug!("dex_file {j} is invalid");
                continue;
            }
            // SAFETY: probe (a) showed that the bytes of the `begin` field
            // (`begin_addr..begin_addr + size_of::<*const u8>()`, within the
            // 8 probed bytes) are readable; the read is unaligned-tolerant.
            let begin = unsafe { ptr::read_unaligned(begin_addr.cast::<*const u8>()) };
            if !check_point(begin.cast()) {
                log::debug!("dex_file {j} is invalid");
                continue;
            }
            // https://cs.android.com/android/_/android/platform/art/+/4b7aef13e87be3e35de747fb10845057f9ddb712
            // in a14-r29+ size_ is unused
            if !(begin as usize).is_multiple_of(DEX_HEADER_ALIGN) {
                log::debug!("dex_file {j} is unaligned");
                continue;
            }
            // Probe (c): the `file_size` field, at offset 32 of the header.
            let file_size_addr = begin.wrapping_add(32);
            if !check_point(file_size_addr.cast()) {
                log::debug!("dex_file {j} is invalid");
                continue;
            }
            // SAFETY: probe (c) showed `file_size_addr..+4` readable, and it
            // is 4-aligned because `begin` is.
            let file_size = unsafe { ptr::read(file_size_addr.cast::<u32>()) };
            if (file_size as usize) < HEADER_V41_SIZE {
                continue;
            }
            // Probe (b): the `size` field (`size_` in C++).
            if !check_point(size_addr.cast()) {
                log::debug!("dex_file {j} is invalid");
                continue;
            }
            // SAFETY: probe (b) showed that the bytes of the `size` field
            // (`size_addr..size_addr + size_of::<usize>()`) are readable.
            let size = unsafe { ptr::read_unaligned(size_addr.cast::<usize>()) };
            if size != 0 && size != file_size as usize {
                // TODO dex verify
                log::debug!("dex_file {j} is invalid");
                continue;
            }
            // Probe (d): the last 8 bytes of the header. Together with the
            // probe at `begin` this covers both ends of the 0x78-byte header,
            // which spans at most two pages, so no page of it is unprobed.
            if !check_point(begin.wrapping_add(HEADER_V41_SIZE - 8).cast()) {
                log::debug!("dex_file {j} is invalid");
                continue;
            }
            // SAFETY: `begin..begin + HEADER_V41_SIZE` is readable: its first
            // 8 bytes were probed at `begin`, its last 8 bytes by probe (d),
            // and a range of this size touches at most those two pages. The
            // dex also declares `file_size >= HEADER_V41_SIZE`.
            let header_bytes = unsafe { std::slice::from_raw_parts(begin, HEADER_V41_SIZE) };
            if is_compact_dex(header_bytes) {
                log::debug!("skip compact dex");
                return None;
            }
            let Some(header) = Header::read(header_bytes) else {
                continue;
            };
            log::debug!("push standard dex file {j}, image size: {file_size}");
            dex_images.push(CookieImage { begin, header });
        }
        Some(dex_images)
    }

    /// `nativeInitDexKitByClassLoader`.
    pub fn init_by_class_loader(
        env: &mut JNIEnv,
        class_loader: &JObject,
        use_memory_dex_file: bool,
    ) -> Result<jlong, JniFail> {
        if class_loader.is_null() {
            return Ok(0);
        }
        let fields = init(env)?;
        let path_list = object_field(env, class_loader, fields.path_list).map_err(jni_fail)?;
        if path_list.is_null() {
            return Ok(0);
        }
        let elements =
            JObjectArray::from(object_field(env, &path_list, fields.elements).map_err(jni_fail)?);
        if elements.is_null() {
            return Ok(0);
        }
        let len = env.get_array_length(&elements).map_err(jni_fail)?;
        log::debug!("elements size -> {len}");
        let kit = DexKit::new();
        let mut dex_containers: HashSet<*const u8> = HashSet::new();
        for i in 0..len {
            let step = env
                .with_local_frame(8, |env| -> Result<Step, FrameFail> {
                    scan_element(
                        env,
                        fields,
                        class_loader,
                        &elements,
                        i,
                        use_memory_dex_file,
                        &kit,
                        &mut dex_containers,
                    )
                })
                .map_err(|FrameFail(fail)| fail)?;
            if matches!(step, Step::Abort) {
                return Ok(0);
            }
        }
        Ok(register(kit))
    }

    /// The body of the C++ per-element loop, run inside a local frame.
    #[allow(clippy::too_many_arguments)]
    fn scan_element(
        env: &mut JNIEnv,
        fields: &Fields,
        class_loader: &JObject,
        elements: &JObjectArray,
        i: i32,
        use_memory_dex_file: bool,
        kit: &DexKit,
        dex_containers: &mut HashSet<*const u8>,
    ) -> Result<Step, FrameFail> {
        let element = env.get_object_array_element(elements, i)?;
        if element.is_null() {
            return Ok(Step::Next);
        }
        let java_dex_file = object_field(env, &element, fields.dex_file)?;
        if java_dex_file.is_null() {
            return Ok(Step::Next);
        }
        let cookie = JLongArray::from(object_field(env, &java_dex_file, fields.cookie)?);
        if cookie.is_null() {
            return Ok(Step::Next);
        }
        let dex_file_length = env.get_array_length(&cookie)?;
        let mut dex_files = vec![0 as jlong; usize::try_from(dex_file_length).unwrap_or(0)];
        // An exception here stays pending: `Abort` returns 0 like C++.
        if env
            .get_long_array_region(&cookie, 0, &mut dex_files)
            .is_err()
            || env.exception_check()?
        {
            return Ok(Step::Abort);
        }
        log::info!("dex_file_length -> {dex_file_length}");
        let mut has_compact = false;
        let mut dex_images = Vec::new();
        if use_memory_dex_file {
            match collect_images(&dex_files) {
                Some(images) => dex_images = images,
                None => has_compact = true,
            }
        }
        if dex_images.is_empty() {
            let file_name_obj = JString::from(object_field(env, &java_dex_file, fields.file_name)?);
            if file_name_obj.is_null() {
                return Ok(Step::Next);
            }
            // Like C++ (`ScopedUtfChars`), an unreadable string returns 0.
            // SAFETY: `mFileName` is declared `Ljava/lang/String;`, so the
            // object is a `java.lang.String`; this is C++'s single
            // `GetStringUTFChars` without the extra `IsInstanceOf` check.
            let Ok(file_name) = (unsafe { env.get_string_unchecked(&file_name_obj) }) else {
                return Ok(Step::Abort);
            };
            let file_name = String::from(file_name);
            if has_compact {
                log::debug!("contains compact dex, use path load: {file_name}");
            } else {
                log::debug!("images is empty, use path load: {file_name}");
            }
            if let Err(e) = kit.add_dex_path(Path::new(&file_name), 0) {
                return Err(FrameFail(JniFail::StateMsg(format!(
                    "{} (dexElements[{i}]: {file_name})",
                    e.message()
                ))));
            }
        } else {
            let Some(owner) = CookieDexOwner::create(env, class_loader, &java_dex_file)? else {
                return Ok(Step::Abort);
            };
            let mut images = Vec::with_capacity(dex_images.len());
            for CookieImage { begin, header } in dex_images {
                let Some((container, container_size)) = container_of(begin, &header) else {
                    return Err(FrameFail(JniFail::State("Invalid DEX container bounds")));
                };
                if !dex_containers.insert(container) {
                    continue;
                }
                // SAFETY: `container..container + container_size` is the ART
                // dex container (bounds checked against this dex's own header
                // by `container_of`). ART keeps it mapped while the class
                // loader and its DexFile are alive and never mutates it, and
                // `owner` holds global references to exactly those two
                // objects, so the memory outlives the image. Its address is
                // fixed by ART, not by `owner`.
                let borrowed = unsafe {
                    BorrowedImage::new(container, container_size, Box::new(Arc::clone(&owner)))
                };
                images.push(Image::Borrowed(borrowed));
            }
            kit.add_images(images).map_err(JniFail::from)?;
        }
        Ok(Step::Next)
    }
}

#[cfg(test)]
mod tests {
    use dexkit_core::dex::header::HEADER_V41_SIZE;

    use super::*;

    fn header_with(file_size: u32, header_size: u32, container: (u32, u32)) -> Header {
        let mut raw = vec![0u8; HEADER_V41_SIZE];
        raw[..8].copy_from_slice(b"dex\n041\0");
        raw[32..36].copy_from_slice(&file_size.to_le_bytes());
        raw[36..40].copy_from_slice(&header_size.to_le_bytes());
        raw[0x70..0x74].copy_from_slice(&container.0.to_le_bytes());
        raw[0x74..0x78].copy_from_slice(&container.1.to_le_bytes());
        Header::read(&raw).expect("header")
    }

    #[test]
    fn art_dex_file_layout_has_vtable_first() {
        let p = std::mem::size_of::<usize>();
        assert_eq!(std::mem::offset_of!(ArtDexFile, begin), p);
        assert_eq!(std::mem::offset_of!(ArtDexFile, size), 2 * p);
    }

    #[test]
    fn compact_dex_magic_is_detected() {
        assert!(is_compact_dex(b"cdex001\0"));
        assert!(!is_compact_dex(b"dex\n039\0"));
        assert!(!is_compact_dex(b"cde"));
    }

    #[test]
    fn container_bounds_follow_the_cpp_checks() {
        let base = 0x1000usize as *const u8;
        // v41 container: this dex at offset 0x200 of a 0x1000 container.
        let ok = header_with(0x300, 0x78, (0x1000, 0x200));
        let (c, size) = container_of(base.wrapping_add(0x200), &ok).expect("fits");
        assert_eq!((c, size), (base, 0x1000));
        // offset beyond the container.
        assert!(container_of(base, &header_with(0x10, 0x78, (0x100, 0x200))).is_none());
        // file extends past the container end.
        assert!(container_of(base, &header_with(0xf01, 0x78, (0x1000, 0x100))).is_none());
        // pre-v41: container is the file itself.
        let (c, size) = container_of(base, &header_with(0x500, 0x70, (7, 7))).expect("plain");
        assert_eq!((c, size), (base, 0x500));
    }
}
