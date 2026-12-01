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

//! `CppBackend`: the C++ core, driven through the C shim in `cpp/shim.h`.

use std::ffi::{c_char, c_int, c_void, CString};
use std::fmt;
use std::path::Path;

use crate::backend::{Backend, DexItemInfo, Op};

#[repr(C)]
struct DkDexInfo {
    dex_id: u32,
    image_len: usize,
    image_hash: u64,
    header_off: usize,
    file_size: u32,
    string_count: u32,
    type_count: u32,
    proto_count: u32,
    field_count: u32,
    method_count: u32,
    class_def_count: u32,
}

#[repr(C)]
struct DkBuf {
    data: *mut u8,
    len: usize,
}

#[repr(C)]
struct DkResult {
    owner: *mut c_void,
    data: *const u8,
    len: usize,
}

extern "C" {
    fn dk_create_path(path: *const c_char) -> *mut c_void;
    fn dk_open_path(path: *const c_char, error: *mut c_int) -> *mut c_void;
    fn dk_export(dk: *mut c_void, dir: *const c_char) -> c_int;
    fn dk_open_bytes(
        images: *const *const u8,
        lens: *const usize,
        count: usize,
        error: *mut c_int,
    ) -> *mut c_void;
    fn dk_dex_info_at(dk: *mut c_void, index: c_int, out: *mut DkDexInfo) -> c_int;
    fn dk_release(dk: *mut c_void);
    fn dk_dex_num(dk: *mut c_void) -> c_int;
    fn dk_query(
        dk: *mut c_void,
        kind: c_int,
        input: *const u8,
        len: usize,
        out: *mut DkBuf,
    ) -> c_int;
    fn dk_free(buf: *mut DkBuf);
    fn dk_set_thread_num(dk: *mut c_void, num: c_int);
    fn dk_init_full_cache(dk: *mut c_void) -> c_int;
    fn dk_threads(dk: *mut c_void, thread_num: *mut u32, pool_threads: *mut u32);
    fn dk_open_path_on(path: *const c_char, threads: c_int, error: *mut c_int) -> *mut c_void;
    fn dk_run(
        dk: *mut c_void,
        kind: c_int,
        input: *const u8,
        len: usize,
        out: *mut DkResult,
    ) -> c_int;
    fn dk_result_free(result: *mut DkResult);
    fn dk_is_warm(dk: *mut c_void) -> c_int;
    fn dk_verify(kind: c_int, input: *const u8, len: usize) -> c_int;
    fn dk_analyze(kind: c_int, input: *const u8, len: usize, declared: *mut DkBuf) -> u32;
}

const DK_OK: c_int = 0;
const DK_NULL: c_int = 1;

/// A failed call into the C++ core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CppError {
    /// The shim does not know the kind.
    BadKind,
    /// The input is malformed for the operation (e.g. an id list that is not a multiple of 8).
    BadInput,
    /// The query buffer is rejected by the C++ FlatBuffers verifier.
    Unverified,
    /// The C++ core threw.
    Exception,
}

impl fmt::Display for CppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CppError::BadKind => "unknown operation kind",
            CppError::BadInput => "malformed input for the operation",
            CppError::Unverified => "query buffer rejected by the C++ FlatBuffers verifier",
            CppError::Exception => "the C++ core threw an exception",
        })
    }
}

impl std::error::Error for CppError {}

pub(crate) fn status_to_error(status: c_int) -> CppError {
    match status {
        -1 => CppError::BadKind,
        -2 => CppError::BadInput,
        -3 => CppError::Unverified,
        _ => CppError::Exception,
    }
}

/// The C++ `dexkit::DexKit`, opened on one APK or dex file.
pub struct CppBackend {
    handle: *mut c_void,
}

// SAFETY: `dexkit::DexKit` is the object the JNI bridge shares between Java threads: every
// query path takes its internal locks, and the handle is only freed by `Drop`, which needs
// exclusive ownership.
unsafe impl Send for CppBackend {}
// SAFETY: see `Send`; concurrent queries are supported by the C++ core.
unsafe impl Sync for CppBackend {}

impl CppBackend {
    /// The `dexkit::DexKit` the shim entry points of `cpp_strings` operate on.
    pub(crate) fn raw_handle(&self) -> *mut c_void {
        self.handle
    }

    /// Opens an APK or dex file, panicking with the path on failure.
    pub fn open(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref();
        Self::try_open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
    }

    pub fn try_open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let c_path = CString::new(path.to_string_lossy().into_owned())
            .map_err(|_| "path contains a NUL byte".to_owned())?;
        // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call.
        let handle = unsafe { dk_create_path(c_path.as_ptr()) };
        if handle.is_null() {
            Err("the C++ core could not open it".to_owned())
        } else {
            Ok(Self { handle })
        }
    }

    /// Opens an APK or dex file and returns the `dexkit::Error` code of a failed load (`-1` when
    /// the core threw) instead of a message.
    pub fn open_status(path: impl AsRef<Path>) -> Result<Self, i32> {
        let Ok(c_path) = CString::new(path.as_ref().to_string_lossy().into_owned()) else {
            return Err(-1);
        };
        let mut error: c_int = 0;
        // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call, and `error`
        // is a valid out parameter.
        let handle = unsafe { dk_open_path(c_path.as_ptr(), &mut error) };
        if handle.is_null() {
            Err(error)
        } else {
            Ok(Self { handle })
        }
    }

    /// Loads in-memory images like `nativeInitDexKitByBytesArray` (copied, then `AddImage`), and
    /// returns the `dexkit::Error` code of a failed load (`-1` when the core threw).
    pub fn open_images(images: &[&[u8]]) -> Result<Self, i32> {
        let ptrs: Vec<*const u8> = images.iter().map(|i| i.as_ptr()).collect();
        let lens: Vec<usize> = images.iter().map(|i| i.len()).collect();
        let mut error: c_int = 0;
        // SAFETY: `ptrs` and `lens` hold `images.len()` valid entries, each pointer is valid for
        // its length for the duration of the call (the shim copies the bytes), and `error` is a
        // valid out parameter.
        let handle =
            unsafe { dk_open_bytes(ptrs.as_ptr(), lens.as_ptr(), images.len(), &mut error) };
        if handle.is_null() {
            Err(error)
        } else {
            Ok(Self { handle })
        }
    }

    /// Opens an APK or dex file with `threads` threads for the engine and for the loading itself,
    /// and returns the `dexkit::Error` code of a failed load (`-1` when the core threw).
    pub fn open_on(path: impl AsRef<Path>, threads: u32) -> Result<Self, i32> {
        assert!(threads > 0, "threadNum must be > 0");
        let Ok(c_path) = CString::new(path.as_ref().to_string_lossy().into_owned()) else {
            return Err(-1);
        };
        let threads = c_int::try_from(threads).expect("thread count fits in a C int");
        let mut error: c_int = 0;
        // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call, and `error`
        // is a valid out parameter.
        let handle = unsafe { dk_open_path_on(c_path.as_ptr(), threads, &mut error) };
        if handle.is_null() {
            Err(error)
        } else {
            Ok(Self { handle })
        }
    }

    /// Runs `query` like the JNI bridge does, without copying its bytes or its result: see
    /// `dk_run`.
    pub fn run(&self, query: &CppQuery) -> Result<CppResult, CppError> {
        // SAFETY: the input is aligned, and was verified when `query` was made.
        unsafe { self.run_on(query.op, query.words.as_ptr(), query.len) }
    }

    /// Runs the getter `op` (`GetCallMethods` or `GetInvokeMethods`) like [`CppBackend::run`].
    pub fn run_id(&self, op: Op, id: i64) -> Result<CppResult, CppError> {
        if !matches!(op, Op::GetCallMethods | Op::GetInvokeMethods) {
            return Err(CppError::BadKind);
        }
        let word = id as u64;
        // SAFETY: `word` is the aligned id, and these getters take nothing else.
        unsafe { self.run_on(op, &word, 8) }
    }

    /// # Safety
    /// `words` must hold `len` bytes of valid input for `op` (see `dk_run`).
    unsafe fn run_on(&self, op: Op, words: *const u64, len: usize) -> Result<CppResult, CppError> {
        let mut out = DkResult {
            owner: std::ptr::null_mut(),
            data: std::ptr::null(),
            len: 0,
        };
        // SAFETY: `handle` is live, the input is valid as the caller says, and `out` is a valid
        // out parameter that the shim initialises.
        let status = unsafe { dk_run(self.handle, op.kind(), words.cast(), len, &mut out) };
        match status {
            DK_OK => Ok(CppResult(out)),
            other => Err(status_to_error(other)),
        }
    }

    /// Whether every table is built. Needs exclusive access, as no query may be running.
    pub fn is_warm(&mut self) -> bool {
        // SAFETY: `handle` is live and nothing else uses the engine.
        unsafe { dk_is_warm(self.handle) == 1 }
    }

    /// `DexKit::ExportDexFile`: the `dexkit::Error` code of a failure (`-1` when the core threw).
    pub fn export_dex_file(&self, dir: &str) -> Result<(), i32> {
        let c_dir = CString::new(dir).map_err(|_| -1)?;
        // SAFETY: `handle` is live and `c_dir` is a valid NUL-terminated string.
        match unsafe { dk_export(self.handle, c_dir.as_ptr()) } {
            0 => Ok(()),
            code => Err(code),
        }
    }

    /// The set thread number, and the number of workers of the shared query pool: 0 until a query
    /// needed one.
    pub fn threads(&self) -> (u32, u32) {
        let (mut thread_num, mut pool) = (0, 0);
        // SAFETY: `handle` is live and both are valid out parameters.
        unsafe { dk_threads(self.handle, &mut thread_num, &mut pool) };
        (thread_num, pool)
    }

    /// Like [`Backend::query`], but reports a failed call instead of panicking.
    pub fn try_query(&self, op: Op, input: &[u8]) -> Result<Vec<u8>, CppError> {
        let mut out = DkBuf {
            data: std::ptr::null_mut(),
            len: 0,
        };
        // SAFETY: `handle` is live (owned by `self`), `input` is a valid slice for `len`
        // bytes, and `out` is a valid out parameter that the shim initialises.
        let status = unsafe {
            dk_query(
                self.handle,
                op.kind(),
                input.as_ptr(),
                input.len(),
                &mut out,
            )
        };
        match status {
            DK_OK => {
                // SAFETY: on DK_OK the shim returns `len` initialised bytes at `data`
                // (`data` is non-null even for `len == 0`).
                let bytes = unsafe { std::slice::from_raw_parts(out.data, out.len) }.to_vec();
                // SAFETY: `out` was filled by `dk_query` and is freed exactly once.
                unsafe { dk_free(&mut out) };
                Ok(bytes)
            }
            DK_NULL => Ok(Vec::new()),
            other => Err(status_to_error(other)),
        }
    }
}

impl Backend for CppBackend {
    fn set_thread_num(&self, n: u32) {
        assert!(n > 0, "threadNum must be > 0");
        let n = c_int::try_from(n).expect("thread count fits in a C int");
        // SAFETY: `handle` is live; `SetThreadNum` stores an atomic and resets the shared scheduler
        // under the core's own executor lock, which queries also take.
        unsafe { dk_set_thread_num(self.handle, n) };
    }

    fn init_full_cache(&self) {
        // SAFETY: `handle` is live; `InitFullCache` runs as a query does, under the core's locks.
        let status = unsafe { dk_init_full_cache(self.handle) };
        assert_eq!(status, 0, "InitFullCache");
    }

    fn dex_num(&self) -> usize {
        // SAFETY: `handle` is live.
        let n = unsafe { dk_dex_num(self.handle) };
        usize::try_from(n).expect("dex count is never negative")
    }

    fn dex_item_info(&self, index: usize) -> Option<DexItemInfo> {
        let mut out = DkDexInfo {
            dex_id: 0,
            image_len: 0,
            image_hash: 0,
            header_off: 0,
            file_size: 0,
            string_count: 0,
            type_count: 0,
            proto_count: 0,
            field_count: 0,
            method_count: 0,
            class_def_count: 0,
        };
        let index = c_int::try_from(index).ok()?;
        // SAFETY: `handle` is live and `out` is a valid out parameter.
        match unsafe { dk_dex_info_at(self.handle, index, &mut out) } {
            0 => Some(DexItemInfo {
                dex_id: out.dex_id,
                image_len: out.image_len,
                image_hash: out.image_hash,
                header_off: out.header_off,
                file_size: out.file_size,
                string_count: out.string_count,
                type_count: out.type_count,
                proto_count: out.proto_count,
                field_count: out.field_count,
                method_count: out.method_count,
                class_def_count: out.class_def_count,
            }),
            _ => None,
        }
    }

    fn query(&self, op: Op, input: &[u8]) -> Vec<u8> {
        self.try_query(op, input)
            .unwrap_or_else(|e| panic!("C++ {}: {e}", op.name()))
    }
}

impl Drop for CppBackend {
    fn drop(&mut self) {
        // SAFETY: `handle` came from `dk_create_path` and is released exactly once.
        unsafe { dk_release(self.handle) };
    }
}

/// A query for [`CppBackend::run`], aligned like a FlatBuffers query and already verified.
pub struct CppQuery {
    op: Op,
    /// The input, filled up with zeros to whole words.
    words: Box<[u64]>,
    len: usize,
}

impl CppQuery {
    /// `None` when `op` is no query or `input` does not verify.
    pub fn new(op: Op, input: &[u8]) -> Option<CppQuery> {
        let valid = cpp_verify(op, input) == Some(true);
        let words = input.chunks(8).map(|chunk| {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            u64::from_ne_bytes(word)
        });
        valid.then(|| CppQuery {
            op,
            words: words.collect(),
            len: input.len(),
        })
    }

    pub fn op(&self) -> Op {
        self.op
    }

    /// The input.
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: `words` holds at least `len` initialised bytes, and a `u8` has no alignment.
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast(), self.len) }
    }
}

/// A result of [`CppBackend::run`], still in its FlatBuffers builder.
pub struct CppResult(DkResult);

impl CppResult {
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: the builder that owns these initialised bytes is freed by `Drop` only.
        unsafe { std::slice::from_raw_parts(self.0.data, self.0.len) }
    }
}

impl Drop for CppResult {
    fn drop(&mut self) {
        // SAFETY: filled by `dk_run` and freed exactly once.
        unsafe { dk_result_free(&mut self.0) };
    }
}

/// Runs the C++ FlatBuffers verifier on a query buffer of `op` (the five `Find*` / `BatchFind*`
/// operations). `None` for any other operation.
pub fn cpp_verify(op: Op, buffer: &[u8]) -> Option<bool> {
    // SAFETY: `buffer` is a valid slice for `len` bytes; the shim copies it before reading.
    match unsafe { dk_verify(op.kind(), buffer.as_ptr(), buffer.len()) } {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    }
}

/// The C++ query analysis of `op` (the five `Find*` / `BatchFind*` operations): the init flags
/// the query enters with and its declared classes. `None` for any other operation or for a
/// buffer the C++ verifier rejects.
pub fn cpp_analyze(op: Op, buffer: &[u8]) -> Option<(u32, Vec<Vec<u8>>)> {
    let mut out = DkBuf {
        data: std::ptr::null_mut(),
        len: 0,
    };
    // SAFETY: `buffer` is a valid slice for `len` bytes (the shim copies it before reading) and
    // `out` is a valid out parameter that the shim initialises when it returns flags.
    let flags = unsafe { dk_analyze(op.kind(), buffer.as_ptr(), buffer.len(), &mut out) };
    if flags == u32::MAX {
        return None;
    }
    // SAFETY: the shim filled `out` with `len` initialised bytes at a non-null `data`.
    let bytes = unsafe { std::slice::from_raw_parts(out.data, out.len) }.to_vec();
    // SAFETY: `out` was filled by `dk_analyze` and is freed exactly once.
    unsafe { dk_free(&mut out) };
    let u32_at = |pos: usize| u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    let mut declared = Vec::new();
    let mut pos = 4;
    for _ in 0..u32_at(0) {
        let n = u32_at(pos);
        declared.push(bytes[pos + 4..pos + 4 + n].to_vec());
        pos += 4 + n;
    }
    Some((flags, declared))
}
