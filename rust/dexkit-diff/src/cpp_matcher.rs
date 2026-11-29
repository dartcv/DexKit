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

//! Safe wrappers over the matcher entry points of the C shim: `InitDexCache`,
//! `DexItem::IsAnnotationsMatched` on the annotation sets of one dex and
//! `DexItem::Is{Class,Field,Method}Matched` on its types, fields and methods.

use std::ffi::{c_int, c_void};

use crate::cpp::{status_to_error, CppBackend, CppError};

extern "C" {
    fn dk_init_cache(dk: *mut c_void, flags: u32) -> c_int;
    fn dk_match_annotations(
        dk: *mut c_void,
        dex_index: c_int,
        kind: c_int,
        idxs: *const u32,
        count: usize,
        query: *const u8,
        len: usize,
        out: *mut u8,
    ) -> c_int;
    fn dk_match_class(
        dk: *mut c_void,
        dex_index: c_int,
        idxs: *const u32,
        count: usize,
        query: *const u8,
        len: usize,
        out: *mut u8,
    ) -> c_int;
    fn dk_match_field(
        dk: *mut c_void,
        dex_index: c_int,
        idxs: *const u32,
        count: usize,
        query: *const u8,
        len: usize,
        out: *mut u8,
    ) -> c_int;
    fn dk_match_method(
        dk: *mut c_void,
        dex_index: c_int,
        idxs: *const u32,
        count: usize,
        query: *const u8,
        len: usize,
        out: *mut u8,
    ) -> c_int;
}

/// What [`cpp_match_members`] matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MemberKind {
    /// `IsClassMatched` on type idxs, against a `FindClass` query.
    Class,
    /// `IsFieldMatched` on field idxs, against a `FindField` query.
    Field,
    /// `IsMethodMatched` on method idxs, against a `FindMethod` query.
    Method,
}

/// `Is{Class,Field,Method}Matched(idx, query->matcher())` of dex `dex` for every `idx`: one
/// byte (0 or 1) per idx. The tables must have been built with [`cpp_init_cache`].
pub fn cpp_match_members(
    cpp: &CppBackend,
    dex: usize,
    kind: MemberKind,
    idxs: &[u32],
    query: &[u8],
) -> Result<Vec<u8>, CppError> {
    let dex = c_int::try_from(dex).map_err(|_| CppError::BadInput)?;
    let f = match kind {
        MemberKind::Class => dk_match_class,
        MemberKind::Field => dk_match_field,
        MemberKind::Method => dk_match_method,
    };
    let mut out = vec![0u8; idxs.len()];
    // SAFETY: the handle is live; `idxs` and `query` are valid for their lengths and `out`
    // has room for one byte per idx. The shim copies `query` before reading it.
    let status = unsafe {
        f(
            cpp.raw_handle(),
            dex,
            idxs.as_ptr(),
            idxs.len(),
            query.as_ptr(),
            query.len(),
            out.as_mut_ptr(),
        )
    };
    match status {
        0 => Ok(out),
        status => Err(status_to_error(status)),
    }
}

/// Which annotation sets of a dex [`cpp_match_annotations`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AnnotationOwner {
    /// `class_annotations`, by type idx.
    Class = 0,
    /// `field_annotations`, by field idx.
    Field = 1,
    /// `method_annotations`, by method idx.
    Method = 2,
}

/// `InitDexCache(flags)` of the C++ core.
pub fn cpp_init_cache(cpp: &CppBackend, flags: u32) -> Result<(), CppError> {
    // SAFETY: the handle is live for the borrow of `cpp`.
    match unsafe { dk_init_cache(cpp.raw_handle(), flags) } {
        0 => Ok(()),
        status => Err(status_to_error(status)),
    }
}

/// `IsAnnotationsMatched(sets[idx], query->matcher()->annotations())` of dex `dex` for every
/// `idx`, where `query` is a `FindClass` buffer: one byte (0 or 1) per idx. The tables must
/// have been built with [`cpp_init_cache`].
pub fn cpp_match_annotations(
    cpp: &CppBackend,
    dex: usize,
    owner: AnnotationOwner,
    idxs: &[u32],
    query: &[u8],
) -> Result<Vec<u8>, CppError> {
    let dex = c_int::try_from(dex).map_err(|_| CppError::BadInput)?;
    let mut out = vec![0u8; idxs.len()];
    // SAFETY: the handle is live; `idxs` and `query` are valid for their lengths and `out`
    // has room for one byte per idx. The shim copies `query` before reading it.
    let status = unsafe {
        dk_match_annotations(
            cpp.raw_handle(),
            dex,
            owner as c_int,
            idxs.as_ptr(),
            idxs.len(),
            query.as_ptr(),
            query.len(),
            out.as_mut_ptr(),
        )
    };
    match status {
        0 => Ok(out),
        status => Err(status_to_error(status)),
    }
}
