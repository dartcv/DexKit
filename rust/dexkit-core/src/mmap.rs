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

//! Immutable byte images: memory-mapped files, owned buffers and borrowed
//! sub-ranges of another image.

use std::fs::File;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;

use memmap2::Mmap;

use crate::error::{Error, Result};

/// An immutable block of bytes that stays valid for the lifetime of the value.
pub enum Image {
    /// A read-only private file mapping.
    Mapped(Mmap),
    /// Heap bytes.
    Owned(Vec<u8>),
    /// A range inside memory kept alive by an owner (for example a slice of a
    /// mapped APK, or an ART dex cookie). Built with [`Image::slice_of`] or the
    /// unsafe [`BorrowedImage::new`].
    Borrowed(BorrowedImage),
}

/// A byte range kept alive by an owner. Fields are private so that safe code
/// cannot forge a pointer and length.
pub struct BorrowedImage {
    ptr: *const u8,
    len: usize,
    #[allow(dead_code)] // held only to keep `ptr..ptr + len` alive
    owner: Box<dyn Send + Sync>,
}

// SAFETY: `BorrowedImage::new` requires the memory to be immutable and kept
// alive by `owner`, and `owner` is Send + Sync, so sharing or moving the
// read-only view across threads is sound.
unsafe impl Send for BorrowedImage {}
// SAFETY: see the `Send` impl above; shared access is read-only.
unsafe impl Sync for BorrowedImage {}

impl BorrowedImage {
    /// Wrap `len` bytes at `ptr`.
    ///
    /// # Safety
    /// The caller guarantees that, for as long as `owner` is alive (that is,
    /// for the whole lifetime of the returned value):
    /// - `ptr..ptr + len` is a single allocation, valid for reads and
    ///   properly bounded (`len <= isize::MAX`; `ptr` may be dangling only if
    ///   `len == 0`);
    /// - the memory is never mutated or freed, by `owner` or anyone else;
    /// - the address of the memory does not change when `owner` is moved.
    pub unsafe fn new(ptr: *const u8, len: usize, owner: Box<dyn Send + Sync>) -> Self {
        BorrowedImage { ptr, len, owner }
    }

    pub fn bytes(&self) -> &[u8] {
        // SAFETY: `BorrowedImage::new` obliges its caller to keep
        // `ptr..ptr + len` readable and immutable while `owner` (stored in
        // `self`) is alive, and fields are private so nothing else can set them.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Image {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Image::Mapped(m) => m,
            Image::Owned(v) => v,
            Image::Borrowed(b) => b.bytes(),
        }
    }

    pub fn len(&self) -> usize {
        self.bytes().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrow `offset..offset+len` of `parent` without copying. The parent is
    /// kept alive by the returned image. Returns `None` when the range is out
    /// of bounds (or overflows).
    pub fn slice_of(parent: Arc<Image>, offset: usize, len: usize) -> Option<Image> {
        let end = offset.checked_add(len)?;
        let sub = parent.bytes().get(offset..end)?;
        let ptr = sub.as_ptr();
        // SAFETY: `sub` is a bounds-checked sub-slice of `parent`'s bytes, and
        // `parent` is stored as the owner. `Image` contents are immutable, and
        // the bytes live in an mmap or a heap buffer whose address is stable
        // when the `Arc` is moved.
        let borrowed = unsafe { BorrowedImage::new(ptr, len, Box::new(parent)) };
        Some(Image::Borrowed(borrowed))
    }
}

impl AsRef<[u8]> for Image {
    fn as_ref(&self) -> &[u8] {
        self.bytes()
    }
}

/// Map `path` read-only. A missing file yields `FileNotFound`; every other
/// failure (permissions, directories, mmap errors) yields `OpenFileFailed`.
/// An empty file yields an empty owned image (a zero-length mapping is invalid).
pub fn map_file(path: &Path) -> Result<Image> {
    let file = File::open(path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => Error::FileNotFound,
        _ => Error::OpenFileFailed,
    })?;
    let meta = file.metadata().map_err(|_| Error::OpenFileFailed)?;
    if !meta.is_file() {
        return Err(Error::OpenFileFailed);
    }
    if meta.len() == 0 {
        return Ok(Image::Owned(Vec::new()));
    }
    // SAFETY: the mapping is private and read-only. Like the C++ core, we
    // accept that another process truncating the file while it is mapped is
    // outside the contract of the library.
    let map = unsafe { Mmap::map(&file) }.map_err(|_| Error::OpenFileFailed)?;
    Ok(Image::Mapped(map))
}
