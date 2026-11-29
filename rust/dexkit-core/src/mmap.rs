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
    /// A range inside memory kept alive by `owner` (for example a slice of a
    /// mapped APK, or an ART dex cookie). Never mutated while `owner` lives.
    Borrowed {
        ptr: *const u8,
        len: usize,
        owner: Box<dyn Send + Sync>,
    },
}

// SAFETY: every variant is immutable after construction. `Mmap` and `Vec<u8>`
// are already Send + Sync; `Borrowed` points into memory that `owner` keeps
// alive and that nobody mutates, and `owner` itself is Send + Sync.
unsafe impl Send for Image {}
// SAFETY: see the `Send` impl above; shared access is read-only.
unsafe impl Sync for Image {}

impl Image {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Image::Mapped(m) => m,
            Image::Owned(v) => v,
            // SAFETY: constructors guarantee `ptr..ptr+len` is readable and
            // immutable for as long as `owner` (stored in `self`) is alive.
            Image::Borrowed { ptr, len, .. } => unsafe { std::slice::from_raw_parts(*ptr, *len) },
        }
    }

    pub fn len(&self) -> usize {
        self.bytes().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrow `offset..offset+len` of `parent` without copying. The parent is
    /// kept alive by the returned image. Returns `None` when out of bounds.
    pub fn slice_of(parent: Arc<Image>, offset: usize, len: usize) -> Option<Image> {
        let end = offset.checked_add(len)?;
        let sub = parent.bytes().get(offset..end)?;
        let ptr = sub.as_ptr();
        Some(Image::Borrowed {
            ptr,
            len,
            owner: Box::new(parent),
        })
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
