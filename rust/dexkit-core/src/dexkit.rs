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

//! The engine: the set of loaded images and dex files.
//!
//! Loading follows the C++ core (`DexKit::AddDexPath`, `AddZip`, `AddImage`,
//! `AddDex`, `ExportDexFile` in `Core/dexkit/dexkit.cpp`), which is the
//! oracle for what is accepted, how dex ids are assigned and how files are
//! exported.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::dex::header::{HEADER_V40_SIZE, HEADER_V41_SIZE, VERSION_41};
use crate::dex::{check_dex_magic, Header};
use crate::dex_item::DexItem;
use crate::error::{Error, Result};
use crate::mmap::{map_file, Image};
use crate::zip::extract_dex_images;

/// `sizeof(dex::Header)` in the C++ core: the largest (v41) header.
const HEADER_SIZE: usize = HEADER_V41_SIZE;
/// `alignof(dex::Header)`.
const HEADER_ALIGN: usize = 4;
/// Byte offset of `file_size` inside a dex header.
const FILE_SIZE_OFF: usize = 32;

#[derive(Default)]
struct State {
    /// Every image ever added, in order, including those without any dex.
    images: Vec<Arc<Image>>,
    /// All dex files; `items[i].id() == i`.
    items: Vec<Arc<DexItem>>,
}

/// A set of loaded dex files. Shared between threads behind an `Arc`.
pub struct DexKit {
    state: RwLock<State>,
    thread_num: AtomicU32,
    max_concurrent_queries: AtomicU32,
}

impl Default for DexKit {
    fn default() -> Self {
        Self::new()
    }
}

impl DexKit {
    /// An engine with nothing loaded. The thread count starts at the
    /// available parallelism, like `std::thread::hardware_concurrency()`.
    pub fn new() -> Self {
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        DexKit {
            state: RwLock::new(State::default()),
            thread_num: AtomicU32::new(u32::try_from(threads).unwrap_or(u32::MAX)),
            max_concurrent_queries: AtomicU32::new(0),
        }
    }

    /// Loads an APK, zip or dex file (`DexKit(path, unzip_thread_num)`).
    /// A positive `unzip_threads` also becomes the engine's thread count.
    pub fn open(path: &Path, unzip_threads: usize) -> Result<Self> {
        let kit = Self::new();
        if unzip_threads > 0 {
            kit.set_thread_num(u32::try_from(unzip_threads).unwrap_or(u32::MAX));
        }
        kit.add_dex_path(path, unzip_threads)?;
        Ok(kit)
    }

    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Number of dex files loaded (`GetDexNum`).
    pub fn dex_num(&self) -> usize {
        self.read().items.len()
    }

    /// A snapshot of all dex files, ordered by id.
    pub fn dex_items(&self) -> Vec<Arc<DexItem>> {
        self.read().items.clone()
    }

    /// The dex with the given id (`GetDexItem`).
    pub fn dex_item(&self, id: u16) -> Option<Arc<DexItem>> {
        self.read().items.get(usize::from(id)).cloned()
    }

    /// Worker threads used by queries and by loading; never 0.
    pub fn thread_num(&self) -> u32 {
        self.thread_num.load(Ordering::Acquire)
    }

    /// Sets the number of worker threads; 0 is raised to 1 (`SetThreadNum`).
    pub fn set_thread_num(&self, n: u32) {
        self.thread_num.store(n.max(1), Ordering::Release);
    }

    /// Maximum number of queries running at once; 0 means unlimited.
    pub fn max_concurrent_queries(&self) -> u32 {
        self.max_concurrent_queries.load(Ordering::Acquire)
    }

    pub fn set_max_concurrent_queries(&self, n: u32) {
        self.max_concurrent_queries.store(n, Ordering::Release);
    }

    /// Loads a file the way `AddDexPath` does. A file that does not start
    /// with `dex\n` is a zip whose `classes*.dex` entries are loaded; a dex
    /// file must consist of well-formed headers back to back, each with its
    /// own magic and a container matching the file.
    ///
    /// `unzip_threads == 0` uses the engine's thread count.
    pub fn add_dex_path(&self, path: &Path, unzip_threads: usize) -> Result<()> {
        // C++ reports every file it cannot map (missing, empty, a directory,
        // no permission) as FILE_NOT_FOUND.
        let image = map_file(path).map_err(|_| Error::FileNotFound)?;
        if image.is_empty() {
            return Err(Error::FileNotFound);
        }
        let image = Arc::new(image);
        if !image.bytes().starts_with(b"dex\n") {
            return self.add_zip(image, unzip_threads);
        }
        Self::check_dex_file(image.bytes())?;
        self.add_shared_images(vec![image])
    }

    /// The header loop of `AddDexPath`, run on every dex of the file.
    fn check_dex_file(bytes: &[u8]) -> Result<()> {
        let len = bytes.len();
        let mut offset = 0usize;
        loop {
            let rest = &bytes[offset..];
            if rest.len() < HEADER_SIZE || !offset.is_multiple_of(HEADER_ALIGN) {
                return Err(Error::InvalidDexFile);
            }
            check_dex_magic(rest)?;
            let h = Header::read(rest).ok_or(Error::InvalidDexFile)?;
            let header_size = if h.version() < VERSION_41 {
                HEADER_V40_SIZE
            } else {
                HEADER_V41_SIZE
            };
            let file_size = h.file_size as usize;
            if h.header_size as usize != header_size
                || h.endian_tag != crate::dex::header::ENDIAN_CONSTANT
                || file_size < HEADER_SIZE
                || file_size > rest.len()
                || h.container_off() as usize != offset
                || h.container_size() as usize != len
            {
                return Err(Error::InvalidDexFile);
            }
            offset += file_size;
            if offset >= len {
                return Ok(());
            }
        }
    }

    /// `AddZip`: loads `classes.dex`, `classes2.dex`, ... of a zip image.
    ///
    /// Intentional divergence from C++: an entry that cannot be extracted (empty, encrypted,
    /// corrupt) is dropped. C++ keeps a null image in its `images` list for it, which adds no
    /// dex items (so dex ids agree) but which `ExportDexFile` would then dereference.
    fn add_zip(&self, image: Arc<Image>, unzip_threads: usize) -> Result<()> {
        let threads = if unzip_threads == 0 {
            self.thread_num() as usize
        } else {
            unzip_threads
        };
        let images = extract_dex_images(image, threads)?;
        self.add_images(images)
    }

    /// `AddDex`: copies `bytes` into a new image.
    pub fn add_dex_bytes(&self, bytes: Vec<u8>) -> Result<()> {
        self.add_images(vec![Image::Owned(bytes)])
    }

    /// `AddImage`: adds every dex found in `imgs`, in order.
    ///
    /// Either everything is added or, on error, nothing is.
    pub fn add_images(&self, imgs: Vec<Image>) -> Result<()> {
        self.add_shared_images(imgs.into_iter().map(Arc::new).collect())
    }

    fn add_shared_images(&self, imgs: Vec<Arc<Image>>) -> Result<()> {
        // Validate outside the lock; ids are assigned under it.
        let mut found = Vec::new();
        for image in &imgs {
            for off in logical_dex_offsets(image.bytes()) {
                found.push((Arc::clone(image), off));
            }
        }
        let mut state = self.write();
        let base = state.items.len();
        let mut items = Vec::with_capacity(found.len());
        for (i, (image, off)) in found.into_iter().enumerate() {
            // C++ stores the id in a uint16_t. Reject a count that would not
            // fit instead of wrapping around.
            let id = u16::try_from(base + i).map_err(|_| Error::InvalidDexFile)?;
            items.push(Arc::new(DexItem::new(id, image, off)?));
        }
        state.images.extend(imgs);
        state.items.extend(items);
        Ok(())
    }

    /// `ExportDexFile`: writes every loaded image to `dir` as
    /// `classes_<byte length>.dex`. Images of equal length share a file name
    /// and the later one overwrites the earlier, as in C++.
    ///
    /// Intentional divergence from C++: zip entries that failed to extract leave no image
    /// behind (see `add_zip`), so there is nothing to export for them; C++ would crash on their
    /// null slot.
    pub fn export_dex_file(&self, dir: &Path) -> Result<()> {
        let images = self.read().images.clone();
        for image in images {
            let mut name: OsString = dir.as_os_str().to_owned();
            if !name.as_encoded_bytes().ends_with(b"/") {
                name.push("/");
            }
            name.push(format!("classes_{}.dex", image.len()));
            let mut file = File::create(&name).map_err(|_| Error::OpenFileFailed)?;
            file.write_all(image.bytes())
                .map_err(|_| Error::WriteFileIncomplete)?;
        }
        Ok(())
    }
}

/// `ParseLogicalDexOffsets`: header offsets of the dex files laid out back to
/// back in `bytes`, stopping at the first header that does not announce a
/// file inside the image.
fn logical_dex_offsets(bytes: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut off = 0usize;
    while let Some(header) = bytes.get(off..).filter(|rest| rest.len() >= HEADER_SIZE) {
        let size = u32::from_le_bytes([
            header[FILE_SIZE_OFF],
            header[FILE_SIZE_OFF + 1],
            header[FILE_SIZE_OFF + 2],
            header[FILE_SIZE_OFF + 3],
        ]) as usize;
        if size < HEADER_SIZE || size > header.len() {
            break;
        }
        offsets.push(off);
        off += size;
        if off >= bytes.len() {
            break;
        }
    }
    offsets
}
