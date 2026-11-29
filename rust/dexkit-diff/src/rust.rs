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

//! `RustBackend`: the Rust core behind the same [`Backend`] interface as the C++ core.

use std::path::Path;
use std::sync::Arc;

use dexkit_core::error::{Error, Result};
use dexkit_core::mmap::Image;
use dexkit_core::DexKit;

use crate::backend::{fnv1a64, Backend, DexItemInfo, Op};

/// The Rust `DexKit`, opened on one APK or dex file.
pub struct RustBackend {
    kit: Arc<DexKit>,
}

impl RustBackend {
    /// Opens an APK or dex file, panicking with the path on failure.
    pub fn open(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref();
        Self::try_open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
    }

    /// Opens an APK or dex file and reports the core error.
    pub fn try_open(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            kit: Arc::new(DexKit::open(path.as_ref(), 0)?),
        })
    }

    /// Loads in-memory images like `nativeInitDexKitByBytesArray`.
    pub fn open_images(images: &[&[u8]]) -> Result<Self> {
        let kit = DexKit::new();
        kit.add_images(images.iter().map(|i| Image::Owned(i.to_vec())).collect())?;
        Ok(Self { kit: Arc::new(kit) })
    }

    /// The wrapped engine.
    pub fn kit(&self) -> &Arc<DexKit> {
        &self.kit
    }

    /// `DexKit::export_dex_file`.
    pub fn export_dex_file(&self, dir: &Path) -> std::result::Result<(), Error> {
        self.kit.export_dex_file(dir)
    }
}

impl Backend for RustBackend {
    fn dex_num(&self) -> usize {
        self.kit.dex_num()
    }

    fn dex_item_info(&self, index: usize) -> Option<DexItemInfo> {
        let item = self.kit.dex_item(u16::try_from(index).ok()?)?;
        let dex = item.dex();
        let count = |n: usize| u32::try_from(n).expect("section counts fit in u32");
        Some(DexItemInfo {
            dex_id: u32::from(item.id()),
            image_len: item.image().len(),
            image_hash: fnv1a64(item.image().bytes()),
            header_off: item.header_offset(),
            file_size: dex.header().file_size,
            string_count: count(dex.string_count()),
            type_count: count(dex.type_count()),
            proto_count: count(dex.proto_count()),
            field_count: count(dex.field_count()),
            method_count: count(dex.method_count()),
            class_def_count: count(dex.class_defs().len()),
        })
    }

    fn set_thread_num(&self, n: u32) {
        assert!(n > 0, "threadNum must be > 0");
        self.kit.set_thread_num(n);
    }

    /// Queries are not implemented yet in the Rust core: every operation panics.
    fn query(&self, op: Op, _input: &[u8]) -> Vec<u8> {
        panic!(
            "RustBackend: unsupported op {} (not implemented yet)",
            op.name()
        )
    }
}
