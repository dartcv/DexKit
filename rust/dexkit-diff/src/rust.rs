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
use dexkit_core::DexKit;

use crate::backend::{Backend, Op};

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
