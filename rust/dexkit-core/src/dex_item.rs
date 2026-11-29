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

//! One dex inside a loaded image.

use std::sync::Arc;

use crate::dex::{DexFile, DexLayout};
use crate::error::Result;
use crate::mmap::Image;

/// One logical dex of a loaded image (`DexItem` in the C++ core). Several
/// items can share one image when it holds concatenated dex files or a v41
/// container.
///
/// The item owns its image through an `Arc` and keeps only the validated
/// [`DexLayout`], so there is no self-reference: [`DexItem::dex`] re-borrows
/// the bytes on every call.
pub struct DexItem {
    id: u16,
    image: Arc<Image>,
    layout: DexLayout,
}

impl std::fmt::Debug for DexItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DexItem")
            .field("id", &self.id)
            .field("image_len", &self.image.len())
            .field("layout", &self.layout)
            .finish()
    }
}

impl DexItem {
    /// Validates the dex whose header sits at `header_off` inside `image`.
    /// Fails with `InvalidDexFile` where the C++ constructor would abort.
    pub fn new(id: u16, image: Arc<Image>, header_off: usize) -> Result<Self> {
        let layout = DexFile::parse_at(image.bytes(), header_off)?.layout();
        Ok(DexItem { id, image, layout })
    }

    /// Position of this dex among all dex files of its `DexKit`.
    pub fn id(&self) -> u16 {
        self.id
    }

    /// The image this dex lives in.
    pub fn image(&self) -> &Arc<Image> {
        &self.image
    }

    /// Offset of this dex's header inside its image.
    pub fn header_offset(&self) -> usize {
        self.layout.header_offset()
    }

    /// The parsed dex, borrowing this item's image.
    pub fn dex(&self) -> DexFile<'_> {
        DexFile::from_layout(self.image.bytes(), self.layout)
    }
}
