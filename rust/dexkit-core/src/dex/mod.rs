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

//! Zero-copy dex format reader. Everything is decoded on access over the
//! borrowed bytes; there is no eager IR.
//!
//! [`DexFile::parse`] validates the header, every id section and the map once
//! and records the result in a [`DexLayout`]. [`DexFile::from_layout`] rebuilds
//! a `DexFile` from the same bytes without validating again. Accessors never
//! trust the layout: they use checked indexing, so a layout paired with the
//! wrong bytes yields empty results instead of undefined behavior. This module
//! contains no `unsafe`.
//!
//! Malformed input is reported as [`Error::InvalidDexFile`]; it never panics.
//! Data reached through offsets stored inside the file (strings, class data,
//! code items, type lists, annotation directories) is checked when accessed
//! and reads as empty / `None` when it is out of bounds.

pub mod annotations;
pub mod class_data;
pub mod code;
pub mod encoded;
pub mod header;
pub mod ids;
pub mod leb;
pub mod mutf8;
pub mod opcodes;

pub use annotations::{
    AnnotationSet, AnnotationSetIter, AnnotationSetRefList, AnnotationsDirectory, ParameterSets,
    RefListIter, SetPairs,
};
pub use class_data::{ClassData, EncodedField, EncodedMethod, FieldIter, MethodIter};
pub use code::{insn_width, CodeItem, InsnIter, Units, UnitsIter};
pub use encoded::{
    AnnotationElement, ArrayIter, ElementIter, EncodedAnnotation, EncodedArray, EncodedValue,
};
pub use header::Header;
pub use ids::{ClassDef, ClassDefIter, ClassDefs, FieldId, MethodId, ProtoId, NO_INDEX};
pub use mutf8::{mutf8_cmp, mutf8_to_string};

use crate::error::{Error, Result};
use header::{u32_at, ENDIAN_CONSTANT, HEADER_V40_SIZE, HEADER_V41_SIZE, MAX_VERSION, MIN_VERSION};
use ids::CLASS_DEF_SIZE;
use leb::read_uleb128;

/// Validated geometry of one dex inside a byte buffer. Plain `Copy` data with
/// no borrow, so it can be stored next to an owner of the bytes and turned
/// back into a [`DexFile`] with [`DexFile::from_layout`].
#[derive(Debug, Clone, Copy)]
pub struct DexLayout {
    header: Header,
    /// Start of the dex view (the container start) inside the buffer.
    base: usize,
    /// Length of the dex view (the container size).
    len: usize,
}

impl DexLayout {
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The dex view of `bytes`, the buffer the dex was parsed from.
    #[inline]
    pub(crate) fn view<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        bytes
            .get(self.base..self.base.saturating_add(self.len))
            .unwrap_or(&[])
    }

    /// [`DexFile::try_method`] of the dex with view `data`.
    #[inline]
    pub(crate) fn method(&self, data: &[u8], idx: u32) -> Option<MethodId> {
        let h = &self.header;
        MethodId::read(item(
            data,
            h.method_ids_off,
            h.method_ids_size,
            MethodId::SIZE,
            idx,
        )?)
    }

    /// Offset of this dex's header inside the buffer it was parsed from.
    pub fn header_offset(&self) -> usize {
        self.base + self.header.container_off() as usize
    }
}

/// A parsed dex borrowing its bytes.
#[derive(Debug, Clone, Copy)]
pub struct DexFile<'a> {
    /// The dex view: all offsets in the file are relative to its start.
    data: &'a [u8],
    layout: DexLayout,
}

/// Bytes of item `idx` of a section of `data`, or `None` if `idx` is outside the declared count
/// or the buffer.
#[inline]
fn item(data: &[u8], off: u32, count: u32, item_size: usize, idx: u32) -> Option<&[u8]> {
    if idx >= count {
        return None;
    }
    let start = (off as usize).checked_add((idx as usize).checked_mul(item_size)?)?;
    data.get(start..start.checked_add(item_size)?)
}

fn invalid<T>() -> Result<T> {
    Err(Error::InvalidDexFile)
}

/// `[off, off + count * item_size)` must lie inside `len` and `off` be 4-aligned.
fn check_section(len: usize, off: u32, count: u32, item_size: usize) -> Result<()> {
    if !off.is_multiple_of(4) {
        return invalid();
    }
    let end = (count as usize)
        .checked_mul(item_size)
        .and_then(|n| n.checked_add(off as usize));
    match end {
        Some(end) if end <= len => Ok(()),
        _ => invalid(),
    }
}

/// The magic/version test of `DexKit::AddDexPath`: `bytes` must start with
/// `dex\n`, have a NUL at byte 7, and the `strtol` reading of bytes 4..7 (see
/// [`Header::version_of`]) must be in 35..=41. `parse`/`parse_at` deliberately do not
/// do this (C++ only does it when loading a single dex file by path); compact
/// dex (`cdex`) is rejected here too, since its magic differs.
pub fn check_dex_magic(bytes: &[u8]) -> Result<()> {
    let magic: Option<[u8; 8]> = bytes.first_chunk::<8>().copied();
    match magic.and_then(|m| Header::version_of(&m)) {
        Some(MIN_VERSION..=MAX_VERSION) => Ok(()),
        _ => invalid(),
    }
}

impl<'a> DexFile<'a> {
    /// Parse the dex that starts at `bytes[0]`.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        Self::parse_at(bytes, 0)
    }

    /// Parse the dex whose header sits at `header_off` inside `bytes`, which
    /// may hold several dex files back to back or a v41 container.
    ///
    /// Checks mirror the C++ `Reader::ValidateHeader` plus the size filter of
    /// `ParseLogicalDexOffsets` (header size, endianness, container bounds,
    /// 4-byte alignment, `type_ids`/`proto_ids` below 65536, map and link
    /// ranges, `file_size >= 0x78`), and additionally bounds-check every id
    /// section and the class_defs range. Like C++ it does NOT look at the
    /// magic or version (see [`check_dex_magic`]) and so accepts compact-dex
    /// headers; map items are not interpreted either, only the map list must
    /// fit.
    pub fn parse_at(bytes: &'a [u8], header_off: usize) -> Result<Self> {
        let avail = match bytes.get(header_off..) {
            Some(a) => a,
            None => return invalid(),
        };
        let h = match Header::read(avail) {
            Some(h) => h,
            None => return invalid(),
        };
        let header_size = h.header_size as usize;
        if header_size != HEADER_V40_SIZE && header_size != HEADER_V41_SIZE {
            return invalid();
        }
        let file_size = h.file_size as usize;
        if file_size < HEADER_V41_SIZE
            || avail.len() < HEADER_V41_SIZE
            || file_size > avail.len()
            || h.endian_tag != ENDIAN_CONSTANT
        {
            return invalid();
        }

        // Container: offsets in the file are relative to the container start.
        let (co, cs) = (h.container_off() as usize, h.container_size() as usize);
        if co > cs || cs - co > avail.len() || co > header_off {
            return invalid();
        }
        let base = header_off - co;
        let len = cs;
        let data = match bytes.get(base..base.saturating_add(len)) {
            Some(d) if d.len() == len => d,
            _ => return invalid(),
        };

        if h.type_ids_size >= 65536 || h.proto_ids_size >= 65536 {
            return invalid();
        }
        if !h.data_off.is_multiple_of(4) || !h.map_off.is_multiple_of(4) || h.map_off < h.data_off {
            return invalid();
        }
        if h.map_off as usize >= len {
            return invalid();
        }
        // Link data is runtime specific; only its range is validated.
        if h.link_size == 0 {
            if h.link_off != 0 {
                return invalid();
            }
        } else {
            let link_off = h.link_off as usize;
            if h.link_off == 0
                || h.link_off < h.container_off()
                || link_off >= len
                || h.link_size as usize > len - link_off
            {
                return invalid();
            }
        }
        check_section(len, h.string_ids_off, h.string_ids_size, 4)?;
        check_section(len, h.type_ids_off, h.type_ids_size, 4)?;
        check_section(len, h.proto_ids_off, h.proto_ids_size, ProtoId::SIZE)?;
        check_section(len, h.field_ids_off, h.field_ids_size, FieldId::SIZE)?;
        check_section(len, h.method_ids_off, h.method_ids_size, MethodId::SIZE)?;
        check_section(len, h.class_defs_off, h.class_defs_size, CLASS_DEF_SIZE)?;
        Self::check_map(data, h.map_off as usize)?;

        Ok(DexFile {
            data,
            layout: DexLayout {
                header: h,
                base,
                len,
            },
        })
    }

    /// Validate the map list like `Reader::ValidateHeader`: it must have at
    /// least one item and the item array must fit. The items are not read.
    fn check_map(data: &[u8], map_off: usize) -> Result<()> {
        let count = match u32_at(data, map_off) {
            Some(c) if c > 0 => c as usize,
            _ => return invalid(),
        };
        let fits = map_off.checked_add(4).and_then(|start| {
            let end = start.checked_add(count.checked_mul(12)?)?;
            data.get(start..end)
        });
        match fits {
            Some(_) => Ok(()),
            None => invalid(),
        }
    }

    /// The validated geometry, for storing next to the owner of the bytes.
    pub fn layout(&self) -> DexLayout {
        self.layout
    }

    /// Rebuild a `DexFile` from `layout` without validating again.
    ///
    /// `bytes` must be the buffer `layout` was parsed from. This is safe even
    /// if it is not: the view is re-sliced with a bounds check and every
    /// accessor checks its indices, so mismatched bytes give empty results.
    #[inline]
    pub fn from_layout(bytes: &'a [u8], layout: DexLayout) -> DexFile<'a> {
        DexFile {
            data: layout.view(bytes),
            layout,
        }
    }

    pub fn header(&self) -> &Header {
        &self.layout.header
    }

    /// Dex format version (35..=41).
    pub fn version(&self) -> u32 {
        self.layout.header.version()
    }

    /// The dex view; every offset stored in the file indexes into it.
    pub fn bytes(&self) -> &'a [u8] {
        self.data
    }

    pub fn string_count(&self) -> usize {
        self.layout.header.string_ids_size as usize
    }
    pub fn type_count(&self) -> usize {
        self.layout.header.type_ids_size as usize
    }
    pub fn proto_count(&self) -> usize {
        self.layout.header.proto_ids_size as usize
    }
    pub fn field_count(&self) -> usize {
        self.layout.header.field_ids_size as usize
    }
    pub fn method_count(&self) -> usize {
        self.layout.header.method_ids_size as usize
    }

    /// Bytes of item `idx` of a section, or `None` if `idx` is outside the
    /// declared count or the buffer.
    #[inline]
    fn item(&self, off: u32, count: u32, item_size: usize, idx: u32) -> Option<&'a [u8]> {
        item(self.data, off, count, item_size, idx)
    }

    /// Raw MUTF-8 bytes of string `idx` (without the terminating NUL), or
    /// `None` when the index or its string data is out of bounds or lacks a
    /// terminator.
    pub fn try_string(&self, idx: u32) -> Option<&'a [u8]> {
        let h = &self.layout.header;
        let id = self.item(h.string_ids_off, h.string_ids_size, 4, idx)?;
        let data_off = u32_at(id, 0)? as usize;
        // The leading uleb128 is the UTF-16 length; the data runs to the NUL,
        // like the C++ core's `const char *` view of it.
        let mut pos = data_off;
        read_uleb128(self.data, &mut pos)?;
        let tail = self.data.get(pos..)?;
        let end = tail.iter().position(|&b| b == 0)?;
        Some(&tail[..end])
    }

    /// Raw MUTF-8 bytes of string `idx`; empty when `idx` is invalid. Indices at
    /// or past the declared count (other than `NO_INDEX`) trip a
    /// `debug_assert!`, so off-by-one bugs fail loudly in tests; use
    /// [`DexFile::try_string`] for untrusted indices. The same holds for
    /// `type_desc`, `proto`, `field` and `method`.
    pub fn string(&self, idx: u32) -> &'a [u8] {
        debug_assert!(
            idx == NO_INDEX || (idx as usize) < self.string_count(),
            "string index {idx} out of range"
        );
        self.try_string(idx).unwrap_or(&[])
    }

    /// Descriptor of type `idx`, or `None` when invalid.
    pub fn try_type_desc(&self, idx: u32) -> Option<&'a [u8]> {
        let h = &self.layout.header;
        let id = self.item(h.type_ids_off, h.type_ids_size, 4, idx)?;
        self.try_string(u32_at(id, 0)?)
    }

    /// Descriptor of type `idx`, e.g. `Ljava/lang/Object;`; empty when invalid.
    pub fn type_desc(&self, idx: u32) -> &'a [u8] {
        debug_assert!(
            idx == NO_INDEX || (idx as usize) < self.type_count(),
            "type index {idx} out of range"
        );
        self.try_type_desc(idx).unwrap_or(&[])
    }

    pub fn try_proto(&self, idx: u32) -> Option<ProtoId> {
        let h = &self.layout.header;
        ProtoId::read(self.item(h.proto_ids_off, h.proto_ids_size, ProtoId::SIZE, idx)?)
    }

    pub fn try_field(&self, idx: u32) -> Option<FieldId> {
        let h = &self.layout.header;
        FieldId::read(self.item(h.field_ids_off, h.field_ids_size, FieldId::SIZE, idx)?)
    }

    pub fn try_method(&self, idx: u32) -> Option<MethodId> {
        self.layout.method(self.data, idx)
    }

    /// Proto `idx`; [`ProtoId::INVALID`] (all fields `NO_INDEX`) when out of range.
    pub fn proto(&self, idx: u32) -> ProtoId {
        debug_assert!(
            idx == NO_INDEX || (idx as usize) < self.proto_count(),
            "proto index {idx} out of range"
        );
        self.try_proto(idx).unwrap_or(ProtoId::INVALID)
    }

    /// Field id `idx`; [`FieldId::INVALID`] when out of range.
    pub fn field(&self, idx: u32) -> FieldId {
        debug_assert!(
            idx == NO_INDEX || (idx as usize) < self.field_count(),
            "field index {idx} out of range"
        );
        self.try_field(idx).unwrap_or(FieldId::INVALID)
    }

    /// Method id `idx`; [`MethodId::INVALID`] when out of range.
    pub fn method(&self, idx: u32) -> MethodId {
        debug_assert!(
            idx == NO_INDEX || (idx as usize) < self.method_count(),
            "method index {idx} out of range"
        );
        self.try_method(idx).unwrap_or(MethodId::INVALID)
    }

    /// The class definitions.
    pub fn class_defs(&self) -> ClassDefs<'a> {
        let h = &self.layout.header;
        let bytes = (|| {
            let start = h.class_defs_off as usize;
            let len = (h.class_defs_size as usize).checked_mul(CLASS_DEF_SIZE)?;
            self.data.get(start..start.checked_add(len)?)
        })();
        ClassDefs::new(bytes.unwrap_or(&[]))
    }

    /// The `class_data_item` of `def`, or `None` when it has none or it is
    /// malformed.
    pub fn class_data(&self, def: &ClassDef) -> Option<ClassData<'a>> {
        if def.class_data_off == 0 {
            return None;
        }
        ClassData::parse(self.data, def.class_data_off as usize)
    }

    /// The `code_item` at `off`; `None` for `0` (abstract/native) or when it
    /// does not fit the file.
    pub fn code(&self, off: u32) -> Option<CodeItem<'a>> {
        if off == 0 {
            return None;
        }
        CodeItem::parse(self.data, off as usize)
    }

    /// The `type_list` at `off` (interfaces or proto parameters) as type
    /// indices; empty for `0` or when it does not fit the file.
    pub fn type_list(&self, off: u32) -> Units<'a> {
        if off == 0 {
            return Units::default();
        }
        let list = (|| {
            let off = off as usize;
            let size = u32_at(self.data, off)? as usize;
            let start = off.checked_add(4)?;
            self.data
                .get(start..start.checked_add(size.checked_mul(2)?)?)
        })();
        Units::new(list.unwrap_or(&[]))
    }

    /// The `annotations_directory_item` at `off`; `None` for `0` or when it
    /// does not fit the file.
    pub fn annotations_directory(&self, off: u32) -> Option<AnnotationsDirectory<'a>> {
        if off == 0 {
            return None;
        }
        AnnotationsDirectory::parse(self.data, off as usize)
    }

    /// The `annotation_set_item` at `off` with every annotation validated;
    /// `off == 0` is the empty set. `Err` for a misaligned offset or a
    /// malformed set or annotation.
    pub fn annotation_set(&self, off: u32) -> Result<AnnotationSet<'a>> {
        AnnotationSet::parse(self.data, off)
    }
}
