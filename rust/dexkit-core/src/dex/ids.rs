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

//! Fixed-size id and class-def items, decoded on access.

use super::header::{u16_at, u32_at};

/// "No such index" marker (`dex::kNoIndex`). Also the value every field of an
/// out-of-range [`ProtoId`], [`FieldId`] or [`MethodId`] lookup carries.
pub const NO_INDEX: u32 = 0xffff_ffff;

/// Size in bytes of a `class_def_item`.
pub const CLASS_DEF_SIZE: usize = 32;

/// `proto_id_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtoId {
    pub shorty_idx: u32,
    pub return_type_idx: u32,
    pub parameters_off: u32,
}

impl ProtoId {
    pub const SIZE: usize = 12;
    /// Returned for an out-of-range proto index.
    pub const INVALID: ProtoId = ProtoId {
        shorty_idx: NO_INDEX,
        return_type_idx: NO_INDEX,
        parameters_off: NO_INDEX,
    };

    pub(crate) fn read(b: &[u8]) -> Option<Self> {
        Some(ProtoId {
            shorty_idx: u32_at(b, 0)?,
            return_type_idx: u32_at(b, 4)?,
            parameters_off: u32_at(b, 8)?,
        })
    }
}

/// `field_id_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldId {
    pub class_idx: u16,
    pub type_idx: u16,
    pub name_idx: u32,
}

impl FieldId {
    pub const SIZE: usize = 8;
    /// Returned for an out-of-range field index.
    pub const INVALID: FieldId = FieldId {
        class_idx: u16::MAX,
        type_idx: u16::MAX,
        name_idx: NO_INDEX,
    };

    pub(crate) fn read(b: &[u8]) -> Option<Self> {
        Some(FieldId {
            class_idx: u16_at(b, 0)?,
            type_idx: u16_at(b, 2)?,
            name_idx: u32_at(b, 4)?,
        })
    }
}

/// `method_id_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodId {
    pub class_idx: u16,
    pub proto_idx: u16,
    pub name_idx: u32,
}

impl MethodId {
    pub const SIZE: usize = 8;
    /// Returned for an out-of-range method index.
    pub const INVALID: MethodId = MethodId {
        class_idx: u16::MAX,
        proto_idx: u16::MAX,
        name_idx: NO_INDEX,
    };

    pub(crate) fn read(b: &[u8]) -> Option<Self> {
        Some(MethodId {
            class_idx: u16_at(b, 0)?,
            proto_idx: u16_at(b, 2)?,
            name_idx: u32_at(b, 4)?,
        })
    }
}

/// `class_def_item`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassDef {
    pub class_idx: u32,
    pub access_flags: u32,
    pub superclass_idx: u32,
    pub interfaces_off: u32,
    pub source_file_idx: u32,
    pub annotations_off: u32,
    pub class_data_off: u32,
    pub static_values_off: u32,
}

impl ClassDef {
    pub(crate) fn read(b: &[u8]) -> Option<Self> {
        Some(ClassDef {
            class_idx: u32_at(b, 0)?,
            access_flags: u32_at(b, 4)?,
            superclass_idx: u32_at(b, 8)?,
            interfaces_off: u32_at(b, 12)?,
            source_file_idx: u32_at(b, 16)?,
            annotations_off: u32_at(b, 20)?,
            class_data_off: u32_at(b, 24)?,
            static_values_off: u32_at(b, 28)?,
        })
    }
}

/// The `class_defs` section, decoded item by item on access.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClassDefs<'a> {
    data: &'a [u8],
}

impl<'a> ClassDefs<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        ClassDefs { data }
    }

    pub fn len(&self) -> usize {
        self.data.len() / CLASS_DEF_SIZE
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, idx: usize) -> Option<ClassDef> {
        let start = idx.checked_mul(CLASS_DEF_SIZE)?;
        ClassDef::read(self.data.get(start..start.checked_add(CLASS_DEF_SIZE)?)?)
    }

    pub fn iter(&self) -> ClassDefIter<'a> {
        ClassDefIter {
            data: self.data,
            next: 0,
            end: self.len(),
        }
    }
}

impl<'a> IntoIterator for ClassDefs<'a> {
    type Item = ClassDef;
    type IntoIter = ClassDefIter<'a>;
    fn into_iter(self) -> ClassDefIter<'a> {
        self.iter()
    }
}

/// Iterator over [`ClassDefs`].
#[derive(Debug, Clone)]
pub struct ClassDefIter<'a> {
    data: &'a [u8],
    next: usize,
    end: usize,
}

impl Iterator for ClassDefIter<'_> {
    type Item = ClassDef;

    fn next(&mut self) -> Option<ClassDef> {
        if self.next >= self.end {
            return None;
        }
        let start = self.next * CLASS_DEF_SIZE;
        self.next += 1;
        ClassDef::read(self.data.get(start..start + CLASS_DEF_SIZE)?)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.end - self.next;
        (n, Some(n))
    }
}

impl ExactSizeIterator for ClassDefIter<'_> {}
