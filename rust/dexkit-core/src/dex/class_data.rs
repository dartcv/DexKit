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

//! `class_data_item` and `annotations_directory_item`, decoded lazily.

use super::header::u32_at;
use super::leb::read_uleb128;

/// `encoded_field`, with `field_idx` already resolved from the stored delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedField {
    pub field_idx: u32,
    pub access_flags: u32,
}

/// `encoded_method`, with `method_idx` already resolved from the stored delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedMethod {
    pub method_idx: u32,
    pub access_flags: u32,
    pub code_off: u32,
}

/// A `class_data_item`. The four member lists are walked on demand.
#[derive(Debug, Clone, Copy)]
pub struct ClassData<'a> {
    /// The whole dex view; `body` indexes into it.
    data: &'a [u8],
    /// Position of the first encoded member (after the four sizes).
    body: usize,
    sizes: [u32; 4],
}

impl<'a> ClassData<'a> {
    /// Parse the four size fields at `off`. `None` when they are truncated or
    /// announce more members than the remaining bytes can hold (every member
    /// takes at least two bytes), which also bounds every later walk.
    pub(crate) fn parse(data: &'a [u8], off: usize) -> Option<Self> {
        let mut pos = off;
        let mut sizes = [0u32; 4];
        for s in &mut sizes {
            *s = read_uleb128(data, &mut pos)?;
        }
        let total: u64 = sizes.iter().map(|&s| u64::from(s)).sum();
        let remaining = data.len().checked_sub(pos)? as u64;
        if total.checked_mul(2)? > remaining {
            return None;
        }
        Some(ClassData {
            data,
            body: pos,
            sizes,
        })
    }

    pub fn static_fields_size(&self) -> u32 {
        self.sizes[0]
    }
    pub fn instance_fields_size(&self) -> u32 {
        self.sizes[1]
    }
    pub fn direct_methods_size(&self) -> u32 {
        self.sizes[2]
    }
    pub fn virtual_methods_size(&self) -> u32 {
        self.sizes[3]
    }

    fn fields_at(&self, pos: Option<usize>, count: u32) -> FieldIter<'a> {
        FieldIter {
            data: self.data,
            pos: pos.unwrap_or(0),
            remaining: if pos.is_some() { count } else { 0 },
            idx: 0,
        }
    }

    fn methods_at(&self, pos: Option<usize>, count: u32) -> MethodIter<'a> {
        MethodIter {
            data: self.data,
            pos: pos.unwrap_or(0),
            remaining: if pos.is_some() { count } else { 0 },
            idx: 0,
        }
    }

    fn skip_fields(&self, mut pos: usize, count: u32) -> Option<usize> {
        for _ in 0..count {
            read_uleb128(self.data, &mut pos)?;
            read_uleb128(self.data, &mut pos)?;
        }
        Some(pos)
    }

    fn skip_methods(&self, mut pos: usize, count: u32) -> Option<usize> {
        for _ in 0..count {
            read_uleb128(self.data, &mut pos)?;
            read_uleb128(self.data, &mut pos)?;
            read_uleb128(self.data, &mut pos)?;
        }
        Some(pos)
    }

    pub fn static_fields(&self) -> FieldIter<'a> {
        self.fields_at(Some(self.body), self.sizes[0])
    }

    pub fn instance_fields(&self) -> FieldIter<'a> {
        let pos = self.skip_fields(self.body, self.sizes[0]);
        self.fields_at(pos, self.sizes[1])
    }

    pub fn direct_methods(&self) -> MethodIter<'a> {
        let pos = self
            .skip_fields(self.body, self.sizes[0])
            .and_then(|p| self.skip_fields(p, self.sizes[1]));
        self.methods_at(pos, self.sizes[2])
    }

    pub fn virtual_methods(&self) -> MethodIter<'a> {
        let pos = self
            .skip_fields(self.body, self.sizes[0])
            .and_then(|p| self.skip_fields(p, self.sizes[1]))
            .and_then(|p| self.skip_methods(p, self.sizes[2]));
        self.methods_at(pos, self.sizes[3])
    }

    /// Direct methods followed by virtual methods, in class-data order.
    pub fn methods(&self) -> std::iter::Chain<MethodIter<'a>, MethodIter<'a>> {
        self.direct_methods().chain(self.virtual_methods())
    }
}

/// Iterator over encoded fields. A truncated list ends early.
#[derive(Debug, Clone)]
pub struct FieldIter<'a> {
    data: &'a [u8],
    pos: usize,
    remaining: u32,
    idx: u32,
}

impl Iterator for FieldIter<'_> {
    type Item = EncodedField;

    fn next(&mut self) -> Option<EncodedField> {
        if self.remaining == 0 {
            return None;
        }
        let item = (|| {
            let diff = read_uleb128(self.data, &mut self.pos)?;
            let access_flags = read_uleb128(self.data, &mut self.pos)?;
            Some((diff, access_flags))
        })();
        let Some((diff, access_flags)) = item else {
            self.remaining = 0;
            return None;
        };
        self.remaining -= 1;
        self.idx = self.idx.wrapping_add(diff);
        Some(EncodedField {
            field_idx: self.idx,
            access_flags,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining as usize))
    }
}

/// Iterator over encoded methods. A truncated list ends early.
#[derive(Debug, Clone)]
pub struct MethodIter<'a> {
    data: &'a [u8],
    pos: usize,
    remaining: u32,
    idx: u32,
}

impl Iterator for MethodIter<'_> {
    type Item = EncodedMethod;

    fn next(&mut self) -> Option<EncodedMethod> {
        if self.remaining == 0 {
            return None;
        }
        let item = (|| {
            let diff = read_uleb128(self.data, &mut self.pos)?;
            let access_flags = read_uleb128(self.data, &mut self.pos)?;
            let code_off = read_uleb128(self.data, &mut self.pos)?;
            Some((diff, access_flags, code_off))
        })();
        let Some((diff, access_flags, code_off)) = item else {
            self.remaining = 0;
            return None;
        };
        self.remaining -= 1;
        self.idx = self.idx.wrapping_add(diff);
        Some(EncodedMethod {
            method_idx: self.idx,
            access_flags,
            code_off,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining as usize))
    }
}

/// An `annotations_directory_item`. The three arrays were bounds-checked when
/// it was created.
#[derive(Debug, Clone, Copy)]
pub struct AnnotationsDirectory<'a> {
    pub class_annotations_off: u32,
    fields: &'a [u8],
    methods: &'a [u8],
    parameters: &'a [u8],
}

impl<'a> AnnotationsDirectory<'a> {
    pub(crate) fn parse(data: &'a [u8], off: usize) -> Option<Self> {
        let class_annotations_off = u32_at(data, off)?;
        let fields_size = u32_at(data, off.checked_add(4)?)? as usize;
        let methods_size = u32_at(data, off.checked_add(8)?)? as usize;
        let parameters_size = u32_at(data, off.checked_add(12)?)? as usize;
        let mut pos = off.checked_add(16)?;
        let mut take = |count: usize| -> Option<&'a [u8]> {
            let end = pos.checked_add(count.checked_mul(8)?)?;
            let s = data.get(pos..end)?;
            pos = end;
            Some(s)
        };
        let fields = take(fields_size)?;
        let methods = take(methods_size)?;
        let parameters = take(parameters_size)?;
        Some(AnnotationsDirectory {
            class_annotations_off,
            fields,
            methods,
            parameters,
        })
    }

    /// `(field_idx, annotation_set_off)` pairs.
    pub fn fields(&self) -> PairIter<'a> {
        PairIter { data: self.fields }
    }

    /// `(method_idx, annotation_set_off)` pairs.
    pub fn methods(&self) -> PairIter<'a> {
        PairIter { data: self.methods }
    }

    /// `(method_idx, annotation_set_ref_list_off)` pairs.
    pub fn parameters(&self) -> PairIter<'a> {
        PairIter {
            data: self.parameters,
        }
    }
}

/// Iterator over `(idx, off)` pairs of an annotations directory array.
#[derive(Debug, Clone)]
pub struct PairIter<'a> {
    data: &'a [u8],
}

impl Iterator for PairIter<'_> {
    type Item = (u32, u32);

    fn next(&mut self) -> Option<(u32, u32)> {
        let pair = (u32_at(self.data, 0)?, u32_at(self.data, 4)?);
        self.data = &self.data[8..];
        Some(pair)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.data.len() / 8;
        (n, Some(n))
    }
}

impl ExactSizeIterator for PairIter<'_> {}
