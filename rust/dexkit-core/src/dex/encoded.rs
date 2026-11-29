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

//! `encoded_value`, `encoded_array` and `encoded_annotation`.
//!
//! Ported from slicer's `Reader::ParseEncodedValue` / `ParseAnnotation` /
//! `ParseEncodedArray` (`reader.cc`), which define the value semantics:
//!
//! * integers are little-endian in `arg + 1` bytes and are sign-extended for
//!   byte, short, int and long; zero-extended for char and for every index
//!   type (string, type, field, method, enum, method type, method handle);
//! * float and double are right-zero-extended: the stored bytes are the
//!   high-order bytes, so a 2-byte float `[0x80, 0x3f]` is `1.0`;
//! * `boolean` carries its value in `arg` (0 or 1), `null` and the two
//!   containers require `arg == 0`;
//! * a value wider than its type (e.g. an int of 5 bytes) is invalid.
//!
//! Slicer aborts on malformed data. Here every violation, every truncation and
//! every nesting deeper than [`MAX_DEPTH`] yields `Error::InvalidDexFile`.
//!
//! Containers are validated once when parsed (the whole subtree is walked, so
//! their end position is known) and then decoded lazily: [`EncodedArray::iter`]
//! and [`EncodedAnnotation::elements`] re-read the same bytes and, because
//! they were validated, cannot fail. Indices stored in values are returned
//! raw; the caller bounds-checks them with the `try_*` accessors of
//! [`DexFile`](super::DexFile).

use super::leb::read_uleb128;
use crate::error::{Error, Result};

/// Deepest nesting of arrays/annotations accepted. The outermost value is at
/// depth 0. ART's own annotation parser recurses without an explicit bound,
/// so this is a defensive limit of this crate (hostile dex input must not be
/// able to overflow the stack); real dex files nest a handful of levels.
pub const MAX_DEPTH: usize = 512;

const TYPE_MASK: u8 = 0x1f;
const ARG_SHIFT: u32 = 5;

fn invalid<T>() -> Result<T> {
    Err(Error::InvalidDexFile)
}

/// A decoded `encoded_value`. The value-type codes are slicer's `kEncoded*`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EncodedValue<'a> {
    /// `0x00`
    Byte(i8),
    /// `0x02`
    Short(i16),
    /// `0x03`
    Char(u16),
    /// `0x04`
    Int(i32),
    /// `0x06`
    Long(i64),
    /// `0x10`
    Float(f32),
    /// `0x11`
    Double(f64),
    /// `0x15`, `proto_ids` index. Not known to slicer, which aborts on it.
    MethodType(u32),
    /// `0x16`, `method_handles` index. Not known to slicer either.
    MethodHandle(u32),
    /// `0x17`, `string_ids` index.
    String(u32),
    /// `0x18`, `type_ids` index.
    Type(u32),
    /// `0x19`, `field_ids` index.
    Field(u32),
    /// `0x1a`, `method_ids` index.
    Method(u32),
    /// `0x1b`, `field_ids` index of the enum constant.
    Enum(u32),
    /// `0x1c`
    Array(EncodedArray<'a>),
    /// `0x1d`
    Annotation(EncodedAnnotation<'a>),
    /// `0x1e`
    Null,
    /// `0x1f`
    Boolean(bool),
}

/// Little-endian unsigned integer in `size` (1..=8) bytes, zero-extended.
fn read_le(data: &[u8], pos: &mut usize, size: usize) -> Result<u64> {
    let end = pos.checked_add(size).ok_or(Error::InvalidDexFile)?;
    let Some(bytes) = data.get(*pos..end) else {
        return invalid();
    };
    *pos = end;
    Ok(bytes
        .iter()
        .rev()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
}

/// Integer in `size` bytes with `size <= max`, zero-extended.
fn read_unsigned(data: &[u8], pos: &mut usize, size: usize, max: usize) -> Result<u64> {
    if size > max {
        return invalid();
    }
    read_le(data, pos, size)
}

/// Integer in `size` bytes with `size <= max`, sign-extended from its top bit.
fn read_signed(data: &[u8], pos: &mut usize, size: usize, max: usize) -> Result<i64> {
    let v = read_unsigned(data, pos, size, max)?;
    let shift = 64 - 8 * size as u32;
    Ok(((v << shift) as i64) >> shift)
}

/// Float bits: the `size` stored bytes are the high-order ones of a
/// `width`-byte value (right zero extension).
fn read_float_bits(data: &[u8], pos: &mut usize, size: usize, width: usize) -> Result<u64> {
    let v = read_unsigned(data, pos, size, width)?;
    Ok(v << (8 * (width - size)))
}

impl<'a> EncodedValue<'a> {
    /// Decode the `encoded_value` at `data[*pos..]` and advance `*pos` past it
    /// (past the whole subtree for arrays and annotations).
    pub fn parse(data: &'a [u8], pos: &mut usize) -> Result<Self> {
        Self::parse_at_depth(data, pos, 0)
    }

    pub(crate) fn parse_at_depth(data: &'a [u8], pos: &mut usize, depth: usize) -> Result<Self> {
        if depth > MAX_DEPTH {
            return invalid();
        }
        let Some(&header) = data.get(*pos) else {
            return invalid();
        };
        *pos += 1;
        let ty = header & TYPE_MASK;
        let arg = usize::from(header >> ARG_SHIFT);
        let size = arg + 1;
        Ok(match ty {
            0x00 => EncodedValue::Byte(read_signed(data, pos, size, 1)? as i8),
            0x02 => EncodedValue::Short(read_signed(data, pos, size, 2)? as i16),
            0x03 => EncodedValue::Char(read_unsigned(data, pos, size, 2)? as u16),
            0x04 => EncodedValue::Int(read_signed(data, pos, size, 4)? as i32),
            0x06 => EncodedValue::Long(read_signed(data, pos, size, 8)?),
            0x10 => {
                EncodedValue::Float(f32::from_bits(read_float_bits(data, pos, size, 4)? as u32))
            }
            0x11 => EncodedValue::Double(f64::from_bits(read_float_bits(data, pos, size, 8)?)),
            0x15 => EncodedValue::MethodType(read_unsigned(data, pos, size, 4)? as u32),
            0x16 => EncodedValue::MethodHandle(read_unsigned(data, pos, size, 4)? as u32),
            0x17 => EncodedValue::String(read_unsigned(data, pos, size, 4)? as u32),
            0x18 => EncodedValue::Type(read_unsigned(data, pos, size, 4)? as u32),
            0x19 => EncodedValue::Field(read_unsigned(data, pos, size, 4)? as u32),
            0x1a => EncodedValue::Method(read_unsigned(data, pos, size, 4)? as u32),
            0x1b => EncodedValue::Enum(read_unsigned(data, pos, size, 4)? as u32),
            0x1c if arg == 0 => {
                EncodedValue::Array(EncodedArray::parse_at_depth(data, pos, depth)?)
            }
            0x1d if arg == 0 => {
                EncodedValue::Annotation(EncodedAnnotation::parse_at_depth(data, pos, depth)?)
            }
            0x1e if arg == 0 => EncodedValue::Null,
            0x1f if arg < 2 => EncodedValue::Boolean(arg == 1),
            _ => return invalid(),
        })
    }
}

/// An `encoded_array`: `uleb128 size` followed by that many values.
#[derive(Debug, Clone, Copy)]
pub struct EncodedArray<'a> {
    data: &'a [u8],
    /// Position of the first value.
    start: usize,
    /// Position just past the last value.
    end: usize,
    count: u32,
    /// Depth of the array itself; its elements are one deeper.
    depth: usize,
}

impl<'a> EncodedArray<'a> {
    /// Decode the `encoded_array` at `data[*pos..]` (an `encoded_array_item`
    /// has this layout) and advance `*pos` past it.
    pub fn parse(data: &'a [u8], pos: &mut usize) -> Result<Self> {
        Self::parse_at_depth(data, pos, 0)
    }

    fn parse_at_depth(data: &'a [u8], pos: &mut usize, depth: usize) -> Result<Self> {
        let mut cur = *pos;
        let count = read_uleb128(data, &mut cur).ok_or(Error::InvalidDexFile)?;
        let start = cur;
        // Every value takes at least one byte, which bounds the walk below.
        if count as usize > data.len().saturating_sub(start) {
            return invalid();
        }
        for _ in 0..count {
            EncodedValue::parse_at_depth(data, &mut cur, depth + 1)?;
        }
        *pos = cur;
        Ok(EncodedArray {
            data,
            start,
            end: cur,
            count,
            depth,
        })
    }

    /// Number of values.
    pub fn len(&self) -> usize {
        self.count as usize
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Offset inside the dex view just past this array.
    pub fn end_offset(&self) -> usize {
        self.end
    }

    pub fn iter(&self) -> ArrayIter<'a> {
        ArrayIter {
            data: self.data,
            pos: self.start,
            remaining: self.count,
            depth: self.depth + 1,
        }
    }
}

impl PartialEq for EncodedArray<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl<'a> IntoIterator for EncodedArray<'a> {
    type Item = EncodedValue<'a>;
    type IntoIter = ArrayIter<'a>;
    fn into_iter(self) -> ArrayIter<'a> {
        self.iter()
    }
}

/// Iterator over the values of an [`EncodedArray`].
#[derive(Debug, Clone)]
pub struct ArrayIter<'a> {
    data: &'a [u8],
    pos: usize,
    remaining: u32,
    depth: usize,
}

impl<'a> Iterator for ArrayIter<'a> {
    type Item = EncodedValue<'a>;

    fn next(&mut self) -> Option<EncodedValue<'a>> {
        if self.remaining == 0 {
            return None;
        }
        // Validated when the array was parsed; a failure here would mean the
        // bytes changed, and ends the iteration instead of panicking.
        match EncodedValue::parse_at_depth(self.data, &mut self.pos, self.depth) {
            Ok(v) => {
                self.remaining -= 1;
                Some(v)
            }
            Err(_) => {
                self.remaining = 0;
                None
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining as usize))
    }
}

/// An `encoded_annotation`: `uleb128 type_idx`, `uleb128 size`, then `size`
/// `(uleb128 name_idx, encoded_value)` elements.
#[derive(Debug, Clone, Copy)]
pub struct EncodedAnnotation<'a> {
    /// Index into `type_ids` of the annotation class.
    pub type_idx: u32,
    data: &'a [u8],
    start: usize,
    end: usize,
    count: u32,
    depth: usize,
}

/// One `annotation_element`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AnnotationElement<'a> {
    /// Index into `string_ids` of the element name.
    pub name_idx: u32,
    pub value: EncodedValue<'a>,
}

impl<'a> EncodedAnnotation<'a> {
    /// Decode the `encoded_annotation` at `data[*pos..]` and advance `*pos`
    /// past it.
    pub fn parse(data: &'a [u8], pos: &mut usize) -> Result<Self> {
        Self::parse_at_depth(data, pos, 0)
    }

    fn parse_at_depth(data: &'a [u8], pos: &mut usize, depth: usize) -> Result<Self> {
        let mut cur = *pos;
        let type_idx = read_uleb128(data, &mut cur).ok_or(Error::InvalidDexFile)?;
        let count = read_uleb128(data, &mut cur).ok_or(Error::InvalidDexFile)?;
        let start = cur;
        // An element takes at least two bytes (name and value header).
        if (count as usize).saturating_mul(2) > data.len().saturating_sub(start) {
            return invalid();
        }
        for _ in 0..count {
            read_uleb128(data, &mut cur).ok_or(Error::InvalidDexFile)?;
            EncodedValue::parse_at_depth(data, &mut cur, depth + 1)?;
        }
        *pos = cur;
        Ok(EncodedAnnotation {
            type_idx,
            data,
            start,
            end: cur,
            count,
            depth,
        })
    }

    /// Number of elements.
    pub fn len(&self) -> usize {
        self.count as usize
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Offset inside the dex view just past this annotation.
    pub fn end_offset(&self) -> usize {
        self.end
    }

    pub fn elements(&self) -> ElementIter<'a> {
        ElementIter {
            data: self.data,
            pos: self.start,
            remaining: self.count,
            depth: self.depth + 1,
        }
    }
}

impl PartialEq for EncodedAnnotation<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.type_idx == other.type_idx && self.elements().eq(other.elements())
    }
}

/// Iterator over the elements of an [`EncodedAnnotation`].
#[derive(Debug, Clone)]
pub struct ElementIter<'a> {
    data: &'a [u8],
    pos: usize,
    remaining: u32,
    depth: usize,
}

impl<'a> Iterator for ElementIter<'a> {
    type Item = AnnotationElement<'a>;

    fn next(&mut self) -> Option<AnnotationElement<'a>> {
        if self.remaining == 0 {
            return None;
        }
        let item = (|| {
            let name_idx = read_uleb128(self.data, &mut self.pos).ok_or(Error::InvalidDexFile)?;
            let value = EncodedValue::parse_at_depth(self.data, &mut self.pos, self.depth)?;
            Ok::<_, Error>(AnnotationElement { name_idx, value })
        })();
        match item {
            Ok(e) => {
                self.remaining -= 1;
                Some(e)
            }
            Err(_) => {
                self.remaining = 0;
                None
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining as usize))
    }
}
