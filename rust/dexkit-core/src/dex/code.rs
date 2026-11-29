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

//! `code_item`, the 16-bit code unit view and the instruction iterator.

use super::header::{u16_at, u32_at};
use super::opcodes::{payload_kind, width_of, Payload};

/// A run of little-endian 16-bit code units borrowed from the dex bytes.
///
/// Dex data is not guaranteed to be 2-byte aligned in memory (a dex may sit at
/// any offset of a mapped file), so this decodes on access instead of
/// reinterpreting the bytes as `&[u16]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Units<'a> {
    bytes: &'a [u8],
}

impl<'a> Units<'a> {
    /// View `bytes` as code units; a dangling odd byte is ignored.
    pub fn new(bytes: &'a [u8]) -> Self {
        Units {
            bytes: &bytes[..bytes.len() & !1],
        }
    }

    pub fn len(&self) -> usize {
        self.bytes.len() / 2
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn get(&self, idx: usize) -> Option<u16> {
        u16_at(self.bytes, idx.checked_mul(2)?)
    }

    /// Two consecutive units as a little-endian `u32` (`lo | hi << 16`).
    pub fn get_u32(&self, idx: usize) -> Option<u32> {
        u32_at(self.bytes, idx.checked_mul(2)?)
    }

    /// Sub-range `start..start + len`, or `None` when out of bounds.
    pub fn slice(&self, start: usize, len: usize) -> Option<Units<'a>> {
        let end = start.checked_add(len)?;
        Some(Units {
            bytes: self.bytes.get(start.checked_mul(2)?..end.checked_mul(2)?)?,
        })
    }

    pub fn iter(&self) -> UnitsIter<'a> {
        UnitsIter { bytes: self.bytes }
    }

    pub fn to_vec(&self) -> Vec<u16> {
        self.iter().collect()
    }

    /// The raw little-endian bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

impl<'a> IntoIterator for Units<'a> {
    type Item = u16;
    type IntoIter = UnitsIter<'a>;
    fn into_iter(self) -> UnitsIter<'a> {
        self.iter()
    }
}

/// Iterator over the code units of a [`Units`].
#[derive(Debug, Clone)]
pub struct UnitsIter<'a> {
    bytes: &'a [u8],
}

impl Iterator for UnitsIter<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        let (head, rest) = self.bytes.split_first_chunk::<2>()?;
        self.bytes = rest;
        Some(u16::from_le_bytes(*head))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.bytes.len() / 2;
        (n, Some(n))
    }
}

impl ExactSizeIterator for UnitsIter<'_> {}

/// A `code_item`.
#[derive(Debug, Clone, Copy)]
pub struct CodeItem<'a> {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub tries_size: u16,
    pub debug_info_off: u32,
    insns: Units<'a>,
}

impl<'a> CodeItem<'a> {
    /// Size of the fixed part preceding `insns`.
    pub const HEADER_SIZE: usize = 16;

    pub(crate) fn parse(data: &'a [u8], off: usize) -> Option<Self> {
        let hdr = data.get(off..off.checked_add(Self::HEADER_SIZE)?)?;
        let insns_size = u32_at(hdr, 12)? as usize;
        let start = off + Self::HEADER_SIZE;
        let end = start.checked_add(insns_size.checked_mul(2)?)?;
        Some(CodeItem {
            registers_size: u16_at(hdr, 0)?,
            ins_size: u16_at(hdr, 2)?,
            outs_size: u16_at(hdr, 4)?,
            tries_size: u16_at(hdr, 6)?,
            debug_info_off: u32_at(hdr, 8)?,
            insns: Units::new(data.get(start..end)?),
        })
    }

    /// The instruction stream (`insns_size` code units).
    pub fn insns(&self) -> Units<'a> {
        self.insns
    }

    /// Iterate instructions, sizing payload pseudo-ops by their headers.
    pub fn iter(&self) -> InsnIter<'a> {
        InsnIter::new(self.insns)
    }
}

/// Width in code units of the instruction at `pc`, including the three payload
/// pseudo-ops (`GetBytecodeWidth`). `None` when a payload header is truncated
/// or its size does not fit `usize`.
pub fn insn_width(units: Units<'_>, pc: usize) -> Option<usize> {
    let first = units.get(pc)?;
    match payload_kind(first) {
        Some(Payload::PackedSwitch) => {
            let size = usize::from(units.get(pc.checked_add(1)?)?);
            Some(4 + size * 2)
        }
        Some(Payload::SparseSwitch) => {
            let size = usize::from(units.get(pc.checked_add(1)?)?);
            Some(2 + size * 4)
        }
        Some(Payload::ArrayData) => {
            let elem_width = u32::from(units.get(pc.checked_add(1)?)?);
            let len = units.get_u32(pc.checked_add(2)?)?;
            // C++ computes `(elemWidth * len + 1) / 2` in 32-bit unsigned
            // arithmetic, so it wraps; mirror that so malformed payloads
            // advance exactly like the C++ core. The +1 rounds an odd byte
            // count up to whole code units.
            let half = elem_width.wrapping_mul(len).wrapping_add(1) / 2;
            usize::try_from(4 + u64::from(half)).ok()
        }
        None => Some(width_of(first as u8)),
    }
}

/// Iterator over the instructions of a code item, yielding
/// `(pc, opcode, units)`. For payload pseudo-ops the opcode is `0` (NOP) and
/// `units` holds the whole table, whose first unit is the signature.
///
/// Like the C++ loop (`while (p < end) { op = (u8)*p; ...; p += width; }`), an
/// instruction that overruns the end of the code is still yielded, with the
/// units that remain, and iteration then stops; [`InsnIter::is_malformed`]
/// tells that case from a normal end.
#[derive(Debug, Clone)]
pub struct InsnIter<'a> {
    units: Units<'a>,
    pc: usize,
    malformed: bool,
}

impl<'a> InsnIter<'a> {
    pub fn new(units: Units<'a>) -> Self {
        InsnIter {
            units,
            pc: 0,
            malformed: false,
        }
    }

    /// True once iteration stopped because an instruction was truncated.
    pub fn is_malformed(&self) -> bool {
        self.malformed
    }
}

impl<'a> Iterator for InsnIter<'a> {
    type Item = (usize, u8, Units<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        let pc = self.pc;
        let first = self.units.get(pc)?;
        match insn_width(self.units, pc).and_then(|w| Some((w, self.units.slice(pc, w)?))) {
            Some((w, insn)) => {
                self.pc = pc + w;
                Some((pc, first as u8, insn))
            }
            None => {
                self.malformed = true;
                let rest = self
                    .units
                    .slice(pc, self.units.len() - pc)
                    .unwrap_or_default();
                self.pc = self.units.len();
                Some((pc, first as u8, rest))
            }
        }
    }
}
