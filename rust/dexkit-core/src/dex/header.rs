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

//! The dex `header_item` (`dex::Header` in slicer `dex_format.h`).

/// Size of the v035..v040 header.
pub const HEADER_V40_SIZE: usize = 0x70;
/// Size of the v041 header, which adds `container_size` and `container_off`.
pub const HEADER_V41_SIZE: usize = 0x78;
/// `endian_tag` of a little-endian dex.
pub const ENDIAN_CONSTANT: u32 = 0x1234_5678;
/// Lowest and highest dex versions the C++ core accepts.
pub const MIN_VERSION: u32 = 35;
pub const MAX_VERSION: u32 = 41;
/// First version with the container fields.
pub const VERSION_41: u32 = 41;

pub(crate) fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

/// Decoded dex header. Plain data; validation lives in `DexFile::parse_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub magic: [u8; 8],
    pub checksum: u32,
    pub signature: [u8; 20],
    pub file_size: u32,
    pub header_size: u32,
    pub endian_tag: u32,
    pub link_size: u32,
    pub link_off: u32,
    pub map_off: u32,
    pub string_ids_size: u32,
    pub string_ids_off: u32,
    pub type_ids_size: u32,
    pub type_ids_off: u32,
    pub proto_ids_size: u32,
    pub proto_ids_off: u32,
    pub field_ids_size: u32,
    pub field_ids_off: u32,
    pub method_ids_size: u32,
    pub method_ids_off: u32,
    pub class_defs_size: u32,
    pub class_defs_off: u32,
    pub data_size: u32,
    pub data_off: u32,
    container_size: u32,
    container_off: u32,
}

impl Header {
    /// The version of `dex\n0NN\0`, exactly as C++ `Header::GetVersion`: the
    /// magic must start with `dex\n` and have a NUL at byte 7, and the three
    /// bytes in between are read with `strtol(.., 10)`. That skips leading
    /// whitespace, accepts one optional sign and stops at the first non-digit,
    /// so `" 35"`, `"+35"`, `"35\0"` and `"35a"` all give 35. Like the
    /// `u4` the C++ function returns, a negative number wraps to a huge value.
    /// `None` when the magic prefix or the NUL terminator is wrong; compact dex
    /// (`cdex`) is such a case.
    pub fn version_of(magic: &[u8; 8]) -> Option<u32> {
        if &magic[..4] != b"dex\n" || magic[7] != 0 {
            return None;
        }
        let field = &magic[4..7];
        let mut i = 0;
        // C `isspace` in the "C" locale.
        while i < field.len() && matches!(field[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
            i += 1;
        }
        let negative = match field.get(i) {
            Some(b'-') => {
                i += 1;
                true
            }
            Some(b'+') => {
                i += 1;
                false
            }
            _ => false,
        };
        let mut v = 0i64;
        while let Some(d) = field.get(i).filter(|d| d.is_ascii_digit()) {
            v = v * 10 + i64::from(d - b'0');
            i += 1;
        }
        // `long` to `u4`: truncation, as in C.
        Some((if negative { -v } else { v }) as u32)
    }

    /// Read the header at the start of `data`. `None` when `data` is shorter
    /// than the header it announces. No other validation happens here.
    pub fn read(data: &[u8]) -> Option<Header> {
        if data.len() < HEADER_V40_SIZE {
            return None;
        }
        let u = |off: usize| u32_at(data, off);
        let header_size = u(36)?;
        let (container_size, container_off) = if header_size as usize >= HEADER_V41_SIZE {
            (u(0x70)?, u(0x74)?)
        } else {
            (0, 0)
        };
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&data[..8]);
        let mut signature = [0u8; 20];
        signature.copy_from_slice(&data[12..32]);
        Some(Header {
            magic,
            checksum: u(8)?,
            signature,
            file_size: u(32)?,
            header_size,
            endian_tag: u(40)?,
            link_size: u(44)?,
            link_off: u(48)?,
            map_off: u(52)?,
            string_ids_size: u(56)?,
            string_ids_off: u(60)?,
            type_ids_size: u(64)?,
            type_ids_off: u(68)?,
            proto_ids_size: u(72)?,
            proto_ids_off: u(76)?,
            field_ids_size: u(80)?,
            field_ids_off: u(84)?,
            method_ids_size: u(88)?,
            method_ids_off: u(92)?,
            class_defs_size: u(96)?,
            class_defs_off: u(100)?,
            data_size: u(104)?,
            data_off: u(108)?,
            container_size,
            container_off,
        })
    }

    /// Dex version number (35..=41 for accepted files), 0 if the magic is bad.
    pub fn version(&self) -> u32 {
        Self::version_of(&self.magic).unwrap_or(0)
    }

    /// Whole container size: `container_size` for v41 headers, else `file_size`.
    pub fn container_size(&self) -> u32 {
        if self.header_size as usize >= HEADER_V41_SIZE {
            self.container_size
        } else {
            self.file_size
        }
    }

    /// Offset of this dex inside its container (0 before v41).
    pub fn container_off(&self) -> u32 {
        if self.header_size as usize >= HEADER_V41_SIZE {
            self.container_off
        } else {
            0
        }
    }
}
