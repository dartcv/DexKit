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

//! LEB128 readers ported from slicer `dex_leb128.h`.
//!
//! Like the C++ readers they consume at most five bytes and tolerate garbage
//! in the four high-order bits of the fifth. Unlike them they are bounds
//! checked: truncated input yields `None` and leaves `*pos` untouched.

/// Read an unsigned LEB128 value at `*pos`, advancing `*pos` past it.
pub fn read_uleb128(data: &[u8], pos: &mut usize) -> Option<u32> {
    let tail = data.get(*pos..)?;
    let mut result = u32::from(*tail.first()?);
    let mut len = 1;
    if result > 0x7f {
        let cur = u32::from(*tail.get(1)?);
        result = (result & 0x7f) | ((cur & 0x7f) << 7);
        len = 2;
        if cur > 0x7f {
            let cur = u32::from(*tail.get(2)?);
            result |= (cur & 0x7f) << 14;
            len = 3;
            if cur > 0x7f {
                let cur = u32::from(*tail.get(3)?);
                result |= (cur & 0x7f) << 21;
                len = 4;
                if cur > 0x7f {
                    let cur = u32::from(*tail.get(4)?);
                    result |= cur << 28;
                    len = 5;
                }
            }
        }
    }
    *pos += len;
    Some(result)
}

/// Read a signed LEB128 value at `*pos`, advancing `*pos` past it.
pub fn read_sleb128(data: &[u8], pos: &mut usize) -> Option<i32> {
    let tail = data.get(*pos..)?;
    let mut result = i32::from(*tail.first()?);
    let len;
    if result <= 0x7f {
        result = (result << 25) >> 25;
        len = 1;
    } else {
        let mut cur = i32::from(*tail.get(1)?);
        result = (result & 0x7f) | ((cur & 0x7f) << 7);
        if cur <= 0x7f {
            result = (result << 18) >> 18;
            len = 2;
        } else {
            cur = i32::from(*tail.get(2)?);
            result |= (cur & 0x7f) << 14;
            if cur <= 0x7f {
                result = (result << 11) >> 11;
                len = 3;
            } else {
                cur = i32::from(*tail.get(3)?);
                result |= (cur & 0x7f) << 21;
                if cur <= 0x7f {
                    result = (result << 4) >> 4;
                    len = 4;
                } else {
                    cur = i32::from(*tail.get(4)?);
                    result |= cur << 28;
                    len = 5;
                }
            }
        }
    }
    *pos += len;
    Some(result)
}

/// Read a `uleb128p1` value (`uleb128 - 1`, so that `-1` is encodable).
pub fn read_uleb128p1(data: &[u8], pos: &mut usize) -> Option<i32> {
    read_uleb128(data, pos).map(|v| v.wrapping_sub(1) as i32)
}
