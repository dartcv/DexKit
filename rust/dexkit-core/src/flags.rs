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

//! Init flags, bit-for-bit those of the C++ core.
//!
//! `F_*` come from `Core/dexkit/include/constant.h`, `K_*` and
//! [`normalize_init_flags`] from `Core/dexkit/include/analyze.h`. A `K_*`
//! flag names the per-dex tables a query needs; `DexItem::ensure_init`
//! builds them and `DexKit::enter_query` warms every dex with them.

// constant.h
pub const F_HEADER: u32 = 0x0001;
pub const F_STRING: u32 = 0x0002;
pub const F_TYPE: u32 = 0x0004;
pub const F_PROTO: u32 = 0x0008;
pub const F_FIELD: u32 = 0x0010;
pub const F_METHOD: u32 = 0x0020;
pub const F_ANNOTATION: u32 = 0x0040;
pub const F_OP_CODE_SEQ: u32 = 0x1000;
pub const F_DEFAULT: u32 = F_HEADER | F_STRING | F_TYPE | F_PROTO | F_METHOD;

// analyze.h: optional init
pub const K_CLASS_ANNOTATION: u32 = 0x0010;
pub const K_FIELD_ANNOTATION: u32 = 0x0020;
pub const K_METHOD_ANNOTATION: u32 = 0x0040;
pub const K_PARAM_ANNOTATION: u32 = 0x0080;

// analyze.h: code
pub const K_USING_STRING: u32 = 0x0100;
pub const K_METHOD_INVOKING: u32 = 0x0200;
/// Cross-dex: local caller counts per dex, then aggregation (Task 12).
pub const K_CALLER_METHOD: u32 = 0x0400;
pub const K_METHOD_USING_FIELD: u32 = 0x0800;
/// Cross-dex: local field get/put counts per dex, then aggregation (Task 12).
pub const K_RW_FIELD_METHOD: u32 = 0x1000;
pub const K_OP_SEQUENCE: u32 = 0x2000;
pub const K_USING_NUMBER: u32 = 0x4000;
/// Cross-ref only; never a per-dex cache flag.
pub const K_FIELD_IDENTITY: u32 = 0x8000;
pub const K_CROSS_REF_IDENTITY_FLAGS: u32 = K_CALLER_METHOD | K_FIELD_IDENTITY;

/// `NormalizeInitFlags`: reverse field reads/writes need field identities
/// and the forward using-field rows they are counted from.
#[inline]
pub const fn normalize_init_flags(mut flags: u32) -> u32 {
    if flags & K_RW_FIELD_METHOD != 0 {
        flags |= K_FIELD_IDENTITY | K_METHOD_USING_FIELD;
    }
    flags
}
