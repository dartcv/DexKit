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

//! `DexItem::IsAccessFlagsMatched`.

use crate::schema::{AccessFlagsMatcher, MatchType};

/// `IsAccessFlagsMatched`: an absent matcher accepts every flag word. `Equal` compares the
/// whole word, `Contains` requires every matcher bit; a match type outside the schema enum
/// accepts nothing. C++ only `DEXKIT_CHECK`s (a no-op in release builds) that the matcher
/// flags are non-zero, so zero flags are not rejected here either.
pub fn access_matches(access_flags: u32, m: Option<AccessFlagsMatcher<'_>>) -> bool {
    let Some(m) = m else {
        return true;
    };
    let flags = m.flags();
    match m.match_type() {
        MatchType::Equal => access_flags == flags,
        MatchType::Contains => access_flags & flags == flags,
        _ => false,
    }
}
