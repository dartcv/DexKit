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

//! Modified UTF-8 helpers for dex string data.

use std::cmp::Ordering;

/// Compare two MUTF-8 strings.
///
/// This is a raw unsigned byte-wise comparison, which is what the C++ core
/// does everywhere (`std::string_view` / `std::map<std::string_view, _>`
/// ordering and equality over the `const char *` string data). It is not the
/// Unicode code point order of slicer's `Utf8Cmp` (which the DexKit core never
/// calls): the two differ only for supplementary characters, whose surrogate
/// encoding (`ED A0..AF ..`) sorts below `EE`/`EF` lead bytes by bytes.
pub fn mutf8_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.cmp(b)
}

/// Decode MUTF-8 (as stored in dex string data) to a Rust string.
///
/// Handles the overlong NUL (`C0 80`) and surrogate pairs encoded as two
/// 3-byte sequences (CESU-8 style). Standard 4-byte UTF-8 is accepted too.
/// Malformed input (stray continuation bytes, truncated sequences, lone
/// surrogates) yields U+FFFD for each offending sequence instead of failing.
pub fn mutf8_to_string(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if b < 0x80 {
            out.push(b as char);
            i += 1;
            continue;
        }
        match decode_one(&raw[i..]) {
            Decoded::Char(c, n) => {
                out.push(c);
                i += n;
            }
            Decoded::Pair(c, n) => {
                out.push(c);
                i += n;
            }
            Decoded::Invalid(n) => {
                out.push('\u{FFFD}');
                i += n;
            }
        }
    }
    out
}

enum Decoded {
    Char(char, usize),
    Pair(char, usize),
    Invalid(usize),
}

fn cont(b: Option<&u8>) -> Option<u32> {
    match b {
        Some(&b) if b & 0xc0 == 0x80 => Some(u32::from(b & 0x3f)),
        _ => None,
    }
}

/// Decode a 3-byte sequence into a raw 16-bit unit (surrogates included).
fn three(s: &[u8]) -> Option<u32> {
    if s.first()? & 0xf0 != 0xe0 {
        return None;
    }
    Some((u32::from(s[0] & 0x0f) << 12) | (cont(s.get(1))? << 6) | cont(s.get(2))?)
}

fn decode_one(s: &[u8]) -> Decoded {
    let b0 = s[0];
    match b0 {
        0xc0..=0xdf => match cont(s.get(1)) {
            Some(c1) => {
                let cp = (u32::from(b0 & 0x1f) << 6) | c1;
                // `C0 80` is the MUTF-8 NUL; other overlong forms (C0 xx, C1 xx)
                // are decoded as their value like ART does.
                Decoded::Char(char::from_u32(cp).unwrap_or('\u{FFFD}'), 2)
            }
            None => Decoded::Invalid(1),
        },
        0xe0..=0xef => match three(s) {
            Some(hi @ 0xd800..=0xdbff) => match s.get(3..).and_then(three) {
                Some(lo @ 0xdc00..=0xdfff) => {
                    let cp = 0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00);
                    Decoded::Pair(char::from_u32(cp).unwrap_or('\u{FFFD}'), 6)
                }
                // Lone high surrogate: consume only its own 3 bytes.
                _ => Decoded::Invalid(3),
            },
            Some(0xdc00..=0xdfff) => Decoded::Invalid(3),
            Some(cp) => Decoded::Char(char::from_u32(cp).unwrap_or('\u{FFFD}'), 3),
            None => Decoded::Invalid(invalid_len(s)),
        },
        0xf0..=0xf7 => match (cont(s.get(1)), cont(s.get(2)), cont(s.get(3))) {
            (Some(c1), Some(c2), Some(c3)) => {
                let cp = (u32::from(b0 & 0x07) << 18) | (c1 << 12) | (c2 << 6) | c3;
                match char::from_u32(cp) {
                    Some(c) => Decoded::Char(c, 4),
                    None => Decoded::Invalid(4),
                }
            }
            _ => Decoded::Invalid(invalid_len(s)),
        },
        _ => Decoded::Invalid(1),
    }
}

/// Bytes to skip for a truncated multi-byte sequence: the lead byte plus the
/// continuation bytes that did follow it.
fn invalid_len(s: &[u8]) -> usize {
    1 + s[1..]
        .iter()
        .take(3)
        .take_while(|b| **b & 0xc0 == 0x80)
        .count()
}
