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

//! The `Backend` abstraction and the operation list shared by every backend.

/// A query engine under test. `CppBackend` wraps the C++ core; the Rust core implements the
/// same trait in a later task.
pub trait Backend {
    fn dex_num(&self) -> usize;

    /// What the dex with id `index` shows about itself, or `None` past `dex_num()`.
    fn dex_item_info(&self, index: usize) -> Option<DexItemInfo>;

    /// Sets the number of worker threads used by queries; `n` must be > 0.
    fn set_thread_num(&self, n: u32);

    /// Builds every table (`nativeInitFullCache`).
    fn init_full_cache(&self);

    /// Runs `op` on `input` (see [`InputKind`]) and returns the raw result bytes, or an empty
    /// vector when the operation yields a null result (a FlatBuffers buffer is never empty).
    fn query(&self, op: Op, input: &[u8]) -> Vec<u8>;
}

/// The part of a loaded dex that both cores expose: its id, the image and header offset it lives
/// at, and the sizes of its id sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DexItemInfo {
    pub dex_id: u32,
    pub image_len: usize,
    /// [`fnv1a64`] of the image bytes.
    pub image_hash: u64,
    /// Offset of the dex header inside its image.
    pub header_off: usize,
    pub file_size: u32,
    pub string_count: u32,
    pub type_count: u32,
    pub proto_count: u32,
    pub field_count: u32,
    pub method_count: u32,
    pub class_def_count: u32,
}

/// FNV-1a, 64 bit: the hash the C++ shim computes over an image.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &b| {
        (hash ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

/// What `Backend::query` expects as input for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    /// A FlatBuffers-encoded query; the payload names the root table type.
    Query(&'static str),
    /// A UTF-8 descriptor.
    Descriptor,
    /// Any number of little-endian `i64` ids (see [`encode_ids`]).
    Ids,
    /// Exactly one little-endian `i64` id (see [`encode_id`]).
    Id,
}

macro_rules! ops {
    ($($variant:ident => $input:expr),+ $(,)?) => {
        /// Every query/getter operation, in the declaration order of the `external fun`s in
        /// `DexKitBridge.kt`. The discriminant is the `kind` passed over the C ABI.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr(i32)]
        pub enum Op {
            $($variant),+
        }

        impl Op {
            /// All operations, in `kind` order.
            pub const ALL: &'static [Op] = &[$(Op::$variant),+];

            /// The operation name; `native<name>` is the matching `external fun`.
            pub fn name(self) -> &'static str {
                match self {
                    $(Op::$variant => stringify!($variant)),+
                }
            }

            pub fn input_kind(self) -> InputKind {
                match self {
                    $(Op::$variant => $input),+
                }
            }
        }
    };
}

ops! {
    BatchFindClassUsingStrings => InputKind::Query("BatchFindClassUsingStrings"),
    BatchFindMethodUsingStrings => InputKind::Query("BatchFindMethodUsingStrings"),
    FindClass => InputKind::Query("FindClass"),
    FindMethod => InputKind::Query("FindMethod"),
    FindField => InputKind::Query("FindField"),
    GetClassData => InputKind::Descriptor,
    GetMethodData => InputKind::Descriptor,
    GetFieldData => InputKind::Descriptor,
    GetClassByIds => InputKind::Ids,
    GetMethodByIds => InputKind::Ids,
    GetFieldByIds => InputKind::Ids,
    GetClassAnnotations => InputKind::Id,
    GetFieldAnnotations => InputKind::Id,
    GetMethodAnnotations => InputKind::Id,
    GetParameterNames => InputKind::Id,
    GetParameterAnnotations => InputKind::Id,
    GetMethodOpCodes => InputKind::Id,
    GetCallMethods => InputKind::Id,
    GetInvokeMethods => InputKind::Id,
    GetMethodUsingStrings => InputKind::Id,
    GetMethodUsingNumbers => InputKind::Id,
    GetMethodUsingFields => InputKind::Id,
    FieldGetMethods => InputKind::Id,
    FieldPutMethods => InputKind::Id,
}

impl Op {
    /// The value passed as `kind` over the C ABI.
    pub fn kind(self) -> i32 {
        self as i32
    }
}

/// Encodes one id as the input of an [`InputKind::Id`] operation.
pub fn encode_id(id: i64) -> Vec<u8> {
    id.to_le_bytes().to_vec()
}

/// Encodes ids as the input of an [`InputKind::Ids`] operation.
pub fn encode_ids(ids: &[i64]) -> Vec<u8> {
    ids.iter().flat_map(|id| id.to_le_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Operations of `DexKitBridge.kt` that a [`Backend`] runs and that are not an [`Op`], as
    /// they take no input and answer nothing.
    const CONTROL_EXTERNALS: &[&str] = &["nativeSetThreadNum", "nativeInitFullCache"];

    /// Operations of `DexKitBridge.kt` that are neither, so that no backend runs.
    const NON_QUERY_EXTERNALS: &[&str] = &[
        "nativeInitDexKit",
        "nativeInitDexKitByBytesArray",
        "nativeInitDexKitByClassLoader",
        "nativeSetMaxConcurrentQueries",
        "nativeGetDexNum",
        "nativeRelease",
        "nativeExportDexFile",
    ];

    fn read(relative: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
    }

    fn kotlin_query_externals() -> Vec<String> {
        read("../../dexkit/src/main/java/org/luckypray/dexkit/DexKitBridge.kt")
            .lines()
            .filter_map(|line| {
                let rest = line.trim().strip_prefix("private external fun ")?;
                let name = &rest[..rest.find('(')?];
                Some(name.to_owned())
            })
            .filter(|name| {
                !NON_QUERY_EXTERNALS.contains(&name.as_str())
                    && !CONTROL_EXTERNALS.contains(&name.as_str())
            })
            .collect()
    }

    #[test]
    fn ops_match_the_kotlin_declarations() {
        let kotlin = kotlin_query_externals();
        let ops: Vec<String> = Op::ALL
            .iter()
            .map(|op| format!("native{}", op.name()))
            .collect();
        assert_eq!(ops, kotlin);
        assert_eq!(Op::ALL.len(), 24);
    }

    #[test]
    fn kinds_are_dense_and_in_order() {
        for (i, op) in Op::ALL.iter().enumerate() {
            assert_eq!(op.kind(), i as i32, "{}", op.name());
        }
    }

    fn screaming_snake(name: &str) -> String {
        let mut out = String::new();
        for (i, c) in name.chars().enumerate() {
            if c.is_ascii_uppercase() && i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_uppercase());
        }
        out
    }

    #[test]
    fn shim_enum_matches_the_ops() {
        let header = read("cpp/shim.h");
        let body = header
            .split("enum dk_kind {")
            .nth(1)
            .and_then(|rest| rest.split('}').next())
            .expect("dk_kind enum in shim.h");
        let names: Vec<&str> = body
            .split(',')
            .map(|entry| entry.split('=').next().unwrap().trim())
            .filter(|entry| !entry.is_empty() && *entry != "DK_KIND_COUNT")
            .collect();
        let expected: Vec<String> = Op::ALL
            .iter()
            .map(|op| format!("DK_{}", screaming_snake(op.name())))
            .collect();
        assert_eq!(names, expected);
        assert!(body.contains("DK_KIND_COUNT"));
    }

    #[test]
    fn id_encoding_is_little_endian() {
        assert_eq!(encode_id(0x0102_0304_0506_0708), [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(encode_ids(&[1, -1]).len(), 16);
        assert_eq!(&encode_ids(&[1, -1])[8..], [0xff; 8]);
    }
}
