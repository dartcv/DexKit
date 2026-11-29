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

//! FlatBuffers schema types for the `dexkit.schema` namespace.
//!
//! `schema_generated.rs` is produced by `python schema/gen_code.py` and must not be edited.
//! Vectors of unions (not supported by flatc's Rust generator) are exposed as the wire-level
//! pair `<name>_type: [ubyte]` + `<name>: [UnionVectorElement]`; see `schema/gen_code.py`.

#[allow(
    clippy::all,
    dead_code,
    unused_imports,
    unused_variables,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    mismatched_lifetime_syntaxes,
    deprecated,
    unsafe_op_in_unsafe_fn
)]
#[rustfmt::skip]
mod schema_generated;

pub use self::schema_generated::dexkit::schema::*;

mod union_vec;

pub use self::union_vec::{InvalidUnionVector, MatcherValue, NumberValue, UnknownUnionTag};
