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

mod admission;
pub mod analyze;
pub mod batch;
pub mod dex;
pub mod dex_item;
pub mod dexkit;
pub mod error;
pub mod exec;
pub mod find;
mod find_prefilter;
pub mod flags;
mod gate;
pub mod getters;
pub mod index;
pub mod matcher;
mod method_rows;
#[cfg(feature = "internal-metrics")]
pub mod metrics;
pub mod mmap;
pub mod results;
pub mod scheduler;
pub mod schema;
pub mod string_match;
mod trace;
pub mod xref;
pub mod zip;

pub use admission::AdmissionState;
pub use dex_item::DexItem;
pub use dexkit::{DexKit, Dexes, QueryGuard, WarmUpHook};
