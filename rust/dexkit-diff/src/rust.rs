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

//! `RustBackend`: the Rust core behind the same [`Backend`] interface as the C++ core.

use std::path::Path;
use std::sync::Arc;

use dexkit_core::error::{Error, Result};
use dexkit_core::exec::SerialExecutor;
use dexkit_core::find::FindError;
use dexkit_core::flags::*;
use dexkit_core::mmap::Image;
use dexkit_core::schema::{
    BatchFindClassUsingStrings, BatchFindMethodUsingStrings, FindClass, FindField, FindMethod,
};
use dexkit_core::DexKit;

use crate::backend::{fnv1a64, Backend, DexItemInfo, Op};

/// The Rust `DexKit`, opened on one APK or dex file.
pub struct RustBackend {
    kit: Arc<DexKit>,
}

impl RustBackend {
    /// Opens an APK or dex file, panicking with the path on failure.
    pub fn open(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref();
        Self::try_open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()))
    }

    /// Opens an APK or dex file and reports the core error.
    pub fn try_open(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            kit: Arc::new(DexKit::open(path.as_ref(), 0)?),
        })
    }

    /// Opens an APK or dex file with `threads` threads for the engine and for the loading itself.
    pub fn open_on(path: impl AsRef<Path>, threads: u32) -> Result<Self> {
        assert!(threads > 0, "threadNum must be > 0");
        Ok(Self {
            kit: Arc::new(DexKit::open(path.as_ref(), threads as usize)?),
        })
    }

    /// Whether every table is built.
    pub fn is_warm(&self) -> bool {
        let aggregates = K_CALLER_METHOD | K_RW_FIELD_METHOD;
        let flags = K_CLASS_ANNOTATION
            | K_FIELD_ANNOTATION
            | K_METHOD_ANNOTATION
            | K_PARAM_ANNOTATION
            | K_USING_STRING
            | K_METHOD_INVOKING
            | K_METHOD_USING_FIELD
            | K_OP_SEQUENCE
            | K_USING_NUMBER
            | aggregates;
        let built = self.kit.dex_items().iter().all(|item| {
            !item.need_init(flags)
                && item.cross_ready_flags() & K_CROSS_REF_IDENTITY_FLAGS
                    == K_CROSS_REF_IDENTITY_FLAGS
        });
        built && self.kit.cross_ref_aggregate_flags() & aggregates == aggregates
    }

    /// Loads in-memory images like `nativeInitDexKitByBytesArray`.
    pub fn open_images(images: &[&[u8]]) -> Result<Self> {
        let kit = DexKit::new();
        kit.add_images(images.iter().map(|i| Image::Owned(i.to_vec())).collect())?;
        Ok(Self { kit: Arc::new(kit) })
    }

    /// The wrapped engine.
    pub fn kit(&self) -> &Arc<DexKit> {
        &self.kit
    }

    /// Makes the queries run on the engine's own pool of `n` threads, as in production. Without
    /// it they run there too, on `available_parallelism()` threads.
    pub fn run_on_threads(&self, n: u32) {
        self.set_thread_num(n);
        self.kit.set_test_executor(None);
    }

    /// Makes the queries run inline on the thread that asks.
    pub fn run_inline(&self) {
        self.kit
            .set_test_executor(Some(Arc::new(SerialExecutor::new())));
    }

    /// `(thread_num, workers of the query pool)`, 0 workers before a query needed the pool.
    pub fn threads(&self) -> (u32, u32) {
        let pool = u32::try_from(self.kit.query_pool_threads()).expect("few workers");
        (self.kit.thread_num(), pool)
    }

    /// `DexKit::export_dex_file`.
    pub fn export_dex_file(&self, dir: &Path) -> std::result::Result<(), Error> {
        self.kit.export_dex_file(dir)
    }
}

impl Backend for RustBackend {
    fn dex_num(&self) -> usize {
        self.kit.dex_num()
    }

    fn dex_item_info(&self, index: usize) -> Option<DexItemInfo> {
        let item = self.kit.dex_item(u16::try_from(index).ok()?)?;
        let dex = item.dex();
        let count = |n: usize| u32::try_from(n).expect("section counts fit in u32");
        Some(DexItemInfo {
            dex_id: u32::from(item.id()),
            image_len: item.image().len(),
            image_hash: fnv1a64(item.image().bytes()),
            header_off: item.header_offset(),
            file_size: dex.header().file_size,
            string_count: count(dex.string_count()),
            type_count: count(dex.type_count()),
            proto_count: count(dex.proto_count()),
            field_count: count(dex.field_count()),
            method_count: count(dex.method_count()),
            class_def_count: count(dex.class_defs().len()),
        })
    }

    fn set_thread_num(&self, n: u32) {
        assert!(n > 0, "threadNum must be > 0");
        self.kit.set_thread_num(n);
    }

    fn init_full_cache(&self) {
        self.kit.init_full_cache().expect("init_full_cache");
    }

    /// Runs `op` like the JNI bridge does and encodes the result like the C++ shim: a
    /// FlatBuffers buffer, the length-prefixed records of `cpp/shim.h`, or empty for null.
    fn query(&self, op: Op, input: &[u8]) -> Vec<u8> {
        let kit = &self.kit;
        match op {
            Op::BatchFindClassUsingStrings => find(
                op,
                kit.batch_find_class_using_strings(root::<BatchFindClassUsingStrings>(op, input)),
            ),
            Op::BatchFindMethodUsingStrings => find(
                op,
                kit.batch_find_method_using_strings(root::<BatchFindMethodUsingStrings>(op, input)),
            ),
            Op::FindClass => find(op, kit.find_class(root::<FindClass>(op, input))),
            Op::FindMethod => find(op, kit.find_method(root::<FindMethod>(op, input))),
            Op::FindField => find(op, kit.find_field(root::<FindField>(op, input))),
            Op::GetClassData => kit.get_class_data(descriptor(input)).unwrap_or_default(),
            Op::GetMethodData => kit.get_method_data(descriptor(input)).unwrap_or_default(),
            Op::GetFieldData => kit.get_field_data(descriptor(input)).unwrap_or_default(),
            Op::GetClassByIds => kit.get_class_by_ids(&ids(op, input)),
            Op::GetMethodByIds => kit.get_method_by_ids(&ids(op, input)),
            Op::GetFieldByIds => kit.get_field_by_ids(&ids(op, input)),
            Op::GetClassAnnotations => kit.get_class_annotations(id(op, input)),
            Op::GetFieldAnnotations => kit.get_field_annotations(id(op, input)),
            Op::GetMethodAnnotations => kit.get_method_annotations(id(op, input)),
            Op::GetParameterAnnotations => kit.get_parameter_annotations(id(op, input)),
            Op::GetMethodUsingNumbers => kit.get_using_numbers(id(op, input)),
            Op::GetMethodUsingFields => kit.get_using_fields(id(op, input)),
            Op::GetCallMethods => kit.get_call_methods(id(op, input)),
            Op::GetInvokeMethods => kit.get_invoke_methods(id(op, input)),
            Op::FieldGetMethods => kit.field_get_methods(id(op, input)),
            Op::FieldPutMethods => kit.field_put_methods(id(op, input)),
            Op::GetParameterNames => match kit.get_parameter_names(id(op, input)) {
                None => Vec::new(),
                Some(names) => {
                    let mut out = Vec::new();
                    put_u32(&mut out, names.len());
                    for name in &names {
                        match name {
                            Some(bytes) => put_bytes(&mut out, bytes),
                            None => out.extend_from_slice(&u32::MAX.to_le_bytes()),
                        }
                    }
                    out
                }
            },
            Op::GetMethodOpCodes => {
                let codes = kit.get_method_op_codes(id(op, input));
                let mut out = Vec::new();
                put_u32(&mut out, codes.len());
                for code in codes {
                    out.extend_from_slice(&u32::from(code).to_le_bytes());
                }
                out
            }
            Op::GetMethodUsingStrings => {
                let strings = kit.get_using_strings(id(op, input));
                let mut out = Vec::new();
                put_u32(&mut out, strings.len());
                for s in &strings {
                    put_bytes(&mut out, s);
                }
                out
            }
        }
    }
}

/// A query buffer verified like `verify_root` in the JNI bridge.
fn root<'a, T: flatbuffers::Follow<'a> + flatbuffers::Verifiable + 'a>(
    op: Op,
    input: &'a [u8],
) -> T::Inner {
    flatbuffers::root::<T>(input)
        .unwrap_or_else(|e| panic!("{}: invalid query buffer: {e}", op.name()))
}

/// A find result; a rejected query panics with the error the JNI bridge would throw.
fn find(op: Op, result: std::result::Result<Vec<u8>, FindError>) -> Vec<u8> {
    result.unwrap_or_else(|e| panic!("{}: IllegalArgumentException: {e}", op.name()))
}

/// The JNI bridge passes a NUL-terminated string; the core sees it up to the NUL.
fn descriptor(input: &[u8]) -> &[u8] {
    input.split(|&b| b == 0).next().unwrap_or(&[])
}

fn id(op: Op, input: &[u8]) -> i64 {
    let bytes: [u8; 8] = input
        .try_into()
        .unwrap_or_else(|_| panic!("{}: expects exactly one i64 id", op.name()));
    i64::from_le_bytes(bytes)
}

fn ids(op: Op, input: &[u8]) -> Vec<i64> {
    assert!(
        input.len().is_multiple_of(8),
        "{}: ids must be a multiple of 8 bytes",
        op.name()
    );
    input
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| i64::from_le_bytes(*c))
        .collect()
}

fn put_u32(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&u32::try_from(n).expect("record fits in u32").to_le_bytes());
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len());
    out.extend_from_slice(bytes);
}
