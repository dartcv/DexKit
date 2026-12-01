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

//! The data getters of `DexKit` (`DexKit::Get*` in `Core/dexkit/dexkit.cpp`).
//!
//! FlatBuffers results are returned finished, as the bytes the JNI layer
//! wraps in a `ByteArray`; `None` is a null result. Dex strings stay raw
//! MUTF-8 bytes (ruling R20). Ids come from callers and may be hostile: an
//! id that names no dex gives what C++ gives for an empty row, and one that
//! names no class, method or field of its dex gives the default bean of
//! `results`.
//!
//! The init flags each getter enters its query with are those of the C++
//! getter (`EnterQueryExecution`): 0 for all but `GetUsingFields`, whose rows
//! need the field-use table. Annotation, opcode, string and number getters
//! read a built table when there is one and otherwise decode the dex, like
//! the lazy fallbacks of `DexItem`.

use std::sync::Arc;

use flatbuffers::{FlatBufferBuilder, WIPOffset};

use crate::dex::annotations::AnnotationSetRefList;
use crate::dex::leb::read_uleb128;
use crate::dex::{AnnotationSet, NO_INDEX};
use crate::dex_item::DexItem;
use crate::dexkit::{DexKit, Dexes, QueryGuard};
use crate::flags::{K_FIELD_IDENTITY, K_METHOD_USING_FIELD};
use crate::index::{decode_field_use, parse_field_descriptor, parse_method_descriptor};
use crate::index::{try_decode_id, FieldDescriptorView, MethodDescriptorView};
use crate::results::*;
use crate::schema::*;

/// `GetParameterNames` result: a name per parameter, `None` for unnamed.
pub type ParameterNames = Vec<Option<Vec<u8>>>;

/// The dex an id names, if there is one.
fn dex_of<'g>(guard: &'g QueryGuard<'_>, id: i64) -> Option<(&'g Arc<DexItem>, u32)> {
    let (dex, idx) = try_decode_id(id)?;
    Some((guard.items().get(usize::from(dex))?, idx))
}

fn finish<'a, T>(mut b: FlatBufferBuilder<'a>, root: WIPOffset<T>) -> Vec<u8> {
    b.finish(root, None);
    b.finished_data().to_vec()
}

/// `MatchesDescriptor` for methods.
fn matches_method(item: &DexItem, method_idx: u32, d: &MethodDescriptorView<'_>) -> bool {
    let dex = item.dex();
    let Some(method) = dex.try_method(method_idx) else {
        return false;
    };
    if item.string(method.name_idx) != d.name
        || item.type_name(u32::from(method.class_idx)) != d.declaring_type
    {
        return false;
    }
    let types = item.proto_parameters(u32::from(method.proto_idx));
    if types.len() != d.parameter_count {
        return false;
    }
    let Some(proto) = dex.try_proto(u32::from(method.proto_idx)) else {
        return false;
    };
    if item.type_name(proto.return_type_idx) != d.return_type {
        return false;
    }
    let mut remaining = d.parameters;
    for t in types.iter() {
        let name = item.type_name(u32::from(t));
        let Some(rest) = remaining.strip_prefix(name) else {
            return false;
        };
        remaining = rest;
    }
    remaining.is_empty()
}

/// `MatchesDescriptor` for fields.
fn matches_field(item: &DexItem, field_idx: u32, d: &FieldDescriptorView<'_>) -> bool {
    let Some(field) = item.dex().try_field(field_idx) else {
        return false;
    };
    item.string(field.name_idx) == d.name
        && item.type_name(u32::from(field.class_idx)) == d.declaring_type
        && item.type_name(u32::from(field.type_idx)) == d.ty
}

/// The class descriptor part of a member descriptor (`substr(0, find("->"))`).
fn class_part(descriptor: &[u8]) -> &[u8] {
    match descriptor.windows(2).position(|w| w == b"->") {
        Some(end) => &descriptor[..end],
        None => descriptor,
    }
}

// ---- annotation sets ----------------------------------------------------

/// The annotations directory of the class_def C++ reads for `class_idx`:
/// `type_def_idx[class_idx]`, which is 0 for a type this dex does not define.
fn lazy_directory(
    item: &DexItem,
    class_idx: u32,
) -> Option<(
    crate::dex::DexFile<'_>,
    crate::dex::AnnotationsDirectory<'_>,
)> {
    let dex = item.dex();
    let def = dex
        .class_defs()
        .get(usize::from(item.raw_class_def_idx(class_idx)?))?;
    let directory = dex.annotations_directory(def.annotations_off)?;
    Some((dex, directory))
}

/// `GetClassAnnotationBeans`: the class annotation set.
pub(crate) fn class_annotation_set(item: &DexItem, type_idx: u32) -> Option<AnnotationSet<'_>> {
    if let Some(table) = item.class_annotations() {
        let off = *table.get(type_idx as usize)?;
        return item.dex().annotation_set(off).ok();
    }
    let (_, directory) = lazy_directory(item, type_idx)?;
    directory.class_set().ok()
}

/// `GetMethodAnnotationBeans`.
pub(crate) fn method_annotation_set(item: &DexItem, method_idx: u32) -> Option<AnnotationSet<'_>> {
    if let Some(table) = item.method_annotations() {
        let off = *table.get(method_idx as usize)?;
        return item.dex().annotation_set(off).ok();
    }
    let method = item.dex().try_method(method_idx)?;
    let (dex, directory) = lazy_directory(item, u32::from(method.class_idx))?;
    let (_, off) = directory.methods().raw().find(|&(m, _)| m == method_idx)?;
    dex.annotation_set(off).ok()
}

/// `GetFieldAnnotationBeans`.
pub(crate) fn field_annotation_set(item: &DexItem, field_idx: u32) -> Option<AnnotationSet<'_>> {
    if let Some(table) = item.field_annotations() {
        let off = *table.get(field_idx as usize)?;
        return item.dex().annotation_set(off).ok();
    }
    let field = item.dex().try_field(field_idx)?;
    let (dex, directory) = lazy_directory(item, u32::from(field.class_idx))?;
    let (_, off) = directory.fields().raw().find(|&(f, _)| f == field_idx)?;
    dex.annotation_set(off).ok()
}

/// `GetParameterAnnotationBeans`: one set per parameter, `None` for a
/// parameter without annotations; positions are significant.
pub(crate) fn parameter_annotation_sets(
    item: &DexItem,
    method_idx: u32,
) -> Vec<Option<AnnotationSet<'_>>> {
    if let Some(table) = item.method_parameter_annotations() {
        let dex = item.dex();
        return table
            .get(method_idx as usize)
            .iter()
            .map(|&off| dex.annotation_set(off).ok())
            .collect();
    }
    let Some(method) = item.dex().try_method(method_idx) else {
        return Vec::new();
    };
    let Some((dex, directory)) = lazy_directory(item, u32::from(method.class_idx)) else {
        return Vec::new();
    };
    let Some((_, off)) = directory.parameters().raw().find(|&(m, _)| m == method_idx) else {
        return Vec::new();
    };
    match AnnotationSetRefList::parse(dex.bytes(), off) {
        Ok(list) => list.iter().map(Result::ok).collect(),
        Err(_) => Vec::new(),
    }
}

/// An `AnnotationMetaArrayHolder` of the annotations of `set`.
fn annotation_holder<'a>(
    b: &mut FlatBufferBuilder<'a>,
    dexes: &Dexes,
    item: &DexItem,
    set: Option<AnnotationSet<'_>>,
) -> WIPOffset<AnnotationMetaArrayHolder<'a>> {
    let metas: Vec<_> = set
        .into_iter()
        .flat_map(|set| set.iter())
        .map(|(visibility, annotation)| annotation_meta(b, dexes, item, visibility, &annotation))
        .collect();
    let metas = b.create_vector(&metas);
    AnnotationMetaArrayHolder::create(
        b,
        &AnnotationMetaArrayHolderArgs {
            annotations: Some(metas),
        },
    )
}

impl DexKit {
    /// `GetClassData`: the `ClassMeta` of the class `descriptor` names, or
    /// `None` when no dex defines it.
    pub fn get_class_data(&self, descriptor: &[u8]) -> Option<Vec<u8>> {
        let guard = self.enter_query(0);
        let (dex_id, type_idx) = guard.dexes().class_decl(descriptor)?;
        let item = guard.dexes().dex_item(dex_id)?;
        let mut b = FlatBufferBuilder::new();
        let root = class_meta(&mut b, guard.dexes(), item, type_idx);
        Some(finish(b, root))
    }

    /// `GetMethodData`: the `MethodMeta` of `Lcls;->name(params)ret`, or
    /// `None` when the class or the method is not found.
    pub fn get_method_data(&self, descriptor: &[u8]) -> Option<Vec<u8>> {
        let guard = self.enter_query(0);
        let (dex_id, type_idx) = guard.dexes().class_decl(class_part(descriptor))?;
        let item = guard.dexes().dex_item(dex_id)?;
        let view = parse_method_descriptor(descriptor)?;
        if view.declaring_type != item.type_name(type_idx) {
            return None;
        }
        let method_idx = item
            .class_method_ids(type_idx)
            .iter()
            .copied()
            .find(|&m| matches_method(item, m, &view))?;
        let mut b = FlatBufferBuilder::new();
        let root = method_meta(&mut b, guard.dexes(), item, method_idx);
        Some(finish(b, root))
    }

    /// `GetFieldData`: the `FieldMeta` of `Lcls;->name:type`, or `None` when
    /// the class or the field is not found.
    pub fn get_field_data(&self, descriptor: &[u8]) -> Option<Vec<u8>> {
        let guard = self.enter_query(0);
        let (dex_id, type_idx) = guard.dexes().class_decl(class_part(descriptor))?;
        let item = guard.dexes().dex_item(dex_id)?;
        let view = parse_field_descriptor(descriptor)?;
        if view.declaring_type != item.type_name(type_idx) {
            return None;
        }
        let field_idx = item
            .class_field_ids(type_idx)
            .iter()
            .find(|&f| matches_field(item, f, &view))?;
        let mut b = FlatBufferBuilder::new();
        let root = field_meta(&mut b, guard.dexes(), item, field_idx);
        Some(finish(b, root))
    }

    /// `GetClassByIds`: a `ClassMetaArrayHolder`, one row per id, in order.
    pub fn get_class_by_ids(&self, ids: &[i64]) -> Vec<u8> {
        let guard = self.enter_query(0);
        let mut b = FlatBufferBuilder::new();
        let rows: Vec<_> = ids
            .iter()
            .map(|&id| match dex_of(&guard, id) {
                Some((item, idx)) => class_meta(&mut b, guard.dexes(), item, idx),
                None => default_class_meta(&mut b),
            })
            .collect();
        let classes = b.create_vector(&rows);
        let root = ClassMetaArrayHolder::create(
            &mut b,
            &ClassMetaArrayHolderArgs {
                classes: Some(classes),
            },
        );
        finish(b, root)
    }

    /// `GetMethodByIds`.
    pub fn get_method_by_ids(&self, ids: &[i64]) -> Vec<u8> {
        let guard = self.enter_query(0);
        let mut b = FlatBufferBuilder::new();
        let rows: Vec<_> = ids
            .iter()
            .map(|&id| match dex_of(&guard, id) {
                Some((item, idx)) => method_meta(&mut b, guard.dexes(), item, idx),
                None => default_method_meta(&mut b),
            })
            .collect();
        let methods = b.create_vector(&rows);
        let root = MethodMetaArrayHolder::create(
            &mut b,
            &MethodMetaArrayHolderArgs {
                methods: Some(methods),
            },
        );
        finish(b, root)
    }

    /// `GetFieldByIds`.
    pub fn get_field_by_ids(&self, ids: &[i64]) -> Vec<u8> {
        let guard = self.enter_query(0);
        let mut b = FlatBufferBuilder::new();
        let rows: Vec<_> = ids
            .iter()
            .map(|&id| match dex_of(&guard, id) {
                Some((item, idx)) => field_meta(&mut b, guard.dexes(), item, idx),
                None => default_field_meta(&mut b),
            })
            .collect();
        let fields = b.create_vector(&rows);
        let root = FieldMetaArrayHolder::create(
            &mut b,
            &FieldMetaArrayHolderArgs {
                fields: Some(fields),
            },
        );
        finish(b, root)
    }

    /// Shared body of the three single-set annotation getters.
    fn annotations_of(
        &self,
        id: i64,
        set_of: impl for<'i> Fn(&'i DexItem, u32) -> Option<AnnotationSet<'i>>,
    ) -> Vec<u8> {
        let guard = self.enter_query(0);
        let mut b = FlatBufferBuilder::new();
        let root = match dex_of(&guard, id) {
            Some((item, idx)) => {
                let set = set_of(item, idx);
                annotation_holder(&mut b, guard.dexes(), item, set)
            }
            None => {
                let empty = b.create_vector::<WIPOffset<AnnotationMeta>>(&[]);
                AnnotationMetaArrayHolder::create(
                    &mut b,
                    &AnnotationMetaArrayHolderArgs {
                        annotations: Some(empty),
                    },
                )
            }
        };
        finish(b, root)
    }

    /// `GetClassAnnotations`: an `AnnotationMetaArrayHolder`.
    pub fn get_class_annotations(&self, id: i64) -> Vec<u8> {
        self.annotations_of(id, class_annotation_set)
    }

    /// `GetFieldAnnotations`.
    pub fn get_field_annotations(&self, id: i64) -> Vec<u8> {
        self.annotations_of(id, field_annotation_set)
    }

    /// `GetMethodAnnotations`.
    pub fn get_method_annotations(&self, id: i64) -> Vec<u8> {
        self.annotations_of(id, method_annotation_set)
    }

    /// `GetParameterAnnotations`: a `ParametersAnnotationMetaArrayHoler` with
    /// one holder per parameter (empty for an unannotated one).
    pub fn get_parameter_annotations(&self, id: i64) -> Vec<u8> {
        let guard = self.enter_query(0);
        let mut b = FlatBufferBuilder::new();
        let holders: Vec<_> = match dex_of(&guard, id) {
            Some((item, idx)) => parameter_annotation_sets(item, idx)
                .into_iter()
                .map(|set| annotation_holder(&mut b, guard.dexes(), item, set))
                .collect(),
            None => Vec::new(),
        };
        let holders = b.create_vector(&holders);
        let root = ParametersAnnotationMetaArrayHoler::create(
            &mut b,
            &ParametersAnnotationMetaArrayHolerArgs {
                annotations_array: Some(holders),
            },
        );
        finish(b, root)
    }

    /// `GetParameterNames`: the names in the method's debug info; `None`
    /// when the method has no code or no debug info.
    pub fn get_parameter_names(&self, id: i64) -> Option<ParameterNames> {
        let guard = self.enter_query(0);
        let (item, idx) = dex_of(&guard, id)?;
        let debug_info_off = item.method_code(idx)?.debug_info_off;
        if debug_info_off == 0 {
            return None;
        }
        let data = item.dex().bytes();
        let mut pos = debug_info_off as usize;
        read_uleb128(data, &mut pos)?; // line_start
        let count = read_uleb128(data, &mut pos)?;
        let mut names = Vec::new();
        for _ in 0..count {
            let Some(raw) = read_uleb128(data, &mut pos) else {
                break;
            };
            // `ReadULeb128(&ptr) - 1`; 0 (`kNoIndex` after the decrement) is "no name".
            let name_idx = raw.wrapping_sub(1);
            names.push(
                if name_idx == NO_INDEX || name_idx as usize >= item.dex().string_count() {
                    None
                } else {
                    Some(item.string(name_idx).to_vec())
                },
            );
        }
        Some(names)
    }

    /// `GetMethodOpCodes`: the opcode of each instruction.
    pub fn get_method_op_codes(&self, id: i64) -> Vec<u8> {
        let guard = self.enter_query(0);
        dex_of(&guard, id)
            .map(|(item, idx)| item.method_op_codes(idx))
            .unwrap_or_default()
    }

    /// `GetUsingStrings`: the strings of the method's `const-string*`.
    pub fn get_using_strings(&self, id: i64) -> Vec<Vec<u8>> {
        let guard = self.enter_query(0);
        let Some((item, idx)) = dex_of(&guard, id) else {
            return Vec::new();
        };
        item.method_using_string_ids(idx)
            .into_iter()
            .map(|s| item.string(s).to_vec())
            .collect()
    }

    /// `GetUsingNumbers`: a `UsingNumberMetaArrayHolder`.
    pub fn get_using_numbers(&self, id: i64) -> Vec<u8> {
        let guard = self.enter_query(0);
        let numbers = dex_of(&guard, id)
            .map(|(item, idx)| item.method_using_number_list(idx))
            .unwrap_or_default();
        let rows: Vec<_> = numbers.iter().map(using_number_meta).collect();
        let mut b = FlatBufferBuilder::new();
        let items = b.create_vector(&rows);
        let root = UsingNumberMetaArrayHolder::create(
            &mut b,
            &UsingNumberMetaArrayHolderArgs { items: Some(items) },
        );
        finish(b, root)
    }

    /// `GetUsingFields`: a `UsingFieldMetaArrayHolder`.
    pub fn get_using_fields(&self, id: i64) -> Vec<u8> {
        let guard = self.enter_query(K_FIELD_IDENTITY | K_METHOD_USING_FIELD);
        let mut b = FlatBufferBuilder::new();
        let rows: Vec<_> = match dex_of(&guard, id) {
            Some((item, idx)) => item
                .method_using_fields()
                .map(|table| table.get(idx as usize))
                .unwrap_or_default()
                .iter()
                .map(|&field_use| {
                    let (field, is_getting) = decode_field_use(field_use);
                    using_field_meta(&mut b, guard.dexes(), item, field, is_getting)
                })
                .collect(),
            None => Vec::new(),
        };
        let items = b.create_vector(&rows);
        let root = UsingFieldMetaArrayHolder::create(
            &mut b,
            &UsingFieldMetaArrayHolderArgs { items: Some(items) },
        );
        finish(b, root)
    }
}
