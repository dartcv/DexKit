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

//! FlatBuffers writers for the result tables (`beans.cpp` and the `Get*Bean`
//! helpers of `dex_item.cpp`).
//!
//! Every function writes straight into the caller's builder and returns the
//! table offset, so find tasks reuse them for their result lists. Dex
//! strings are MUTF-8 and are written as raw bytes (ruling R20), never
//! through `str`.
//!
//! An id that is not in the dex (the C++ core reads out of bounds there)
//! gives the default-constructed bean of C++: every id `u32::MAX`, empty
//! strings and lists.
//!
//! Beans follow the cross-dex redirects of C++: a class this dex only
//! references is described by the dex `class_decl` names (`GetClassBean`), and
//! a method or field of such a class, once the cross-ref phase (`xref`) has
//! bound it in `method_cross_info` / `field_cross_info`, is described by its
//! defining dex (`GetMethodBean` / `GetFieldBean`). Before the binding exists,
//! or when it did not match, the referencing dex describes it.

use flatbuffers::{FlatBufferBuilder, UnionWIPOffset, WIPOffset};

use crate::dex::encoded::{EncodedAnnotation, EncodedValue};
use crate::dex_item::DexItem;
use crate::dexkit::Dexes;
use crate::index::EncodeNumber;
use crate::index::NumberLiteral;
use crate::schema::*;

/// `dex::kAccAbstract`, `kAccNative`, `kAccSynchronized` and
/// `kAccDeclaredSynchronized`.
const ACC_ABSTRACT: u32 = 0x0400;
const ACC_NATIVE: u32 = 0x0100;
const ACC_SYNCHRONIZED: u32 = 0x0020;
const ACC_DECLARED_SYNCHRONIZED: u32 = 0x0002_0000;
/// `dex::kVisibilitySystem`.
const VISIBILITY_SYSTEM: u8 = 2;

/// The raw bytes of `s` as a FlatBuffers string (`CreateString`).
pub fn byte_string<'a>(b: &mut FlatBufferBuilder<'a>, s: &[u8]) -> WIPOffset<&'a str> {
    WIPOffset::new(b.create_byte_string(s).value())
}

/// `JavaModifiers`.
pub const fn java_modifiers(access_flags: u32) -> u32 {
    access_flags & 0xffff
}

/// `JavaMethodModifiers`.
pub const fn java_method_modifiers(mut access_flags: u32) -> u32 {
    if access_flags & ACC_ABSTRACT != 0 {
        access_flags &= !ACC_NATIVE;
    }
    access_flags &= !ACC_SYNCHRONIZED;
    if access_flags & ACC_DECLARED_SYNCHRONIZED != 0 {
        access_flags |= ACC_SYNCHRONIZED;
    }
    java_modifiers(access_flags)
}

fn ids_vector<'a>(
    b: &mut FlatBufferBuilder<'a>,
    ids: impl Iterator<Item = u32>,
) -> WIPOffset<flatbuffers::Vector<'a, i32>> {
    let ids: Vec<i32> = ids.map(|id| id as i32).collect();
    b.create_vector(&ids)
}

/// `GetMethodDescriptor`: `Lcls;->name(params)ret`; `None` when `idx` is not
/// a method of `item`.
pub fn method_descriptor(item: &DexItem, idx: u32) -> Option<Vec<u8>> {
    let dex = item.dex();
    let method = dex.try_method(idx)?;
    let proto = dex.try_proto(u32::from(method.proto_idx))?;
    let parameters = item.proto_parameters(u32::from(method.proto_idx));
    let mut d = Vec::new();
    item.put_method_descriptor(&mut d, &method, &proto, parameters);
    Some(d)
}

/// `GetFieldDescriptor`: `Lcls;->name:type`; `None` when `idx` is not a
/// field of `item`.
pub fn field_descriptor(item: &DexItem, idx: u32) -> Option<Vec<u8>> {
    let field = item.dex().try_field(idx)?;
    let mut d = item.type_name(u32::from(field.class_idx)).to_vec();
    d.extend_from_slice(b"->");
    d.extend_from_slice(item.string(field.name_idx));
    d.push(b':');
    d.extend_from_slice(item.type_name(u32::from(field.type_idx)));
    Some(d)
}

/// `ReadInnerClassAccessFlags`: the `accessFlags` of the system `InnerClass`
/// annotation of a class defined in `item`.
fn inner_class_access_flags(item: &DexItem, type_idx: u32) -> Option<u32> {
    let def = item.class_def(type_idx)?;
    let dex = item.dex();
    let directory = dex.annotations_directory(def.annotations_off)?;
    if directory.class_annotations_off == 0 {
        return None;
    }
    let set = directory.class_set().ok()?;
    for (visibility, annotation) in set.iter() {
        if visibility != VISIBILITY_SYSTEM
            || item.type_name(annotation.type_idx) != b"Ldalvik/annotation/InnerClass;"
        {
            continue;
        }
        // Elements are sorted by name id, so `accessFlags` comes first in the
        // standard annotation; anything else ends the search.
        let first = annotation.elements().next()?;
        if item.string(first.name_idx) != b"accessFlags" {
            return None;
        }
        return match first.value {
            EncodedValue::Int(flags) => Some(flags as u32),
            _ => None,
        };
    }
    None
}

/// `GetClassModifiers`: an `InnerClass` flag word replaces the class_def's,
/// even a zero one.
pub fn class_modifiers(item: &DexItem, type_idx: u32) -> u32 {
    java_modifiers(
        inner_class_access_flags(item, type_idx)
            .unwrap_or_else(|| item.class_access_flags(type_idx)),
    )
}

/// The `ClassMeta` of an id that is not in the dex (`ClassBean` defaults).
pub fn default_class_meta<'a>(b: &mut FlatBufferBuilder<'a>) -> WIPOffset<ClassMeta<'a>> {
    let source_file = byte_string(b, b"");
    let dex_descriptor = byte_string(b, b"");
    let empty = ids_vector(b, std::iter::empty());
    let empty2 = ids_vector(b, std::iter::empty());
    let empty3 = ids_vector(b, std::iter::empty());
    ClassMeta::create(
        b,
        &ClassMetaArgs {
            id: u32::MAX,
            dex_id: u32::MAX,
            source_file: Some(source_file),
            modifiers: 0,
            access_flags: 0,
            dex_descriptor: Some(dex_descriptor),
            super_class: u32::MAX,
            interfaces: Some(empty),
            methods: Some(empty2),
            fields: Some(empty3),
        },
    )
}

/// `ClassBean::CreateClassMeta` of `GetClassBean(type_idx)`. A type another
/// dex defines (and this one only references) is described by that dex.
pub fn class_meta<'a>(
    b: &mut FlatBufferBuilder<'a>,
    dexes: &Dexes,
    item: &DexItem,
    type_idx: u32,
) -> WIPOffset<ClassMeta<'a>> {
    if (type_idx as usize) >= item.type_count() {
        return default_class_meta(b);
    }
    if !item.is_type_defined(type_idx) {
        if let Some((dex_id, idx)) = dexes.class_decl(item.type_name(type_idx)) {
            if let Some(origin) = dexes.dex_item(dex_id) {
                return class_meta_here(b, origin, idx);
            }
        }
    }
    class_meta_here(b, item, type_idx)
}

/// `GetClassBean` without the cross-dex redirect.
fn class_meta_here<'a>(
    b: &mut FlatBufferBuilder<'a>,
    item: &DexItem,
    type_idx: u32,
) -> WIPOffset<ClassMeta<'a>> {
    if (type_idx as usize) >= item.type_count() {
        return default_class_meta(b);
    }
    let source_file;
    let (mut modifiers, mut access_flags, mut super_class) = (0, 0, u32::MAX);
    let (interfaces, methods, fields);
    if let Some(def) = item.class_def(type_idx) {
        source_file = byte_string(b, item.class_source_file(type_idx));
        access_flags = def.access_flags;
        modifiers = class_modifiers(item, type_idx);
        super_class = def.superclass_idx;
        interfaces = ids_vector(b, item.interface_type_ids(type_idx).iter().map(u32::from));
        fields = ids_vector(b, item.class_field_ids(type_idx).iter());
        methods = ids_vector(b, item.class_method_ids(type_idx).iter().copied());
    } else {
        source_file = byte_string(b, b"");
        interfaces = ids_vector(b, std::iter::empty());
        fields = ids_vector(b, std::iter::empty());
        methods = ids_vector(b, std::iter::empty());
    }
    let dex_descriptor = byte_string(b, item.type_name(type_idx));
    ClassMeta::create(
        b,
        &ClassMetaArgs {
            id: type_idx,
            dex_id: u32::from(item.id()),
            source_file: Some(source_file),
            modifiers,
            access_flags,
            dex_descriptor: Some(dex_descriptor),
            super_class,
            interfaces: Some(interfaces),
            methods: Some(methods),
            fields: Some(fields),
        },
    )
}

/// The `MethodMeta` of an id that is not in the dex (`MethodBean` defaults).
pub fn default_method_meta<'a>(b: &mut FlatBufferBuilder<'a>) -> WIPOffset<MethodMeta<'a>> {
    let dex_descriptor = byte_string(b, b"");
    let parameter_types = ids_vector(b, std::iter::empty());
    MethodMeta::create(
        b,
        &MethodMetaArgs {
            id: u32::MAX,
            dex_id: u32::MAX,
            class_id: u32::MAX,
            modifiers: 0,
            access_flags: 0,
            dex_descriptor: Some(dex_descriptor),
            return_type: u32::MAX,
            parameter_types: Some(parameter_types),
        },
    )
}

/// `MethodBean::CreateMethodMeta` of `GetMethodBean(method_idx)`.
///
/// A method of a type another dex defines, once bound to its definition by the cross-ref
/// phase (`method_cross_info`), is described by the defining dex (dex_item.cpp:720-728).
pub fn method_meta<'a>(
    b: &mut FlatBufferBuilder<'a>,
    dexes: &Dexes,
    item: &DexItem,
    method_idx: u32,
) -> WIPOffset<MethodMeta<'a>> {
    let (item, idx) = method_origin(dexes, item, method_idx);
    method_meta_here(b, item, idx)
}

/// The method `GetMethodBean(method_idx)` describes: the definition of a method of a type
/// another dex defines, if it is bound to it.
pub(crate) fn method_origin<'d>(
    dexes: &'d Dexes,
    item: &'d DexItem,
    method_idx: u32,
) -> (&'d DexItem, u32) {
    item.method_cross_info(method_idx)
        .filter(|_| {
            let method = item.dex().try_method(method_idx);
            method.is_some_and(|m| !item.is_type_defined(u32::from(m.class_idx)))
        })
        .and_then(|binding| origin_of(dexes, Some(binding)))
        .unwrap_or((item, method_idx))
}

/// The defining dex and idx a cross-ref binding names (`GetDexItem(dex)`).
fn origin_of(dexes: &Dexes, binding: Option<(u16, u32)>) -> Option<(&DexItem, u32)> {
    let (dex_id, idx) = binding?;
    Some((dexes.dex_item(dex_id)?, idx))
}

/// `GetMethodBean` without the cross-dex redirect.
fn method_meta_here<'a>(
    b: &mut FlatBufferBuilder<'a>,
    item: &DexItem,
    method_idx: u32,
) -> WIPOffset<MethodMeta<'a>> {
    let dex = item.dex();
    let (Some(method), Some(descriptor)) = (
        dex.try_method(method_idx),
        method_descriptor(item, method_idx),
    ) else {
        return default_method_meta(b);
    };
    let proto = dex.proto(u32::from(method.proto_idx));
    let access_flags = item.method_access_flags(method_idx);
    let dex_descriptor = byte_string(b, &descriptor);
    let parameter_types = ids_vector(
        b,
        item.proto_parameters(u32::from(method.proto_idx))
            .iter()
            .map(u32::from),
    );
    MethodMeta::create(
        b,
        &MethodMetaArgs {
            id: method_idx,
            dex_id: u32::from(item.id()),
            class_id: u32::from(method.class_idx),
            modifiers: java_method_modifiers(access_flags),
            access_flags,
            dex_descriptor: Some(dex_descriptor),
            return_type: proto.return_type_idx,
            parameter_types: Some(parameter_types),
        },
    )
}

/// The `FieldMeta` of an id that is not in the dex (`FieldBean` defaults).
pub fn default_field_meta<'a>(b: &mut FlatBufferBuilder<'a>) -> WIPOffset<FieldMeta<'a>> {
    let dex_descriptor = byte_string(b, b"");
    FieldMeta::create(
        b,
        &FieldMetaArgs {
            id: u32::MAX,
            dex_id: u32::MAX,
            class_id: u32::MAX,
            modifiers: 0,
            access_flags: 0,
            dex_descriptor: Some(dex_descriptor),
            type_id: u32::MAX,
        },
    )
}

/// `FieldBean::CreateFieldMeta` of `GetFieldBean(field_idx)`.
///
/// A field of a type another dex defines, once bound to its definition by the cross-ref phase
/// (`field_cross_info`), is described by the defining dex (dex_item.cpp:750-758).
pub fn field_meta<'a>(
    b: &mut FlatBufferBuilder<'a>,
    dexes: &Dexes,
    item: &DexItem,
    field_idx: u32,
) -> WIPOffset<FieldMeta<'a>> {
    let binding = item
        .dex()
        .try_field(field_idx)
        .filter(|f| !item.is_type_defined(u32::from(f.class_idx)))
        .and_then(|_| item.field_cross_info(field_idx));
    if let Some((origin, idx)) = origin_of(dexes, binding) {
        return field_meta_here(b, origin, idx);
    }
    field_meta_here(b, item, field_idx)
}

/// `GetFieldBean` without the cross-dex redirect.
fn field_meta_here<'a>(
    b: &mut FlatBufferBuilder<'a>,
    item: &DexItem,
    field_idx: u32,
) -> WIPOffset<FieldMeta<'a>> {
    let (Some(field), Some(descriptor)) = (
        item.dex().try_field(field_idx),
        field_descriptor(item, field_idx),
    ) else {
        return default_field_meta(b);
    };
    let access_flags = item.field_access_flags(field_idx);
    let dex_descriptor = byte_string(b, &descriptor);
    FieldMeta::create(
        b,
        &FieldMetaArgs {
            id: field_idx,
            dex_id: u32::from(item.id()),
            class_id: u32::from(field.class_idx),
            modifiers: java_modifiers(access_flags),
            access_flags,
            dex_descriptor: Some(dex_descriptor),
            type_id: u32::from(field.type_idx),
        },
    )
}

/// `UsingFieldBean::CreateUsingFieldMeta`.
pub fn using_field_meta<'a>(
    b: &mut FlatBufferBuilder<'a>,
    dexes: &Dexes,
    item: &DexItem,
    field_idx: u32,
    is_getting: bool,
) -> WIPOffset<UsingFieldMeta<'a>> {
    let field = field_meta(b, dexes, item, field_idx);
    UsingFieldMeta::create(
        b,
        &UsingFieldMetaArgs {
            field: Some(field),
            using_type: if is_getting {
                UsingType::Get
            } else {
                UsingType::Put
            },
        },
    )
}

/// The `UsingNumberMeta` row of a cached literal: the bits of a `long`, or
/// the low 32 bits (sign-extended value) of anything narrower.
pub fn using_number_meta(number: &EncodeNumber) -> UsingNumberMeta {
    let raw_bits = match number.value {
        NumberLiteral::Byte(v) => u64::from(i32::from(v) as u32),
        NumberLiteral::Short(v) => u64::from(i32::from(v) as u32),
        NumberLiteral::Int(v) => u64::from(v as u32),
        NumberLiteral::Long(v) => v as u64,
    };
    UsingNumberMeta::new(raw_bits, number.op)
}

/// `AnnotationEncodeValueBean::CreateAnnotationEncodeValueMeta`.
///
/// `GetAnnotationEncodeValueBean` has no case for a field value (0x19):
/// slicer parses it (reader.cc, `kEncodedField`), but the C++ bean then takes
/// the default branch of both switches, which leaves `bean.type`
/// uninitialized (undefined behavior). Method type (0x15) and method handle
/// (0x16) values make slicer abort (`unexpected value type`). All three are
/// written as `NullValue` here (ruling R27).
pub fn encode_value_meta<'a>(
    b: &mut FlatBufferBuilder<'a>,
    dexes: &Dexes,
    item: &DexItem,
    value: EncodedValue<'_>,
) -> WIPOffset<AnnotationEncodeValueMeta<'a>> {
    let (ty, offset): (AnnotationEncodeValueType, WIPOffset<UnionWIPOffset>) = match value {
        EncodedValue::Byte(v) => (
            AnnotationEncodeValueType::ByteValue,
            EncodeValueByte::create(b, &EncodeValueByteArgs { value: v }).as_union_value(),
        ),
        EncodedValue::Short(v) => (
            AnnotationEncodeValueType::ShortValue,
            EncodeValueShort::create(b, &EncodeValueShortArgs { value: v }).as_union_value(),
        ),
        EncodedValue::Char(v) => (
            AnnotationEncodeValueType::CharValue,
            EncodeValueChar::create(b, &EncodeValueCharArgs { value: v as i16 }).as_union_value(),
        ),
        EncodedValue::Int(v) => (
            AnnotationEncodeValueType::IntValue,
            EncodeValueInt::create(b, &EncodeValueIntArgs { value: v }).as_union_value(),
        ),
        EncodedValue::Long(v) => (
            AnnotationEncodeValueType::LongValue,
            EncodeValueLong::create(b, &EncodeValueLongArgs { value: v }).as_union_value(),
        ),
        EncodedValue::Float(v) => (
            AnnotationEncodeValueType::FloatValue,
            EncodeValueFloat::create(b, &EncodeValueFloatArgs { value: v }).as_union_value(),
        ),
        EncodedValue::Double(v) => (
            AnnotationEncodeValueType::DoubleValue,
            EncodeValueDouble::create(b, &EncodeValueDoubleArgs { value: v }).as_union_value(),
        ),
        EncodedValue::String(idx) => {
            let s = byte_string(b, item.string(idx));
            (
                AnnotationEncodeValueType::StringValue,
                EncodeValueString::create(b, &EncodeValueStringArgs { value: Some(s) })
                    .as_union_value(),
            )
        }
        EncodedValue::Type(idx) => (
            AnnotationEncodeValueType::TypeValue,
            class_meta(b, dexes, item, idx).as_union_value(),
        ),
        EncodedValue::Method(idx) => (
            AnnotationEncodeValueType::MethodValue,
            method_meta(b, dexes, item, idx).as_union_value(),
        ),
        EncodedValue::Enum(idx) => (
            AnnotationEncodeValueType::EnumValue,
            field_meta(b, dexes, item, idx).as_union_value(),
        ),
        EncodedValue::Array(array) => {
            let values: Vec<_> = array
                .iter()
                .map(|v| encode_value_meta(b, dexes, item, v))
                .collect();
            let values = b.create_vector(&values);
            (
                AnnotationEncodeValueType::ArrayValue,
                AnnotationEncodeArray::create(
                    b,
                    &AnnotationEncodeArrayArgs {
                        values: Some(values),
                    },
                )
                .as_union_value(),
            )
        }
        EncodedValue::Annotation(annotation) => (
            AnnotationEncodeValueType::AnnotationValue,
            annotation_meta(b, dexes, item, NO_VISIBILITY, &annotation).as_union_value(),
        ),
        EncodedValue::Boolean(v) => (
            AnnotationEncodeValueType::BoolValue,
            EncodeValueBoolean::create(b, &EncodeValueBooleanArgs { value: v }).as_union_value(),
        ),
        EncodedValue::Null
        | EncodedValue::MethodType(_)
        | EncodedValue::MethodHandle(_)
        | EncodedValue::Field(_) => (
            AnnotationEncodeValueType::NullValue,
            EncodeValueNull::create(b, &EncodeValueNullArgs::default()).as_union_value(),
        ),
    };
    AnnotationEncodeValueMeta::create(
        b,
        &AnnotationEncodeValueMetaArgs {
            type_: ty,
            // `schema::AnnotationEncodeValue((int) type + 1)`.
            value_type: AnnotationEncodeValue(ty.0 as u8 + 1),
            value: Some(offset),
        },
    )
}

/// The visibility byte slicer gives a nested annotation (`-1`).
pub const NO_VISIBILITY: u8 = 0xff;

/// `AnnotationBean::CreateAnnotationMeta`.
pub fn annotation_meta<'a>(
    b: &mut FlatBufferBuilder<'a>,
    dexes: &Dexes,
    item: &DexItem,
    visibility: u8,
    annotation: &EncodedAnnotation<'_>,
) -> WIPOffset<AnnotationMeta<'a>> {
    let type_descriptor = byte_string(b, item.type_name(annotation.type_idx));
    let elements: Vec<_> = annotation
        .elements()
        .map(|element| {
            let name = byte_string(b, item.string(element.name_idx));
            let value = encode_value_meta(b, dexes, item, element.value);
            AnnotationElementMeta::create(
                b,
                &AnnotationElementMetaArgs {
                    name: Some(name),
                    value: Some(value),
                },
            )
        })
        .collect();
    let elements = b.create_vector(&elements);
    AnnotationMeta::create(
        b,
        &AnnotationMetaArgs {
            dex_id: u32::from(item.id()),
            type_id: annotation.type_idx,
            type_descriptor: Some(type_descriptor),
            visibility: if visibility == NO_VISIBILITY {
                AnnotationVisibilityType::None
            } else {
                AnnotationVisibilityType(visibility as i8)
            },
            elements: Some(elements),
        },
    )
}
