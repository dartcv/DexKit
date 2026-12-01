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

//! The class, field and method matchers of the Rust core against `DexItem::IsClassMatched`,
//! `IsFieldMatched` and `IsMethodMatched` of the C++ core (through `dk_match_class` /
//! `dk_match_field` / `dk_match_method`), on every type, field and method of the demo APK and
//! of the multi-dex fixture.
//!
//! The matchers are generated from the real data of sampled classes, fields and methods:
//! super classes (also those of another dex, and their super classes), interfaces, fields and
//! methods of a class with every `MatchType` and count ranges, the `using_strings` of a class
//! or a method (every string match type, ignore case, the keyword and the non-keyword path,
//! the empty string), op code windows of real code under every `OpCodeMatchType` (also
//! perturbed, wildcard and wrapped entries), `using_numbers`, field uses with every
//! `UsingType`, invokes and callers from the xref tables, field readers and writers,
//! parameters (with `null` entries and parameter annotations), logical groups, and matchers
//! nested two or three levels through those. Each matcher runs against every target of its
//! kind (a sample of them in debug builds); every category must match somewhere.
//!
//! The sub-matchers no other category sets come from `extra_categories`: raw `access_flags`,
//! class and field `annotations` (with `match_type`, `annotation_count`, ignore-case types and
//! count-only matchers that also run on types no dex defines), `ignore_case` class names
//! (array types too), `MethodMatcher.any_of`, `FieldMatcher.all_of` / `none_of`, and negative
//! `IntRange` bounds.
//!
//! Inputs on which C++ is undefined are not generated: no `target_element_types` or
//! `policy` (the annotation matchers are diffed by `annotation_match`, ruling R35), no empty
//! `annotations` vector (C++ walks a null set), no empty `using_strings` keyword other than
//! `Equal ""`. A class whose superclass is `NO_INDEX` (C++ reads `type_def_flag` out of
//! bounds) would be one too; the fixtures have none, which the test checks.

use std::collections::BTreeMap;
use std::sync::Arc;

use dexkit_core::flags::*;
use dexkit_core::index::decode_field_use;
use dexkit_core::index::NumberLiteral;
use dexkit_core::matcher::class::class_matches;
use dexkit_core::matcher::field::field_matches;
use dexkit_core::matcher::method::method_matches;
use dexkit_core::matcher::{next_query_id, BoundCache, MatchCtx, WorkerCache};
use dexkit_core::schema::*;
use dexkit_core::{DexItem, DexKit};
use dexkit_diff::cpp_matcher::{cpp_init_cache, cpp_match_members, MemberKind};
use dexkit_diff::{demo_apk, multidex_apk, CppBackend, RustBackend};
use flatbuffers::{FlatBufferBuilder, UnionWIPOffset, WIPOffset};

/// Every table the member matchers read. C++ builds `kCallerMethod` only together with
/// `kMethodInvoking`.
const FLAGS: u32 = K_CLASS_ANNOTATION
    | K_FIELD_ANNOTATION
    | K_METHOD_ANNOTATION
    | K_PARAM_ANNOTATION
    | K_USING_STRING
    | K_METHOD_INVOKING
    | K_CALLER_METHOD
    | K_METHOD_USING_FIELD
    | K_RW_FIELD_METHOD
    | K_OP_SEQUENCE
    | K_USING_NUMBER
    | K_CROSS_REF_IDENTITY_FLAGS;

/// Entities sampled per category.
const PER_CATEGORY: usize = 14;

const NO_INDEX: u32 = u32::MAX;

type B<'a> = FlatBufferBuilder<'a>;

// ---- matcher specs -----------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct S {
    value: Option<String>,
    ty: StringMatchType,
    ic: bool,
}

fn s(value: &str, ty: StringMatchType) -> S {
    S {
        value: Some(value.to_owned()),
        ty,
        ic: false,
    }
}

fn eqs(value: &str) -> S {
    s(value, StringMatchType::Equal)
}

#[derive(Clone, Debug)]
struct ListM<T> {
    items: Option<Vec<T>>,
    match_type: MatchType,
    count: Option<(i32, i32)>,
}

fn contains<T>(items: Vec<T>) -> ListM<T> {
    ListM {
        items: Some(items),
        match_type: MatchType::Contains,
        count: None,
    }
}

#[derive(Clone, Debug, Default)]
struct ClassM {
    name: Option<S>,
    smali: Option<S>,
    modifiers: Option<(u32, MatchType)>,
    access: Option<(u32, MatchType)>,
    super_: Option<Box<ClassM>>,
    interfaces: Option<ListM<ClassM>>,
    annotations: Option<AnnsM>,
    fields: Option<ListM<FieldM>>,
    methods: Option<ListM<MethodM>>,
    using_strings: Option<Vec<S>>,
    all_of: Vec<ClassM>,
    any_of: Vec<ClassM>,
    none_of: Vec<ClassM>,
}

fn named(name: &str) -> ClassM {
    ClassM {
        name: Some(eqs(name)),
        ..Default::default()
    }
}

#[derive(Clone, Debug, Default)]
struct FieldM {
    name: Option<S>,
    modifiers: Option<(u32, MatchType)>,
    access: Option<(u32, MatchType)>,
    declaring: Option<Box<ClassM>>,
    ty: Option<Box<ClassM>>,
    annotations: Option<AnnsM>,
    get: Option<ListM<MethodM>>,
    put: Option<ListM<MethodM>>,
    all_of: Vec<FieldM>,
    any_of: Vec<FieldM>,
    none_of: Vec<FieldM>,
}

/// `AnnotationsMatcher` with annotation matchers on the type only (`None`: no vector; never
/// an empty one, which C++ walks on a null set).
#[derive(Clone, Debug)]
struct AnnsM {
    types: Option<Vec<ClassM>>,
    match_type: MatchType,
    count: Option<(i32, i32)>,
}

fn anns(types: Vec<ClassM>) -> AnnsM {
    AnnsM {
        types: Some(types),
        match_type: MatchType::Contains,
        count: None,
    }
}

#[derive(Clone, Debug)]
struct ParamM {
    ty: Option<ClassM>,
    annotations: Option<AnnsM>,
}

/// `parameters` and `parameter_count`.
type ParamsM = (Option<Vec<ParamM>>, Option<(i32, i32)>);

#[derive(Clone, Debug)]
struct OpsM {
    ops: Option<Vec<i16>>,
    match_type: OpCodeMatchType,
    count: Option<(i32, i32)>,
}

#[derive(Clone, Debug)]
enum Num {
    Byte(i8),
    Short(i16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
}

#[derive(Clone, Debug)]
struct UseM {
    field: Option<FieldM>,
    ty: UsingType,
}

#[derive(Clone, Debug, Default)]
struct MethodM {
    name: Option<S>,
    modifiers: Option<(u32, MatchType)>,
    access: Option<(u32, MatchType)>,
    declaring: Option<Box<ClassM>>,
    ret: Option<Box<ClassM>>,
    params: Option<ParamsM>,
    annotations: Option<AnnsM>,
    op_codes: Option<OpsM>,
    using_strings: Option<Vec<S>>,
    using_fields: Option<Vec<UseM>>,
    numbers: Option<Vec<Num>>,
    invokes: Option<ListM<MethodM>>,
    callers: Option<ListM<MethodM>>,
    shorty: Option<String>,
    all_of: Vec<MethodM>,
    any_of: Vec<MethodM>,
    none_of: Vec<MethodM>,
}

// ---- building ------------------------------------------------------------------------------------

fn build_s<'a>(b: &mut B<'a>, m: &S) -> WIPOffset<StringMatcher<'a>> {
    let value = m.value.as_deref().map(|v| b.create_string(v));
    StringMatcher::create(
        b,
        &StringMatcherArgs {
            value,
            match_type: m.ty,
            ignore_case: m.ic,
        },
    )
}

fn build_strings<'a>(
    b: &mut B<'a>,
    xs: &[S],
) -> WIPOffset<flatbuffers::Vector<'a, flatbuffers::ForwardsUOffset<StringMatcher<'a>>>> {
    let v: Vec<_> = xs.iter().map(|x| build_s(b, x)).collect();
    b.create_vector(&v)
}

fn build_range<'a>(b: &mut B<'a>, r: Option<(i32, i32)>) -> Option<WIPOffset<IntRange<'a>>> {
    r.map(|(min, max)| IntRange::create(b, &IntRangeArgs { min, max }))
}

fn build_access<'a>(
    b: &mut B<'a>,
    m: Option<(u32, MatchType)>,
) -> Option<WIPOffset<AccessFlagsMatcher<'a>>> {
    m.map(|(flags, match_type)| {
        AccessFlagsMatcher::create(b, &AccessFlagsMatcherArgs { flags, match_type })
    })
}

fn build_annotations<'a>(b: &mut B<'a>, m: &AnnsM) -> WIPOffset<AnnotationsMatcher<'a>> {
    let annotations = m.types.as_ref().map(|types| {
        let anns: Vec<_> = types
            .iter()
            .map(|t| {
                let type_ = Some(build_class(b, t));
                AnnotationMatcher::create(
                    b,
                    &AnnotationMatcherArgs {
                        type_,
                        ..Default::default()
                    },
                )
            })
            .collect();
        b.create_vector(&anns)
    });
    let annotation_count = build_range(b, m.count);
    AnnotationsMatcher::create(
        b,
        &AnnotationsMatcherArgs {
            annotations,
            match_type: m.match_type,
            annotation_count,
        },
    )
}

fn build_fields_vec<'a>(
    b: &mut B<'a>,
    xs: &[FieldM],
) -> Option<WIPOffset<flatbuffers::Vector<'a, flatbuffers::ForwardsUOffset<FieldMatcher<'a>>>>> {
    if xs.is_empty() {
        return None;
    }
    let v: Vec<_> = xs.iter().map(|x| build_field(b, x)).collect();
    Some(b.create_vector(&v))
}

fn build_classes<'a>(
    b: &mut B<'a>,
    xs: &[ClassM],
) -> Option<WIPOffset<flatbuffers::Vector<'a, flatbuffers::ForwardsUOffset<ClassMatcher<'a>>>>> {
    if xs.is_empty() {
        return None;
    }
    let v: Vec<_> = xs.iter().map(|x| build_class(b, x)).collect();
    Some(b.create_vector(&v))
}

fn build_class<'a>(b: &mut B<'a>, m: &ClassM) -> WIPOffset<ClassMatcher<'a>> {
    let class_name = m.name.as_ref().map(|x| build_s(b, x));
    let smali_source = m.smali.as_ref().map(|x| build_s(b, x));
    let modifiers = build_access(b, m.modifiers);
    let access_flags = build_access(b, m.access);
    let super_class = m.super_.as_deref().map(|x| build_class(b, x));
    let interfaces = m.interfaces.as_ref().map(|l| {
        let interfaces = l.items.as_ref().map(|xs| {
            let v: Vec<_> = xs.iter().map(|x| build_class(b, x)).collect();
            b.create_vector(&v)
        });
        let interface_count = build_range(b, l.count);
        InterfacesMatcher::create(
            b,
            &InterfacesMatcherArgs {
                interfaces,
                match_type: l.match_type,
                interface_count,
            },
        )
    });
    let annotations = m.annotations.as_ref().map(|x| build_annotations(b, x));
    let fields = m.fields.as_ref().map(|l| {
        let fields = l.items.as_ref().map(|xs| {
            let v: Vec<_> = xs.iter().map(|x| build_field(b, x)).collect();
            b.create_vector(&v)
        });
        let field_count = build_range(b, l.count);
        FieldsMatcher::create(
            b,
            &FieldsMatcherArgs {
                fields,
                match_type: l.match_type,
                field_count,
            },
        )
    });
    let methods = m.methods.as_ref().map(|l| build_methods(b, l));
    let using_strings = m.using_strings.as_ref().map(|xs| build_strings(b, xs));
    let all_of = build_classes(b, &m.all_of);
    let any_of = build_classes(b, &m.any_of);
    let none_of = build_classes(b, &m.none_of);
    ClassMatcher::create(
        b,
        &ClassMatcherArgs {
            smali_source,
            class_name,
            modifiers,
            access_flags,
            super_class,
            interfaces,
            annotations,
            fields,
            methods,
            using_strings,
            all_of,
            any_of,
            none_of,
        },
    )
}

fn build_methods<'a>(b: &mut B<'a>, l: &ListM<MethodM>) -> WIPOffset<MethodsMatcher<'a>> {
    let methods = l.items.as_ref().map(|xs| {
        let v: Vec<_> = xs.iter().map(|x| build_method(b, x)).collect();
        b.create_vector(&v)
    });
    let method_count = build_range(b, l.count);
    MethodsMatcher::create(
        b,
        &MethodsMatcherArgs {
            methods,
            match_type: l.match_type,
            method_count,
        },
    )
}

fn build_field<'a>(b: &mut B<'a>, m: &FieldM) -> WIPOffset<FieldMatcher<'a>> {
    let field_name = m.name.as_ref().map(|x| build_s(b, x));
    let modifiers = build_access(b, m.modifiers);
    let access_flags = build_access(b, m.access);
    let declaring_class = m.declaring.as_deref().map(|x| build_class(b, x));
    let type_class = m.ty.as_deref().map(|x| build_class(b, x));
    let annotations = m.annotations.as_ref().map(|x| build_annotations(b, x));
    let get_methods = m.get.as_ref().map(|l| build_methods(b, l));
    let put_methods = m.put.as_ref().map(|l| build_methods(b, l));
    let all_of = build_fields_vec(b, &m.all_of);
    let any_of = build_fields_vec(b, &m.any_of);
    let none_of = build_fields_vec(b, &m.none_of);
    FieldMatcher::create(
        b,
        &FieldMatcherArgs {
            field_name,
            modifiers,
            access_flags,
            declaring_class,
            type_class,
            annotations,
            get_methods,
            put_methods,
            all_of,
            any_of,
            none_of,
        },
    )
}

fn build_number<'a>(b: &mut B<'a>, n: &Num) -> (Number, WIPOffset<UnionWIPOffset>) {
    match *n {
        Num::Byte(value) => (
            Number::EncodeValueByte,
            EncodeValueByte::create(b, &EncodeValueByteArgs { value }).as_union_value(),
        ),
        Num::Short(value) => (
            Number::EncodeValueShort,
            EncodeValueShort::create(b, &EncodeValueShortArgs { value }).as_union_value(),
        ),
        Num::Int(value) => (
            Number::EncodeValueInt,
            EncodeValueInt::create(b, &EncodeValueIntArgs { value }).as_union_value(),
        ),
        Num::Long(value) => (
            Number::EncodeValueLong,
            EncodeValueLong::create(b, &EncodeValueLongArgs { value }).as_union_value(),
        ),
        Num::Float(value) => (
            Number::EncodeValueFloat,
            EncodeValueFloat::create(b, &EncodeValueFloatArgs { value }).as_union_value(),
        ),
        Num::Double(value) => (
            Number::EncodeValueDouble,
            EncodeValueDouble::create(b, &EncodeValueDoubleArgs { value }).as_union_value(),
        ),
    }
}

fn build_method<'a>(b: &mut B<'a>, m: &MethodM) -> WIPOffset<MethodMatcher<'a>> {
    let method_name = m.name.as_ref().map(|x| build_s(b, x));
    let modifiers = build_access(b, m.modifiers);
    let declaring_class = m.declaring.as_deref().map(|x| build_class(b, x));
    let return_type = m.ret.as_deref().map(|x| build_class(b, x));
    let parameters = m.params.as_ref().map(|(params, count)| {
        let parameters = params.as_ref().map(|ps| {
            let v: Vec<_> = ps
                .iter()
                .map(|p| {
                    let parameter_type = p.ty.as_ref().map(|t| build_class(b, t));
                    let annotations = p.annotations.as_ref().map(|x| build_annotations(b, x));
                    ParameterMatcher::create(
                        b,
                        &ParameterMatcherArgs {
                            annotations,
                            parameter_type,
                        },
                    )
                })
                .collect();
            b.create_vector(&v)
        });
        let parameter_count = build_range(b, *count);
        ParametersMatcher::create(
            b,
            &ParametersMatcherArgs {
                parameters,
                parameter_count,
            },
        )
    });
    let annotations = m.annotations.as_ref().map(|x| build_annotations(b, x));
    let op_codes = m.op_codes.as_ref().map(|o| {
        let op_codes = o.ops.as_ref().map(|ops| b.create_vector(ops));
        let op_code_count = build_range(b, o.count);
        OpCodesMatcher::create(
            b,
            &OpCodesMatcherArgs {
                op_codes,
                match_type: o.match_type,
                op_code_count,
            },
        )
    });
    let using_strings = m.using_strings.as_ref().map(|xs| build_strings(b, xs));
    let using_fields = m.using_fields.as_ref().map(|uses| {
        let v: Vec<_> = uses
            .iter()
            .map(|u| {
                let field = u.field.as_ref().map(|f| build_field(b, f));
                UsingFieldMatcher::create(
                    b,
                    &UsingFieldMatcherArgs {
                        field,
                        using_type: u.ty,
                    },
                )
            })
            .collect();
        b.create_vector(&v)
    });
    let (using_numbers_type, using_numbers) = match &m.numbers {
        None => (None, None),
        Some(ns) => {
            let built: Vec<_> = ns.iter().map(|n| build_number(b, n)).collect();
            let types: Vec<u8> = built.iter().map(|(t, _)| t.0).collect();
            let values: Vec<WIPOffset<UnionVectorElement<'static>>> = built
                .iter()
                .map(|(_, v)| WIPOffset::new(v.value()))
                .collect();
            (
                Some(b.create_vector(&types)),
                Some(b.create_vector(&values)),
            )
        }
    };
    let invoking_methods = m.invokes.as_ref().map(|l| build_methods(b, l));
    let method_callers = m.callers.as_ref().map(|l| build_methods(b, l));
    let proto_shorty = m.shorty.as_deref().map(|x| b.create_string(x));
    let all_of = if m.all_of.is_empty() {
        None
    } else {
        let v: Vec<_> = m.all_of.iter().map(|x| build_method(b, x)).collect();
        Some(b.create_vector(&v))
    };
    let none_of = if m.none_of.is_empty() {
        None
    } else {
        let v: Vec<_> = m.none_of.iter().map(|x| build_method(b, x)).collect();
        Some(b.create_vector(&v))
    };
    let any_of = if m.any_of.is_empty() {
        None
    } else {
        let v: Vec<_> = m.any_of.iter().map(|x| build_method(b, x)).collect();
        Some(b.create_vector(&v))
    };
    let access_flags = build_access(b, m.access);
    MethodMatcher::create(
        b,
        &MethodMatcherArgs {
            method_name,
            modifiers,
            access_flags,
            declaring_class,
            return_type,
            parameters,
            annotations,
            op_codes,
            using_strings,
            using_fields,
            using_numbers_type,
            using_numbers,
            invoking_methods,
            method_callers,
            proto_shorty,
            all_of,
            any_of,
            none_of,
        },
    )
}

#[derive(Debug)]
enum Spec {
    Class(ClassM),
    Field(FieldM),
    Method(MethodM),
}

impl Spec {
    fn kind(&self) -> MemberKind {
        match self {
            Spec::Class(_) => MemberKind::Class,
            Spec::Field(_) => MemberKind::Field,
            Spec::Method(_) => MemberKind::Method,
        }
    }

    fn query(&self) -> Vec<u8> {
        let mut b = B::new();
        match self {
            Spec::Class(m) => {
                let matcher = Some(build_class(&mut b, m));
                let root = FindClass::create(
                    &mut b,
                    &FindClassArgs {
                        matcher,
                        ..Default::default()
                    },
                );
                b.finish(root, None);
            }
            Spec::Field(m) => {
                let matcher = Some(build_field(&mut b, m));
                let root = FindField::create(
                    &mut b,
                    &FindFieldArgs {
                        matcher,
                        ..Default::default()
                    },
                );
                b.finish(root, None);
            }
            Spec::Method(m) => {
                let matcher = Some(build_method(&mut b, m));
                let root = FindMethod::create(
                    &mut b,
                    &FindMethodArgs {
                        matcher,
                        ..Default::default()
                    },
                );
                b.finish(root, None);
            }
        }
        b.finished_data().to_vec()
    }
}

// ---- facts from the dex --------------------------------------------------------------------------

/// `DescriptorToName`.
fn descriptor_to_name(desc: &[u8]) -> Option<String> {
    let desc = std::str::from_utf8(desc).ok()?;
    let dims = desc.bytes().take_while(|&c| c == b'[').count();
    let base = &desc[dims..];
    let mut name = match base {
        "Z" => "boolean".to_owned(),
        "B" => "byte".to_owned(),
        "C" => "char".to_owned(),
        "S" => "short".to_owned(),
        "I" => "int".to_owned(),
        "J" => "long".to_owned(),
        "F" => "float".to_owned(),
        "D" => "double".to_owned(),
        "V" => "void".to_owned(),
        _ if base.len() >= 2 && base.starts_with('L') && base.ends_with(';') => {
            base[1..base.len() - 1].replace('/', ".")
        }
        _ => return None,
    };
    for _ in 0..dims {
        name.push_str("[]");
    }
    Some(name)
}

fn utf8(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

/// A deterministic xorshift generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn coin(&mut self) -> bool {
        self.next() & 1 == 0
    }
}

/// `n` items spread evenly over `xs`.
fn spread<T: Clone>(xs: &[T], n: usize) -> Vec<T> {
    if xs.len() <= n {
        return xs.to_vec();
    }
    (0..n).map(|i| xs[i * xs.len() / n].clone()).collect()
}

struct Facts<'k> {
    kit: &'k DexKit,
    items: Vec<Arc<DexItem>>,
}

/// A method as `(dex, idx)`.
type M = (usize, u32);

impl Facts<'_> {
    fn type_java(&self, dex: usize, t: u32) -> Option<String> {
        descriptor_to_name(self.items[dex].type_name(t))
    }

    /// The `(dex, type)` defining the type `t` of `dex`, if any.
    fn defined(&self, dex: usize, t: u32) -> Option<(usize, u32)> {
        let item = &self.items[dex];
        if item.is_type_defined(t) {
            return Some((dex, t));
        }
        let (d, idx) = self.kit.class_decl(item.type_name(t))?;
        Some((usize::from(d), idx))
    }

    fn super_of(&self, dex: usize, t: u32) -> Option<(usize, u32)> {
        let def = self.items[dex].class_def(t)?;
        (def.superclass_idx != NO_INDEX).then_some((dex, def.superclass_idx))
    }

    fn method_name(&self, (dex, m): M) -> Option<String> {
        let item = &self.items[dex];
        utf8(item.string(item.dex().try_method(m)?.name_idx))
    }

    fn method_class(&self, (dex, m): M) -> Option<String> {
        let item = &self.items[dex];
        self.type_java(dex, u32::from(item.dex().try_method(m)?.class_idx))
    }

    fn method_params(&self, (dex, m): M) -> Vec<u32> {
        let item = &self.items[dex];
        let proto = item.dex().try_method(m).unwrap().proto_idx;
        item.proto_parameters(u32::from(proto))
            .iter()
            .map(u32::from)
            .collect()
    }

    fn method_return(&self, (dex, m): M) -> u32 {
        let item = &self.items[dex];
        let dex_file = item.dex();
        let proto = dex_file.try_method(m).unwrap().proto_idx;
        dex_file
            .try_proto(u32::from(proto))
            .unwrap()
            .return_type_idx
    }

    /// `{ name, declaring_class }` of a method.
    fn method_ref(&self, m: M) -> Option<MethodM> {
        Some(MethodM {
            name: Some(eqs(&self.method_name(m)?)),
            declaring: Some(Box::new(named(&self.method_class(m)?))),
            ..Default::default()
        })
    }

    fn field_name(&self, dex: usize, f: u32) -> Option<String> {
        let item = &self.items[dex];
        utf8(item.string(item.dex().try_field(f)?.name_idx))
    }

    /// `{ name, declaring_class }` of a field.
    fn field_ref(&self, dex: usize, f: u32) -> Option<FieldM> {
        let field = self.items[dex].dex().try_field(f)?;
        Some(FieldM {
            name: Some(eqs(&self.field_name(dex, f)?)),
            declaring: Some(Box::new(named(
                &self.type_java(dex, u32::from(field.class_idx))?,
            ))),
            ..Default::default()
        })
    }

    fn strings_of(&self, (dex, m): M) -> Vec<String> {
        let item = &self.items[dex];
        item.method_using_string_ids(m)
            .into_iter()
            .filter_map(|s| utf8(item.string(s)))
            .collect()
    }

    fn invokes_of(&self, (dex, m): M) -> Vec<M> {
        let item = &self.items[dex];
        item.method_invokings()
            .unwrap()
            .get(m as usize)
            .iter()
            .map(|&t| (dex, u32::from(t)))
            .collect()
    }

    fn callers_of(&self, (dex, m): M) -> Vec<M> {
        let item = &self.items[dex];
        item.method_callers()
            .unwrap()
            .get(m as usize)
            .iter()
            .map(|r| (usize::from(r.dex), r.idx))
            .collect()
    }

    fn uses_of(&self, (dex, m): M) -> Vec<(u32, bool)> {
        let item = &self.items[dex];
        item.method_using_fields()
            .unwrap()
            .get(m as usize)
            .iter()
            .map(|&u| decode_field_use(u))
            .collect()
    }

    fn methods_with_code(&self) -> Vec<M> {
        let mut out = Vec::new();
        for (dex, item) in self.items.iter().enumerate() {
            for t in item.class_def_types() {
                for &m in item.class_method_ids(t) {
                    if !item.method_op_codes(m).is_empty() {
                        out.push((dex, m));
                    }
                }
            }
        }
        out
    }

    fn classes(&self) -> Vec<(usize, u32)> {
        let mut out = Vec::new();
        for (dex, item) in self.items.iter().enumerate() {
            out.extend(item.class_def_types().map(|t| (dex, t)));
        }
        out
    }
}

// ---- generation ------------------------------------------------------------------------------------

/// Matcher variants of a `using_strings` list for the strings `strings`.
fn using_strings_variants(strings: &[String], has_empty: bool, rng: &mut Rng) -> Vec<Vec<S>> {
    let mut out = Vec::new();
    let non_empty: Vec<&String> = strings
        .iter()
        .filter(|s| !s.is_empty() && s.is_ascii())
        .collect();
    if let Some(first) = non_empty.first() {
        let first = first.as_str();
        let n = first.len();
        out.push(vec![eqs(first)]);
        out.push(vec![s(&first[n / 4..n - n / 4], StringMatchType::Contains)]);
        out.push(vec![s(&first[..n.div_ceil(2)], StringMatchType::StartWith)]);
        out.push(vec![s(&first[n / 2..], StringMatchType::EndWith)]);
        out.push(vec![s(
            &format!("^{first}$"),
            StringMatchType::SimilarRegex,
        )]);
        out.push(vec![S {
            value: Some(first.to_ascii_uppercase()),
            ty: StringMatchType::Equal,
            ic: true,
        }]);
        out.push(vec![S {
            value: Some(first.to_ascii_uppercase()),
            ty: StringMatchType::Contains,
            ic: rng.coin(),
        }]);
        // The non-keyword path: a matcher without a value.
        out.push(vec![
            S {
                value: None,
                ty: StringMatchType::Contains,
                ic: false,
            },
            eqs(first),
        ]);
        // Duplicate text under two match types: the last one wins in the keyword path.
        out.push(vec![s(first, StringMatchType::Contains), eqs(first)]);
        out.push(vec![
            eqs(first),
            s(&first[..n.div_ceil(2)], StringMatchType::Equal),
        ]);
        if let Some(second) = non_empty.get(1 + rng.below(non_empty.len().max(2) - 1)) {
            out.push(vec![eqs(first), eqs(second)]);
            out.push(vec![
                s(&format!("{first}$"), StringMatchType::SimilarRegex),
                s(second, StringMatchType::Contains),
            ]);
        }
        out.push(vec![eqs(first), eqs("dexkit no such string")]);
    }
    if has_empty {
        out.push(vec![eqs("")]);
        if let Some(first) = non_empty.first() {
            out.push(vec![eqs(""), eqs(first)]);
        }
    }
    out
}

fn class_categories(f: &Facts<'_>, rng: &mut Rng) -> Vec<(&'static str, Spec)> {
    let mut out: Vec<(&'static str, Spec)> = Vec::new();
    let classes = f.classes();
    let pick = |pred: &dyn Fn(usize, u32) -> bool| -> Vec<(usize, u32)> {
        let xs: Vec<_> = classes
            .iter()
            .copied()
            .filter(|&(d, t)| pred(d, t))
            .collect();
        spread(&xs, PER_CATEGORY)
    };

    // super_class, also of another dex, two and three levels deep.
    for (d, t) in pick(&|d, t| f.super_of(d, t).is_some()) {
        let Some((sd, st)) = f.super_of(d, t) else {
            continue;
        };
        let Some(sup) = f.type_java(sd, st) else {
            continue;
        };
        out.push((
            "class.super",
            Spec::Class(ClassM {
                super_: Some(Box::new(named(&sup))),
                ..Default::default()
            }),
        ));
        let package = sup.rsplit_once('.').map_or("", |(p, _)| p).to_owned();
        out.push((
            "class.super",
            Spec::Class(ClassM {
                super_: Some(Box::new(ClassM {
                    name: Some(s(&package, StringMatchType::StartWith)),
                    ..Default::default()
                })),
                ..Default::default()
            }),
        ));
        if let Some((dd, dt)) = f.defined(sd, st) {
            let methods = f.items[dd].class_method_ids(dt).len() as i32;
            let fields = f.items[dd].class_field_ids(dt).len() as i32;
            out.push((
                "class.super",
                Spec::Class(ClassM {
                    super_: Some(Box::new(ClassM {
                        name: Some(eqs(&sup)),
                        methods: Some(ListM {
                            items: None,
                            match_type: MatchType::Contains,
                            count: Some((methods, methods + rng.below(2) as i32)),
                        }),
                        fields: Some(ListM {
                            items: None,
                            match_type: MatchType::Contains,
                            count: Some((fields - rng.below(2) as i32, fields)),
                        }),
                        ..Default::default()
                    })),
                    ..Default::default()
                }),
            ));
            if let Some((ssd, sst)) = f.super_of(dd, dt) {
                if let Some(sup2) = f.type_java(ssd, sst) {
                    let mut inner = named(&sup2);
                    if let Some((d3, t3)) = f.defined(ssd, sst).and_then(|(a, b)| f.super_of(a, b))
                    {
                        if let Some(sup3) = f.type_java(d3, t3) {
                            inner.super_ = Some(Box::new(named(&sup3)));
                        }
                    }
                    out.push((
                        "class.super",
                        Spec::Class(ClassM {
                            super_: Some(Box::new(ClassM {
                                name: Some(eqs(&sup)),
                                super_: Some(Box::new(inner)),
                                ..Default::default()
                            })),
                            ..Default::default()
                        }),
                    ));
                }
            }
        }
    }
    // Classes no dex defines have only a name; their `super_class` is class_def 0's.
    out.push((
        "class.super",
        Spec::Class(ClassM {
            name: Some(eqs("java.lang.Object")),
            super_: Some(Box::new(ClassM::default())),
            ..Default::default()
        }),
    ));
    out.push((
        "class.super",
        Spec::Class(ClassM {
            super_: Some(Box::new(ClassM {
                super_: Some(Box::new(named("java.lang.Object"))),
                ..Default::default()
            })),
            ..Default::default()
        }),
    ));

    // interfaces.
    for (d, t) in pick(&|d, t| !f.items[d].interface_type_ids(t).is_empty()) {
        let names: Vec<String> = f.items[d]
            .interface_type_ids(t)
            .iter()
            .filter_map(|i| f.type_java(d, u32::from(i)))
            .collect();
        let n = names.len() as i32;
        let mut all: Vec<ClassM> = names.iter().map(|x| named(x)).collect();
        all.reverse();
        out.push((
            "class.interfaces",
            Spec::Class(ClassM {
                interfaces: Some(contains(vec![named(&names[0])])),
                ..Default::default()
            }),
        ));
        out.push((
            "class.interfaces",
            Spec::Class(ClassM {
                interfaces: Some(ListM {
                    items: Some(all.clone()),
                    match_type: MatchType::Equal,
                    count: None,
                }),
                ..Default::default()
            }),
        ));
        out.push((
            "class.interfaces",
            Spec::Class(ClassM {
                interfaces: Some(ListM {
                    items: Some(vec![named(&names[0])]),
                    match_type: MatchType::Equal,
                    count: Some((0, n + 1)),
                }),
                ..Default::default()
            }),
        ));
        out.push((
            "class.interfaces",
            Spec::Class(ClassM {
                interfaces: Some(ListM {
                    items: None,
                    match_type: MatchType::Contains,
                    count: Some((n, n)),
                }),
                ..Default::default()
            }),
        ));
        // An interface matcher on an interface of another dex: its own methods.
        if let Some((id, it)) = f.items[d]
            .interface_type_ids(t)
            .get(0)
            .and_then(|i| f.defined(d, u32::from(i)))
        {
            let methods = f.items[id].class_method_ids(it).len() as i32;
            out.push((
                "class.interfaces",
                Spec::Class(ClassM {
                    interfaces: Some(contains(vec![ClassM {
                        methods: Some(ListM {
                            items: None,
                            match_type: MatchType::Contains,
                            count: Some((methods, methods)),
                        }),
                        ..Default::default()
                    }])),
                    ..Default::default()
                }),
            ));
        }
        out.push((
            "class.interfaces",
            Spec::Class(ClassM {
                interfaces: Some(contains(vec![named(&names[0]), named(&names[0])])),
                ..Default::default()
            }),
        ));
    }

    // fields.
    for (d, t) in pick(&|d, t| !f.items[d].class_field_ids(t).is_empty()) {
        let item = &f.items[d];
        let ids: Vec<u32> = item.class_field_ids(t).into_iter().collect();
        let n = ids.len() as i32;
        let typed = |fi: u32| -> Option<FieldM> {
            let field = item.dex().try_field(fi)?;
            Some(FieldM {
                ty: Some(Box::new(named(&f.type_java(d, u32::from(field.type_idx))?))),
                ..Default::default()
            })
        };
        let Some(first) = f.field_name(d, ids[0]) else {
            continue;
        };
        out.push((
            "class.fields",
            Spec::Class(ClassM {
                fields: Some(contains(vec![FieldM {
                    name: Some(eqs(&first)),
                    ..Default::default()
                }])),
                ..Default::default()
            }),
        ));
        if n <= 6 {
            let all: Vec<FieldM> = ids.iter().rev().filter_map(|&fi| typed(fi)).collect();
            out.push((
                "class.fields",
                Spec::Class(ClassM {
                    fields: Some(ListM {
                        items: Some(all),
                        match_type: MatchType::Equal,
                        count: Some((n, n)),
                    }),
                    ..Default::default()
                }),
            ));
        }
        if let Some(ty) = typed(ids[ids.len() - 1]) {
            out.push((
                "class.fields",
                Spec::Class(ClassM {
                    fields: Some(ListM {
                        items: Some(vec![ty.clone(), ty]),
                        match_type: MatchType::Contains,
                        count: Some((1, n + rng.below(3) as i32)),
                    }),
                    ..Default::default()
                }),
            ));
        }
        out.push((
            "class.fields",
            Spec::Class(ClassM {
                fields: Some(ListM {
                    items: Some(vec![FieldM {
                        name: Some(eqs(&first)),
                        modifiers: Some((
                            item.field_access_flags(ids[0]) & 0x7,
                            MatchType::Contains,
                        )),
                        ..Default::default()
                    }]),
                    match_type: MatchType::Equal,
                    count: None,
                }),
                ..Default::default()
            }),
        ));
    }

    // methods.
    for (d, t) in pick(&|d, t| !f.items[d].class_method_ids(t).is_empty()) {
        let ms: Vec<M> = f.items[d]
            .class_method_ids(t)
            .iter()
            .map(|&m| (d, m))
            .collect();
        let n = ms.len() as i32;
        let sig = |m: M| -> Option<MethodM> {
            let params: Option<Vec<ParamM>> = f
                .method_params(m)
                .iter()
                .map(|&p| {
                    f.type_java(m.0, p).map(|x| ParamM {
                        ty: Some(named(&x)),
                        annotations: None,
                    })
                })
                .collect();
            Some(MethodM {
                name: Some(eqs(&f.method_name(m)?)),
                ret: Some(Box::new(named(&f.type_java(m.0, f.method_return(m))?))),
                params: Some((Some(params?), None)),
                ..Default::default()
            })
        };
        let Some(first) = sig(ms[0]) else { continue };
        out.push((
            "class.methods",
            Spec::Class(ClassM {
                methods: Some(contains(vec![first.clone()])),
                ..Default::default()
            }),
        ));
        if n <= 6 {
            let all: Vec<MethodM> = ms.iter().rev().filter_map(|&m| sig(m)).collect();
            out.push((
                "class.methods",
                Spec::Class(ClassM {
                    methods: Some(ListM {
                        items: Some(all),
                        match_type: MatchType::Equal,
                        count: None,
                    }),
                    ..Default::default()
                }),
            ));
        }
        out.push((
            "class.methods",
            Spec::Class(ClassM {
                methods: Some(ListM {
                    items: Some(vec![first.clone()]),
                    match_type: MatchType::Equal,
                    count: Some((1, n)),
                }),
                ..Default::default()
            }),
        ));
        out.push((
            "class.methods",
            Spec::Class(ClassM {
                methods: Some(ListM {
                    items: Some(vec![MethodM::default(), MethodM::default()]),
                    match_type: MatchType::Contains,
                    count: Some((n - 1, n + 1)),
                }),
                ..Default::default()
            }),
        ));
    }

    // using_strings over every method of the class.
    for (d, t) in pick(&|d, t| {
        f.items[d]
            .class_method_ids(t)
            .iter()
            .any(|&m| !f.items[d].method_using_string_ids(m).is_empty())
    }) {
        let item = &f.items[d];
        let mut strings = Vec::new();
        let mut has_empty = false;
        for &m in item.class_method_ids(t) {
            for sid in item.method_using_string_ids(m) {
                has_empty |= sid == item.empty_string_id();
                strings.extend(utf8(item.string(sid)));
            }
        }
        // Strings from two different methods, if any.
        strings.dedup();
        for v in using_strings_variants(&strings, has_empty, rng) {
            out.push((
                "class.using_strings",
                Spec::Class(ClassM {
                    using_strings: Some(v),
                    ..Default::default()
                }),
            ));
        }
    }

    // Logical groups, basics.
    for (d, t) in pick(&|_, _| true) {
        let Some(name) = f.type_java(d, t) else {
            continue;
        };
        let sup = f
            .super_of(d, t)
            .and_then(|(a, b)| f.type_java(a, b))
            .unwrap_or_default();
        out.push((
            "class.logical",
            Spec::Class(ClassM {
                all_of: vec![
                    named(&name),
                    ClassM {
                        super_: Some(Box::new(named(&sup))),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
        ));
        out.push((
            "class.logical",
            Spec::Class(ClassM {
                any_of: vec![named("dexkit.NoSuchClass"), named(&name)],
                none_of: vec![named(&sup)],
                ..Default::default()
            }),
        ));
        out.push((
            "class.logical",
            Spec::Class(ClassM {
                none_of: vec![named(&name)],
                ..Default::default()
            }),
        ));
        let item = &f.items[d];
        out.push((
            "class.basic",
            Spec::Class(ClassM {
                name: Some(s(
                    name.rsplit('.').next().unwrap_or(&name),
                    StringMatchType::EndWith,
                )),
                smali: utf8(item.class_source_file(t)).map(|x| eqs(&x)),
                modifiers: Some((item.class_access_flags(t) & 0x611, MatchType::Contains)),
                ..Default::default()
            }),
        ));
    }

    // Nested: a class by a method of it that invokes a method of a class with a given super.
    for (d, m) in spread(
        &f.methods_with_code()
            .into_iter()
            .filter(|&m| f.invokes_of(m).iter().any(|&t| f.method_class(t).is_some()))
            .collect::<Vec<_>>(),
        PER_CATEGORY,
    ) {
        let invs = f.invokes_of((d, m));
        let target = invs[rng.below(invs.len())];
        let Some(tclass) = f.method_class(target) else {
            continue;
        };
        let tdecl = f.items[target.0]
            .dex()
            .try_method(target.1)
            .unwrap()
            .class_idx;
        let sup = f
            .defined(target.0, u32::from(tdecl))
            .and_then(|(a, b)| f.super_of(a, b))
            .and_then(|(a, b)| f.type_java(a, b));
        let Some(tname) = f.method_name(target) else {
            continue;
        };
        let invoke = MethodM {
            name: Some(eqs(&tname)),
            declaring: Some(Box::new(ClassM {
                name: Some(eqs(&tclass)),
                super_: sup.map(|x| Box::new(named(&x))),
                ..Default::default()
            })),
            ..Default::default()
        };
        out.push((
            "class.nested",
            Spec::Class(ClassM {
                methods: Some(contains(vec![MethodM {
                    invokes: Some(contains(vec![invoke])),
                    ..Default::default()
                }])),
                ..Default::default()
            }),
        ));
        // And by the type of a field of it, through that type's super class.
        let Some(cls) = f.items[d]
            .dex()
            .try_method(m)
            .map(|x| u32::from(x.class_idx))
        else {
            continue;
        };
        if let Some(fi) = f.items[d].class_field_ids(cls).get(0) {
            let fty = f.items[d].dex().try_field(fi).unwrap().type_idx;
            if let Some(fsup) = f
                .defined(d, u32::from(fty))
                .and_then(|(a, b)| f.super_of(a, b))
                .and_then(|(a, b)| f.type_java(a, b))
            {
                out.push((
                    "class.nested",
                    Spec::Class(ClassM {
                        fields: Some(contains(vec![FieldM {
                            ty: Some(Box::new(ClassM {
                                super_: Some(Box::new(named(&fsup))),
                                ..Default::default()
                            })),
                            ..Default::default()
                        }])),
                        ..Default::default()
                    }),
                ));
            }
        }
    }
    out
}

fn literal_numbers(f: &Facts<'_>, (dex, m): M) -> Vec<Num> {
    f.items[dex]
        .method_using_number_list(m)
        .into_iter()
        .map(|n| match (n.op, n.value) {
            (0x12..=0x15, NumberLiteral::Int(v)) if n.op == 0x15 => {
                Num::Float(f32::from_bits(v as u32))
            }
            (0x16..=0x19, NumberLiteral::Long(v)) if n.op == 0x19 => {
                Num::Double(f64::from_bits(v as u64))
            }
            (_, NumberLiteral::Byte(v)) => Num::Byte(v),
            (_, NumberLiteral::Short(v)) => Num::Short(v),
            (_, NumberLiteral::Int(v)) => Num::Int(v),
            (_, NumberLiteral::Long(v)) => Num::Long(v),
        })
        .collect()
}

fn method_categories(f: &Facts<'_>, rng: &mut Rng) -> Vec<(&'static str, Spec)> {
    let mut out: Vec<(&'static str, Spec)> = Vec::new();
    let methods = f.methods_with_code();
    let pick = |pred: &dyn Fn(M) -> bool| -> Vec<M> {
        let xs: Vec<_> = methods.iter().copied().filter(|&m| pred(m)).collect();
        spread(&xs, PER_CATEGORY)
    };
    let method = |m: MethodM| Spec::Method(m);

    // op codes.
    for m in pick(&|m| f.items[m.0].method_op_codes(m.1).len() >= 4) {
        let ops: Vec<i16> = f.items[m.0]
            .method_op_codes(m.1)
            .into_iter()
            .map(i16::from)
            .collect();
        let n = ops.len();
        let k = 1 + rng.below(n.min(6));
        let at = rng.below(n - k + 1);
        let op = |ops: Vec<i16>, match_type, count| {
            method(MethodM {
                op_codes: Some(OpsM {
                    ops: Some(ops),
                    match_type,
                    count,
                }),
                ..Default::default()
            })
        };
        use OpCodeMatchType as T;
        out.push(("method.op_codes", op(ops[..k].to_vec(), T::StartWith, None)));
        out.push((
            "method.op_codes",
            op(ops[n - k..].to_vec(), T::EndWith, None),
        ));
        out.push((
            "method.op_codes",
            op(ops[at..at + k].to_vec(), T::Contains, None),
        ));
        out.push((
            "method.op_codes",
            op(ops[at..at + k].to_vec(), T::StartWith, None),
        ));
        out.push((
            "method.op_codes",
            op(ops.clone(), T::Equal, Some((n as i32, n as i32))),
        ));
        out.push(("method.op_codes", op(ops[..k].to_vec(), T::Equal, None)));
        let mut perturbed = ops[at..at + k].to_vec();
        perturbed[0] = (perturbed[0] + 1) % 0x100;
        out.push(("method.op_codes", op(perturbed, T::Contains, None)));
        let mut wild = ops[..k.max(2)].to_vec();
        wild[1] = -1;
        out.push(("method.op_codes", op(wild, T::StartWith, None)));
        out.push((
            "method.op_codes",
            op(vec![ops[0] + 0x100], T::StartWith, Some((1, n as i32 + 3))),
        ));
        out.push((
            "method.op_codes",
            method(MethodM {
                op_codes: Some(OpsM {
                    ops: None,
                    match_type: T::Equal,
                    count: Some((n as i32 - 2, n as i32)),
                }),
                ..Default::default()
            }),
        ));
        out.push(("method.op_codes", op(vec![], T::Equal, None)));
    }

    // using_strings.
    for m in pick(&|m| !f.items[m.0].method_using_string_ids(m.1).is_empty()) {
        let item = &f.items[m.0];
        let ids = item.method_using_string_ids(m.1);
        let has_empty = ids.contains(&item.empty_string_id());
        for v in using_strings_variants(&f.strings_of(m), has_empty, rng) {
            out.push((
                "method.using_strings",
                method(MethodM {
                    using_strings: Some(v),
                    ..Default::default()
                }),
            ));
        }
    }

    // using_numbers.
    for m in pick(&|m| !f.items[m.0].method_using_number_list(m.1).is_empty()) {
        let nums = literal_numbers(f, m);
        out.push((
            "method.using_numbers",
            method(MethodM {
                numbers: Some(vec![nums[rng.below(nums.len())].clone()]),
                ..Default::default()
            }),
        ));
        out.push((
            "method.using_numbers",
            method(MethodM {
                numbers: Some(nums.iter().take(3).cloned().collect()),
                ..Default::default()
            }),
        ));
        let widened: Vec<Num> = nums
            .iter()
            .take(2)
            .map(|n| match n {
                Num::Byte(v) => Num::Long(i64::from(*v)),
                Num::Short(v) => Num::Int(i32::from(*v)),
                Num::Int(v) => Num::Long(i64::from(*v)),
                Num::Long(v) => Num::Int(*v as i32),
                Num::Float(v) => Num::Double(f64::from(*v)),
                Num::Double(v) => Num::Float(*v as f32),
            })
            .collect();
        out.push((
            "method.using_numbers",
            method(MethodM {
                numbers: Some(widened),
                ..Default::default()
            }),
        ));
        out.push((
            "method.using_numbers",
            method(MethodM {
                numbers: Some(vec![Num::Int(0x5eed_dead_u32 as i32)]),
                ..Default::default()
            }),
        ));
    }

    // using_fields.
    for m in pick(&|m| !f.uses_of(m).is_empty()) {
        let uses = f.uses_of(m);
        let (fi, is_get) = uses[rng.below(uses.len())];
        let Some(field) = f.field_ref(m.0, fi) else {
            continue;
        };
        let right = if is_get {
            UsingType::Get
        } else {
            UsingType::Put
        };
        let wrong = if is_get {
            UsingType::Put
        } else {
            UsingType::Get
        };
        let one = |ty, field: &FieldM| {
            method(MethodM {
                using_fields: Some(vec![UseM {
                    field: Some(field.clone()),
                    ty,
                }]),
                ..Default::default()
            })
        };
        out.push(("method.using_fields", one(right, &field)));
        out.push(("method.using_fields", one(wrong, &field)));
        out.push(("method.using_fields", one(UsingType::Any, &field)));
        out.push((
            "method.using_fields",
            method(MethodM {
                using_fields: Some(vec![
                    UseM {
                        field: Some(field.clone()),
                        ty: UsingType::Any,
                    },
                    UseM {
                        field: Some(field.clone()),
                        ty: right,
                    },
                ]),
                ..Default::default()
            }),
        ));
        out.push((
            "method.using_fields",
            method(MethodM {
                using_fields: Some(vec![UseM {
                    field: None,
                    ty: wrong,
                }]),
                ..Default::default()
            }),
        ));
        if let Some(&(other, other_get)) = uses.iter().find(|u| u.0 != fi) {
            if let Some(other) = f.field_ref(m.0, other) {
                out.push((
                    "method.using_fields",
                    method(MethodM {
                        using_fields: Some(vec![
                            UseM {
                                field: Some(other),
                                ty: if other_get {
                                    UsingType::Get
                                } else {
                                    UsingType::Put
                                },
                            },
                            UseM {
                                field: Some(field.clone()),
                                ty: right,
                            },
                        ]),
                        ..Default::default()
                    }),
                ));
            }
        }
    }

    // invokes and callers.
    for (category, rows) in [("method.invokes", false), ("method.callers", true)] {
        let of = |m: M| {
            if rows {
                f.callers_of(m)
            } else {
                f.invokes_of(m)
            }
        };
        for m in pick(&|m| !of(m).is_empty()) {
            let targets = of(m);
            let n = targets.len() as i32;
            let refs: Vec<MethodM> = targets.iter().filter_map(|&t| f.method_ref(t)).collect();
            if refs.is_empty() {
                continue;
            }
            let list = |items: Vec<MethodM>, match_type, count| {
                let l = ListM {
                    items: Some(items),
                    match_type,
                    count,
                };
                method(if rows {
                    MethodM {
                        callers: Some(l),
                        ..Default::default()
                    }
                } else {
                    MethodM {
                        invokes: Some(l),
                        ..Default::default()
                    }
                })
            };
            let one = refs[rng.below(refs.len())].clone();
            out.push((category, list(vec![one.clone()], MatchType::Contains, None)));
            out.push((category, list(vec![one.clone()], MatchType::Equal, None)));
            out.push((
                category,
                list(vec![one.clone()], MatchType::Contains, Some((n, n))),
            ));
            out.push((
                category,
                list(vec![one.clone()], MatchType::Contains, Some((0, n - 1))),
            ));
            if refs.len() <= 6 {
                let mut all = refs.clone();
                all.reverse();
                out.push((category, list(all, MatchType::Equal, None)));
            }
            out.push((
                category,
                list(
                    vec![one.clone(), refs[0].clone()],
                    MatchType::Contains,
                    None,
                ),
            ));
            out.push((
                category,
                list(
                    vec![MethodM::default(); 2],
                    MatchType::Contains,
                    Some((2, n + 1)),
                ),
            ));
            let l = ListM {
                items: None,
                match_type: MatchType::Contains,
                count: Some((n, n + 2)),
            };
            out.push((
                category,
                method(if rows {
                    MethodM {
                        callers: Some(l),
                        ..Default::default()
                    }
                } else {
                    MethodM {
                        invokes: Some(l),
                        ..Default::default()
                    }
                }),
            ));
        }
    }

    // parameters, with null entries and parameter annotations.
    for m in pick(&|m| !f.method_params(m).is_empty()) {
        let params = f.method_params(m);
        let n = params.len() as i32;
        let typed: Vec<ParamM> = params
            .iter()
            .map(|&p| ParamM {
                ty: f.type_java(m.0, p).map(|x| named(&x)),
                annotations: None,
            })
            .collect();
        let params_m = |ps: Option<Vec<ParamM>>, count| {
            method(MethodM {
                params: Some((ps, count)),
                ..Default::default()
            })
        };
        out.push(("method.parameters", params_m(Some(typed.clone()), None)));
        let mut nulls = typed.clone();
        let at = rng.below(nulls.len());
        nulls[at] = ParamM {
            ty: None,
            annotations: None,
        };
        out.push(("method.parameters", params_m(Some(nulls), None)));
        out.push((
            "method.parameters",
            params_m(
                Some(vec![
                    ParamM {
                        ty: None,
                        annotations: None
                    };
                    params.len()
                ]),
                Some((n, n)),
            ),
        ));
        out.push((
            "method.parameters",
            params_m(Some(typed[..typed.len() - 1].to_vec()), None),
        ));
        out.push(("method.parameters", params_m(None, Some((n - 1, n)))));
        let mut swapped = typed.clone();
        swapped.reverse();
        out.push(("method.parameters", params_m(Some(swapped), None)));
    }
    // Parameter annotations of methods that have some.
    let annotated: Vec<(M, usize, String)> = methods
        .iter()
        .filter_map(|&m| {
            let item = &f.items[m.0];
            let sets = item.method_parameter_annotations()?.get(m.1 as usize);
            sets.iter().enumerate().find_map(|(i, &off)| {
                let set = item.dex().annotation_set(off).ok()?;
                let (_, a) = set.iter().next()?;
                Some((m, i, f.type_java(m.0, a.type_idx)?))
            })
        })
        .collect();
    for (m, i, ty) in spread(&annotated, PER_CATEGORY) {
        let n = f.method_params(m).len();
        let mut ps = vec![
            ParamM {
                ty: None,
                annotations: None
            };
            n
        ];
        ps[i].annotations = Some(anns(vec![named(&ty)]));
        out.push((
            "method.parameters",
            method(MethodM {
                params: Some((Some(ps.clone()), None)),
                ..Default::default()
            }),
        ));
        if n > 1 {
            let mut other = vec![
                ParamM {
                    ty: None,
                    annotations: None
                };
                n
            ];
            other[(i + 1) % n].annotations = Some(anns(vec![named(&ty)]));
            out.push((
                "method.parameters",
                method(MethodM {
                    params: Some((Some(other), None)),
                    ..Default::default()
                }),
            ));
        }
    }

    // Basics and logical groups.
    for m in pick(&|_| true) {
        let Some(name) = f.method_name(m) else {
            continue;
        };
        let item = &f.items[m.0];
        let shorty = {
            let dex = item.dex();
            let proto = dex.try_method(m.1).unwrap().proto_idx;
            utf8(item.string(dex.try_proto(u32::from(proto)).unwrap().shorty_idx))
        };
        let Some(r) = f.method_ref(m) else { continue };
        out.push((
            "method.basic",
            method(MethodM {
                name: Some(s(&name, StringMatchType::StartWith)),
                modifiers: Some((item.method_access_flags(m.1) & 0xF, MatchType::Contains)),
                shorty,
                ret: f
                    .type_java(m.0, f.method_return(m))
                    .map(|x| Box::new(named(&x))),
                ..Default::default()
            }),
        ));
        out.push((
            "method.basic",
            method(MethodM {
                all_of: vec![
                    r.clone(),
                    MethodM {
                        name: Some(eqs(&name)),
                        ..Default::default()
                    },
                ],
                none_of: vec![MethodM {
                    name: Some(eqs("dexkit_no_such")),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        ));
        if let Some(set) = item
            .method_annotations()
            .and_then(|t| item.dex().annotation_set(*t.get(m.1 as usize)?).ok())
        {
            if let Some((_, a)) = set.iter().next() {
                if let Some(ty) = f.type_java(m.0, a.type_idx) {
                    out.push((
                        "method.basic",
                        method(MethodM {
                            annotations: Some(anns(vec![named(&ty)])),
                            ..Default::default()
                        }),
                    ));
                }
            }
        }
    }

    // Nested two or three levels through invokes, callers, fields and parameters.
    for m in pick(&|m| {
        f.invokes_of(m)
            .iter()
            .any(|&t| !f.invokes_of(f.defined_method(t)).is_empty())
    }) {
        let t = f
            .invokes_of(m)
            .into_iter()
            .find(|&t| !f.invokes_of(f.defined_method(t)).is_empty())
            .unwrap();
        let tt = f.invokes_of(f.defined_method(t));
        let Some(inner) = f.method_ref(tt[rng.below(tt.len())]) else {
            continue;
        };
        out.push((
            "method.nested",
            method(MethodM {
                invokes: Some(contains(vec![MethodM {
                    invokes: Some(contains(vec![inner.clone()])),
                    ..Default::default()
                }])),
                ..Default::default()
            }),
        ));
        out.push((
            "method.nested",
            method(MethodM {
                invokes: Some(contains(vec![MethodM {
                    callers: Some(ListM {
                        items: None,
                        match_type: MatchType::Contains,
                        count: Some((1, 1 + rng.below(4) as i32)),
                    }),
                    invokes: Some(contains(vec![MethodM {
                        declaring: inner.declaring.clone(),
                        ..Default::default()
                    }])),
                    ..Default::default()
                }])),
                ..Default::default()
            }),
        ));
    }
    for m in pick(&|m| {
        f.uses_of(m)
            .iter()
            .any(|&(fi, _)| f.field_ref(m.0, fi).is_some())
    }) {
        let (fi, _) = f
            .uses_of(m)
            .into_iter()
            .find(|&(fi, _)| f.field_ref(m.0, fi).is_some())
            .unwrap();
        let field = f.items[m.0].dex().try_field(fi).unwrap();
        let sup = f
            .defined(m.0, u32::from(field.class_idx))
            .and_then(|(a, b)| f.super_of(a, b))
            .and_then(|(a, b)| f.type_java(a, b));
        out.push((
            "method.nested",
            method(MethodM {
                using_fields: Some(vec![UseM {
                    field: Some(FieldM {
                        declaring: Some(Box::new(ClassM {
                            super_: sup.map(|x| Box::new(named(&x))),
                            ..Default::default()
                        })),
                        put: Some(ListM {
                            items: None,
                            match_type: MatchType::Contains,
                            count: Some((0, 1 + rng.below(5) as i32)),
                        }),
                        ..Default::default()
                    }),
                    ty: UsingType::Any,
                }]),
                ..Default::default()
            }),
        ));
    }
    for m in pick(&|m| !f.callers_of(m).is_empty() && !f.method_params(m).is_empty()) {
        let callers = f.callers_of(m);
        let c = callers[rng.below(callers.len())];
        let strings = f.strings_of(c);
        let p = f.method_params(m)[0];
        let psup = f
            .defined(m.0, p)
            .and_then(|(a, b)| f.super_of(a, b))
            .and_then(|(a, b)| f.type_java(a, b));
        out.push((
            "method.nested",
            method(MethodM {
                callers: Some(contains(vec![MethodM {
                    using_strings: strings.first().map(|x| vec![eqs(x)]),
                    declaring: f.method_class(c).map(|x| Box::new(named(&x))),
                    ..Default::default()
                }])),
                params: Some((
                    Some(
                        vec![ParamM {
                            ty: Some(ClassM {
                                super_: psup.map(|x| Box::new(named(&x))),
                                ..Default::default()
                            }),
                            annotations: None,
                        }]
                        .into_iter()
                        .chain(std::iter::repeat_n(
                            ParamM {
                                ty: None,
                                annotations: None,
                            },
                            f.method_params(m).len() - 1,
                        ))
                        .collect(),
                    ),
                    None,
                )),
                ..Default::default()
            }),
        ));
    }
    out
}

impl Facts<'_> {
    /// The definition of method `m` (its `method_cross_info` binding), or `m`.
    fn defined_method(&self, m: M) -> M {
        match self.items[m.0].method_cross_info(m.1) {
            Some((d, idx)) => (usize::from(d), idx),
            None => m,
        }
    }
}

fn field_categories(f: &Facts<'_>, rng: &mut Rng) -> Vec<(&'static str, Spec)> {
    let mut out: Vec<(&'static str, Spec)> = Vec::new();
    let mut fields = Vec::new();
    for (dex, item) in f.items.iter().enumerate() {
        for t in item.class_def_types() {
            fields.extend(item.class_field_ids(t).into_iter().map(|fi| (dex, fi)));
        }
    }
    let rows = |dex: usize, fi: u32, put: bool| -> Vec<M> {
        let item = &f.items[dex];
        let table = if put {
            item.field_put_methods()
        } else {
            item.field_get_methods()
        };
        table
            .unwrap()
            .get(fi as usize)
            .iter()
            .map(|r| (usize::from(r.dex), r.idx))
            .collect()
    };
    let field = |m: FieldM| Spec::Field(m);
    for (category, put) in [("field.get", false), ("field.put", true)] {
        let xs: Vec<_> = fields
            .iter()
            .copied()
            .filter(|&(d, fi)| !rows(d, fi, put).is_empty())
            .collect();
        for (d, fi) in spread(&xs, PER_CATEGORY) {
            let ms = rows(d, fi, put);
            let n = ms.len() as i32;
            let refs: Vec<MethodM> = ms.iter().filter_map(|&m| f.method_ref(m)).collect();
            if refs.is_empty() {
                continue;
            }
            let with = |l: ListM<MethodM>| {
                let mut m = FieldM {
                    name: f.field_name(d, fi).map(|x| eqs(&x)),
                    ..Default::default()
                };
                if put {
                    m.put = Some(l);
                } else {
                    m.get = Some(l);
                }
                field(m)
            };
            let one = refs[rng.below(refs.len())].clone();
            out.push((category, with(contains(vec![one.clone()]))));
            out.push((
                category,
                with(ListM {
                    items: Some(vec![one.clone()]),
                    match_type: MatchType::Equal,
                    count: None,
                }),
            ));
            if refs.len() <= 6 {
                out.push((
                    category,
                    with(ListM {
                        items: Some(refs.iter().rev().cloned().collect()),
                        match_type: MatchType::Equal,
                        count: Some((n, n)),
                    }),
                ));
            }
            out.push((
                category,
                with(ListM {
                    items: None,
                    match_type: MatchType::Contains,
                    count: Some((n - 1, n - 1)),
                }),
            ));
            out.push((
                category,
                with(ListM {
                    items: Some(vec![one.clone(), one]),
                    match_type: MatchType::Contains,
                    count: None,
                }),
            ));
            // A reader / writer that invokes something (nested two levels).
            if let Some(&w) = ms.iter().find(|&&w| !f.invokes_of(w).is_empty()) {
                let invs = f.invokes_of(w);
                if let Some(inner) = f.method_ref(invs[rng.below(invs.len())]) {
                    out.push((
                        "field.nested",
                        with(contains(vec![MethodM {
                            invokes: Some(contains(vec![inner])),
                            ..Default::default()
                        }])),
                    ));
                }
            }
        }
    }
    for (d, fi) in spread(&fields, PER_CATEGORY) {
        let item = &f.items[d];
        let fid = item.dex().try_field(fi).unwrap();
        let Some(name) = f.field_name(d, fi) else {
            continue;
        };
        let ty = f.type_java(d, u32::from(fid.type_idx));
        let decl = f.type_java(d, u32::from(fid.class_idx));
        out.push((
            "field.basic",
            field(FieldM {
                name: Some(eqs(&name)),
                ty: ty.as_deref().map(|x| Box::new(named(x))),
                modifiers: Some((item.field_access_flags(fi) & 0x1F, MatchType::Equal)),
                ..Default::default()
            }),
        ));
        out.push((
            "field.basic",
            field(FieldM {
                declaring: decl.as_deref().map(|x| Box::new(named(x))),
                any_of: vec![
                    FieldM {
                        name: Some(eqs("dexkit_no_such")),
                        ..Default::default()
                    },
                    FieldM {
                        name: Some(s(&name, StringMatchType::Contains)),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
        ));
        let sup = f
            .defined(d, u32::from(fid.type_idx))
            .and_then(|(a, b)| f.super_of(a, b))
            .and_then(|(a, b)| f.type_java(a, b));
        let fields_of_decl = item.class_field_ids(u32::from(fid.class_idx)).len() as i32;
        out.push((
            "field.nested",
            field(FieldM {
                ty: Some(Box::new(ClassM {
                    super_: sup.map(|x| Box::new(named(&x))),
                    ..Default::default()
                })),
                declaring: Some(Box::new(ClassM {
                    fields: Some(ListM {
                        items: None,
                        match_type: MatchType::Contains,
                        count: Some((fields_of_decl, fields_of_decl)),
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
        ));
    }
    out
}

/// The annotation type names of the set at `off` (0: none) of `dex`.
fn set_types(f: &Facts<'_>, dex: usize, off: u32) -> Vec<String> {
    let item = &f.items[dex];
    match item.dex().annotation_set(off) {
        Ok(set) => set
            .iter()
            .filter_map(|(_, a)| f.type_java(dex, a.type_idx))
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Annotation matchers of a non-empty set with the type names `types`.
fn annotation_variants(types: &[String]) -> Vec<AnnsM> {
    let n = types.len() as i32;
    let mut out = vec![
        anns(vec![named(&types[0])]),
        AnnsM {
            types: Some(types.iter().rev().map(|t| named(t)).collect()),
            match_type: MatchType::Equal,
            count: None,
        },
        AnnsM {
            types: Some(vec![named(&types[0])]),
            match_type: MatchType::Equal,
            count: None,
        },
        AnnsM {
            types: Some(vec![ClassM {
                name: Some(S {
                    value: Some(types[0].to_ascii_lowercase()),
                    ty: StringMatchType::Equal,
                    ic: true,
                }),
                ..Default::default()
            }]),
            match_type: MatchType::Contains,
            count: Some((n, n)),
        },
        AnnsM {
            types: None,
            match_type: MatchType::Contains,
            count: Some((n, n + 1)),
        },
    ];
    if n > 1 {
        out.push(anns(vec![named(&types[0]), named(&types[0])]));
    }
    out
}

/// The sub-matchers the other categories leave unset: `access_flags`, class and field
/// `annotations` (with `match_type` and `annotation_count`), `ignore_case` class names,
/// `MethodMatcher.any_of`, `FieldMatcher.all_of` / `none_of`, and negative count bounds.
fn extra_categories(f: &Facts<'_>, rng: &mut Rng) -> Vec<(&'static str, Spec)> {
    let mut out: Vec<(&'static str, Spec)> = Vec::new();
    let classes = f.classes();
    let class = |m: ClassM| Spec::Class(m);

    for (d, t) in spread(&classes, PER_CATEGORY) {
        let item = &f.items[d];
        let flags = item.class_access_flags(t);
        for access in [
            (flags, MatchType::Equal),
            (flags & 0x0011, MatchType::Contains),
            (flags ^ 0x0010, MatchType::Equal),
            (flags | 0x4000, MatchType::Contains),
        ] {
            out.push((
                "class.access_flags",
                class(ClassM {
                    access: Some(access),
                    ..Default::default()
                }),
            ));
        }
        let Some(name) = f.type_java(d, t) else {
            continue;
        };
        let simple = name.rsplit('.').next().unwrap_or(&name).to_owned();
        let package = name.rsplit_once('.').map_or("", |(p, _)| p).to_owned();
        let ic = |value: String, ty| ClassM {
            name: Some(S {
                value: Some(value),
                ty,
                ic: true,
            }),
            ..Default::default()
        };
        out.push((
            "class.name_ignore_case",
            class(ic(name.to_ascii_lowercase(), StringMatchType::Equal)),
        ));
        out.push((
            "class.name_ignore_case",
            class(ic(package.to_ascii_uppercase(), StringMatchType::StartWith)),
        ));
        out.push((
            "class.name_ignore_case",
            class(ic(simple.to_ascii_uppercase(), StringMatchType::EndWith)),
        ));
        out.push((
            "class.name_ignore_case",
            class(ic(name.to_ascii_uppercase(), StringMatchType::Equal).clone()),
        ));
        out.push((
            "class.name_ignore_case",
            class(ClassM {
                name: Some(S {
                    value: Some(simple.to_ascii_lowercase()),
                    ty: StringMatchType::Contains,
                    ic: false,
                }),
                ..Default::default()
            }),
        ));
    }
    // Array types: the dimensions count, the component is folded.
    for (dex, item) in f.items.iter().enumerate() {
        let arrays: Vec<u32> = (0..item.type_count() as u32)
            .filter(|&t| item.type_name(t).starts_with(b"["))
            .collect();
        for t in spread(&arrays, PER_CATEGORY / 2) {
            let Some(name) = f.type_java(dex, t) else {
                continue;
            };
            for (value, ty) in [
                (name.to_ascii_uppercase(), StringMatchType::Equal),
                (
                    name.trim_end_matches("[]").to_ascii_uppercase(),
                    StringMatchType::StartWith,
                ),
                (
                    format!("^{}$", name.to_ascii_lowercase()),
                    StringMatchType::SimilarRegex,
                ),
            ] {
                out.push((
                    "class.name_ignore_case",
                    class(ClassM {
                        name: Some(S {
                            value: Some(value),
                            ty,
                            ic: true,
                        }),
                        ..Default::default()
                    }),
                ));
            }
        }
    }

    // Class annotations; the count-only matchers also run on types no dex defines.
    let annotated: Vec<(usize, u32, Vec<String>)> = classes
        .iter()
        .filter_map(|&(d, t)| {
            let off = *f.items[d].class_annotations()?.get(t as usize)?;
            let types = set_types(f, d, off);
            (!types.is_empty()).then_some((d, t, types))
        })
        .collect();
    for (_, _, types) in spread(&annotated, PER_CATEGORY) {
        for a in annotation_variants(&types) {
            out.push((
                "class.annotations",
                class(ClassM {
                    annotations: Some(a),
                    ..Default::default()
                }),
            ));
        }
    }
    for count in [(0, 0), (1, 2 + rng.below(3) as i32)] {
        out.push((
            "class.annotations",
            class(ClassM {
                annotations: Some(AnnsM {
                    types: None,
                    match_type: MatchType::Contains,
                    count: Some(count),
                }),
                ..Default::default()
            }),
        ));
    }

    // Methods: raw access flags, any_of.
    let methods = f.methods_with_code();
    for m in spread(&methods, PER_CATEGORY) {
        let flags = f.items[m.0].method_access_flags(m.1);
        for access in [
            (flags, MatchType::Equal),
            (flags & 0x0009, MatchType::Contains),
            (flags | 0x1000, MatchType::Equal),
            (0x10000, MatchType::Contains),
        ] {
            out.push((
                "method.access_flags",
                Spec::Method(MethodM {
                    access: Some(access),
                    ..Default::default()
                }),
            ));
        }
        let Some(r) = f.method_ref(m) else { continue };
        let wrong = MethodM {
            name: Some(eqs("dexkit_no_such")),
            ..Default::default()
        };
        out.push((
            "method.any_of",
            Spec::Method(MethodM {
                any_of: vec![wrong.clone(), r.clone()],
                ..Default::default()
            }),
        ));
        out.push((
            "method.any_of",
            Spec::Method(MethodM {
                any_of: vec![wrong.clone(), wrong.clone()],
                ..Default::default()
            }),
        ));
        out.push((
            "method.any_of",
            Spec::Method(MethodM {
                any_of: vec![r.clone()],
                none_of: vec![wrong],
                ..Default::default()
            }),
        ));
    }

    // Fields: raw access flags, annotations, all_of / none_of.
    let mut fields = Vec::new();
    for (dex, item) in f.items.iter().enumerate() {
        for t in item.class_def_types() {
            fields.extend(item.class_field_ids(t).into_iter().map(|fi| (dex, fi)));
        }
    }
    for (d, fi) in spread(&fields, PER_CATEGORY) {
        let item = &f.items[d];
        let flags = item.field_access_flags(fi);
        for access in [
            (flags, MatchType::Equal),
            (flags & 0x0018, MatchType::Contains),
            (flags ^ 0x0008, MatchType::Equal),
        ] {
            out.push((
                "field.access_flags",
                Spec::Field(FieldM {
                    access: Some(access),
                    ..Default::default()
                }),
            ));
        }
        let Some(name) = f.field_name(d, fi) else {
            continue;
        };
        let fid = item.dex().try_field(fi).unwrap();
        let Some(ty) = f.type_java(d, u32::from(fid.type_idx)) else {
            continue;
        };
        let by_name = FieldM {
            name: Some(eqs(&name)),
            ..Default::default()
        };
        let by_type = FieldM {
            ty: Some(Box::new(named(&ty))),
            ..Default::default()
        };
        out.push((
            "field.logical",
            Spec::Field(FieldM {
                all_of: vec![by_name.clone(), by_type.clone()],
                ..Default::default()
            }),
        ));
        out.push((
            "field.logical",
            Spec::Field(FieldM {
                all_of: vec![by_type.clone()],
                none_of: vec![by_name.clone()],
                ..Default::default()
            }),
        ));
        out.push((
            "field.logical",
            Spec::Field(FieldM {
                none_of: vec![by_type],
                ..Default::default()
            }),
        ));
    }
    let annotated: Vec<(usize, u32, Vec<String>)> = fields
        .iter()
        .filter_map(|&(d, fi)| {
            let off = *f.items[d].field_annotations()?.get(fi as usize)?;
            let types = set_types(f, d, off);
            (!types.is_empty()).then_some((d, fi, types))
        })
        .collect();
    for (_, _, types) in spread(&annotated, PER_CATEGORY) {
        for a in annotation_variants(&types) {
            out.push((
                "field.annotations",
                Spec::Field(FieldM {
                    annotations: Some(a),
                    ..Default::default()
                }),
            ));
        }
    }
    out.push((
        "field.annotations",
        Spec::Field(FieldM {
            annotations: Some(AnnsM {
                types: None,
                match_type: MatchType::Equal,
                count: Some((0, 0)),
            }),
            ..Default::default()
        }),
    ));

    // Negative count bounds: C++ compares them as `size_t`, so a negative `min` rejects every
    // size and a negative `max` accepts every size past `min`.
    fn count_only<T>(count: (i32, i32)) -> ListM<T> {
        ListM {
            items: None,
            match_type: MatchType::Contains,
            count: Some(count),
        }
    }
    for count in [(0, -1), (-1, 5), (-2, -1), (1, -1)] {
        out.push((
            "ranges.negative",
            class(ClassM {
                fields: Some(count_only(count)),
                ..Default::default()
            }),
        ));
        out.push((
            "ranges.negative",
            class(ClassM {
                methods: Some(count_only(count)),
                ..Default::default()
            }),
        ));
        out.push((
            "ranges.negative",
            class(ClassM {
                interfaces: Some(count_only(count)),
                ..Default::default()
            }),
        ));
        out.push((
            "ranges.negative",
            class(ClassM {
                annotations: Some(AnnsM {
                    types: None,
                    match_type: MatchType::Contains,
                    count: Some(count),
                }),
                ..Default::default()
            }),
        ));
        out.push((
            "ranges.negative",
            Spec::Method(MethodM {
                params: Some((None, Some(count))),
                ..Default::default()
            }),
        ));
        out.push((
            "ranges.negative",
            Spec::Method(MethodM {
                invokes: Some(count_only(count)),
                ..Default::default()
            }),
        ));
        out.push((
            "ranges.negative",
            Spec::Method(MethodM {
                callers: Some(count_only(count)),
                ..Default::default()
            }),
        ));
        out.push((
            "ranges.negative",
            Spec::Method(MethodM {
                op_codes: Some(OpsM {
                    ops: None,
                    match_type: OpCodeMatchType::Contains,
                    count: Some(count),
                }),
                ..Default::default()
            }),
        ));
        out.push((
            "ranges.negative",
            Spec::Field(FieldM {
                get: Some(count_only(count)),
                ..Default::default()
            }),
        ));
    }
    out
}

// ---- running ----------------------------------------------------------------------------------------

fn targets(item: &DexItem, kind: MemberKind) -> u32 {
    let dex = item.dex();
    (match kind {
        MemberKind::Class => item.type_count(),
        MemberKind::Field => dex.field_count(),
        MemberKind::Method => dex.method_count(),
    }) as u32
}

fn rust_match(
    kit: &DexKit,
    item: &DexItem,
    kind: MemberKind,
    idx: u32,
    query: &[u8],
    cache: BoundCache<'_>,
) -> bool {
    let dexes = kit.dexes();
    let ctx = MatchCtx::new(&dexes, item, cache);
    let r = match kind {
        MemberKind::Class => class_matches(
            &ctx,
            idx,
            flatbuffers::root::<FindClass>(query).unwrap().matcher(),
        ),
        MemberKind::Field => field_matches(
            &ctx,
            idx,
            flatbuffers::root::<FindField>(query).unwrap().matcher(),
        ),
        MemberKind::Method => method_matches(
            &ctx,
            idx,
            flatbuffers::root::<FindMethod>(query).unwrap().matcher(),
        ),
    };
    r.unwrap_or_else(|e| panic!("matcher error {e}"))
}

/// Diffs every generated matcher on `path`; returns the categories generated.
fn run(name: &str, path: std::path::PathBuf) -> Vec<&'static str> {
    let cpp = CppBackend::open(&path);
    cpp_init_cache(&cpp, FLAGS).unwrap();
    let rust = RustBackend::open(&path);
    let kit = rust.kit();
    drop(kit.enter_query(FLAGS));
    let items = kit.dex_items();
    // C++ reads `type_def_flag[NO_INDEX]` for a class without a superclass: none here.
    for item in &items {
        assert!(
            item.class_def_types()
                .all(|t| item.class_def(t).unwrap().superclass_idx != NO_INDEX),
            "{name}: a class without a superclass"
        );
    }
    let facts = Facts {
        kit,
        items: items.clone(),
    };
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ name.len() as u64);
    let mut specs = class_categories(&facts, &mut rng);
    specs.extend(method_categories(&facts, &mut rng));
    specs.extend(field_categories(&facts, &mut rng));
    specs.extend(extra_categories(&facts, &mut rng));
    // Debug builds of the Rust core are much slower: there, of a large dex, every `STRIDE`th
    // target and every target C++ matches are diffed; release builds diff every target.
    const STRIDE: u32 = 37;
    let sampled = |n: u32| cfg!(debug_assertions) && n > 2000;

    // (evaluated, Rust matched, C++ matched, mismatched)
    let mut stats: BTreeMap<&str, (usize, usize, usize, usize)> = BTreeMap::new();
    let mut examples = Vec::new();
    for (category, spec) in &specs {
        let query = spec.query();
        let kind = spec.kind();
        // One worker cache per matcher, bound to its buffer under one query id.
        let worker = WorkerCache::default();
        let cache = worker.bind(next_query_id(), &query);
        let entry = stats.entry(category).or_default();
        for (dex, item) in items.iter().enumerate() {
            let n = targets(item, kind);
            let idxs: Vec<u32> = (0..n).collect();
            let want = cpp_match_members(&cpp, dex, kind, &idxs, &query).unwrap();
            for &idx in &idxs {
                let cpp_got = want[idx as usize] != 0;
                if sampled(n) && idx % STRIDE != 0 && !cpp_got {
                    continue;
                }
                let got = rust_match(kit, item, kind, idx, &query, cache);
                entry.0 += 1;
                entry.1 += usize::from(got);
                entry.2 += usize::from(cpp_got);
                if got != cpp_got {
                    entry.3 += 1;
                    if examples.len() < 12 {
                        examples.push(format!("[{category}] dex {dex} {kind:?} {idx}: rust {got} cpp {cpp_got} for {spec:?}"));
                    }
                }
            }
        }
    }
    eprintln!("{name}: {} matchers", specs.len());
    for (category, (evaluated, matched, cpp_matched, mismatched)) in &stats {
        eprintln!("  {category}: {evaluated} evaluated, {matched} matched (C++ {cpp_matched}), {mismatched} mismatched");
    }
    for e in &examples {
        eprintln!("  {e}");
    }
    let mismatched: usize = stats.values().map(|s| s.3).sum();
    assert_eq!(mismatched, 0, "member matcher mismatches on {name}");
    for (category, (_, matched, _, _)) in &stats {
        assert!(*matched > 0, "{name}: no {category} matcher ever matched");
    }
    stats.keys().copied().collect()
}

/// Every category the generator knows; each must be generated and match on the demo.
const CATEGORIES: [&str; 30] = [
    "class.access_flags",
    "class.annotations",
    "class.basic",
    "class.fields",
    "class.interfaces",
    "class.logical",
    "class.methods",
    "class.name_ignore_case",
    "class.nested",
    "class.super",
    "class.using_strings",
    "field.access_flags",
    "field.annotations",
    "field.basic",
    "field.get",
    "field.logical",
    "field.nested",
    "field.put",
    "method.access_flags",
    "method.any_of",
    "method.basic",
    "method.callers",
    "method.invokes",
    "method.nested",
    "method.op_codes",
    "method.parameters",
    "method.using_fields",
    "method.using_numbers",
    "method.using_strings",
    "ranges.negative",
];

#[test]
fn member_matchers_match_like_cpp_on_demo() {
    let generated = run("demo", demo_apk());
    assert_eq!(generated, CATEGORIES);
}

#[test]
fn member_matchers_match_like_cpp_on_multidex() {
    let generated = run("multidex", multidex_apk());
    // The cross-dex categories, at least.
    for category in [
        "class.super",
        "class.interfaces",
        "method.invokes",
        "method.callers",
        "field.get",
        "field.put",
    ] {
        assert!(
            generated.contains(&category),
            "multidex: no {category} matcher"
        );
    }
}
