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

//! The annotation matchers of the Rust core against `DexItem::IsAnnotationsMatched` of the C++
//! core (through `dk_match_annotations`), on the class, field and method annotation sets of the
//! demo APK and of the multi-dex fixture.
//!
//! The matchers are generated from the real annotations: their types (every string match type,
//! ignore case), their elements and values (scalars, strings, types, enums, methods, arrays
//! with count ranges, nested annotations), perturbed values, `using_strings`, retention
//! policies, whole sets with `Equal` and count ranges. Each one runs against every non-empty
//! set and a sample of empty ones. The tables are built on both sides with the cross-ref
//! bindings, so enum and method values of another dex resolve through the redirect.
//!
//! Inputs on which C++ is undefined are not generated: a policy or target matcher only names
//! (case-sensitively) an annotation class that has `@Retention` / `@Target`, and no set matcher
//! has an empty `annotations` vector.
//!
//! `target_element_types` matchers are where the two cores differ on purpose: C++ reads
//! `@Target.value` (an array) as an enum value (see `matcher::annotation`, ruling R35), which
//! in effect makes every `@Target` `{TYPE}`. For them both cores are checked against an oracle
//! written here from the dex ([`target_oracle`]): Rust against the real `@Target` constants,
//! C++ against `{TYPE}`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dexkit_core::dex::{AnnotationSet, EncodedAnnotation, EncodedValue};
use dexkit_core::flags::*;
use dexkit_core::matcher::annotation::annotations_match;
use dexkit_core::matcher::{next_query_id, MatchCtx, WorkerCache};
use dexkit_core::schema::*;
use dexkit_core::{DexItem, DexKit};
use dexkit_diff::cpp_matcher::{cpp_init_cache, cpp_match_annotations, AnnotationOwner};
use dexkit_diff::{demo_apk, multidex_apk, CppBackend, RustBackend};
use flatbuffers::{FlatBufferBuilder, UnionWIPOffset, WIPOffset};

/// The annotation tables and the cross-ref bindings (`method_cross_info` / `field_cross_info`).
/// C++ builds `kCallerMethod` only together with `kMethodInvoking` (as `Analyze` asks for them;
/// `InitDexCache(kCallerMethod)` alone crashes).
const FLAGS: u32 = K_CLASS_ANNOTATION
    | K_FIELD_ANNOTATION
    | K_METHOD_ANNOTATION
    | K_METHOD_INVOKING
    | K_CROSS_REF_IDENTITY_FLAGS;

/// Generated matchers per annotation type, and annotation sets sampled as whole-set matchers.
const PER_TYPE: usize = 3;
const SETS: usize = 40;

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

#[derive(Clone, Debug)]
enum V {
    Byte(i8),
    Short(i16),
    Char(i16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    Str(S),
    Class(String),
    Method {
        name: String,
        class: String,
    },
    Field {
        name: String,
        class: String,
    },
    Array {
        values: Vec<V>,
        match_type: MatchType,
        count: Option<(i32, i32)>,
    },
    Annotation(Box<A>),
    Null,
    Bool(bool),
}

#[derive(Clone, Debug)]
struct E {
    name: Option<S>,
    value: Option<V>,
}

/// Element matchers, match type and element count range.
type Elements = (Vec<E>, MatchType, Option<(i32, i32)>);

#[derive(Clone, Debug, Default)]
struct A {
    type_: Option<S>,
    policy: i8,
    targets: Option<(Vec<i8>, MatchType)>,
    elements: Option<Elements>,
    using_strings: Option<Vec<S>>,
}

#[derive(Clone, Debug)]
struct SetM {
    annotations: Option<Vec<A>>,
    match_type: MatchType,
    count: Option<(i32, i32)>,
}

// ---- building ----------------------------------------------------------------------------------

type B<'a> = FlatBufferBuilder<'a>;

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

fn build_range<'a>(b: &mut B<'a>, r: Option<(i32, i32)>) -> Option<WIPOffset<IntRange<'a>>> {
    r.map(|(min, max)| IntRange::create(b, &IntRangeArgs { min, max }))
}

fn build_class<'a>(b: &mut B<'a>, name: &str) -> WIPOffset<ClassMatcher<'a>> {
    let class_name = Some(build_s(b, &s(name, StringMatchType::Equal)));
    ClassMatcher::create(
        b,
        &ClassMatcherArgs {
            class_name,
            ..Default::default()
        },
    )
}

fn build_v<'a>(b: &mut B<'a>, v: &V) -> (AnnotationEncodeValueMatcher, WIPOffset<UnionWIPOffset>) {
    use AnnotationEncodeValueMatcher as T;
    match v {
        V::Byte(value) => (
            T::EncodeValueByte,
            EncodeValueByte::create(b, &EncodeValueByteArgs { value: *value }).as_union_value(),
        ),
        V::Short(value) => (
            T::EncodeValueShort,
            EncodeValueShort::create(b, &EncodeValueShortArgs { value: *value }).as_union_value(),
        ),
        V::Char(value) => (
            T::EncodeValueChar,
            EncodeValueChar::create(b, &EncodeValueCharArgs { value: *value }).as_union_value(),
        ),
        V::Int(value) => (
            T::EncodeValueInt,
            EncodeValueInt::create(b, &EncodeValueIntArgs { value: *value }).as_union_value(),
        ),
        V::Long(value) => (
            T::EncodeValueLong,
            EncodeValueLong::create(b, &EncodeValueLongArgs { value: *value }).as_union_value(),
        ),
        V::Float(value) => (
            T::EncodeValueFloat,
            EncodeValueFloat::create(b, &EncodeValueFloatArgs { value: *value }).as_union_value(),
        ),
        V::Double(value) => (
            T::EncodeValueDouble,
            EncodeValueDouble::create(b, &EncodeValueDoubleArgs { value: *value }).as_union_value(),
        ),
        V::Str(m) => (T::StringMatcher, build_s(b, m).as_union_value()),
        V::Class(name) => (T::ClassMatcher, build_class(b, name).as_union_value()),
        V::Method { name, class } => {
            let method_name = Some(build_s(b, &s(name, StringMatchType::Equal)));
            let declaring_class = Some(build_class(b, class));
            let m = MethodMatcher::create(
                b,
                &MethodMatcherArgs {
                    method_name,
                    declaring_class,
                    ..Default::default()
                },
            );
            (T::MethodMatcher, m.as_union_value())
        }
        V::Field { name, class } => {
            let field_name = Some(build_s(b, &s(name, StringMatchType::Equal)));
            let declaring_class = Some(build_class(b, class));
            let m = FieldMatcher::create(
                b,
                &FieldMatcherArgs {
                    field_name,
                    declaring_class,
                    ..Default::default()
                },
            );
            (T::FieldMatcher, m.as_union_value())
        }
        V::Array {
            values,
            match_type,
            count,
        } => {
            let built: Vec<_> = values.iter().map(|v| build_v(b, v)).collect();
            let types: Vec<u8> = built.iter().map(|(t, _)| t.0).collect();
            let elems: Vec<WIPOffset<UnionVectorElement<'static>>> = built
                .iter()
                .map(|(_, v)| WIPOffset::new(v.value()))
                .collect();
            let values_type = Some(b.create_vector(&types));
            let values = Some(b.create_vector(&elems));
            let value_count = build_range(b, *count);
            let m = AnnotationEncodeArrayMatcher::create(
                b,
                &AnnotationEncodeArrayMatcherArgs {
                    values_type,
                    values,
                    match_type: *match_type,
                    value_count,
                },
            );
            (T::AnnotationEncodeArrayMatcher, m.as_union_value())
        }
        V::Annotation(a) => (T::AnnotationMatcher, build_a(b, a).as_union_value()),
        V::Null => (
            T::EncodeValueNull,
            EncodeValueNull::create(b, &EncodeValueNullArgs { value: 0 }).as_union_value(),
        ),
        V::Bool(value) => (
            T::EncodeValueBoolean,
            EncodeValueBoolean::create(b, &EncodeValueBooleanArgs { value: *value })
                .as_union_value(),
        ),
    }
}

fn build_a<'a>(b: &mut B<'a>, a: &A) -> WIPOffset<AnnotationMatcher<'a>> {
    let type_ = a.type_.as_ref().map(|t| {
        let class_name = Some(build_s(b, t));
        ClassMatcher::create(
            b,
            &ClassMatcherArgs {
                class_name,
                ..Default::default()
            },
        )
    });
    let target_element_types = a.targets.as_ref().map(|(types, match_type)| {
        let types: Vec<TargetElementType> = types.iter().map(|&t| TargetElementType(t)).collect();
        let types = Some(b.create_vector(&types));
        TargetElementTypesMatcher::create(
            b,
            &TargetElementTypesMatcherArgs {
                types,
                match_type: *match_type,
            },
        )
    });
    let elements = a.elements.as_ref().map(|(es, match_type, count)| {
        let built: Vec<_> = es
            .iter()
            .map(|e| {
                let name = e.name.as_ref().map(|n| build_s(b, n));
                let (value_type, value) = match &e.value {
                    Some(v) => {
                        let (t, v) = build_v(b, v);
                        (t, Some(v))
                    }
                    None => (AnnotationEncodeValueMatcher::NONE, None),
                };
                AnnotationElementMatcher::create(
                    b,
                    &AnnotationElementMatcherArgs {
                        name,
                        value_type,
                        value,
                    },
                )
            })
            .collect();
        let elements = Some(b.create_vector(&built));
        let element_count = build_range(b, *count);
        AnnotationElementsMatcher::create(
            b,
            &AnnotationElementsMatcherArgs {
                elements,
                match_type: *match_type,
                element_count,
            },
        )
    });
    let using_strings = a.using_strings.as_ref().map(|ss| {
        let built: Vec<_> = ss.iter().map(|m| build_s(b, m)).collect();
        b.create_vector(&built)
    });
    AnnotationMatcher::create(
        b,
        &AnnotationMatcherArgs {
            type_,
            target_element_types,
            policy: RetentionPolicyType(a.policy),
            elements,
            using_strings,
        },
    )
}

/// A `FindClass` query whose class matcher carries the set matcher.
fn build_query(m: &SetM) -> Vec<u8> {
    let mut b = B::new();
    let annotations = m.annotations.as_ref().map(|xs| {
        let built: Vec<_> = xs.iter().map(|a| build_a(&mut b, a)).collect();
        b.create_vector(&built)
    });
    let annotation_count = build_range(&mut b, m.count);
    let set = AnnotationsMatcher::create(
        &mut b,
        &AnnotationsMatcherArgs {
            annotations,
            match_type: m.match_type,
            annotation_count,
        },
    );
    let class = ClassMatcher::create(
        &mut b,
        &ClassMatcherArgs {
            annotations: Some(set),
            ..Default::default()
        },
    );
    let root = FindClass::create(
        &mut b,
        &FindClassArgs {
            matcher: Some(class),
            ..Default::default()
        },
    );
    b.finish(root, None);
    b.finished_data().to_vec()
}

// ---- generation from the dex -------------------------------------------------------------------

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

struct Gen<'k> {
    item: &'k DexItem,
}

impl Gen<'_> {
    fn type_name(&self, idx: u32) -> Option<String> {
        descriptor_to_name(self.item.type_name(idx))
    }

    /// A string matcher for a dex string: `Equal` if it is UTF-8, else `StartWith` its ASCII
    /// prefix (a query string must be UTF-8).
    fn string(&self, idx: u32) -> Option<S> {
        let raw = self.item.string(idx);
        if let Some(v) = utf8(raw) {
            return Some(s(&v, StringMatchType::Equal));
        }
        let prefix: Vec<u8> = raw
            .iter()
            .take_while(|c| c.is_ascii() && **c != 0)
            .copied()
            .collect();
        (!prefix.is_empty()).then(|| {
            s(
                &String::from_utf8(prefix).unwrap(),
                StringMatchType::StartWith,
            )
        })
    }

    fn value(&self, v: &EncodedValue<'_>, depth: u32) -> Option<V> {
        let dex = self.item.dex();
        Some(match v {
            EncodedValue::Byte(x) => V::Byte(*x),
            EncodedValue::Short(x) => V::Short(*x),
            EncodedValue::Char(x) => V::Char(*x as i16),
            EncodedValue::Int(x) => V::Int(*x),
            EncodedValue::Long(x) => V::Long(*x),
            EncodedValue::Float(x) => V::Float(*x),
            EncodedValue::Double(x) => V::Double(*x),
            EncodedValue::String(idx) => V::Str(self.string(*idx)?),
            EncodedValue::Type(idx) => V::Class(self.type_name(*idx)?),
            EncodedValue::Enum(idx) => {
                let f = dex.try_field(*idx)?;
                V::Field {
                    name: utf8(self.item.string(f.name_idx))?,
                    class: self.type_name(u32::from(f.class_idx))?,
                }
            }
            EncodedValue::Method(idx) => {
                let m = dex.try_method(*idx)?;
                V::Method {
                    name: utf8(self.item.string(m.name_idx))?,
                    class: self.type_name(u32::from(m.class_idx))?,
                }
            }
            EncodedValue::Array(values) if depth < 3 => V::Array {
                values: values
                    .iter()
                    .take(4)
                    .filter_map(|v| self.value(&v, depth + 1))
                    .collect(),
                match_type: MatchType::Contains,
                count: Some((values.len() as i32, values.len() as i32)),
            },
            EncodedValue::Annotation(a) if depth < 3 => {
                V::Annotation(Box::new(self.annotation(a, depth + 1)?))
            }
            EncodedValue::Null => V::Null,
            EncodedValue::Boolean(x) => V::Bool(*x),
            _ => return None,
        })
    }

    /// The annotation with its type and all its (representable) elements, `Contains`.
    fn annotation(&self, a: &EncodedAnnotation<'_>, depth: u32) -> Option<A> {
        let elements: Vec<E> = a
            .elements()
            .filter_map(|e| {
                Some(E {
                    name: Some(s(
                        &utf8(self.item.string(e.name_idx))?,
                        StringMatchType::Equal,
                    )),
                    value: Some(self.value(&e.value, depth)?),
                })
            })
            .collect();
        Some(A {
            type_: Some(s(&self.type_name(a.type_idx)?, StringMatchType::Equal)),
            elements: Some((elements, MatchType::Contains, None)),
            ..Default::default()
        })
    }
}

/// A copy of `v` with its first scalar changed, if it has one.
fn perturb(v: &V) -> Option<V> {
    Some(match v {
        V::Byte(x) => V::Byte(x.wrapping_add(1)),
        V::Short(x) => V::Short(x.wrapping_add(1)),
        V::Char(x) => V::Char(x.wrapping_add(1)),
        V::Int(x) => V::Int(x.wrapping_add(1)),
        V::Long(x) => V::Long(x.wrapping_add(1)),
        V::Float(x) => V::Float(x + 1.0),
        V::Double(x) => V::Double(x + 1.0),
        V::Bool(x) => V::Bool(!x),
        V::Str(m) => V::Str(S {
            value: m.value.as_ref().map(|v| format!("{v}#")),
            ..m.clone()
        }),
        V::Class(name) => V::Class(format!("{name}X")),
        V::Field { name, class } => V::Field {
            name: format!("{name}X"),
            class: class.clone(),
        },
        V::Method { name, class } => V::Method {
            name: name.clone(),
            class: format!("{class}X"),
        },
        V::Array {
            values,
            match_type,
            count,
        } => {
            let mut values = values.clone();
            let i = values.iter().position(|v| perturb(v).is_some())?;
            values[i] = perturb(&values[i])?;
            V::Array {
                values,
                match_type: *match_type,
                count: *count,
            }
        }
        V::Annotation(_) | V::Null => return None,
    })
}

/// The string values `GetAnnotationUsingStrings` collects, as raw bytes.
fn using_strings(item: &DexItem, a: &EncodedAnnotation<'_>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pending = vec![*a];
    while let Some(a) = pending.pop() {
        for e in a.elements() {
            match e.value {
                EncodedValue::String(i) => out.push(item.string(i).to_vec()),
                EncodedValue::Annotation(sub) => pending.push(sub),
                EncodedValue::Array(vs) => {
                    for v in vs.iter() {
                        match v {
                            EncodedValue::String(i) => out.push(item.string(i).to_vec()),
                            EncodedValue::Annotation(sub) => pending.push(sub),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

struct Matcher {
    category: &'static str,
    spec: String,
    set: SetM,
    query: Vec<u8>,
}

fn one(category: &'static str, a: A) -> (&'static str, SetM) {
    (
        category,
        SetM {
            annotations: Some(vec![a]),
            match_type: MatchType::Contains,
            count: None,
        },
    )
}

/// The annotation classes whose own class annotations (in their defining dex) have
/// `@Retention` / `@Target`, by Java name.
fn meta_annotated(
    kit: &DexKit,
    items: &[Arc<DexItem>],
) -> (BTreeSet<String>, BTreeMap<String, Vec<i8>>) {
    let mut retention = BTreeSet::new();
    let mut target = BTreeMap::new();
    for item in items {
        let table = item.class_annotations().unwrap();
        for t in item.class_def_types() {
            let Some(name) = descriptor_to_name(item.type_name(t)) else {
                continue;
            };
            // Only the defining dex the redirect picks.
            if kit.class_decl(item.type_name(t)) != Some((item.id(), t)) {
                continue;
            }
            let Ok(set) = item.dex().annotation_set(table[t as usize]) else {
                continue;
            };
            for (_, a) in set.iter() {
                if a.type_idx == item.annotation_retention_class_id() {
                    retention.insert(name.clone());
                } else if a.type_idx == item.annotation_target_class_id() {
                    let mut types = Vec::new();
                    for e in a.elements() {
                        if let EncodedValue::Array(vs) = e.value {
                            for v in vs.iter() {
                                if let EncodedValue::Enum(f) = v {
                                    if let Some(t) = item.target_element(f) {
                                        types.push(t.0);
                                    }
                                }
                            }
                        }
                    }
                    target.insert(name.clone(), types);
                }
            }
        }
    }
    (retention, target)
}

fn generate(
    kit: &DexKit,
    items: &[Arc<DexItem>],
    sets: &[(usize, AnnotationOwner, u32)],
) -> Vec<Matcher> {
    use StringMatchType as T;
    let (retention, target) = meta_annotated(kit, items);
    let mut per_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut out: Vec<(&'static str, SetM)> = Vec::new();
    let mut whole_sets = 0;
    for &(dex, owner, idx) in sets {
        let item = &items[dex];
        let Some(set) = annotation_set(item, owner, idx) else {
            continue;
        };
        let g = Gen { item };
        if set.len() >= 2 && whole_sets < SETS {
            whole_sets += 1;
            let all: Vec<A> = set
                .iter()
                .filter_map(|(_, a)| {
                    Some(A {
                        type_: Some(s(&g.type_name(a.type_idx)?, T::Equal)),
                        ..Default::default()
                    })
                })
                .collect();
            let n = set.len() as i32;
            out.push((
                "set",
                SetM {
                    annotations: Some(all.clone()),
                    match_type: MatchType::Equal,
                    count: None,
                },
            ));
            out.push((
                "set",
                SetM {
                    annotations: Some(all[..1].to_vec()),
                    match_type: MatchType::Equal,
                    count: None,
                },
            ));
            out.push((
                "set",
                SetM {
                    annotations: Some(all[..1].to_vec()),
                    match_type: MatchType::Contains,
                    count: Some((n, n)),
                },
            ));
            out.push((
                "set",
                SetM {
                    annotations: None,
                    match_type: MatchType::Contains,
                    count: Some((n + 1, n + 4)),
                },
            ));
            out.push((
                "set",
                SetM {
                    annotations: None,
                    match_type: MatchType::Contains,
                    count: Some((-1, n)),
                },
            ));
            out.push((
                "set",
                SetM {
                    annotations: None,
                    match_type: MatchType::Contains,
                    count: Some((0, -1)),
                },
            ));
            let mut twice = all[..1].to_vec();
            twice.push(all[0].clone());
            out.push((
                "set",
                SetM {
                    annotations: Some(twice),
                    match_type: MatchType::Contains,
                    count: None,
                },
            ));
        }
        for (_, a) in set.iter() {
            let Some(name) = g.type_name(a.type_idx) else {
                continue;
            };
            let seen = per_type.entry(name.clone()).or_default();
            if *seen >= PER_TYPE {
                continue;
            }
            *seen += 1;
            let ty = |m: S| A {
                type_: Some(m),
                ..Default::default()
            };
            if *seen == 1 {
                let half = name.len() / 2;
                let (head, tail) = (&name[..half], &name[half..]);
                out.push(one("type", ty(s(&name, T::Equal))));
                out.push(one("type", ty(s(head, T::StartWith))));
                out.push(one("type", ty(s(tail, T::EndWith))));
                out.push(one("type", ty(s(&name[half / 2..half + 1], T::Contains))));
                out.push(one("type", ty(s(&format!("^{name}$"), T::SimilarRegex))));
                out.push(one("type", ty(s(&format!("^{head}"), T::SimilarRegex))));
                out.push(one(
                    "type",
                    ty(S {
                        value: Some(name.to_uppercase()),
                        ty: T::Equal,
                        ic: true,
                    }),
                ));
                out.push(one(
                    "type",
                    ty(S {
                        value: Some(name.to_uppercase()),
                        ty: T::Equal,
                        ic: false,
                    }),
                ));
                out.push(one("type", ty(s(&format!("{name}[]"), T::Equal))));
                out.push(one("type", ty(s(&format!("{name}[]"), T::Contains))));
                if retention.contains(&name) {
                    for policy in [
                        RetentionPolicyType::Source,
                        RetentionPolicyType::Class,
                        RetentionPolicyType::Runtime,
                    ] {
                        out.push(one(
                            "policy",
                            A {
                                policy: policy.0,
                                ..ty(s(&name, T::Equal))
                            },
                        ));
                    }
                }
                if let Some(types) = target.get(&name) {
                    out.push(one(
                        "target",
                        A {
                            targets: Some((types.clone(), MatchType::Equal)),
                            ..ty(s(&name, T::Equal))
                        },
                    ));
                    out.push(one(
                        "target",
                        A {
                            targets: Some((
                                types[..types.len().min(1)].to_vec(),
                                MatchType::Contains,
                            )),
                            ..ty(s(&name, T::Equal))
                        },
                    ));
                    out.push(one(
                        "target",
                        A {
                            targets: Some((
                                vec![TargetElementType::TypeUse.0],
                                MatchType::Contains,
                            )),
                            ..ty(s(&name, T::Equal))
                        },
                    ));
                    // What C++ effectively reads for every `@Target` (see the module docs).
                    out.push(one(
                        "target",
                        A {
                            targets: Some((vec![TargetElementType::Type.0], MatchType::Equal)),
                            ..ty(s(&name, T::Equal))
                        },
                    ));
                }
            }
            let Some(full) = g.annotation(&a, 0) else {
                continue;
            };
            let (elements, _, _) = full.elements.clone().unwrap();
            let n = a.len() as i32;
            out.push(one("elements", full.clone()));
            out.push(one(
                "elements",
                A {
                    elements: Some((elements.clone(), MatchType::Equal, Some((n, n)))),
                    ..full.clone()
                },
            ));
            out.push(one(
                "elements",
                A {
                    elements: Some((elements.clone(), MatchType::Contains, Some((n + 1, n + 9)))),
                    ..full.clone()
                },
            ));
            // Names only, with other match types.
            let names: Vec<E> = elements
                .iter()
                .filter_map(|e| {
                    let v = e.name.as_ref()?.value.clone()?;
                    let first = v.get(..1)?.to_owned();
                    Some(E {
                        name: Some(s(&first, T::StartWith)),
                        value: None,
                    })
                })
                .collect();
            out.push(one(
                "elements",
                A {
                    elements: Some((names, MatchType::Contains, None)),
                    ..full.clone()
                },
            ));
            for (i, e) in elements.iter().enumerate() {
                let Some(v) = &e.value else { continue };
                out.push(one(
                    "values",
                    A {
                        elements: Some((vec![e.clone()], MatchType::Contains, None)),
                        ..full.clone()
                    },
                ));
                if let Some(p) = perturb(v) {
                    let mut es = elements.clone();
                    es[i] = E {
                        name: e.name.clone(),
                        value: Some(p),
                    };
                    out.push(one(
                        "values",
                        A {
                            elements: Some((es, MatchType::Contains, None)),
                            ..full.clone()
                        },
                    ));
                }
                if let V::Array { values, count, .. } = v {
                    let equal = V::Array {
                        values: values.clone(),
                        match_type: MatchType::Equal,
                        count: *count,
                    };
                    out.push(one(
                        "values",
                        A {
                            elements: Some((
                                vec![E {
                                    name: e.name.clone(),
                                    value: Some(equal),
                                }],
                                MatchType::Contains,
                                None,
                            )),
                            ..full.clone()
                        },
                    ));
                    let (lo, _) = count.unwrap();
                    let off = V::Array {
                        values: Vec::new(),
                        match_type: MatchType::Contains,
                        count: Some((lo + 1, lo + 3)),
                    };
                    out.push(one(
                        "values",
                        A {
                            elements: Some((
                                vec![E {
                                    name: e.name.clone(),
                                    value: Some(off),
                                }],
                                MatchType::Contains,
                                None,
                            )),
                            ..full.clone()
                        },
                    ));
                    if let Some(first) = values.first() {
                        let dup = V::Array {
                            values: vec![first.clone(), first.clone()],
                            match_type: MatchType::Contains,
                            count: None,
                        };
                        out.push(one(
                            "values",
                            A {
                                elements: Some((
                                    vec![E {
                                        name: e.name.clone(),
                                        value: Some(dup),
                                    }],
                                    MatchType::Contains,
                                    None,
                                )),
                                ..full.clone()
                            },
                        ));
                    }
                }
            }
            let strings = using_strings(item, &a);
            if let Some(first) = strings.iter().find_map(|v| utf8(v)) {
                let mid = &first[first.len() / 3..];
                let mid = mid.get(..mid.len().min(6)).unwrap_or(mid);
                let us = |ss: Vec<S>| A {
                    using_strings: Some(ss),
                    ..ty(s(&name, T::Equal))
                };
                out.push(one("using_strings", us(vec![s(&first, T::Equal)])));
                out.push(one(
                    "using_strings",
                    us(vec![s(mid, T::Contains), s(&first, T::StartWith)]),
                ));
                out.push(one(
                    "using_strings",
                    us(vec![S {
                        value: Some(first.to_uppercase()),
                        ty: T::Equal,
                        ic: true,
                    }]),
                ));
                out.push(one(
                    "using_strings",
                    us(vec![
                        s(&format!("^{first}$"), T::SimilarRegex),
                        s(&format!("{first}#"), T::EndWith),
                    ]),
                ));
                out.push(one(
                    "using_strings",
                    us(vec![s(mid, T::Equal), s(mid, T::Contains)]),
                ));
                out.push(one(
                    "using_strings",
                    us(vec![
                        S {
                            value: None,
                            ty: T::Contains,
                            ic: false,
                        },
                        s(mid, T::Contains),
                    ]),
                ));
                out.push(one(
                    "using_strings",
                    us(vec![
                        s(&first, T::Equal),
                        S {
                            value: Some(first.to_uppercase()),
                            ty: T::Equal,
                            ic: true,
                        },
                    ]),
                ));
            }
        }
    }
    out.into_iter()
        .map(|(category, m)| Matcher {
            category,
            spec: format!("{m:?}"),
            query: build_query(&m),
            set: m,
        })
        .collect()
}

// ---- target element type oracle ---------------------------------------------------------------

/// `ElementType` constants in `TargetElementType` order.
const ELEMENT_TYPES: [&[u8]; 10] = [
    b"TYPE",
    b"FIELD",
    b"METHOD",
    b"PARAMETER",
    b"CONSTRUCTOR",
    b"LOCAL_VARIABLE",
    b"ANNOTATION_TYPE",
    b"PACKAGE",
    b"TYPE_PARAMETER",
    b"TYPE_USE",
];

/// The `TargetElementType` bits of the `@Target` of type `type_idx`, read from its class
/// annotations in `item` by descriptor and constant name; `None` if `item` does not define the
/// type or it has no `@Target`.
fn real_target_flags(item: &DexItem, type_idx: u32) -> Option<u32> {
    if !item.is_type_defined(type_idx) {
        return None;
    }
    let set = annotation_set(item, AnnotationOwner::Class, type_idx)?;
    let dex = item.dex();
    let (_, target) = set
        .iter()
        .find(|(_, a)| item.type_name(a.type_idx) == b"Ljava/lang/annotation/Target;")?;
    let mut flags = 0u32;
    let mut add = |field_idx: u32| {
        let Some(f) = dex.try_field(field_idx) else {
            return;
        };
        if item.type_name(u32::from(f.class_idx)) != b"Ljava/lang/annotation/ElementType;" {
            return;
        }
        let name = item.string(f.name_idx);
        if let Some(bit) = ELEMENT_TYPES.iter().position(|&n| n == name) {
            flags |= 1 << bit;
        }
    };
    for e in target.elements() {
        match e.value {
            EncodedValue::Enum(f) => add(f),
            EncodedValue::Array(vs) => vs.iter().for_each(|v| {
                if let EncodedValue::Enum(f) = v {
                    add(f)
                }
            }),
            _ => {}
        }
    }
    Some(flags)
}

/// What a `target` set matcher (one annotation matcher: an `Equal` type name and a targets
/// matcher) must answer on `set` of `item`, when the `@Target` of a type with real flags `f`
/// reads as `model(f)`: some annotation of the named type, defined in `item`, whose flags
/// satisfy the matcher.
fn target_oracle(
    item: &DexItem,
    set: Option<AnnotationSet<'_>>,
    m: &SetM,
    model: impl Fn(u32) -> u32,
) -> bool {
    let a = &m.annotations.as_ref().unwrap()[0];
    let name = a.type_.as_ref().unwrap().value.as_deref().unwrap();
    let (types, match_type) = a.targets.as_ref().unwrap();
    let wanted = types.iter().fold(0u32, |acc, &t| acc | 1 << t);
    set.into_iter().flat_map(|s| s.iter()).any(|(_, ann)| {
        descriptor_to_name(item.type_name(ann.type_idx)).as_deref() == Some(name)
            && real_target_flags(item, ann.type_idx).is_some_and(|f| {
                let f = model(f);
                if *match_type == MatchType::Equal {
                    f == wanted
                } else {
                    f & wanted == wanted
                }
            })
    })
}

// ---- evaluation --------------------------------------------------------------------------------

fn annotation_set(item: &DexItem, owner: AnnotationOwner, idx: u32) -> Option<AnnotationSet<'_>> {
    let table = match owner {
        AnnotationOwner::Class => item.class_annotations(),
        AnnotationOwner::Field => item.field_annotations(),
        AnnotationOwner::Method => item.method_annotations(),
    }
    .expect("annotation tables are built");
    item.dex().annotation_set(*table.get(idx as usize)?).ok()
}

/// Every non-empty annotation set of every dex and every `EMPTY_STRIDE`th empty one.
fn targets(items: &[Arc<DexItem>]) -> Vec<(usize, AnnotationOwner, u32)> {
    const EMPTY_STRIDE: usize = 97;
    let mut out = Vec::new();
    for (dex, item) in items.iter().enumerate() {
        let d = item.dex();
        let owners = [
            (AnnotationOwner::Class, item.type_count()),
            (AnnotationOwner::Field, d.field_count()),
            (AnnotationOwner::Method, d.method_count()),
        ];
        for (owner, n) in owners {
            let mut empty = 0usize;
            for idx in 0..n as u32 {
                let non_empty = annotation_set(item, owner, idx).is_some_and(|s| !s.is_empty());
                if non_empty || {
                    empty += 1;
                    empty % EMPTY_STRIDE == 1
                } {
                    out.push((dex, owner, idx));
                }
            }
        }
    }
    out
}

fn run(name: &str, path: std::path::PathBuf) {
    let cpp = CppBackend::open(&path);
    cpp_init_cache(&cpp, FLAGS).unwrap();
    let rust = RustBackend::open(&path);
    let kit = rust.kit();
    drop(kit.enter_query(FLAGS));
    let items = kit.dex_items();
    let mut sets = targets(&items);
    let mut matchers = generate(kit, &items, &sets);
    // Debug builds of the Rust core are much slower: on a large APK diff a fixed sample there
    // (every `SAMPLE`th set and matcher); release builds diff everything.
    if cfg!(debug_assertions) && sets.len() > 1000 {
        const SAMPLE: usize = 7;
        sets = sets.into_iter().step_by(SAMPLE).collect();
        matchers = matchers.into_iter().step_by(SAMPLE).collect();
    }

    let mut by_owner: BTreeMap<(usize, AnnotationOwner), Vec<u32>> = BTreeMap::new();
    for &(dex, owner, idx) in &sets {
        by_owner.entry((dex, owner)).or_default().push(idx);
    }
    let cache = WorkerCache::default();
    // (evaluated, Rust matched, C++ matched, mismatched)
    let mut stats: BTreeMap<&str, (usize, usize, usize, usize)> = BTreeMap::new();
    let mut examples = Vec::new();
    let mut oracle_checked = 0usize;
    let dexes = kit.dexes();
    for m in &matchers {
        let query_id = next_query_id();
        let root = flatbuffers::root::<FindClass>(&m.query).expect("verifies");
        let am = root.matcher().unwrap().annotations();
        for (&(dex, owner), idxs) in &by_owner {
            let item = &items[dex];
            let ctx = MatchCtx::new(&dexes, item, cache.bind(query_id, &m.query));
            let want = cpp_match_annotations(&cpp, dex, owner, idxs, &m.query).unwrap();
            let entry = stats.entry(m.category).or_default();
            for (k, &idx) in idxs.iter().enumerate() {
                let set = annotation_set(item, owner, idx);
                let got =
                    annotations_match(&ctx, set, am).unwrap_or_else(|e| panic!("{}: {e}", m.spec));
                if m.category == "target" {
                    let cpp_got = want[k] != 0;
                    let rust_want = target_oracle(item, set, &m.set, |f| f);
                    // R35: C++ reads every `@Target` as `{TYPE}`.
                    let cpp_want = target_oracle(item, set, &m.set, |_| 1);
                    assert_eq!(
                        got, rust_want,
                        "Rust, dex {dex} {owner:?} {idx}: {}",
                        m.spec
                    );
                    assert_eq!(
                        cpp_got, cpp_want,
                        "C++, dex {dex} {owner:?} {idx}: {}",
                        m.spec
                    );
                    oracle_checked += 1;
                }
                entry.0 += 1;
                entry.1 += usize::from(got);
                entry.2 += usize::from(want[k] != 0);
                if got != (want[k] != 0) {
                    entry.3 += 1;
                    if examples.len() < 12 {
                        examples.push(format!(
                            "[{}] dex {dex} {owner:?} {idx}: rust {got} cpp {} for {}",
                            m.category, want[k], m.spec
                        ));
                    }
                }
            }
        }
    }
    eprintln!("{name}: {} matchers x {} sets", matchers.len(), sets.len());
    eprintln!("  target oracle checks: {oracle_checked}");
    assert!(oracle_checked > 0, "{name}: no target matcher was checked");
    for (category, (evaluated, matched, cpp_matched, mismatched)) in &stats {
        eprintln!(
            "  {category}: {evaluated} evaluated, {matched} matched (C++ {cpp_matched}), \
             {mismatched} mismatched"
        );
    }
    for e in &examples {
        eprintln!("  {e}");
    }
    let asserted: usize = stats
        .iter()
        .filter(|(c, _)| **c != "target")
        .map(|(_, s)| s.3)
        .sum();
    assert_eq!(asserted, 0, "annotation matcher mismatches on {name}");
    for (category, (_, matched, _, _)) in &stats {
        assert!(*matched > 0, "{name}: no {category} matcher ever matched");
    }
}

#[test]
fn annotation_matchers_match_like_cpp_on_demo() {
    run("demo", demo_apk());
}

#[test]
fn annotation_matchers_match_like_cpp_on_multidex() {
    run("multidex", multidex_apk());
}
