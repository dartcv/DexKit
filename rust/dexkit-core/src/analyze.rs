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

//! Query analysis: the init flags a find query needs and the classes it declares (a port of
//! `Core/dexkit/analyze.cpp` and of the prologue of `DexKit::FindClass` / `FindMethod` /
//! `FindField` / `BatchFind*` in `dexkit.cpp`).
//!
//! `need_flags` names the per-dex tables (`flags::K_*`) the matchers read. `declare_class`
//! lists the class names an `Equal`, case-sensitive class-name matcher pins down within
//! [`MAX_ANALYZE_TYPE_DEPTH`] type hops of the queried member; the find queries use it to
//! search only the dex declaring such a class. A query with a composite matcher (`all_of`,
//! `any_of`, `none_of` anywhere) declares nothing.
//!
//! The walk mirrors the C++ one branch by branch, including what it skips: annotation array
//! and element values that are strings add no flags, class `using_strings` matchers are never
//! descended into, and the classes of `method_callers`, `get_methods`, `put_methods` and of
//! method values are not declared.
//!
//! Deliberate difference from C++ (ruling R40): the flags of a `MethodMatcher` that is an
//! annotation value are collected ([`method_value`]). C++ looks into method values for
//! `HasComposite` only, so the tables they read may be missing and it reads past them; the
//! answer here is the one C++ gives once an earlier query has built every table.
//!
//! Deliberate differences from C++ on hostile input only:
//! - nesting deeper than [`MAX_MATCHER_DEPTH`] matchers is rejected with
//!   [`AnalyzeError::TooDeep`] instead of recursing without bound;
//! - the union vector `AnnotationEncodeArrayMatcher.values` is read through its checked
//!   accessor, so a malformed or unknown element is an [`AnalyzeError::UnionVector`] where
//!   C++ would read it unchecked (unknown tags) or skip it;
//! - the single union `AnnotationElementMatcher.value` is read through its checked accessor,
//!   so an unknown tag is an [`AnalyzeError::UnknownTag`] (ruling R33) where C++ skips the
//!   element.

use flatbuffers::{ForwardsUOffset, Vector};
use thiserror::Error;

use crate::flags::*;
use crate::schema::*;

/// `MAX_ANALYZE_TYPE_DEPTH`: class names are declared up to this many type hops deep.
pub const MAX_ANALYZE_TYPE_DEPTH: i32 = 2;

/// Matchers nested deeper than this are rejected (C++ recurses without bound).
pub const MAX_MATCHER_DEPTH: u32 = 256;

/// `AnalyzeRet`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnalyzeRet {
    /// Init flags the query enters with.
    pub need_flags: u32,
    /// Class names the query pins down, in visit order (duplicates kept).
    pub declare_class: Vec<String>,
    /// `HasComposite(matcher)`: some matcher has `all_of` / `any_of` / `none_of`. Such a query
    /// declares nothing and takes no declared-class fast path. Set by the entry points only.
    pub composite: bool,
}

impl AnalyzeRet {
    /// `MergeAnalyzeRet`.
    fn merge(&mut self, other: AnalyzeRet) {
        self.need_flags |= other.need_flags;
        self.declare_class.extend(other.declare_class);
        self.composite |= other.composite;
    }
}

/// Why a query cannot be analyzed.
#[derive(Debug, Error)]
pub enum AnalyzeError {
    /// The matchers nest deeper than [`MAX_MATCHER_DEPTH`].
    #[error("matchers nest deeper than {MAX_MATCHER_DEPTH}")]
    TooDeep,
    /// A union vector does not verify.
    #[error(transparent)]
    UnionVector(#[from] InvalidUnionVector),
    /// A single union field has a tag that names no variant (ruling R33).
    #[error(transparent)]
    UnknownTag(#[from] UnknownUnionTag),
}

type Result<T> = std::result::Result<T, AnalyzeError>;

/// The nesting level of the matcher being visited; one deeper per nested matcher.
#[derive(Clone, Copy)]
struct Level(u32);

impl Level {
    fn next(self) -> Result<Level> {
        if self.0 >= MAX_MATCHER_DEPTH {
            Err(AnalyzeError::TooDeep)
        } else {
            Ok(Level(self.0 + 1))
        }
    }
}

type Vec_<'a, T> = Vector<'a, ForwardsUOffset<T>>;

// ---- Analyze ---------------------------------------------------------------------------------

fn class(m: Option<ClassMatcher<'_>>, dex_depth: i32, level: Level) -> Result<AnalyzeRet> {
    let Some(m) = m else {
        return Ok(AnalyzeRet::default());
    };
    let level = level.next()?;
    let mut ret = AnalyzeRet::default();
    if let Some(name) = m.class_name() {
        if dex_depth <= MAX_ANALYZE_TYPE_DEPTH
            && !name.ignore_case()
            && name.match_type() == StringMatchType::Equal
        {
            ret.declare_class
                .push(name.value().unwrap_or_default().to_owned());
        }
    }
    if let Some(sup) = m.super_class() {
        // The superclass may be defined in another dex.
        ret.merge(class(Some(sup), dex_depth + 1, level)?);
    }
    if let Some(interfaces) = m.interfaces() {
        // Interfaces may be defined in another dex.
        ret.merge(each(interfaces.interfaces(), |c| {
            class(Some(c), dex_depth + 1, level)
        })?);
    }
    if let Some(annotations) = m.annotations() {
        ret.need_flags |= K_CLASS_ANNOTATION;
        ret.merge(annotations_of(annotations, dex_depth, level)?);
    }
    if let Some(fields) = m.fields() {
        ret.merge(each(fields.fields(), |f| field(Some(f), dex_depth, level))?);
    }
    if let Some(methods) = m.methods() {
        ret.merge(methods_of(methods, dex_depth, level)?);
    }
    if m.using_strings().is_some() {
        ret.need_flags |= K_USING_STRING;
    }
    for list in [m.all_of(), m.any_of(), m.none_of()] {
        ret.merge(each(list, |c| class(Some(c), dex_depth, level))?);
    }
    Ok(ret)
}

fn field(m: Option<FieldMatcher<'_>>, dex_depth: i32, level: Level) -> Result<AnalyzeRet> {
    let Some(m) = m else {
        return Ok(AnalyzeRet::default());
    };
    let level = level.next()?;
    let mut ret = AnalyzeRet::default();
    if let Some(decl) = m.declaring_class() {
        // The declaring class is in this dex.
        ret.merge(class(Some(decl), dex_depth, level)?);
    }
    if let Some(ty) = m.type_class() {
        // The field type may be defined in another dex.
        ret.merge(class(Some(ty), dex_depth + 1, level)?);
    }
    if let Some(annotations) = m.annotations() {
        ret.need_flags |= K_FIELD_ANNOTATION;
        ret.merge(annotations_of(annotations, dex_depth, level)?);
    }
    for rw in [m.get_methods(), m.put_methods()].into_iter().flatten() {
        // Readers and writers need the using-field cross references; their classes live in
        // other dex files, so they are not declared.
        ret.need_flags |= K_RW_FIELD_METHOD | K_METHOD_USING_FIELD;
        ret.need_flags |= methods_of(rw, dex_depth + 1, level)?.need_flags;
    }
    for list in [m.all_of(), m.any_of(), m.none_of()] {
        ret.merge(each(list, |f| field(Some(f), dex_depth, level))?);
    }
    Ok(ret)
}

fn method(m: Option<MethodMatcher<'_>>, dex_depth: i32, level: Level) -> Result<AnalyzeRet> {
    let Some(m) = m else {
        return Ok(AnalyzeRet::default());
    };
    let level = level.next()?;
    let mut ret = AnalyzeRet::default();
    if let Some(decl) = m.declaring_class() {
        // The declaring class is in this dex.
        ret.merge(class(Some(decl), dex_depth, level)?);
    }
    if let Some(ty) = m.return_type() {
        // The return type may be defined in another dex.
        ret.merge(class(Some(ty), dex_depth + 1, level)?);
    }
    if let Some(params) = m.parameters() {
        // Parameter types may be defined in another dex.
        ret.merge(parameters_of(params, dex_depth + 1, level)?);
    }
    if let Some(annotations) = m.annotations() {
        ret.need_flags |= K_METHOD_ANNOTATION;
        ret.merge(annotations_of(annotations, dex_depth, level)?);
    }
    if let Some(using_fields) = m.using_fields() {
        // Field identity is required for nested matching across dex files.
        ret.need_flags |= K_METHOD_USING_FIELD | K_FIELD_IDENTITY;
        for uf in using_fields {
            // A used field may be defined in another dex.
            ret.merge(field(uf.field(), dex_depth + 1, level.next()?)?);
        }
    }
    if let Some(invoking) = m.invoking_methods() {
        // Without kCallerMethod a nested query could not jump to the dex defining the callee.
        ret.need_flags |= K_CALLER_METHOD | K_METHOD_INVOKING;
        // Invoked methods may be defined in another dex.
        ret.merge(methods_of(invoking, dex_depth + 1, level)?);
    }
    if let Some(callers) = m.method_callers() {
        ret.need_flags |= K_CALLER_METHOD | K_METHOD_INVOKING;
        // Callers live in other dex files; their classes are not declared.
        ret.need_flags |= methods_of(callers, dex_depth + 1, level)?.need_flags;
    }
    if m.using_strings().is_some() {
        ret.need_flags |= K_USING_STRING;
    }
    if m.op_codes().is_some() {
        ret.need_flags |= K_OP_SEQUENCE;
    }
    for list in [m.all_of(), m.any_of(), m.none_of()] {
        ret.merge(each(list, |x| method(Some(x), dex_depth, level))?);
    }
    Ok(ret)
}

/// `Analyze(MethodsMatcher)`.
fn methods_of(m: MethodsMatcher<'_>, dex_depth: i32, level: Level) -> Result<AnalyzeRet> {
    let level = level.next()?;
    each(m.methods(), |x| method(Some(x), dex_depth, level))
}

/// `Analyze(ParametersMatcher)` and `Analyze(ParameterMatcher)`.
fn parameters_of(m: ParametersMatcher<'_>, dex_depth: i32, level: Level) -> Result<AnalyzeRet> {
    let level = level.next()?;
    each(m.parameters(), |p| {
        let level = level.next()?;
        let mut ret = AnalyzeRet::default();
        if let Some(ty) = p.parameter_type() {
            ret.merge(class(Some(ty), dex_depth + 1, level)?);
        }
        if let Some(annotations) = p.annotations() {
            ret.need_flags |= K_PARAM_ANNOTATION;
            ret.merge(annotations_of(annotations, dex_depth, level)?);
        }
        Ok(ret)
    })
}

/// `Analyze(AnnotationsMatcher)`.
fn annotations_of(m: AnnotationsMatcher<'_>, dex_depth: i32, level: Level) -> Result<AnalyzeRet> {
    let level = level.next()?;
    each(m.annotations(), |a| annotation(a, dex_depth, level))
}

/// `Analyze(AnnotationMatcher)`.
fn annotation(m: AnnotationMatcher<'_>, dex_depth: i32, level: Level) -> Result<AnalyzeRet> {
    let level = level.next()?;
    let mut ret = AnalyzeRet::default();
    if let Some(ty) = m.type_() {
        ret.merge(class(Some(ty), dex_depth + 1, level)?);
    }
    if m.target_element_types().is_some() {
        ret.need_flags |= K_CLASS_ANNOTATION;
    }
    if m.policy() != RetentionPolicyType::Any {
        ret.need_flags |= K_CLASS_ANNOTATION;
    }
    if let Some(elements) = m.elements() {
        let level = level.next()?;
        ret.merge(each(elements.elements(), |e| element(e, dex_depth, level))?);
    }
    Ok(ret)
}

/// `Analyze(AnnotationElementMatcher)`.
fn element(m: AnnotationElementMatcher<'_>, dex_depth: i32, level: Level) -> Result<AnalyzeRet> {
    let level = level.next()?;
    match m.checked_value()? {
        Some(MatcherValue::Class(c)) => class(Some(c), dex_depth + 1, level),
        Some(MatcherValue::Method(m)) => method_value(m, dex_depth, level),
        Some(MatcherValue::Field(f)) => field(Some(f), dex_depth + 1, level),
        Some(MatcherValue::Array(a)) => array(a, dex_depth, level),
        Some(MatcherValue::Annotation(a)) => annotation(a, dex_depth, level),
        _ => Ok(AnalyzeRet::default()),
    }
}

/// `Analyze(AnnotationEncodeArrayMatcher)`.
fn array(m: AnnotationEncodeArrayMatcher<'_>, dex_depth: i32, level: Level) -> Result<AnalyzeRet> {
    let level = level.next()?;
    let mut ret = AnalyzeRet::default();
    for value in m.checked_values()? {
        match value {
            MatcherValue::Class(c) => ret.merge(class(Some(c), dex_depth + 1, level)?),
            MatcherValue::Method(m) => ret.merge(method_value(m, dex_depth, level)?),
            MatcherValue::Field(f) => ret.merge(field(Some(f), dex_depth + 1, level)?),
            MatcherValue::Array(a) => ret.merge(array(a, dex_depth, level)?),
            MatcherValue::Annotation(a) => ret.merge(annotation(a, dex_depth, level)?),
            _ => {}
        }
    }
    Ok(ret)
}

/// The flags of a method matcher that is an annotation value (ruling R40; C++ collects none). Like
/// in C++ it declares no classes.
///
/// The annotation may name a method of another dex, whose own row only `K_CALLER_METHOD` (with
/// `K_METHOD_INVOKING`) leads to. Only the name, the declaring class and the shorty are the same
/// on the referring row.
fn method_value(m: MethodMatcher<'_>, dex_depth: i32, level: Level) -> Result<AnalyzeRet> {
    let mut need_flags = method(Some(m), dex_depth + 1, level)?.need_flags;
    let reads_row = m.modifiers().is_some()
        || m.access_flags().is_some()
        || m.return_type().is_some()
        || m.parameters().is_some()
        || m.annotations().is_some()
        || m.op_codes().is_some()
        || m.using_strings().is_some()
        || m.using_fields().is_some()
        || m.using_numbers_type().is_some()
        || m.invoking_methods().is_some()
        || m.method_callers().is_some()
        || [m.all_of(), m.any_of(), m.none_of()]
            .into_iter()
            .any(has_entries);
    if reads_row {
        need_flags |= K_CALLER_METHOD | K_METHOD_INVOKING;
    }
    Ok(AnalyzeRet {
        need_flags,
        ..Default::default()
    })
}

/// Merges `f` over every matcher of an optional vector, in order.
fn each<'a, T: flatbuffers::Follow<'a, Inner = T> + 'a>(
    list: Option<Vec_<'a, T>>,
    mut f: impl FnMut(T) -> Result<AnalyzeRet>,
) -> Result<AnalyzeRet> {
    let mut ret = AnalyzeRet::default();
    for m in list.into_iter().flatten() {
        ret.merge(f(m)?);
    }
    Ok(ret)
}

// ---- HasComposite ----------------------------------------------------------------------------

/// Whether any of an optional vector of matchers has a composite.
fn any_composite<'a, T: flatbuffers::Follow<'a, Inner = T> + 'a>(
    list: Option<Vec_<'a, T>>,
    mut f: impl FnMut(T) -> Result<bool>,
) -> Result<bool> {
    for m in list.into_iter().flatten() {
        if f(m)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn has_entries<'a, T: flatbuffers::Follow<'a> + 'a>(list: Option<Vec_<'a, T>>) -> bool {
    list.is_some_and(|l| !l.is_empty())
}

/// `HasCompositeInternal(ClassMatcher)`. String matchers are never composite.
fn class_composite(m: Option<ClassMatcher<'_>>, level: Level) -> Result<bool> {
    let Some(m) = m else {
        return Ok(false);
    };
    let level = level.next()?;
    Ok(has_entries(m.all_of())
        || has_entries(m.any_of())
        || has_entries(m.none_of())
        || class_composite(m.super_class(), level)?
        || match m.interfaces() {
            Some(i) => any_composite(i.interfaces(), |c| class_composite(Some(c), level))?,
            None => false,
        }
        || match m.annotations() {
            Some(a) => annotations_composite(a, level)?,
            None => false,
        }
        || match m.fields() {
            Some(f) => any_composite(f.fields(), |x| field_composite(Some(x), level))?,
            None => false,
        }
        || match m.methods() {
            Some(x) => methods_composite(x, level)?,
            None => false,
        })
}

/// `HasCompositeInternal(FieldMatcher)`.
fn field_composite(m: Option<FieldMatcher<'_>>, level: Level) -> Result<bool> {
    let Some(m) = m else {
        return Ok(false);
    };
    let level = level.next()?;
    Ok(has_entries(m.all_of())
        || has_entries(m.any_of())
        || has_entries(m.none_of())
        || class_composite(m.declaring_class(), level)?
        || class_composite(m.type_class(), level)?
        || match m.annotations() {
            Some(a) => annotations_composite(a, level)?,
            None => false,
        }
        || match m.get_methods() {
            Some(x) => methods_composite(x, level)?,
            None => false,
        }
        || match m.put_methods() {
            Some(x) => methods_composite(x, level)?,
            None => false,
        })
}

/// `HasCompositeInternal(MethodMatcher)`.
fn method_composite(m: Option<MethodMatcher<'_>>, level: Level) -> Result<bool> {
    let Some(m) = m else {
        return Ok(false);
    };
    let level = level.next()?;
    Ok(has_entries(m.all_of())
        || has_entries(m.any_of())
        || has_entries(m.none_of())
        || class_composite(m.declaring_class(), level)?
        || class_composite(m.return_type(), level)?
        || match m.parameters() {
            Some(p) => any_composite(p.parameters(), |p| {
                let level = level.next()?;
                Ok(class_composite(p.parameter_type(), level)?
                    || match p.annotations() {
                        Some(a) => annotations_composite(a, level)?,
                        None => false,
                    })
            })?,
            None => false,
        }
        || match m.annotations() {
            Some(a) => annotations_composite(a, level)?,
            None => false,
        }
        || any_composite(m.using_fields(), |u| field_composite(u.field(), level))?
        || match m.invoking_methods() {
            Some(x) => methods_composite(x, level)?,
            None => false,
        }
        || match m.method_callers() {
            Some(x) => methods_composite(x, level)?,
            None => false,
        })
}

fn methods_composite(m: MethodsMatcher<'_>, level: Level) -> Result<bool> {
    let level = level.next()?;
    any_composite(m.methods(), |x| method_composite(Some(x), level))
}

fn annotations_composite(m: AnnotationsMatcher<'_>, level: Level) -> Result<bool> {
    let level = level.next()?;
    any_composite(m.annotations(), |a| annotation_composite(a, level))
}

/// `HasCompositeInternal(AnnotationMatcher)`.
fn annotation_composite(m: AnnotationMatcher<'_>, level: Level) -> Result<bool> {
    let level = level.next()?;
    Ok(class_composite(m.type_(), level)?
        || match m.elements() {
            Some(e) => any_composite(e.elements(), |e| element_composite(e, level))?,
            None => false,
        })
}

/// `HasCompositeInternal(AnnotationElementMatcher)`.
fn element_composite(m: AnnotationElementMatcher<'_>, level: Level) -> Result<bool> {
    let level = level.next()?;
    match m.checked_value()? {
        Some(MatcherValue::Class(c)) => class_composite(Some(c), level),
        Some(MatcherValue::Method(x)) => method_composite(Some(x), level),
        Some(MatcherValue::Field(f)) => field_composite(Some(f), level),
        Some(MatcherValue::Array(a)) => array_composite(a, level),
        Some(MatcherValue::Annotation(a)) => annotation_composite(a, level),
        _ => Ok(false),
    }
}

/// `HasCompositeInternal(AnnotationEncodeArrayMatcher)`.
fn array_composite(m: AnnotationEncodeArrayMatcher<'_>, level: Level) -> Result<bool> {
    let level = level.next()?;
    for value in m.checked_values()? {
        let composite = match value {
            MatcherValue::Class(c) => class_composite(Some(c), level)?,
            MatcherValue::Method(x) => method_composite(Some(x), level)?,
            MatcherValue::Field(f) => field_composite(Some(f), level)?,
            MatcherValue::Array(a) => array_composite(a, level)?,
            MatcherValue::Annotation(a) => annotation_composite(a, level)?,
            _ => false,
        };
        if composite {
            return Ok(true);
        }
    }
    Ok(false)
}

// ---- entry points ----------------------------------------------------------------------------

/// `Analyze(matcher, 1)`, then no declared classes if `composite`.
fn finish(mut ret: AnalyzeRet, composite: bool) -> AnalyzeRet {
    if composite {
        ret.declare_class.clear();
    }
    ret.composite = composite;
    ret
}

/// The analysis of `DexKit::FindClass`.
pub fn analyze_find_class(q: &FindClass<'_>) -> Result<AnalyzeRet> {
    let ret = class(q.matcher(), 1, Level(0))?;
    Ok(finish(ret, class_composite(q.matcher(), Level(0))?))
}

/// The analysis of `DexKit::FindMethod`.
pub fn analyze_find_method(q: &FindMethod<'_>) -> Result<AnalyzeRet> {
    let ret = method(q.matcher(), 1, Level(0))?;
    Ok(finish(ret, method_composite(q.matcher(), Level(0))?))
}

/// The analysis of `DexKit::FindField`.
pub fn analyze_find_field(q: &FindField<'_>) -> Result<AnalyzeRet> {
    let ret = field(q.matcher(), 1, Level(0))?;
    Ok(finish(ret, field_composite(q.matcher(), Level(0))?))
}

/// `BatchFindClassUsingStrings` always enters with `K_USING_STRING`.
pub fn analyze_batch_class(_q: &BatchFindClassUsingStrings<'_>) -> AnalyzeRet {
    AnalyzeRet {
        need_flags: K_USING_STRING,
        declare_class: Vec::new(),
        composite: false,
    }
}

/// `BatchFindMethodUsingStrings` always enters with `K_USING_STRING`.
pub fn analyze_batch_method(_q: &BatchFindMethodUsingStrings<'_>) -> AnalyzeRet {
    AnalyzeRet {
        need_flags: K_USING_STRING,
        declare_class: Vec::new(),
        composite: false,
    }
}
