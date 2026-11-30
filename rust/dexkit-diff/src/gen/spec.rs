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

//! The queries the generator builds, as plain values, and their FlatBuffers encoding. The
//! encoder notes every table, field and enum value it writes ([`Coverage`]).

use std::collections::BTreeSet;

use dexkit_core::schema::*;
use flatbuffers::{FlatBufferBuilder, ForwardsUOffset, UnionWIPOffset, Vector, WIPOffset};

use crate::backend::Op;

/// What was written: `(table, "")`, `(table, field)`, `(enum, value)` and `(union, member)`, with
/// the names of `schema/fbs`.
pub type Coverage = BTreeSet<(&'static str, &'static str)>;

/// A `StringMatcher`.
#[derive(Clone, Debug)]
pub struct Str {
    pub value: Option<String>,
    pub ty: StringMatchType,
    pub ignore_case: bool,
}

impl Str {
    pub fn new(value: &str, ty: StringMatchType) -> Str {
        Str {
            value: Some(value.to_owned()),
            ty,
            ignore_case: false,
        }
    }
}

/// `IntRange`, as `(min, max)`.
pub type Range = (i32, i32);

/// `flags` and `match_type` of an `AccessFlagsMatcher`.
pub type Flags = (u32, MatchType);

/// The list matchers: `interfaces`, `fields`, `methods`, `annotations`, `elements`, `values`.
#[derive(Clone, Debug)]
pub struct List<T> {
    pub items: Option<Vec<T>>,
    pub match_type: MatchType,
    pub count: Option<Range>,
}

#[derive(Clone, Debug, Default)]
pub struct Class {
    pub source: Option<Str>,
    pub name: Option<Str>,
    pub modifiers: Option<Flags>,
    pub access: Option<Flags>,
    pub super_class: Option<Box<Class>>,
    pub interfaces: Option<List<Class>>,
    pub annotations: Option<List<Annotation>>,
    pub fields: Option<List<Field>>,
    pub methods: Option<List<Method>>,
    pub strings: Option<Vec<Str>>,
    pub all_of: Option<Vec<Class>>,
    pub any_of: Option<Vec<Class>>,
    pub none_of: Option<Vec<Class>>,
}

#[derive(Clone, Debug, Default)]
pub struct Field {
    pub name: Option<Str>,
    pub modifiers: Option<Flags>,
    pub access: Option<Flags>,
    pub declaring: Option<Box<Class>>,
    pub ty: Option<Box<Class>>,
    pub annotations: Option<List<Annotation>>,
    pub gets: Option<List<Method>>,
    pub puts: Option<List<Method>>,
    pub all_of: Option<Vec<Field>>,
    pub any_of: Option<Vec<Field>>,
    pub none_of: Option<Vec<Field>>,
}

#[derive(Clone, Debug, Default)]
pub struct Method {
    pub name: Option<Str>,
    pub modifiers: Option<Flags>,
    pub access: Option<Flags>,
    pub declaring: Option<Box<Class>>,
    pub ret: Option<Box<Class>>,
    pub params: Option<Params>,
    pub annotations: Option<List<Annotation>>,
    pub ops: Option<Ops>,
    pub strings: Option<Vec<Str>>,
    pub uses: Option<Vec<Use>>,
    pub numbers: Option<Vec<Num>>,
    pub invokes: Option<List<Method>>,
    pub callers: Option<List<Method>>,
    pub shorty: Option<String>,
    pub all_of: Option<Vec<Method>>,
    pub any_of: Option<Vec<Method>>,
    pub none_of: Option<Vec<Method>>,
}

#[derive(Clone, Debug, Default)]
pub struct Params {
    pub items: Option<Vec<Param>>,
    pub count: Option<Range>,
}

#[derive(Clone, Debug, Default)]
pub struct Param {
    pub ty: Option<Class>,
    pub annotations: Option<List<Annotation>>,
}

#[derive(Clone, Debug)]
pub struct Ops {
    pub ops: Option<Vec<i16>>,
    pub ty: OpCodeMatchType,
    pub count: Option<Range>,
}

#[derive(Clone, Debug)]
pub struct Use {
    pub field: Option<Field>,
    pub ty: UsingType,
}

#[derive(Clone, Copy, Debug)]
pub enum Num {
    Byte(i8),
    Short(i16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
}

/// A value matcher inside an annotation matcher.
#[derive(Clone, Debug)]
pub enum Val {
    Byte(i8),
    Short(i16),
    Char(i16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    Str(Str),
    Class(Class),
    Method(Method),
    Field(Field),
    Array(List<Val>),
    Annotation(Box<Annotation>),
    Null,
    Bool(bool),
}

#[derive(Clone, Debug, Default)]
pub struct Element {
    pub name: Option<Str>,
    pub value: Option<Val>,
}

/// A `TargetElementTypesMatcher` (ruling R35), on an annotation matcher whose type name is fixed.
#[derive(Clone, Debug)]
pub struct Targets {
    pub types: Vec<TargetElementType>,
    pub match_type: MatchType,
    /// What it answers on the annotation class of that name, from its real `@Target`.
    pub truth: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Annotation {
    pub ty: Option<Class>,
    pub targets: Option<Targets>,
    pub policy: Option<RetentionPolicyType>,
    pub elements: Option<List<Element>>,
    pub strings: Option<Vec<Str>>,
}

/// A group of a batch query.
#[derive(Clone, Debug)]
pub struct Group {
    pub key: String,
    pub strings: Vec<Str>,
}

/// Everything of a query but its matcher.
#[derive(Clone, Debug, Default)]
pub struct Scope {
    pub search: Option<Vec<String>>,
    pub exclude: Option<Vec<String>>,
    pub ignore_case: bool,
    pub in_classes: Option<Vec<i64>>,
    /// `in_methods` or `in_fields`.
    pub in_members: Option<Vec<i64>>,
    pub find_first: bool,
}

#[derive(Clone, Debug)]
pub enum Root {
    Class(Option<Class>),
    Method(Option<Method>),
    Field(Option<Field>),
    BatchClass(Vec<Group>),
    BatchMethod(Vec<Group>),
}

#[derive(Clone, Debug)]
pub struct Spec {
    pub scope: Scope,
    pub root: Root,
    /// Whether scalar fields that hold their default are written too.
    pub force_defaults: bool,
    /// Whether C++ is defined on it only once the tables of the dex files are built
    /// (see [`super::warming_queries`]).
    pub warm: bool,
}

impl Spec {
    pub fn op(&self) -> Op {
        match self.root {
            Root::Class(_) => Op::FindClass,
            Root::Method(_) => Op::FindMethod,
            Root::Field(_) => Op::FindField,
            Root::BatchClass(_) => Op::BatchFindClassUsingStrings,
            Root::BatchMethod(_) => Op::BatchFindMethodUsingStrings,
        }
    }

    /// The query, and what was written into it.
    pub fn encode(&self) -> (Vec<u8>, Coverage) {
        let mut e = Encoder::new(self, false);
        e.root(self);
        (e.b.finished_data().to_vec(), e.coverage)
    }

    /// The query with every [`Targets`] matcher replaced by its answer, which asks the same without
    /// the input C++ is undefined on: `None` when the query has none.
    pub fn encode_without_targets(&self) -> Option<Vec<u8>> {
        let mut e = Encoder::new(self, true);
        e.root(self);
        (e.resolved > 0).then(|| e.b.finished_data().to_vec())
    }

    /// The query as C++ is asked it, without `find_first`.
    pub fn without_find_first(&self) -> Vec<u8> {
        let mut all = self.clone();
        all.scope.find_first = false;
        all.encode_without_targets()
            .unwrap_or_else(|| all.encode().0)
    }
}

type B<'a> = FlatBufferBuilder<'a>;
type Vec_<'a, T> = WIPOffset<Vector<'a, T>>;
type Tables<'a, T> = Vec_<'a, ForwardsUOffset<T>>;

struct Encoder<'a> {
    b: B<'a>,
    coverage: Coverage,
    force_defaults: bool,
    /// Replace target element type matchers by their answer.
    resolve: bool,
    resolved: usize,
}

/// `Table::create` that notes the table and every field that is set. A field is a name, with the
/// value and whether it is there (a scalar that has its default value is).
macro_rules! table {
    ($e:ident, $table:ident, $args:ident { $($field:ident: $value:expr),+ $(,)? }) => {{
        $e.coverage.insert((stringify!($table), ""));
        $(
            #[allow(clippy::redundant_locals)]
            let $field = $value;
            if Present::present(&$field) {
                $e.coverage.insert((
                    stringify!($table),
                    stringify!($field).trim_end_matches('_'),
                ));
            }
        )+
        $table::create(&mut $e.b, &$args { $($field),+ })
    }};
}

/// Whether a field argument is there at all.
trait Present {
    fn present(&self) -> bool {
        true
    }
}

impl<T> Present for Option<T> {
    fn present(&self) -> bool {
        self.is_some()
    }
}
macro_rules! always_present {
    ($($t:ty),*) => { $(impl Present for $t {})* };
}
always_present!(
    bool,
    i8,
    i16,
    i32,
    i64,
    u32,
    f32,
    f64,
    StringMatchType,
    MatchType,
    OpCodeMatchType,
    UsingType,
    RetentionPolicyType
);
impl Present for AnnotationEncodeValueMatcher {
    fn present(&self) -> bool {
        *self != AnnotationEncodeValueMatcher::NONE
    }
}

/// Builds the elements of a vector, then the vector.
macro_rules! vector {
    ($e:ident, $items:expr, $build:ident) => {{
        let built: Vec<_> = $items.iter().map(|x| $e.$build(x)).collect();
        $e.b.create_vector(&built)
    }};
}

impl<'a> Encoder<'a> {
    fn new(spec: &Spec, resolve: bool) -> Self {
        let mut b = B::new();
        b.force_defaults(spec.force_defaults);
        Encoder {
            b,
            coverage: Coverage::new(),
            force_defaults: spec.force_defaults,
            resolve,
            resolved: 0,
        }
    }

    fn value(&mut self, enum_name: &'static str, name: Option<&'static str>) {
        let name = name.unwrap_or_else(|| panic!("{enum_name}: not in the schema"));
        self.coverage.insert((enum_name, name));
    }

    fn match_type(&mut self, m: MatchType) -> MatchType {
        self.value("MatchType", m.variant_name());
        m
    }

    fn text(&mut self, s: &Str) -> WIPOffset<StringMatcher<'a>> {
        self.value("StringMatchType", s.ty.variant_name());
        table!(
            self,
            StringMatcher,
            StringMatcherArgs {
                value: s.value.as_deref().map(|v| self.b.create_string(v)),
                match_type: s.ty,
                ignore_case: s.ignore_case,
            }
        )
    }

    fn texts(&mut self, xs: &[Str]) -> Tables<'a, StringMatcher<'a>> {
        vector!(self, xs, text)
    }

    fn range(&mut self, r: Option<Range>) -> Option<WIPOffset<IntRange<'a>>> {
        r.map(|(min, max)| IntRange::create(&mut self.b, &IntRangeArgs { min, max }))
    }

    fn flags(&mut self, f: Option<Flags>) -> Option<WIPOffset<AccessFlagsMatcher<'a>>> {
        f.map(|(flags, m)| {
            table!(
                self,
                AccessFlagsMatcher,
                AccessFlagsMatcherArgs {
                    flags: flags,
                    match_type: self.match_type(m),
                }
            )
        })
    }

    fn class(&mut self, c: &Class) -> WIPOffset<ClassMatcher<'a>> {
        table!(
            self,
            ClassMatcher,
            ClassMatcherArgs {
                smali_source: c.source.as_ref().map(|x| self.text(x)),
                class_name: c.name.as_ref().map(|x| self.text(x)),
                modifiers: self.flags(c.modifiers),
                access_flags: self.flags(c.access),
                super_class: c.super_class.as_ref().map(|x| self.class(x)),
                interfaces: c.interfaces.as_ref().map(|x| self.interfaces(x)),
                annotations: c.annotations.as_ref().map(|x| self.annotations(x)),
                fields: c.fields.as_ref().map(|x| self.fields(x)),
                methods: c.methods.as_ref().map(|x| self.methods(x)),
                using_strings: c.strings.as_ref().map(|x| self.texts(x)),
                all_of: c.all_of.as_ref().map(|x| vector!(self, x, class)),
                any_of: c.any_of.as_ref().map(|x| vector!(self, x, class)),
                none_of: c.none_of.as_ref().map(|x| vector!(self, x, class)),
            }
        )
    }

    fn interfaces(&mut self, l: &List<Class>) -> WIPOffset<InterfacesMatcher<'a>> {
        table!(
            self,
            InterfacesMatcher,
            InterfacesMatcherArgs {
                interfaces: l.items.as_ref().map(|x| vector!(self, x, class)),
                match_type: self.match_type(l.match_type),
                interface_count: self.range(l.count),
            }
        )
    }

    fn fields(&mut self, l: &List<Field>) -> WIPOffset<FieldsMatcher<'a>> {
        table!(
            self,
            FieldsMatcher,
            FieldsMatcherArgs {
                fields: l.items.as_ref().map(|x| vector!(self, x, field)),
                match_type: self.match_type(l.match_type),
                field_count: self.range(l.count),
            }
        )
    }

    fn methods(&mut self, l: &List<Method>) -> WIPOffset<MethodsMatcher<'a>> {
        table!(
            self,
            MethodsMatcher,
            MethodsMatcherArgs {
                methods: l.items.as_ref().map(|x| vector!(self, x, method)),
                match_type: self.match_type(l.match_type),
                method_count: self.range(l.count),
            }
        )
    }

    fn field(&mut self, f: &Field) -> WIPOffset<FieldMatcher<'a>> {
        table!(
            self,
            FieldMatcher,
            FieldMatcherArgs {
                field_name: f.name.as_ref().map(|x| self.text(x)),
                modifiers: self.flags(f.modifiers),
                access_flags: self.flags(f.access),
                declaring_class: f.declaring.as_ref().map(|x| self.class(x)),
                type_class: f.ty.as_ref().map(|x| self.class(x)),
                annotations: f.annotations.as_ref().map(|x| self.annotations(x)),
                get_methods: f.gets.as_ref().map(|x| self.methods(x)),
                put_methods: f.puts.as_ref().map(|x| self.methods(x)),
                all_of: f.all_of.as_ref().map(|x| vector!(self, x, field)),
                any_of: f.any_of.as_ref().map(|x| vector!(self, x, field)),
                none_of: f.none_of.as_ref().map(|x| vector!(self, x, field)),
            }
        )
    }

    fn method(&mut self, m: &Method) -> WIPOffset<MethodMatcher<'a>> {
        let (types, values) = m.numbers.as_ref().map(|x| self.numbers(x)).unzip();
        table!(
            self,
            MethodMatcher,
            MethodMatcherArgs {
                method_name: m.name.as_ref().map(|x| self.text(x)),
                modifiers: self.flags(m.modifiers),
                access_flags: self.flags(m.access),
                declaring_class: m.declaring.as_ref().map(|x| self.class(x)),
                return_type: m.ret.as_ref().map(|x| self.class(x)),
                parameters: m.params.as_ref().map(|x| self.params(x)),
                annotations: m.annotations.as_ref().map(|x| self.annotations(x)),
                op_codes: m.ops.as_ref().map(|x| self.op_codes(x)),
                using_strings: m.strings.as_ref().map(|x| self.texts(x)),
                using_fields: m.uses.as_ref().map(|x| vector!(self, x, field_use)),
                using_numbers_type: types,
                using_numbers: values,
                invoking_methods: m.invokes.as_ref().map(|x| self.methods(x)),
                method_callers: m.callers.as_ref().map(|x| self.methods(x)),
                proto_shorty: m.shorty.as_deref().map(|x| self.b.create_string(x)),
                all_of: m.all_of.as_ref().map(|x| vector!(self, x, method)),
                any_of: m.any_of.as_ref().map(|x| vector!(self, x, method)),
                none_of: m.none_of.as_ref().map(|x| vector!(self, x, method)),
            }
        )
    }

    fn params(&mut self, p: &Params) -> WIPOffset<ParametersMatcher<'a>> {
        table!(
            self,
            ParametersMatcher,
            ParametersMatcherArgs {
                parameters: p.items.as_ref().map(|x| vector!(self, x, param)),
                parameter_count: self.range(p.count),
            }
        )
    }

    fn param(&mut self, p: &Param) -> WIPOffset<ParameterMatcher<'a>> {
        table!(
            self,
            ParameterMatcher,
            ParameterMatcherArgs {
                annotations: p.annotations.as_ref().map(|x| self.annotations(x)),
                parameter_type: p.ty.as_ref().map(|x| self.class(x)),
            }
        )
    }

    fn op_codes(&mut self, o: &Ops) -> WIPOffset<OpCodesMatcher<'a>> {
        self.value("OpCodeMatchType", o.ty.variant_name());
        table!(
            self,
            OpCodesMatcher,
            OpCodesMatcherArgs {
                op_codes: o.ops.as_ref().map(|x| self.b.create_vector(x)),
                match_type: o.ty,
                op_code_count: self.range(o.count),
            }
        )
    }

    fn field_use(&mut self, u: &Use) -> WIPOffset<UsingFieldMatcher<'a>> {
        self.value("UsingType", u.ty.variant_name());
        table!(
            self,
            UsingFieldMatcher,
            UsingFieldMatcherArgs {
                field: u.field.as_ref().map(|x| self.field(x)),
                using_type: u.ty,
            }
        )
    }

    /// The `_type` vector and the vector of a `[union]` field.
    fn union_vector(
        &mut self,
        built: Vec<(u8, WIPOffset<UnionWIPOffset>)>,
    ) -> (Vec_<'a, u8>, Tables<'a, UnionVectorElement<'a>>) {
        let types: Vec<u8> = built.iter().map(|(t, _)| *t).collect();
        let values: Vec<WIPOffset<UnionVectorElement<'a>>> = built
            .iter()
            .map(|(_, v)| WIPOffset::new(v.value()))
            .collect();
        (self.b.create_vector(&types), self.b.create_vector(&values))
    }

    fn numbers(&mut self, xs: &[Num]) -> (Vec_<'a, u8>, Tables<'a, UnionVectorElement<'a>>) {
        let built = xs
            .iter()
            .map(|n| {
                let (ty, offset) = match *n {
                    Num::Byte(value) => (Number::EncodeValueByte, self.byte(value)),
                    Num::Short(value) => (Number::EncodeValueShort, self.short(value)),
                    Num::Int(value) => (Number::EncodeValueInt, self.int(value)),
                    Num::Long(value) => (Number::EncodeValueLong, self.long(value)),
                    Num::Float(value) => (Number::EncodeValueFloat, self.float(value)),
                    Num::Double(value) => (Number::EncodeValueDouble, self.double(value)),
                };
                self.value("Number", ty.variant_name());
                (ty.0, offset)
            })
            .collect();
        self.union_vector(built)
    }

    fn byte(&mut self, value: i8) -> WIPOffset<UnionWIPOffset> {
        EncodeValueByte::create(&mut self.b, &EncodeValueByteArgs { value }).as_union_value()
    }
    fn short(&mut self, value: i16) -> WIPOffset<UnionWIPOffset> {
        EncodeValueShort::create(&mut self.b, &EncodeValueShortArgs { value }).as_union_value()
    }
    fn int(&mut self, value: i32) -> WIPOffset<UnionWIPOffset> {
        EncodeValueInt::create(&mut self.b, &EncodeValueIntArgs { value }).as_union_value()
    }
    fn long(&mut self, value: i64) -> WIPOffset<UnionWIPOffset> {
        EncodeValueLong::create(&mut self.b, &EncodeValueLongArgs { value }).as_union_value()
    }
    fn float(&mut self, value: f32) -> WIPOffset<UnionWIPOffset> {
        EncodeValueFloat::create(&mut self.b, &EncodeValueFloatArgs { value }).as_union_value()
    }
    fn double(&mut self, value: f64) -> WIPOffset<UnionWIPOffset> {
        EncodeValueDouble::create(&mut self.b, &EncodeValueDoubleArgs { value }).as_union_value()
    }

    fn val(&mut self, v: &Val) -> (AnnotationEncodeValueMatcher, WIPOffset<UnionWIPOffset>) {
        use AnnotationEncodeValueMatcher as T;
        let (ty, offset) = match v {
            Val::Byte(x) => (T::EncodeValueByte, self.byte(*x)),
            Val::Short(x) => (T::EncodeValueShort, self.short(*x)),
            Val::Char(value) => {
                let args = EncodeValueCharArgs { value: *value };
                let offset = EncodeValueChar::create(&mut self.b, &args);
                (T::EncodeValueChar, offset.as_union_value())
            }
            Val::Int(x) => (T::EncodeValueInt, self.int(*x)),
            Val::Long(x) => (T::EncodeValueLong, self.long(*x)),
            Val::Float(x) => (T::EncodeValueFloat, self.float(*x)),
            Val::Double(x) => (T::EncodeValueDouble, self.double(*x)),
            Val::Str(x) => (T::StringMatcher, self.text(x).as_union_value()),
            Val::Class(x) => (T::ClassMatcher, self.class(x).as_union_value()),
            Val::Method(x) => (T::MethodMatcher, self.method(x).as_union_value()),
            Val::Field(x) => (T::FieldMatcher, self.field(x).as_union_value()),
            Val::Array(x) => (
                T::AnnotationEncodeArrayMatcher,
                self.array(x).as_union_value(),
            ),
            Val::Annotation(x) => (T::AnnotationMatcher, self.annotation(x).as_union_value()),
            Val::Null => {
                let args = EncodeValueNullArgs { value: 0 };
                let offset = EncodeValueNull::create(&mut self.b, &args);
                (T::EncodeValueNull, offset.as_union_value())
            }
            Val::Bool(value) => {
                let args = EncodeValueBooleanArgs { value: *value };
                let offset = EncodeValueBoolean::create(&mut self.b, &args);
                (T::EncodeValueBoolean, offset.as_union_value())
            }
        };
        self.value("AnnotationEncodeValueMatcher", ty.variant_name());
        (ty, offset)
    }

    fn array(&mut self, l: &List<Val>) -> WIPOffset<AnnotationEncodeArrayMatcher<'a>> {
        let (types, values) = l
            .items
            .as_ref()
            .map(|items| {
                let built = items.iter().map(|v| self.val(v)).map(|(t, v)| (t.0, v));
                let built = built.collect();
                self.union_vector(built)
            })
            .unzip();
        table!(
            self,
            AnnotationEncodeArrayMatcher,
            AnnotationEncodeArrayMatcherArgs {
                values_type: types,
                values: values,
                match_type: self.match_type(l.match_type),
                value_count: self.range(l.count),
            }
        )
    }

    fn element(&mut self, e: &Element) -> WIPOffset<AnnotationElementMatcher<'a>> {
        let (ty, value) = match &e.value {
            Some(v) => {
                let (ty, value) = self.val(v);
                (ty, Some(value))
            }
            None => (AnnotationEncodeValueMatcher::NONE, None),
        };
        let name = e.name.as_ref().map(|x| self.text(x));
        // A written `NONE` tag without a value is rejected by the Rust verifier, which asks for
        // both fields or neither, and accepted by the C++ one. Kotlin does not write it.
        self.b
            .force_defaults(self.force_defaults && value.is_some());
        let built = table!(
            self,
            AnnotationElementMatcher,
            AnnotationElementMatcherArgs {
                name: name,
                value_type: ty,
                value: value,
            }
        );
        self.b.force_defaults(self.force_defaults);
        built
    }

    fn elements(&mut self, l: &List<Element>) -> WIPOffset<AnnotationElementsMatcher<'a>> {
        table!(
            self,
            AnnotationElementsMatcher,
            AnnotationElementsMatcherArgs {
                elements: l.items.as_ref().map(|x| vector!(self, x, element)),
                match_type: self.match_type(l.match_type),
                element_count: self.range(l.count),
            }
        )
    }

    fn targets(&mut self, t: &Targets) -> WIPOffset<TargetElementTypesMatcher<'a>> {
        for ty in &t.types {
            self.value("TargetElementType", ty.variant_name());
        }
        table!(
            self,
            TargetElementTypesMatcher,
            TargetElementTypesMatcherArgs {
                types: Some(self.b.create_vector(&t.types)),
                match_type: self.match_type(t.match_type),
            }
        )
    }

    fn annotation(&mut self, a: &Annotation) -> WIPOffset<AnnotationMatcher<'a>> {
        if let Some(policy) = a.policy {
            self.value("RetentionPolicyType", policy.variant_name());
        }
        let mut elements = a.elements.clone();
        let mut targets = a.targets.as_ref();
        if let (true, Some(t)) = (self.resolve, targets) {
            self.resolved += 1;
            targets = None;
            if !t.truth {
                // No annotation has that many elements.
                elements = Some(List {
                    items: None,
                    match_type: MatchType::Contains,
                    count: Some((i32::MAX, i32::MAX)),
                });
            }
        }
        table!(
            self,
            AnnotationMatcher,
            AnnotationMatcherArgs {
                type_: a.ty.as_ref().map(|x| self.class(x)),
                target_element_types: targets.map(|x| self.targets(x)),
                policy: a.policy.unwrap_or(RetentionPolicyType::Any),
                elements: elements.as_ref().map(|x| self.elements(x)),
                using_strings: a.strings.as_ref().map(|x| self.texts(x)),
            }
        )
    }

    fn annotations(&mut self, l: &List<Annotation>) -> WIPOffset<AnnotationsMatcher<'a>> {
        table!(
            self,
            AnnotationsMatcher,
            AnnotationsMatcherArgs {
                annotations: l.items.as_ref().map(|x| vector!(self, x, annotation)),
                match_type: self.match_type(l.match_type),
                annotation_count: self.range(l.count),
            }
        )
    }

    fn group(&mut self, g: &Group) -> WIPOffset<BatchUsingStringsMatcher<'a>> {
        table!(
            self,
            BatchUsingStringsMatcher,
            BatchUsingStringsMatcherArgs {
                union_key: Some(self.b.create_string(&g.key)),
                using_strings: Some(self.texts(&g.strings)),
            }
        )
    }

    fn packages(&mut self, ps: &Option<Vec<String>>) -> Option<Tables<'a, &'a str>> {
        ps.as_ref().map(|ps| {
            let built: Vec<_> = ps.iter().map(|p| self.b.create_string(p)).collect();
            self.b.create_vector(&built)
        })
    }

    fn ids(&mut self, ids: &Option<Vec<i64>>) -> Option<Vec_<'a, i64>> {
        ids.as_ref().map(|ids| self.b.create_vector(ids))
    }

    fn finish<T>(&mut self, root: WIPOffset<T>) {
        self.b.finish(root, None);
    }

    fn root(&mut self, spec: &Spec) {
        let s = &spec.scope;
        let (ignore_packages_case, find_first) = (s.ignore_case, s.find_first);
        let search_packages = self.packages(&s.search);
        let exclude_packages = self.packages(&s.exclude);
        let in_classes = self.ids(&s.in_classes);
        let members = self.ids(&s.in_members);
        match &spec.root {
            Root::Class(m) => {
                let root = table!(
                    self,
                    FindClass,
                    FindClassArgs {
                        search_packages: search_packages,
                        exclude_packages: exclude_packages,
                        ignore_packages_case: ignore_packages_case,
                        in_classes: in_classes,
                        find_first: find_first,
                        matcher: m.as_ref().map(|m| self.class(m)),
                    }
                );
                self.finish(root);
            }
            Root::Method(m) => {
                let root = table!(
                    self,
                    FindMethod,
                    FindMethodArgs {
                        search_packages: search_packages,
                        exclude_packages: exclude_packages,
                        ignore_packages_case: ignore_packages_case,
                        in_classes: in_classes,
                        in_methods: members,
                        find_first: find_first,
                        matcher: m.as_ref().map(|m| self.method(m)),
                    }
                );
                self.finish(root);
            }
            Root::Field(m) => {
                let root = table!(
                    self,
                    FindField,
                    FindFieldArgs {
                        search_packages: search_packages,
                        exclude_packages: exclude_packages,
                        ignore_packages_case: ignore_packages_case,
                        in_classes: in_classes,
                        in_fields: members,
                        find_first: find_first,
                        matcher: m.as_ref().map(|m| self.field(m)),
                    }
                );
                self.finish(root);
            }
            Root::BatchClass(groups) => {
                let root = table!(
                    self,
                    BatchFindClassUsingStrings,
                    BatchFindClassUsingStringsArgs {
                        search_packages: search_packages,
                        exclude_packages: exclude_packages,
                        ignore_packages_case: ignore_packages_case,
                        in_classes: in_classes,
                        matchers: Some(vector!(self, groups, group)),
                    }
                );
                self.finish(root);
            }
            Root::BatchMethod(groups) => {
                let root = table!(
                    self,
                    BatchFindMethodUsingStrings,
                    BatchFindMethodUsingStringsArgs {
                        search_packages: search_packages,
                        exclude_packages: exclude_packages,
                        ignore_packages_case: ignore_packages_case,
                        in_classes: in_classes,
                        in_methods: members,
                        matchers: Some(vector!(self, groups, group)),
                    }
                );
                self.finish(root);
            }
        }
    }
}
