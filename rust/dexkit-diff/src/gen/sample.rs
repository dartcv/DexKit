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

//! What the generator takes from an APK: classes, methods, fields, strings, numbers, annotations,
//! opcodes and the references between them, as Rust reads them. All in dex order, so that the same
//! APK always gives the same lists.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use dexkit_core::dex::{AnnotationSet, EncodedValue, NO_INDEX};
use dexkit_core::flags::*;
use dexkit_core::index::{decode_field_use, encode_id, EncodeNumber};
use dexkit_core::schema::RetentionPolicyType;
use dexkit_core::{DexItem, DexKit};

/// Every table the facts are read from.
const FLAGS: u32 = K_CLASS_ANNOTATION
    | K_FIELD_ANNOTATION
    | K_METHOD_ANNOTATION
    | K_PARAM_ANNOTATION
    | K_METHOD_INVOKING
    | K_METHOD_USING_FIELD
    | K_RW_FIELD_METHOD
    | K_CROSS_REF_IDENTITY_FLAGS;

const ACC_ANNOTATION: u32 = 0x2000;

/// A type, method or field: the index of its dex file and its index there.
pub type Ref = (usize, u32);

/// The `TargetElementType` constants, in schema order.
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

/// What `@Retention` and `@Target` of an annotation class say.
#[derive(Clone, Debug)]
pub struct Meta {
    /// `@Retention`, when there is one (C++ dereferences null otherwise).
    pub policy: Option<RetentionPolicyType>,
    /// The bits of `@Target`, if there is one and only the dex that defines the class names it
    /// (elsewhere a target matcher answers no, so the answer would depend on the annotated item).
    pub targets: Option<u32>,
}

pub struct Sampler {
    kit: Arc<DexKit>,
    items: Vec<Arc<DexItem>>,
    /// Defined classes; the annotated ones; every type of every dex.
    pub classes: Vec<Ref>,
    pub annotated_classes: Vec<Ref>,
    pub types: Vec<Ref>,
    /// Classes with interfaces.
    pub implementors: Vec<Ref>,
    /// Methods of defined classes; those with code, annotations, parameter annotations, strings,
    /// numbers, field uses, callers.
    pub methods: Vec<Ref>,
    pub coded: Vec<Ref>,
    pub annotated_methods: Vec<Ref>,
    pub annotated_params: Vec<Ref>,
    pub stringed: Vec<Ref>,
    pub numbered: Vec<Ref>,
    pub using_fields: Vec<Ref>,
    pub called: Vec<Ref>,
    /// Fields of defined classes; the annotated ones; the read and the written ones.
    pub fields: Vec<Ref>,
    pub annotated_fields: Vec<Ref>,
    pub read_fields: Vec<Ref>,
    pub written_fields: Vec<Ref>,
    /// The annotation classes with `@Retention` or `@Target`, by Java name.
    pub meta: BTreeMap<String, Meta>,
    /// Whether every annotation class that has annotations itself has `@Retention`.
    pub all_retained: bool,
    /// Descriptors defined by more than one dex (ruling R30).
    pub duplicates: usize,
    /// Classes without a superclass, for which C++ reads past its tables.
    pub rootless: usize,
}

/// `DescriptorToName`, `None` for what is not a descriptor or not UTF-8.
pub fn java_name(desc: &[u8]) -> Option<String> {
    let desc = std::str::from_utf8(desc).ok()?;
    let base = desc.trim_start_matches('[');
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
        _ => base.strip_prefix('L')?.strip_suffix(';')?.replace('/', "."),
    };
    name.push_str(&"[]".repeat(desc.len() - base.len()));
    Some(name)
}

pub fn utf8(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

impl Sampler {
    /// # Panics
    /// If the APK does not load.
    pub fn open(apk: &Path) -> Sampler {
        let kit = DexKit::open(apk, 0).unwrap_or_else(|e| panic!("{}: {e}", apk.display()));
        let kit = Arc::new(kit);
        drop(kit.enter_query(FLAGS));
        let items = kit.dex_items();
        let mut s = Sampler {
            kit,
            items,
            classes: vec![],
            annotated_classes: vec![],
            types: vec![],
            implementors: vec![],
            methods: vec![],
            coded: vec![],
            annotated_methods: vec![],
            annotated_params: vec![],
            stringed: vec![],
            numbered: vec![],
            using_fields: vec![],
            called: vec![],
            fields: vec![],
            annotated_fields: vec![],
            read_fields: vec![],
            written_fields: vec![],
            meta: BTreeMap::new(),
            all_retained: true,
            duplicates: 0,
            rootless: 0,
        };
        s.fill();
        s
    }

    fn fill(&mut self) {
        let items = self.items.clone();
        let some = |xs: Vec<u32>| xs.into_iter().any(|x| x != 0);
        for (dex, item) in items.iter().enumerate() {
            self.types
                .extend((0..item.type_count() as u32).map(|t| (dex, t)));
            for t in item.class_def_types() {
                let class = (dex, t);
                self.classes.push(class);
                let def = item.class_def(t).expect("a defined class");
                self.rootless += usize::from(def.superclass_idx == NO_INDEX);
                let name = item.type_name(t);
                self.duplicates += usize::from(items[..dex].iter().any(|other| {
                    other
                        .type_idx(name)
                        .is_some_and(|t| other.is_type_defined(t))
                }));
                if !item.interface_type_ids(t).is_empty() {
                    self.implementors.push(class);
                }
                if self.class_annotations(class).is_some() {
                    self.annotated_classes.push(class);
                }
                let meta = self.read_meta(class);
                if self.class_annotations(class).is_some()
                    && item.class_access_flags(t) & ACC_ANNOTATION != 0
                {
                    self.all_retained &= meta.as_ref().is_some_and(|m| m.policy.is_some());
                }
                if let Some(meta) = meta {
                    if let Some(name) = java_name(name) {
                        self.meta.insert(name, meta);
                    }
                }
                for &m in item.class_method_ids(t) {
                    let method = (dex, m);
                    self.methods.push(method);
                    if item.method_code(m).is_some() {
                        self.coded.push(method);
                    }
                    if self.method_annotations(method).is_some() {
                        self.annotated_methods.push(method);
                    }
                    if some(self.param_sets(method)) {
                        self.annotated_params.push(method);
                    }
                    if !item.method_using_string_ids(m).is_empty() {
                        self.stringed.push(method);
                    }
                    if !item.method_using_number_list(m).is_empty() {
                        self.numbered.push(method);
                    }
                    if !self.uses(method).is_empty() {
                        self.using_fields.push(method);
                    }
                    if !self.callers(method).is_empty() {
                        self.called.push(method);
                    }
                }
                for f in item.class_field_ids(t).iter() {
                    let field = (dex, f);
                    self.fields.push(field);
                    if self.field_annotations(field).is_some() {
                        self.annotated_fields.push(field);
                    }
                    if !self.readers(field).is_empty() {
                        self.read_fields.push(field);
                    }
                    if !self.writers(field).is_empty() {
                        self.written_fields.push(field);
                    }
                }
            }
        }
    }

    pub fn item(&self, dex: usize) -> &DexItem {
        &self.items[dex]
    }

    pub fn dex_num(&self) -> usize {
        self.items.len()
    }

    /// The id of a class, method or field, as queries and getters take it.
    pub fn id(&self, (dex, idx): Ref) -> i64 {
        encode_id(self.items[dex].id(), idx)
    }

    // ---- types ---------------------------------------------------------------------------------

    pub fn type_name(&self, (dex, t): Ref) -> Option<String> {
        java_name(self.items[dex].type_name(t))
    }

    /// Where the type is defined, if anywhere.
    pub fn definition(&self, (dex, t): Ref) -> Option<Ref> {
        if self.items[dex].is_type_defined(t) {
            return Some((dex, t));
        }
        let (d, t) = self.kit.class_decl(self.items[dex].type_name(t))?;
        Some((usize::from(d), t))
    }

    pub fn super_class(&self, (dex, t): Ref) -> Option<Ref> {
        // C++ reads class_def 0 for a type nothing defines.
        let item = &self.items[dex];
        let def = item
            .class_def(t)
            .or_else(|| item.dex().class_defs().get(0))?;
        (def.superclass_idx != NO_INDEX).then_some((dex, def.superclass_idx))
    }

    pub fn interfaces(&self, (dex, t): Ref) -> Vec<Ref> {
        let ids = self.items[dex].interface_type_ids(t);
        ids.iter().map(|t| (dex, u32::from(t))).collect()
    }

    pub fn class_methods(&self, (dex, t): Ref) -> Vec<Ref> {
        let ids = self.items[dex].class_method_ids(t);
        ids.iter().map(|&m| (dex, m)).collect()
    }

    pub fn class_fields(&self, (dex, t): Ref) -> Vec<Ref> {
        let ids = self.items[dex].class_field_ids(t);
        ids.iter().map(|f| (dex, f)).collect()
    }

    pub fn class_strings(&self, (dex, t): Ref) -> Vec<String> {
        self.class_methods((dex, t))
            .into_iter()
            .flat_map(|m| self.strings(m))
            .collect()
    }

    // ---- members -------------------------------------------------------------------------------

    pub fn method_name(&self, (dex, m): Ref) -> Option<String> {
        let item = &self.items[dex];
        utf8(item.string(item.dex().try_method(m)?.name_idx))
    }

    pub fn method_class(&self, (dex, m): Ref) -> Ref {
        (dex, u32::from(self.items[dex].dex().method(m).class_idx))
    }

    pub fn return_type(&self, (dex, m): Ref) -> Ref {
        let file = self.items[dex].dex();
        let proto = file.proto(u32::from(file.method(m).proto_idx));
        (dex, proto.return_type_idx)
    }

    pub fn params(&self, (dex, m): Ref) -> Vec<Ref> {
        let item = &self.items[dex];
        let types = item.proto_parameters(u32::from(item.dex().method(m).proto_idx));
        types.iter().map(|t| (dex, u32::from(t))).collect()
    }

    pub fn shorty(&self, (dex, m): Ref) -> Option<String> {
        let item = &self.items[dex];
        let file = item.dex();
        utf8(item.string(file.proto(u32::from(file.method(m).proto_idx)).shorty_idx))
    }

    /// The UTF-8 string literals of a method.
    pub fn strings(&self, (dex, m): Ref) -> Vec<String> {
        let item = &self.items[dex];
        let ids = item.method_using_string_ids(m);
        ids.into_iter()
            .filter_map(|s| utf8(item.string(s)))
            .collect()
    }

    pub fn numbers(&self, (dex, m): Ref) -> Vec<EncodeNumber> {
        self.items[dex].method_using_number_list(m)
    }

    pub fn op_codes(&self, (dex, m): Ref) -> Vec<u8> {
        self.items[dex].method_op_codes(m)
    }

    pub fn invokes(&self, (dex, m): Ref) -> Vec<Ref> {
        let table = self.items[dex].method_invokings().expect("built");
        let row = table.get(m as usize);
        row.iter().map(|&m| (dex, u32::from(m))).collect()
    }

    pub fn callers(&self, (dex, m): Ref) -> Vec<Ref> {
        let table = self.items[dex].method_callers().expect("built");
        let row = table.get(m as usize);
        row.iter().map(|r| (usize::from(r.dex), r.idx)).collect()
    }

    /// The field uses of a method, `true` for a read.
    pub fn uses(&self, (dex, m): Ref) -> Vec<(Ref, bool)> {
        let table = self.items[dex].method_using_fields().expect("built");
        let row = table.get(m as usize);
        row.iter()
            .map(|&u| decode_field_use(u))
            .map(|(f, read)| ((dex, f), read))
            .collect()
    }

    pub fn field_name(&self, (dex, f): Ref) -> Option<String> {
        let item = &self.items[dex];
        utf8(item.string(item.dex().try_field(f)?.name_idx))
    }

    pub fn field_class(&self, (dex, f): Ref) -> Ref {
        (dex, u32::from(self.items[dex].dex().field(f).class_idx))
    }

    pub fn field_type(&self, (dex, f): Ref) -> Ref {
        (dex, u32::from(self.items[dex].dex().field(f).type_idx))
    }

    pub fn readers(&self, (dex, f): Ref) -> Vec<Ref> {
        let table = self.items[dex].field_get_methods().expect("built");
        let row = table.get(f as usize);
        row.iter().map(|r| (usize::from(r.dex), r.idx)).collect()
    }

    pub fn writers(&self, (dex, f): Ref) -> Vec<Ref> {
        let table = self.items[dex].field_put_methods().expect("built");
        let row = table.get(f as usize);
        row.iter().map(|r| (usize::from(r.dex), r.idx)).collect()
    }

    /// Where the method is defined, when another dex only refers to it.
    pub fn resolve_method(&self, (dex, m): Ref) -> Ref {
        match self.items[dex].method_cross_info(m) {
            Some((d, m)) => (usize::from(d), m),
            None => (dex, m),
        }
    }

    pub fn resolve_field(&self, (dex, f): Ref) -> Ref {
        match self.items[dex].field_cross_info(f) {
            Some((d, f)) => (usize::from(d), f),
            None => (dex, f),
        }
    }

    // ---- annotations ---------------------------------------------------------------------------

    /// The annotation set at `off` of a dex, `None` when it is empty.
    pub fn set(&self, dex: usize, off: u32) -> Option<AnnotationSet<'_>> {
        let set = self.items[dex].dex().annotation_set(off).ok()?;
        (!set.is_empty()).then_some(set)
    }

    pub fn class_annotations(&self, (dex, t): Ref) -> Option<AnnotationSet<'_>> {
        let table = self.items[dex].class_annotations().expect("built");
        self.set(dex, *table.get(t as usize)?)
    }

    pub fn method_annotations(&self, (dex, m): Ref) -> Option<AnnotationSet<'_>> {
        let table = self.items[dex].method_annotations().expect("built");
        self.set(dex, *table.get(m as usize)?)
    }

    pub fn field_annotations(&self, (dex, f): Ref) -> Option<AnnotationSet<'_>> {
        let table = self.items[dex].field_annotations().expect("built");
        self.set(dex, *table.get(f as usize)?)
    }

    /// The offsets of the parameter annotation sets of a method, 0 for a parameter without any.
    pub fn param_sets(&self, (dex, m): Ref) -> Vec<u32> {
        let table = self.items[dex].method_parameter_annotations();
        table.expect("built").get(m as usize).to_vec()
    }

    /// `@Retention` and `@Target` of an annotation class, by the names of their constants.
    fn read_meta(&self, class: Ref) -> Option<Meta> {
        let (dex, t) = class;
        let item = &self.items[dex];
        let set = self.class_annotations(class)?;
        let constant = |f: u32| item.dex().try_field(f).map(|f| item.string(f.name_idx));
        let mut meta = Meta {
            policy: None,
            targets: None,
        };
        for (_, a) in set.iter() {
            match item.type_name(a.type_idx) {
                b"Ljava/lang/annotation/Retention;" => {
                    meta.policy = a.elements().find_map(|e| match e.value {
                        EncodedValue::Enum(f) => match constant(f)? {
                            b"SOURCE" => Some(RetentionPolicyType::Source),
                            b"CLASS" => Some(RetentionPolicyType::Class),
                            b"RUNTIME" => Some(RetentionPolicyType::Runtime),
                            _ => None,
                        },
                        _ => None,
                    });
                }
                b"Ljava/lang/annotation/Target;" => {
                    let mut bits = 0;
                    for e in a.elements() {
                        let EncodedValue::Array(values) = e.value else {
                            continue;
                        };
                        for v in values.iter() {
                            let EncodedValue::Enum(f) = v else { continue };
                            let name = constant(f);
                            let bit = ELEMENT_TYPES.iter().position(|&n| Some(n) == name);
                            bits |= bit.map_or(0, |bit| 1 << bit);
                        }
                    }
                    let name = item.type_name(t);
                    let elsewhere = (0..self.items.len())
                        .any(|d| d != dex && self.items[d].type_idx(name).is_some());
                    meta.targets = (!elsewhere).then_some(bits);
                }
                _ => {}
            }
        }
        (meta.policy.is_some() || meta.targets.is_some()).then_some(meta)
    }
}
