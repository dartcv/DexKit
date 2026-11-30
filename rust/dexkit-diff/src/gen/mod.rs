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

//! Corpus B: random queries, generated from a seed and the content of an APK.
//!
//! Query `i` of a seed only depends on the seed, the APK and `i`: it has its own random sequence,
//! so a failing one can be generated alone and a longer corpus starts with the shorter one. A
//! query is a matcher tree about a real class, method or field ([`matchers`]): most of its parts
//! are true of it, so most queries find something, and some are perturbed.
//!
//! What C++ is undefined on is not generated; see the list in [`matchers`]. The one such input
//! that has a defined meaning, `target_element_types` (ruling R35), is generated together with an
//! equivalent query that does not use it ([`Query::reference`]), which is what C++ is asked.

pub mod matchers;
pub mod sample;
pub mod spec;

use std::path::Path;

use dexkit_core::dex::{AnnotationSet, EncodedValue};
use dexkit_core::schema::{MatchType, OpCodeMatchType, StringMatchType};
use matchers::Gen;
use sample::{java_name, Ref, Sampler};
use spec::{Coverage, Root, Scope, Spec, Str};

use crate::backend::{encode_id, encode_ids, InputKind, Op};

/// A SplitMix64 sequence.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    /// The sequence of item `i` of `stream` of `seed`.
    pub fn new(seed: u64, stream: u64, i: u64) -> Rng {
        let mut state = 0;
        for part in [seed, stream, i] {
            state = Rng(state ^ part).next();
        }
        Rng(state)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `n` (0 when `n` is 0).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    pub fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    /// # Panics
    /// If `xs` is empty.
    pub fn pick<T: Clone>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())].clone()
    }
}

/// A generated query.
pub struct Query {
    pub spec: Spec,
    pub op: Op,
    pub bytes: Vec<u8>,
    /// What C++ is asked instead, when it is undefined on `bytes` (ruling R35).
    pub reference: Option<Vec<u8>>,
    pub coverage: Coverage,
}

/// Queries that together build every table of every dex file.
pub fn warming_queries() -> Vec<Spec> {
    fn any<T>() -> Option<spec::List<T>> {
        Some(spec::List {
            items: None,
            match_type: MatchType::Contains,
            count: Some((0, i32::MAX)),
        })
    }
    // None of them finds anything.
    let name = || Some(Str::new("dexkit warms up", StringMatchType::StartWith));
    let class = spec::Class {
        source: name(),
        annotations: any(),
        ..Default::default()
    };
    let method = spec::Method {
        name: name(),
        annotations: any(),
        params: Some(spec::Params {
            items: Some(vec![spec::Param {
                ty: None,
                annotations: any(),
            }]),
            count: None,
        }),
        ops: Some(spec::Ops {
            ops: None,
            ty: OpCodeMatchType::Contains,
            count: Some((0, i32::MAX)),
        }),
        strings: Some(vec![Str::new("dexkit warms up", StringMatchType::Contains)]),
        uses: Some(vec![]),
        invokes: any(),
        callers: any(),
        ..Default::default()
    };
    let field = spec::Field {
        name: name(),
        annotations: any(),
        gets: any(),
        puts: any(),
        ..Default::default()
    };
    let roots = [
        Root::Class(Some(class)),
        Root::Method(Some(method)),
        Root::Field(Some(field)),
    ];
    let spec = |root| Spec {
        scope: Scope::default(),
        root,
        force_defaults: false,
        warm: false,
    };
    roots.into_iter().map(spec).collect()
}

/// The getters, which take descriptors or ids: every op that is not a query.
pub fn getter_ops() -> Vec<Op> {
    let query = |op: &Op| matches!(op.input_kind(), InputKind::Query(_));
    Op::ALL.iter().copied().filter(|op| !query(op)).collect()
}

/// How many inputs of every getter go with `n` queries.
pub fn getters_per_op(n: usize) -> usize {
    (n / 50).max(20)
}

/// A generated corpus, whose entries are built one by one.
pub struct Corpus {
    pub sampler: Sampler,
    seed: u64,
    n: usize,
}

impl Corpus {
    /// `n` queries and their getter inputs.
    ///
    /// # Panics
    /// If the APK does not load or has no class, method or field to ask about.
    pub fn open(apk: &Path, seed: u64, n: usize) -> Corpus {
        let sampler = Sampler::open(apk);
        for (what, list) in [
            ("class", &sampler.classes),
            ("method", &sampler.methods),
            ("field", &sampler.fields),
        ] {
            assert!(!list.is_empty(), "{}: no {what}", apk.display());
        }
        Corpus { sampler, seed, n }
    }

    /// The number of queries, then of all entries.
    pub fn queries(&self) -> usize {
        self.n
    }

    pub fn entries(&self) -> usize {
        self.n + getter_ops().len() * getters_per_op(self.n)
    }

    /// Query `i`: 30% `FindClass`, 35% `FindMethod`, 20% `FindField`, 15% batches.
    pub fn query(&self, i: usize) -> Query {
        assert!(i < self.n, "{i} of {}", self.n);
        let spec = Gen::new(&self.sampler, Rng::new(self.seed, 0, i as u64)).query();
        let (bytes, coverage) = spec.encode();
        Query {
            op: spec.op(),
            reference: spec.encode_without_targets(),
            bytes,
            coverage,
            spec,
        }
    }

    /// The `char` values of the annotations that the annotation getter `i` is about, in order.
    pub fn char_values(&self, i: usize) -> Vec<u16> {
        let (op, input) = self.getter(i);
        let s = &self.sampler;
        if op.input_kind() != InputKind::Id {
            return vec![];
        }
        let id = i64::from_le_bytes(input.try_into().expect("one id"));
        let at = (0..s.dex_num()).find(|&dex| id >> 32 == i64::from(s.item(dex).id()));
        let at = (at.expect("an id of a loaded dex"), id as u32);
        fn set(set: Option<AnnotationSet<'_>>) -> Vec<EncodedValue<'_>> {
            let set = set.into_iter().flat_map(|set| set.iter());
            set.map(|(_, a)| EncodedValue::Annotation(a)).collect()
        }
        let mut values: Vec<EncodedValue<'_>> = match op {
            Op::GetClassAnnotations => set(s.class_annotations(at)),
            Op::GetFieldAnnotations => set(s.field_annotations(at)),
            Op::GetMethodAnnotations => set(s.method_annotations(at)),
            Op::GetParameterAnnotations => {
                let offs = s.param_sets(at).into_iter();
                offs.flat_map(|off| set(s.set(at.0, off))).collect()
            }
            _ => vec![],
        };
        // Depth first, in order: the next value is the last one.
        values.reverse();
        let mut chars = vec![];
        while let Some(value) = values.pop() {
            let mut inner: Vec<EncodedValue<'_>> = match value {
                EncodedValue::Char(c) => {
                    chars.push(c);
                    vec![]
                }
                EncodedValue::Array(values) => values.iter().collect(),
                EncodedValue::Annotation(a) => a.elements().map(|e| e.value).collect(),
                _ => vec![],
            };
            inner.reverse();
            values.extend(inner);
        }
        chars
    }

    /// Entry `i >= n`: a getter and its input.
    pub fn getter(&self, i: usize) -> (Op, Vec<u8>) {
        let ops = getter_ops();
        let op = ops[(i - self.n) % ops.len()];
        let s = &self.sampler;
        let mut r = Rng::new(self.seed, 1, i as u64);
        // Half of the time an item the getter has something to say about.
        let of = |r: &mut Rng, rich: &[Ref], all: &[Ref]| match r.chance(70) && !rich.is_empty() {
            true => r.pick(rich),
            false => r.pick(all),
        };
        let r = &mut r;
        let input = match op {
            Op::GetClassData => {
                let (dex, t) = of(r, &s.classes, &s.types);
                let descriptor = s.item(dex).type_name(t).to_vec();
                // A name that is no descriptor, now and then.
                match java_name(&descriptor).filter(|_| r.chance(10)) {
                    Some(name) => name.into_bytes(),
                    None => descriptor,
                }
            }
            Op::GetMethodData => s.method_descriptor(of(r, &s.methods, &s.methods)),
            Op::GetFieldData => s.field_descriptor(of(r, &s.fields, &s.fields)),
            Op::GetClassByIds => s.some_ids(r, &s.classes),
            Op::GetMethodByIds => s.some_ids(r, &s.methods),
            Op::GetFieldByIds => s.some_ids(r, &s.fields),
            Op::GetClassAnnotations => s.encoded(of(r, &s.annotated_classes, &s.types)),
            Op::GetFieldAnnotations => s.encoded(of(r, &s.annotated_fields, &s.fields)),
            Op::GetMethodAnnotations => s.encoded(of(r, &s.annotated_methods, &s.methods)),
            Op::GetParameterAnnotations => s.encoded(of(r, &s.annotated_params, &s.methods)),
            Op::GetMethodUsingStrings => s.encoded(of(r, &s.stringed, &s.methods)),
            Op::GetMethodUsingNumbers => s.encoded(of(r, &s.numbered, &s.methods)),
            Op::GetMethodUsingFields => s.encoded(of(r, &s.using_fields, &s.methods)),
            Op::GetCallMethods => s.encoded(of(r, &s.called, &s.methods)),
            Op::FieldGetMethods => s.encoded(of(r, &s.read_fields, &s.fields)),
            Op::FieldPutMethods => s.encoded(of(r, &s.written_fields, &s.fields)),
            Op::GetParameterNames | Op::GetMethodOpCodes | Op::GetInvokeMethods => {
                s.encoded(of(r, &s.coded, &s.methods))
            }
            Op::FindClass
            | Op::FindMethod
            | Op::FindField
            | Op::BatchFindClassUsingStrings
            | Op::BatchFindMethodUsingStrings => unreachable!("a query"),
        };
        (op, input)
    }
}

impl Sampler {
    fn encoded(&self, at: Ref) -> Vec<u8> {
        encode_id(self.id(at))
    }

    fn some_ids(&self, r: &mut Rng, of: &[Ref]) -> Vec<u8> {
        let ids: Vec<i64> = (0..r.below(8)).map(|_| self.id(r.pick(of))).collect();
        encode_ids(&ids)
    }

    fn method_descriptor(&self, (dex, m): Ref) -> Vec<u8> {
        let item = self.item(dex);
        let mut out = item.type_name(self.method_class((dex, m)).1).to_vec();
        out.extend(b"->");
        out.extend(item.string(item.dex().method(m).name_idx));
        out.push(b'(');
        for (_, t) in self.params((dex, m)) {
            out.extend(item.type_name(t));
        }
        out.push(b')');
        out.extend(item.type_name(self.return_type((dex, m)).1));
        out
    }

    fn field_descriptor(&self, (dex, f): Ref) -> Vec<u8> {
        let item = self.item(dex);
        let mut out = item.type_name(self.field_class((dex, f)).1).to_vec();
        out.extend(b"->");
        out.extend(item.string(item.dex().field(f).name_idx));
        out.push(b':');
        out.extend(item.type_name(self.field_type((dex, f)).1));
        out
    }
}

/// The `n` queries of `seed` on `apk`, then `getters_per_op(n)` inputs of every getter.
///
/// # Panics
/// Like [`Corpus::open`].
pub fn generate(apk: &Path, seed: u64, n: usize) -> Vec<(Op, Vec<u8>)> {
    let corpus = Corpus::open(apk, seed, n);
    (0..corpus.entries())
        .map(|i| match i < n {
            true => {
                let q = corpus.query(i);
                (q.op, q.bytes)
            }
            false => corpus.getter(i),
        })
        .collect()
}
