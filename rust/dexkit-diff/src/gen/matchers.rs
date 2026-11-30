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

//! Random matcher trees, nested at most [`MAX_DEPTH`] matchers deep.
//!
//! Every matcher is about a real class, method, field or annotation, its *subject*, and most of
//! what it says is true of it. A few percent of the leaves are perturbed on purpose.
//!
//! Not generated, because C++ is undefined on it (it reads freed or foreign memory, or crashes):
//!
//! - an empty `annotations` list: C++ dereferences the null set of an item without annotations
//!   (it dies of it on `demo.apk`);
//! - a `class_name` without a value that is `Equal` and case-sensitive: `Analyze` dereferences it
//!   (it dies of it);
//! - a `MethodMatcher` as an annotation value that needs a table: `Analyze` does not look into it,
//!   so the tables may be missing (it dies of `op_codes` and of `invoking_methods` there). Half of
//!   them only name the method and its class; the others are marked [`Spec::warm`], and
//!   C++ is only asked them once every table is built;
//! - a batch group without a key, or with a text without a value (ruling R27), a batch without
//!   groups, an unknown union member or enum value (ruling R33);
//! - `target_element_types` without `types`;
//! - a `policy` matcher that meets an annotation class with annotations but without `@Retention`,
//!   a null annotation: it is only set together with the exact name of a class that has it,
//!   unless all annotation classes of the APK do;
//! - a `target_element_types` matcher, for which the same holds with `@Target`. It is in addition
//!   never asked of C++, see ruling R35 in [`super::Query::reference`].

use dexkit_core::dex::{AnnotationSet, EncodedAnnotation, EncodedValue};
use dexkit_core::index::{EncodeNumber, NumberLiteral};
use dexkit_core::schema::{
    MatchType, OpCodeMatchType, RetentionPolicyType, StringMatchType, TargetElementType, UsingType,
};

use super::sample::{utf8, Ref, Sampler};
use super::spec::*;
use super::Rng;

/// How many matchers may be nested in the matcher of a query.
pub const MAX_DEPTH: usize = 3;

/// The longest text a matcher takes from a string.
const MAX_TEXT: usize = 120;

pub struct Gen<'s> {
    s: &'s Sampler,
    r: Rng,
    /// The percentage of leaves that are perturbed.
    wrong: usize,
    /// Set by a matcher that needs tables C++ does not build for it.
    warm: bool,
}

impl<'s> Gen<'s> {
    pub fn new(s: &'s Sampler, mut r: Rng) -> Self {
        let wrong = match r.chance(25) {
            true => 15,
            false => 2,
        };
        Gen {
            s,
            r,
            wrong,
            warm: false,
        }
    }

    fn wrong(&mut self) -> bool {
        let percent = self.wrong;
        self.r.chance(percent)
    }

    /// A value drawn with the given weights.
    fn weighted<T: Copy>(&mut self, xs: &[(usize, T)]) -> T {
        let total = xs.iter().map(|(w, _)| w).sum();
        let mut at = self.r.below(total);
        for &(w, x) in xs {
            if at < w {
                return x;
            }
            at -= w;
        }
        unreachable!()
    }

    /// One of `rich` (when there are any) or of `all`.
    fn of(&mut self, rich: &[Ref], all: &[Ref]) -> Ref {
        match rich.is_empty() {
            true => self.r.pick(all),
            false => self.r.pick(rich),
        }
    }

    /// `n` different positions below `len`, in random order.
    fn some_of(&mut self, len: usize, n: usize) -> Vec<usize> {
        let mut all: Vec<usize> = (0..len).collect();
        for i in 0..n.min(len) {
            let j = i + self.r.below(len - i);
            all.swap(i, j);
        }
        all.truncate(n);
        all
    }

    // ---- leaves --------------------------------------------------------------------------------

    /// A matcher of the text `s`: every match type, parts of it, the other case.
    fn text(&mut self, s: &str) -> Str {
        use StringMatchType as T;
        if self.r.chance(1) {
            let ty = self
                .r
                .pick(&[T::Contains, T::StartWith, T::EndWith, T::SimilarRegex]);
            return Str {
                value: None,
                ty,
                ignore_case: self.r.chance(30),
            };
        }
        let chars: Vec<char> = s.chars().collect();
        let (n, whole) = (chars.len(), chars.len() <= MAX_TEXT);
        let a = self.r.below(n);
        let len = 1 + self.r.below((n - a.min(n)).min(MAX_TEXT));
        let part = |from: usize, len: usize| -> String {
            let end = n.min(from + len);
            chars[from.min(end)..end].iter().collect()
        };
        let (ty, mut value) = match self.r.below(if whole { 12 } else { 7 }) {
            0 | 1 => (T::Contains, part(a, len)),
            2 => (T::StartWith, part(0, len)),
            3 => (T::EndWith, part(n - len.min(n), len)),
            4 => (T::SimilarRegex, format!("^{}", part(0, len))),
            5 => (T::SimilarRegex, format!("{}$", part(n - len.min(n), len))),
            6 => (T::SimilarRegex, part(a, len)),
            7 => (T::SimilarRegex, format!("^{s}$")),
            8 if self.r.chance(20) => (self.r.pick(&[T::Contains, T::StartWith]), s.to_owned()),
            _ => (T::Equal, s.to_owned()),
        };
        if self.wrong() {
            value = match self.r.below(4) {
                0 => format!("{value}#"),
                1 => format!("x{value}"),
                2 => value.chars().rev().collect(),
                _ => value.replacen(|c: char| c.is_ascii_alphabetic(), "_", 1),
            };
        }
        let ignore_case = self.r.chance(25);
        if ignore_case || self.r.chance(1) {
            let upper = self.r.chance(50);
            value = value
                .chars()
                .map(|c| match upper || self.r.chance(50) {
                    true => c.to_ascii_uppercase(),
                    false => c.to_ascii_lowercase(),
                })
                .collect();
        }
        Str {
            value: Some(value),
            ty,
            ignore_case,
        }
    }

    /// A matcher of a class name.
    fn class_name(&mut self, name: &str) -> Str {
        use StringMatchType as T;
        let mut m = match self.r.chance(40) {
            true => Str::new(name, T::Equal),
            false => self.text(name),
        };
        if let Some(value) = &mut m.value {
            match self.r.below(40) {
                0 => *value = value.replace('.', "/"),
                1 => *value = format!("L{};", value.replace('.', "/")),
                2 => value.push_str("[]"),
                _ => {}
            }
        }
        m
    }

    /// An exact name, so that a matcher is cheap and about few items.
    fn exact(&mut self, name: &str) -> Str {
        let mut m = Str::new(name, StringMatchType::Equal);
        if self.wrong() {
            m.value = Some(format!("{name}X"));
        }
        m
    }

    /// Matchers of some of the texts `all`, in a list where the same text may come twice.
    fn texts(&mut self, all: &[String], with_null: bool) -> Vec<Str> {
        let n = self.weighted(&[(55, 1), (30, 2), (12, 3), (3, 5)]);
        let mut out: Vec<Str> = (0..n)
            .filter(|_| !all.is_empty())
            .map(|_| {
                let text = self.r.pick(all);
                self.text(&text)
            })
            .collect();
        if out.is_empty() || self.r.chance(2) {
            // Also the texts that normalize to the empty one (ruling R39).
            let odd = self.r.pick(&["", "^", "$", "^$", "dexkit no such string"]);
            let ty = match self.r.below(5) {
                0 => StringMatchType::Contains,
                1 => StringMatchType::EndWith,
                2 => StringMatchType::Equal,
                _ => StringMatchType::SimilarRegex,
            };
            out.push(Str::new(odd, ty));
        }
        if self.r.chance(6) {
            // The same text under another match type.
            let mut again = self.r.pick(&out);
            again.ty = self.r.pick(&[
                StringMatchType::Contains,
                StringMatchType::Equal,
                StringMatchType::StartWith,
                StringMatchType::EndWith,
            ]);
            out.push(again);
        }
        if !with_null {
            out.retain(|m| m.value.is_some());
            if out.is_empty() {
                out.push(Str::new("dexkit", StringMatchType::Contains));
            }
        }
        out
    }

    /// A range around `n`.
    fn range(&mut self, n: usize) -> Range {
        let n = n as i32;
        if self.wrong() {
            return (n + 1, n + 1 + self.r.below(4) as i32);
        }
        match self.r.below(12) {
            0..=4 => (n, n),
            5 | 6 => ((n - 1).max(0), n + 2),
            7 | 8 => (0, n),
            9 | 10 => (n, i32::MAX),
            // A negative bound is a huge unsigned number in C++.
            _ => self.r.pick(&[(-1, n), (0, -1), (n, n - 1)]),
        }
    }

    fn match_type(&mut self) -> MatchType {
        match self.r.chance(25) {
            true => MatchType::Equal,
            false => MatchType::Contains,
        }
    }

    fn flags(&mut self, real: u32) -> Option<Flags> {
        let mut flags = real;
        let match_type = self.match_type();
        if match_type == MatchType::Contains {
            let keep = self.r.next() as u32;
            if flags & keep != 0 {
                flags &= keep;
            }
        }
        if self.wrong() {
            flags ^= 1 << self.r.below(13);
        }
        match flags {
            0 if self.r.chance(80) => None,
            flags => Some((flags, match_type)),
        }
    }

    /// A list matcher of some of `all`, each turned into a matcher by `build`.
    fn list<X: Clone, T>(
        &mut self,
        all: &[X],
        mut build: impl FnMut(&mut Self, &X) -> Option<T>,
    ) -> List<T> {
        let match_type = self.match_type();
        let n = match match_type {
            MatchType::Equal if all.len() <= 4 => all.len(),
            _ => self.weighted(&[(70, 1), (24, 2), (6, 3)]).min(all.len()),
        };
        let picked = self.some_of(all.len(), n);
        let mut items: Vec<T> = picked
            .into_iter()
            .filter_map(|i| build(self, &all[i]))
            .collect();
        if !items.is_empty() && self.r.chance(2) {
            // Two matchers of one item, which needs two items.
            let again = self.r.pick(all);
            items.extend(build(self, &again));
        }
        let with_items = self.r.chance(92);
        List {
            items: with_items.then_some(items),
            match_type,
            count: (!with_items || self.r.chance(25)).then(|| self.range(all.len())),
        }
    }

    // ---- classes -------------------------------------------------------------------------------

    /// Which parts of a matcher to set: some of `parts`, fewer the deeper it is.
    fn parts(&mut self, depth: usize, parts: &[u8]) -> Vec<u8> {
        let n = match depth {
            0 => self.weighted(&[(35, 1), (35, 2), (20, 3), (10, 5)]),
            _ => self.weighted(&[(15, 0), (60, 1), (25, 2)]),
        };
        self.some_of(parts.len(), n)
            .into_iter()
            .map(|i| parts[i])
            .collect()
    }

    /// The name of a class, and nothing else.
    fn named(&mut self, at: Ref) -> Option<Class> {
        let name = self.s.type_name(at)?;
        Some(Class {
            name: Some(self.exact(&name)),
            ..Default::default()
        })
    }

    /// A matcher of the type `at`.
    pub fn class(&mut self, at: Ref, depth: usize) -> Class {
        let s = self.s;
        let mut m = Class::default();
        let Some(def) = s.definition(at) else {
            // A type nothing defines only has a name, and a superclass by accident.
            m.name = s.type_name(at).map(|name| self.class_name(&name));
            if depth < MAX_DEPTH && self.r.chance(8) {
                let up = s.super_class(at);
                m.super_class = up.and_then(|up| self.named(up)).map(Box::new);
            }
            if self.r.chance(2) {
                m.modifiers = Some((1, MatchType::Contains));
            }
            return m;
        };
        let item = s.item(def.0);
        let parts: &[u8] = match depth {
            MAX_DEPTH.. => b"ncma",
            _ => b"ncmassiAAffMMtto",
        };
        let parts = self.parts(depth, parts);
        if depth > 0 && self.r.chance(80) || self.r.chance(25) {
            m.name = s.type_name(def).map(|name| self.class_name(&name));
        }
        for part in parts {
            match part {
                b'n' => m.name = s.type_name(def).map(|name| self.class_name(&name)),
                b'c' => {
                    let source = utf8(item.class_source_file(def.1)).unwrap_or_default();
                    m.source = Some(self.text(&source));
                }
                b'm' => m.modifiers = self.flags(item.class_access_flags(def.1) & 0x7fff),
                b'a' => m.access = self.flags(item.class_access_flags(def.1)),
                b's' => {
                    let up = s.super_class(def);
                    m.super_class = up.map(|up| Box::new(self.class(up, depth + 1)));
                }
                b'i' => {
                    let all = s.interfaces(def);
                    m.interfaces = Some(self.list(&all, |g, &t| Some(g.class(t, depth + 1))));
                }
                b'A' => m.annotations = self.annotations(s.class_annotations(def), def.0, depth),
                b'f' => {
                    let all = s.class_fields(def);
                    m.fields = Some(self.list(&all, |g, &f| Some(g.field(f, depth + 1))));
                }
                b'M' => {
                    let all = s.class_methods(def);
                    m.methods = Some(self.list(&all, |g, &f| Some(g.method(f, depth + 1))));
                }
                b't' => {
                    let all = s.class_strings(def);
                    if !all.is_empty() || self.r.chance(10) {
                        m.strings = Some(self.texts(&all, true));
                    }
                }
                _ => {
                    for group in self.groups() {
                        let list =
                            self.group(group, def, &s.classes, |g, at| g.class(at, depth + 1));
                        match group {
                            Logic::All => m.all_of = Some(list),
                            Logic::Any => m.any_of = Some(list),
                            Logic::None => m.none_of = Some(list),
                        }
                    }
                }
            }
        }
        m
    }

    /// Which logical groups to set.
    fn groups(&mut self) -> Vec<Logic> {
        let n = self.weighted(&[(75, 1), (20, 2), (5, 3)]);
        let all = [Logic::All, Logic::Any, Logic::None];
        self.some_of(3, n).into_iter().map(|i| all[i]).collect()
    }

    /// The matchers of a logical group which is true of `at`, mostly.
    fn group<T>(
        &mut self,
        logic: Logic,
        at: Ref,
        all: &[Ref],
        mut build: impl FnMut(&mut Self, Ref) -> T,
    ) -> Vec<T> {
        if self.r.chance(3) {
            return vec![];
        }
        let n = self.weighted(&[(50, 1), (40, 2), (10, 3)]);
        let own = self.r.below(n);
        (0..n)
            .map(|i| {
                let same = match logic {
                    Logic::All => true,
                    Logic::Any => i == own,
                    Logic::None => false,
                };
                let subject = match same != self.wrong() {
                    true => at,
                    false => self.r.pick(all),
                };
                build(self, subject)
            })
            .collect()
    }

    // ---- methods -------------------------------------------------------------------------------

    /// A method by its name and, mostly, its class.
    fn method_ref(&mut self, at: Ref) -> Option<Method> {
        let name = self.s.method_name(at)?;
        let class = self.s.method_class(at);
        Some(Method {
            name: Some(self.exact(&name)),
            declaring: match self.r.chance(70) {
                true => self.named(class).map(Box::new),
                false => None,
            },
            ..Default::default()
        })
    }

    /// A matcher of the method `at`.
    pub fn method(&mut self, at: Ref, depth: usize) -> Method {
        let s = self.s;
        let at = s.resolve_method(at);
        let item = s.item(at.0);
        let mut m = Method::default();
        if depth > 0 && self.r.chance(80) {
            m = self.method_ref(at).unwrap_or_default();
        }
        let parts: &[u8] = match depth {
            MAX_DEPTH.. => b"nmaohtt#",
            _ => b"nmadrppPAooooettttuuuu####iiicccgg",
        };
        let parts = self.parts(depth, parts);
        for part in parts {
            match part {
                b'n' => m.name = s.method_name(at).map(|name| self.text(&name)),
                b'm' => m.modifiers = self.flags(item.method_access_flags(at.1) & 0x1fff),
                b'a' => m.access = self.flags(item.method_access_flags(at.1)),
                b'd' => {
                    let class = s.method_class(at);
                    m.declaring = Some(Box::new(self.class(class, depth + 1)));
                }
                b'r' => {
                    let class = s.return_type(at);
                    m.ret = Some(Box::new(self.class(class, depth + 1)));
                }
                b'p' | b'P' => m.params = Some(self.params(at, part == b'P', depth)),
                b'A' => m.annotations = self.annotations(s.method_annotations(at), at.0, depth),
                b'o' => m.ops = Some(self.ops(at)),
                b'h' | b'e' => m.shorty = s.shorty(at).map(|x| self.shorty(x)),
                b't' => {
                    let all = s.strings(at);
                    if !all.is_empty() || self.r.chance(5) {
                        m.strings = Some(self.texts(&all, true));
                    }
                }
                b'u' => {
                    let all = s.uses(at);
                    if !all.is_empty() {
                        m.uses = Some(self.uses(&all, depth));
                    }
                }
                b'#' => {
                    let all = s.numbers(at);
                    if !all.is_empty() || self.r.chance(5) {
                        m.numbers = Some(self.numbers(&all));
                    }
                }
                b'i' => {
                    let all = s.invokes(at);
                    if !all.is_empty() || self.r.chance(10) {
                        m.invokes = Some(self.methods(&all, depth));
                    }
                }
                b'c' => {
                    let all = s.callers(at);
                    if !all.is_empty() || self.r.chance(10) {
                        m.callers = Some(self.methods(&all, depth));
                    }
                }
                _ => {
                    for group in self.groups() {
                        let list =
                            self.group(group, at, &s.methods, |g, at| g.method(at, depth + 1));
                        match group {
                            Logic::All => m.all_of = Some(list),
                            Logic::Any => m.any_of = Some(list),
                            Logic::None => m.none_of = Some(list),
                        }
                    }
                }
            }
        }
        m
    }

    /// A list matcher of methods of a relation (callers, invocations, readers, writers). The lists
    /// of a relation are long, and nested ones multiply: below the first level the method is named.
    fn methods(&mut self, all: &[Ref], depth: usize) -> List<Method> {
        self.list(all, |g, &m| match depth > 0 {
            true => g.method_ref(m),
            false => Some(g.method(m, depth + 1)),
        })
    }

    fn shorty(&mut self, shorty: String) -> String {
        match self.wrong() {
            true => format!("{shorty}L"),
            false => shorty,
        }
    }

    fn params(&mut self, at: Ref, annotated: bool, depth: usize) -> Params {
        let s = self.s;
        let types = s.params(at);
        let sets = s.param_sets(at);
        let items = types.iter().enumerate().map(|(i, &t)| {
            let ty = match self.r.below(10) {
                0..=2 => None,
                3 | 4 => Some(self.class(t, depth + 1)),
                _ => self.named(t),
            };
            let off = sets.get(i).copied().unwrap_or(0);
            let with_annotations = annotated || self.r.chance(5);
            let annotations = match with_annotations {
                true if off != 0 => self.annotations(s.set(at.0, off), at.0, depth),
                true if self.r.chance(20) => self.annotations(None, at.0, depth),
                _ => None,
            };
            Param { ty, annotations }
        });
        let mut items: Vec<Param> = items.collect();
        if self.wrong() {
            items.push(Param::default());
        }
        let with_items = self.r.chance(85);
        Params {
            items: with_items.then_some(items),
            count: (!with_items || self.r.chance(25)).then(|| self.range(types.len())),
        }
    }

    fn ops(&mut self, at: Ref) -> Ops {
        let all = self.s.op_codes(at);
        let n = all.len();
        let len = (1 + self.r.below(8)).min(n);
        let (ty, window) = match self.r.below(8) {
            0 | 1 => (OpCodeMatchType::StartWith, &all[..len]),
            2 | 3 => (OpCodeMatchType::EndWith, &all[n - len..]),
            4 if n <= 64 => (OpCodeMatchType::Equal, &all[..]),
            _ => {
                let from = self.r.below(n - len + 1);
                (OpCodeMatchType::Contains, &all[from..from + len])
            }
        };
        let mut ops: Vec<i16> = window.iter().map(|&op| i16::from(op)).collect();
        let wildcards = self.r.chance(25);
        for op in &mut ops {
            if wildcards && self.r.chance(30) {
                *op = -1;
            } else if self.wrong() {
                // Opcodes past 255 wrap like in C++.
                *op = self.r.pick(&[0, 0x0e, *op ^ 1, *op + 256]);
            }
        }
        let with_ops = self.r.chance(92);
        Ops {
            ops: with_ops.then_some(ops),
            ty,
            count: (!with_ops || self.r.chance(20)).then(|| self.range(n)),
        }
    }

    fn uses(&mut self, all: &[(Ref, bool)], depth: usize) -> Vec<Use> {
        let n = self.weighted(&[(65, 1), (28, 2), (7, 3)]);
        let mut out = vec![];
        for i in self.some_of(all.len(), n) {
            let (f, read) = all[i];
            let real = if read { UsingType::Get } else { UsingType::Put };
            let ty = match self.r.below(10) {
                0..=3 => UsingType::Any,
                4 => self.r.pick(&[UsingType::Get, UsingType::Put]),
                _ => real,
            };
            let field = match self.r.below(20) {
                0 => None,
                1..=8 => self.field_ref(f),
                _ => Some(self.field(f, depth + 1)),
            };
            out.push(Use { field, ty });
        }
        out
    }

    fn numbers(&mut self, all: &[EncodeNumber]) -> Vec<Num> {
        let n = self.weighted(&[(60, 1), (30, 2), (10, 4)]);
        let mut out = vec![];
        for i in self.some_of(all.len(), n) {
            out.push(self.number(&all[i]));
        }
        if out.is_empty() {
            out.push(
                self.r
                    .pick(&[Num::Int(0), Num::Float(f32::NAN), Num::Long(-1)]),
            );
        }
        out
    }

    /// A number matcher of the literal, in some type.
    fn number(&mut self, n: &EncodeNumber) -> Num {
        let (long, wide) = match n.value {
            NumberLiteral::Byte(v) => (i64::from(v), false),
            NumberLiteral::Short(v) => (i64::from(v), false),
            NumberLiteral::Int(v) => (i64::from(v), false),
            NumberLiteral::Long(v) => (v, true),
        };
        let long = if self.wrong() {
            long.wrapping_add(1)
        } else {
            long
        };
        if self.r.chance(1) {
            return self.r.pick(&[
                Num::Float(f32::NAN),
                Num::Double(f64::NAN),
                Num::Float(f32::INFINITY),
                Num::Double(f64::NEG_INFINITY),
                Num::Double(1e308),
                Num::Float(-0.0),
            ]);
        }
        match self.r.below(10) {
            0 => Num::Byte(long as i8),
            1 => Num::Short(long as i16),
            2 | 3 => Num::Int(long as i32),
            4 | 5 => Num::Long(long),
            // The bits as a float, the value as one, and something near.
            6 if wide => Num::Double(f64::from_bits(long as u64)),
            6 => Num::Float(f32::from_bits(long as u32)),
            7 if wide => Num::Float(f64::from_bits(long as u64) as f32),
            7 => Num::Double(f64::from(f32::from_bits(long as u32))),
            8 => self
                .r
                .pick(&[Num::Float(long as f32), Num::Double(long as f64)]),
            _ => Num::Double(match wide {
                true => f64::from_bits(long as u64) + 1e-7,
                false => f64::from(f32::from_bits(long as u32)) + 1e-7,
            }),
        }
    }

    // ---- fields --------------------------------------------------------------------------------

    fn field_ref(&mut self, at: Ref) -> Option<Field> {
        let name = self.s.field_name(at)?;
        let class = self.s.field_class(at);
        Some(Field {
            name: Some(self.exact(&name)),
            declaring: self.named(class).map(Box::new),
            ..Default::default()
        })
    }

    /// A matcher of the field `at`.
    pub fn field(&mut self, at: Ref, depth: usize) -> Field {
        let s = self.s;
        let at = s.resolve_field(at);
        let item = s.item(at.0);
        let mut m = Field::default();
        if depth > 0 && self.r.chance(70) {
            m.name = s.field_name(at).map(|name| self.exact(&name));
        }
        let parts: &[u8] = match depth {
            MAX_DEPTH.. => b"nma",
            _ => b"nnmaddyyAAggppo",
        };
        for part in self.parts(depth, parts) {
            match part {
                b'n' => m.name = s.field_name(at).map(|name| self.text(&name)),
                b'm' => m.modifiers = self.flags(item.field_access_flags(at.1) & 0xffff),
                b'a' => m.access = self.flags(item.field_access_flags(at.1)),
                b'd' => {
                    let class = s.field_class(at);
                    m.declaring = Some(Box::new(self.class(class, depth + 1)));
                }
                b'y' => {
                    let class = s.field_type(at);
                    m.ty = Some(Box::new(self.class(class, depth + 1)));
                }
                b'A' => m.annotations = self.annotations(s.field_annotations(at), at.0, depth),
                b'g' => {
                    let all = s.readers(at);
                    m.gets = Some(self.methods(&all, depth));
                }
                b'p' => {
                    let all = s.writers(at);
                    m.puts = Some(self.methods(&all, depth));
                }
                _ => {
                    for group in self.groups() {
                        let list = self.group(group, at, &s.fields, |g, at| g.field(at, depth + 1));
                        match group {
                            Logic::All => m.all_of = Some(list),
                            Logic::Any => m.any_of = Some(list),
                            Logic::None => m.none_of = Some(list),
                        }
                    }
                }
            }
        }
        m
    }

    // ---- annotations ---------------------------------------------------------------------------

    /// A matcher of an annotation set, rarely when there is none.
    fn annotations(
        &mut self,
        set: Option<AnnotationSet<'s>>,
        dex: usize,
        depth: usize,
    ) -> Option<List<Annotation>> {
        let all: Vec<EncodedAnnotation<'s>> = set
            .into_iter()
            .flat_map(|s| s.iter())
            .map(|(_, a)| a)
            .collect();
        if all.is_empty() {
            return self.r.chance(15).then(|| List {
                items: None,
                match_type: self.match_type(),
                count: Some(self.range(0)),
            });
        }
        let mut list = self.list(&all, |g, a| Some(g.annotation(a, dex, depth + 1)));
        // An empty list is undefined in C++ for an item without annotations.
        if list.items.as_ref().is_some_and(Vec::is_empty) {
            list.items = None;
        }
        Some(list)
    }

    fn annotation(&mut self, a: &EncodedAnnotation<'s>, dex: usize, depth: usize) -> Annotation {
        let s = self.s;
        let at = (dex, a.type_idx);
        let mut m = Annotation::default();
        let name = s.type_name(at);
        if self.r.chance(80) {
            m.ty = match depth < MAX_DEPTH && self.r.chance(40) {
                true => Some(self.class(at, depth + 1)),
                false => self.named(at),
            };
        }
        // What an annotation class says about itself is only asked of one known by name.
        let meta = name.and_then(|name| Some((s.meta.get(&name)?.clone(), name)));
        if let (Some((meta, name)), true) = (meta, self.r.chance(60)) {
            let exactly = Class {
                name: Some(Str::new(&name, StringMatchType::Equal)),
                ..Default::default()
            };
            if let (Some(real), true) = (meta.policy, self.r.chance(60)) {
                m.ty = Some(exactly.clone());
                m.policy = Some(match self.r.below(5) {
                    0 => self.r.pick(&[
                        RetentionPolicyType::Any,
                        RetentionPolicyType::Source,
                        RetentionPolicyType::Class,
                        RetentionPolicyType::Runtime,
                    ]),
                    _ => real,
                });
            }
            if let (Some(bits), true) = (meta.targets, self.r.chance(50)) {
                m.ty = Some(exactly);
                m.targets = Some(self.targets(bits));
            }
        } else if s.all_retained && self.r.chance(12) {
            m.policy = Some(self.r.pick(&[
                RetentionPolicyType::Source,
                RetentionPolicyType::Class,
                RetentionPolicyType::Runtime,
            ]));
        }
        if self.r.chance(50) {
            let elements: Vec<_> = a.elements().collect();
            m.elements = Some(self.list(&elements, |g, e| {
                let name = utf8(s.item(dex).string(e.name_idx))?;
                let name = match g.r.chance(30) {
                    true => g.text(&name),
                    false => g.exact(&name),
                };
                let value = match g.r.chance(80) {
                    true => g.val(&e.value, dex, depth),
                    false => None,
                };
                Some(Element {
                    name: (value.is_none() || g.r.chance(85)).then_some(name),
                    value,
                })
            }));
        }
        if self.r.chance(12) {
            let mut all = vec![];
            collect_strings(s, dex, a, &mut all);
            if !all.is_empty() || self.r.chance(10) {
                m.strings = Some(self.texts(&all, true));
            }
        }
        m
    }

    fn targets(&mut self, real: u32) -> Targets {
        let match_type = self.match_type();
        let mut bits = match match_type {
            MatchType::Contains => real & self.r.next() as u32,
            _ => real,
        };
        if self.r.chance(20) {
            bits ^= 1 << self.r.below(10);
        }
        Targets {
            types: (0..10i8)
                .filter(|b| bits & (1 << b) != 0)
                .map(TargetElementType)
                .collect(),
            match_type,
            truth: match match_type {
                MatchType::Contains => real & bits == bits,
                _ => real == bits,
            },
        }
    }

    /// A value matcher of `v`, `None` when it has none (a method handle or type, or too deep).
    fn val(&mut self, v: &EncodedValue<'s>, dex: usize, depth: usize) -> Option<Val> {
        let s = self.s;
        let wrong = self.wrong();
        let add = i64::from(wrong);
        if self.r.chance(4) {
            return Some(self.any_val());
        }
        Some(match v {
            EncodedValue::Byte(x) => Val::Byte(x.wrapping_add(add as i8)),
            EncodedValue::Short(x) => Val::Short(x.wrapping_add(add as i16)),
            EncodedValue::Char(x) => Val::Char((*x as i16).wrapping_add(add as i16)),
            EncodedValue::Int(x) => Val::Int(x.wrapping_add(add as i32)),
            EncodedValue::Long(x) => Val::Long(x.wrapping_add(add)),
            EncodedValue::Float(x) => Val::Float(x + add as f32),
            EncodedValue::Double(x) => Val::Double(x + add as f64),
            EncodedValue::Boolean(x) => Val::Bool(*x != wrong),
            EncodedValue::Null => Val::Null,
            EncodedValue::String(i) => Val::Str(self.text(&utf8(s.item(dex).string(*i))?)),
            EncodedValue::Type(t) if depth < MAX_DEPTH => {
                Val::Class(self.class((dex, *t), depth + 1))
            }
            EncodedValue::Type(t) => Val::Class(self.named((dex, *t))?),
            EncodedValue::Enum(f) if depth < MAX_DEPTH && self.r.chance(40) => {
                Val::Field(self.field((dex, *f), depth + 1))
            }
            EncodedValue::Enum(f) => Val::Field(self.field_ref((dex, *f))?),
            EncodedValue::Method(m) if depth < MAX_DEPTH && self.r.chance(50) => {
                self.warm = true;
                Val::Method(self.method((dex, *m), depth + 1))
            }
            // Only what needs no table, see the module docs.
            EncodedValue::Method(m) => Val::Method(Method {
                name: Some(self.text(&s.method_name((dex, *m))?)),
                declaring: self.named(s.method_class((dex, *m))).map(Box::new),
                ..Default::default()
            }),
            EncodedValue::Array(values) => {
                let all: Vec<_> = values.iter().collect();
                Val::Array(self.list(&all, |g, v| g.val(v, dex, depth)))
            }
            EncodedValue::Annotation(a) if depth < MAX_DEPTH => {
                Val::Annotation(Box::new(self.annotation(a, dex, depth + 1)))
            }
            _ => return None,
        })
    }

    /// A value matcher of any type, also of those the annotations at hand do not have.
    fn any_val(&mut self) -> Val {
        let x = self.r.pick(&[0, 1, -1, 7]);
        match self.r.below(15) {
            0 => Val::Byte(x),
            1 => Val::Short(x.into()),
            2 => Val::Char(x.into()),
            3 => Val::Int(x.into()),
            4 => Val::Long(x.into()),
            5 => Val::Float(x.into()),
            6 => Val::Double(x.into()),
            7 => Val::Str(Str::new("", StringMatchType::Contains)),
            8 => Val::Class(Class::default()),
            9 => Val::Method(Method::default()),
            10 => Val::Field(Field::default()),
            11 => Val::Array(List {
                items: self.r.chance(50).then(Vec::new),
                match_type: self.match_type(),
                count: Some((0, 3)),
            }),
            12 => Val::Annotation(Box::default()),
            13 => Val::Null,
            _ => Val::Bool(x > 0),
        }
    }

    // ---- queries -------------------------------------------------------------------------------

    fn packages(&mut self, class: Ref) -> Vec<String> {
        let mut out = vec![];
        for _ in 0..1 + self.r.below(2) {
            let name = match self.r.chance(70) {
                true => self.s.type_name(class),
                false => {
                    let other = self.r.pick(&self.s.classes);
                    self.s.type_name(other)
                }
            };
            let name = name.unwrap_or_default();
            let parts: Vec<&str> = name.split('.').collect();
            let mut package = parts[..self.r.below(parts.len() + 1)].join(".");
            match self.r.below(25) {
                0 => package = package.to_ascii_uppercase(),
                1 => package = package.replace('.', "/"),
                2 => package.push('x'),
                _ => {}
            }
            out.push(package);
        }
        out
    }

    /// Ids of `at` (mostly) and of others; now and then one that does not exist.
    fn ids(&mut self, at: Ref, all: &[Ref]) -> Vec<i64> {
        let mut out = vec![];
        if self.r.chance(90) {
            out.push(self.s.id(at));
        }
        let n = self.r.pick(&[0, 1, 5, 60]);
        for _ in 0..n {
            out.push(self.s.id(self.r.pick(all)));
        }
        if self.r.chance(8) {
            out.push(self.r.pick(&[-1, i64::MAX, 1 << 40, 0x7fff_0000]));
        }
        let shift = self.r.below(out.len());
        out.rotate_left(shift);
        out
    }

    /// The scope of a query about the class and the member (a method or field).
    fn scope(&mut self, class: Ref, member: Option<(Ref, &[Ref])>) -> Scope {
        let s = self.s;
        Scope {
            search: self.r.chance(15).then(|| self.packages(class)),
            exclude: self.r.chance(10).then(|| match self.r.chance(80) {
                true => {
                    let other = self.r.pick(&s.classes);
                    self.packages(other)
                }
                false => self.packages(class),
            }),
            ignore_case: self.r.chance(20),
            in_classes: self.r.chance(12).then(|| {
                let class = s.definition(class).unwrap_or(class);
                self.ids(class, &s.classes)
            }),
            in_members: member
                .filter(|_| self.r.chance(10))
                .map(|(at, all)| self.ids(at, all)),
            find_first: false,
        }
    }

    /// A class, rather an interesting one.
    fn pick_class(&mut self) -> Ref {
        let s = self.s;
        let rich = match self.r.below(10) {
            0..=3 => &s.annotated_classes,
            4 | 5 => &s.implementors,
            _ => &s.classes,
        };
        self.of(rich, &s.classes)
    }

    fn pick_method(&mut self) -> Ref {
        let s = self.s;
        let rich = match self.r.below(16) {
            0 | 1 => &s.annotated_methods,
            2 => &s.annotated_params,
            3..=5 => &s.stringed,
            6 | 7 => &s.numbered,
            8 | 9 => &s.using_fields,
            10 | 11 => &s.called,
            12..=14 => &s.coded,
            _ => &s.methods,
        };
        self.of(rich, &s.methods)
    }

    fn pick_field(&mut self) -> Ref {
        let s = self.s;
        let rich = match self.r.below(8) {
            0..=2 => &s.annotated_fields,
            3 | 4 => &s.read_fields,
            5 => &s.written_fields,
            _ => &s.fields,
        };
        self.of(rich, &s.fields)
    }

    /// The groups of a batch query, of texts of real methods, and a method of the first one.
    fn batch(&mut self) -> (Vec<Group>, Ref) {
        let s = self.s;
        let first = self.of(&s.stringed, &s.methods);
        let n = self.weighted(&[(30, 1), (30, 2), (25, 4), (12, 8), (3, 40)]);
        let mut groups: Vec<Group> = vec![];
        for i in 0..n {
            let at = match i {
                0 => first,
                _ => self.of(&s.stringed, &s.methods),
            };
            let texts = s.strings(at);
            let key = match self.r.below(12) {
                0 if i > 0 => groups[0].key.clone(),
                1 => String::new(),
                _ => format!("k{}", self.r.below(1000)),
            };
            let strings = match self.r.chance(2) {
                true => vec![],
                false => self.texts(&texts, false),
            };
            groups.push(Group { key, strings });
        }
        (groups, first)
    }

    /// A query: 30% `FindClass`, 35% `FindMethod`, 20% `FindField`, 15% batches.
    pub fn query(&mut self) -> Spec {
        let s = self.s;
        let kind = self.r.below(100);
        let empty = self.r.chance(1);
        let (root, mut scope) = match kind {
            0..=29 => {
                let at = self.pick_class();
                let m = (!empty).then(|| self.class(at, 0));
                (Root::Class(m), self.scope(at, None))
            }
            30..=64 => {
                let at = self.pick_method();
                let m = (!empty).then(|| self.method(at, 0));
                let class = s.method_class(at);
                (Root::Method(m), self.scope(class, Some((at, &s.methods))))
            }
            65..=84 => {
                let at = self.pick_field();
                let m = (!empty).then(|| self.field(at, 0));
                let class = s.field_class(at);
                (Root::Field(m), self.scope(class, Some((at, &s.fields))))
            }
            _ => {
                let (groups, at) = self.batch();
                let class = s.method_class(at);
                match kind < 92 {
                    true => (Root::BatchClass(groups), self.scope(class, None)),
                    false => {
                        let scope = self.scope(class, Some((at, &s.methods)));
                        (Root::BatchMethod(groups), scope)
                    }
                }
            }
        };
        scope.find_first = kind < 85 && self.r.chance(12);
        Spec {
            scope,
            root,
            force_defaults: self.r.chance(10),
            warm: self.warm,
        }
    }
}

#[derive(Clone, Copy)]
enum Logic {
    All,
    Any,
    None,
}

/// The UTF-8 strings in the values of an annotation (also in its arrays and annotations).
fn collect_strings(s: &Sampler, dex: usize, a: &EncodedAnnotation<'_>, out: &mut Vec<String>) {
    let mut values: Vec<EncodedValue<'_>> = a.elements().map(|e| e.value).collect();
    while let Some(value) = values.pop() {
        match value {
            EncodedValue::String(i) => out.extend(utf8(s.item(dex).string(i))),
            EncodedValue::Array(inner) => values.extend(inner.iter()),
            EncodedValue::Annotation(inner) => collect_strings(s, dex, &inner, out),
            _ => {}
        }
    }
}
