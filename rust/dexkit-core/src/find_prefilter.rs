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

//! The composite `using_strings` prefilter of the find queries: a port of
//! `Core/dexkit/using_strings_prefilter.cpp`.
//!
//! A root matcher that has a composite somewhere (`HasComposite`) is preceded by a check of
//! the strings its root, `all_of` and `any_of` class / method matchers ask for. It is *not*
//! a pure optimization, so it must be ported: a `using_strings` list is a mask of its
//! distinct `(text, match type, ignore_case)` atoms, all of which must be hit, while the
//! matcher (`crate::matcher::using::UsingStrings`) merges the entries sharing a text. A list that
//! repeats a text under another type or case flag is therefore stricter here, and C++ drops
//! entities its own matcher accepts. `none_of` and nested matchers on other entities take
//! no part.

use std::ops::ControlFlow;

use flatbuffers::Follow;

use crate::matcher::Vec_;
use crate::schema::{ClassMatcher, MethodMatcher, StringMatchType, StringMatcher};
use crate::string_match::{normalize_similar_regex, StringPredicate};
use crate::DexItem;

/// Most atoms a plan holds (one bit each); later ones are not constrained.
const MAX_ATOMS: usize = 64;

struct Atom {
    value: Vec<u8>,
    match_type: StringMatchType,
    ignore_case: bool,
    /// `None` for the empty `Equal` atom, which the empty string hits.
    predicate: Option<StringPredicate<'static>>,
}

enum Node {
    Group(u64),
    AllOf(Vec<Node>),
    AnyOf(Vec<Node>),
}

impl Node {
    fn eval(&self, bits: u64) -> bool {
        match self {
            Node::Group(mask) => bits & mask == *mask,
            Node::AllOf(nodes) => nodes.iter().all(|n| n.eval(bits)),
            Node::AnyOf(nodes) => nodes.iter().any(|n| n.eval(bits)),
        }
    }
}

/// What the prefilter reads of a class or method matcher.
trait Strings<'a>: Sized {
    fn using_strings(&self) -> Option<Vec_<'a, StringMatcher<'a>>>;
    fn all_of(&self) -> Vec<Self>;
    fn any_of(&self) -> Vec<Self>;
}

macro_rules! strings_impl {
    ($ty:ident) => {
        impl<'a> Strings<'a> for $ty<'a> {
            fn using_strings(&self) -> Option<Vec_<'a, StringMatcher<'a>>> {
                $ty::using_strings(self)
            }
            fn all_of(&self) -> Vec<Self> {
                list($ty::all_of(self))
            }
            fn any_of(&self) -> Vec<Self> {
                list($ty::any_of(self))
            }
        }
    };
}

fn list<'a, T: Follow<'a, Inner = T> + 'a>(v: Option<Vec_<'a, T>>) -> Vec<T> {
    v.into_iter().flatten().collect()
}

strings_impl!(ClassMatcher);
strings_impl!(MethodMatcher);

/// `UsingStringsPrefilterPlan`.
pub(crate) struct StringsPrefilter {
    atoms: Vec<Atom>,
    root: Node,
}

impl StringsPrefilter {
    pub(crate) fn for_class(m: ClassMatcher<'_>) -> Option<Self> {
        Self::build(m)
    }

    pub(crate) fn for_method(m: MethodMatcher<'_>) -> Option<Self> {
        Self::build(m)
    }

    /// `BuildUsingStringsPrefilterPlan` of a matcher known to be composite; `None` when it
    /// is not `enabled`.
    fn build<'a, M: Strings<'a>>(m: M) -> Option<Self> {
        let mut atoms = Vec::new();
        let root = node(&mut atoms, m)?;
        Some(StringsPrefilter { atoms, root })
    }

    /// `MayMatchMethodUsingStringsPrefilter`.
    pub(crate) fn may_match_method(&self, item: &DexItem, method_idx: u32) -> bool {
        self.may_match(|visit| visit_method(item, method_idx, visit))
    }

    /// `MayMatchClassUsingStringsPrefilter` of a class `item` defines (the only classes the
    /// find queries ask for).
    pub(crate) fn may_match_class(&self, item: &DexItem, type_idx: u32) -> bool {
        item.is_type_defined(type_idx)
            && self.may_match(|visit| {
                item.class_method_ids(type_idx)
                    .iter()
                    .try_for_each(|&method| visit_method(item, method, visit))
            })
    }

    fn may_match(
        &self,
        each: impl FnOnce(&mut dyn FnMut(&[u8]) -> ControlFlow<()>) -> ControlFlow<()>,
    ) -> bool {
        let mut bits = 0u64;
        let mut has_empty = false;
        let mut visit = |s: &[u8]| {
            has_empty |= s.is_empty();
            for (i, atom) in self.atoms.iter().enumerate() {
                let bit = 1 << i;
                if bits & bit == 0 && atom.predicate.as_ref().is_some_and(|p| p.matches(s)) {
                    bits |= bit;
                }
            }
            match self.root.eval(bits) {
                true => ControlFlow::Break(()),
                false => ControlFlow::Continue(()),
            }
        };
        if each(&mut visit).is_break() {
            return true;
        }
        if has_empty {
            for (i, atom) in self.atoms.iter().enumerate() {
                bits |= u64::from(atom.predicate.is_none()) << i;
            }
        }
        self.root.eval(bits)
    }
}

/// The strings of a method, in instruction order.
fn visit_method(
    item: &DexItem,
    method_idx: u32,
    visit: &mut dyn FnMut(&[u8]) -> ControlFlow<()>,
) -> ControlFlow<()> {
    match item.method_using_strings() {
        Some(table) => table
            .get(method_idx as usize)
            .iter()
            .try_for_each(|&id| visit(item.string(id))),
        None => item
            .method_using_string_ids(method_idx)
            .into_iter()
            .try_for_each(|id| visit(item.string(id))),
    }
}

/// `TryAddPrefilterAtomBit`: the bit of the atom, 0 when it is not constrained (no value, an
/// empty text other than `Equal`, or no bit left).
fn atom_bit(
    atoms: &mut Vec<Atom>,
    value: Option<&str>,
    ty: StringMatchType,
    ignore_case: bool,
) -> u64 {
    let Some(value) = value else { return 0 };
    let (value, match_type) = normalize_similar_regex(value.as_bytes(), ty);
    if value.is_empty() && match_type != StringMatchType::Equal {
        return 0;
    }
    let known = atoms.iter().position(|a| {
        a.match_type == match_type && a.ignore_case == ignore_case && a.value == value
    });
    if let Some(i) = known {
        return 1 << i;
    }
    if atoms.len() >= MAX_ATOMS {
        return 0;
    }
    atoms.push(Atom {
        value: value.to_vec(),
        match_type,
        ignore_case,
        predicate: (!value.is_empty())
            .then(|| StringPredicate::new(value, match_type, ignore_case).into_owned()),
    });
    1 << (atoms.len() - 1)
}

/// `BuildUsingStringsPrefilterNode`: `None` when the matcher constrains nothing. Its depth is
/// bounded by the analysis every query passes first.
fn node<'a, M: Strings<'a>>(atoms: &mut Vec<Atom>, m: M) -> Option<Node> {
    let mut conjuncts = Vec::new();
    let mask = m.using_strings().into_iter().flatten().fold(0, |mask, s| {
        mask | atom_bit(atoms, s.value(), s.match_type(), s.ignore_case())
    });
    if mask != 0 {
        conjuncts.push(Node::Group(mask));
    }
    conjuncts.extend(m.all_of().into_iter().filter_map(|c| node(atoms, c)));
    let any_of = m.any_of();
    if !any_of.is_empty() {
        // An alternative that constrains nothing makes the whole `any_of` unconstrained;
        // like C++, the ones before it keep their atoms.
        let disjuncts: Option<Vec<Node>> = any_of.into_iter().map(|c| node(atoms, c)).collect();
        conjuncts.extend(disjuncts.map(Node::AnyOf));
    }
    match conjuncts.len() {
        0 => None,
        1 => conjuncts.pop(),
        _ => Some(Node::AllOf(conjuncts)),
    }
}
