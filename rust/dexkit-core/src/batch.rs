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

//! The batch queries: a port of `DexKit::BatchFindClassUsingStrings` /
//! `BatchFindMethodUsingStrings` (`Core/dexkit/dexkit.cpp`) and of
//! `Core/dexkit/dex_item_batch_find.cpp`.
//!
//! A query is a list of groups, each a union key and the texts a class or method must use. The
//! groups become one keyword map (`BuildBatchFindKeywordsMap`), whose merge rules are part of
//! the result:
//!
//! - groups with the same key are one group that needs the texts of all of them;
//! - a text has one match type for the whole query, that of the last matcher with the text
//!   (`SimilarRegex` resolved), while every matcher keeps its own `ignore_case`. Texts that
//!   differ in case are different texts;
//! - a group without texts takes no part and has no rows, unless no group has any: then every
//!   class with methods, or every method with code, is a row of every group, once per group of
//!   that key. (C++ reaches `IsStringMatched` in that mode only for composite string matchers,
//!   which the schema does not have.)
//!
//! Every dex is one task. Without any filter it answers through its inverted string index
//! ([`DexItem::build_string_candidate_groups`]), else, or when the bitmaps would exceed the
//! budget, it runs the keyword automaton over the strings of each class or method that passes
//! the filters. Both give the same rows, in type order and, within a type, in the order of its
//! methods. The result has one item per distinct key, in byte order, with the rows of every dex
//! in ascending id; nothing is deduplicated by descriptor.
//!
//! What C++ dereferences unchecked is an error here (R27): a query without matchers, a group
//! without a key, a matcher without a value. A group without a list of texts is a group with
//! an empty one, which is how `MatchUsingStringGroup` reads it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use flatbuffers::{FlatBufferBuilder, ForwardsUOffset, Vector, WIPOffset};
use hashbrown::{HashMap, HashSet};

use crate::dex_item::DexItem;
use crate::dexkit::{DexKit, QueryGuard};
use crate::exec::run_all;
use crate::find::{finish, id_sets, FindError, IdSets, Ids, PackageFilter, Packages};
use crate::flags::K_USING_STRING;
use crate::index::inverted_string::Bits;
use crate::index::keyword_trie::KeywordTrie;
use crate::index::negative_memo::{NegativeStringMemo, StringMemoBudget};
use crate::matcher::next_query_id;
use crate::results::{class_meta, method_meta};
use crate::scheduler::QueryPriority;
use crate::schema::*;
use crate::string_match::normalize_similar_regex;
use crate::trace::{QueryKind, QueryTrace};

type Matchers<'q> = Option<Vector<'q, ForwardsUOffset<BatchUsingStringsMatcher<'q>>>>;

/// `BuildBatchFindKeywordsMap` and the automaton over its keywords, built once per query.
struct Keywords<'q> {
    trie: KeywordTrie,
    /// `keywords_map`: the texts of every group that has some.
    groups: BTreeMap<&'q [u8], BTreeSet<&'q [u8]>>,
    /// `match_type_map`.
    types: HashMap<&'q [u8], StringMatchType>,
    /// The scan's form of the above, with the distinct texts numbered: the number of each
    /// keyword of the trie, the type of each text, the number of the empty text, and the group
    /// of the result and the texts of each entry of `groups`.
    text_of: Vec<usize>,
    text_types: Vec<StringMatchType>,
    empty_text: Option<usize>,
    required: Vec<(usize, Vec<usize>)>,
}

/// The groups of a query.
struct Plan<'q> {
    /// The distinct union keys (`find_result_map`), in byte order. A group of the result is a
    /// position here.
    keys: Vec<&'q str>,
    search: Search<'q>,
}

enum Search<'q> {
    Keywords(Box<Keywords<'q>>),
    /// No group has a text (`keywords_map.empty()`): every entity is a row of each of these.
    All(Vec<usize>),
}

impl<'q> Plan<'q> {
    fn new(matchers: Matchers<'q>) -> Result<Self, FindError> {
        let matchers = matchers.ok_or(FindError::Missing("matchers"))?;
        let mut keyed = Vec::with_capacity(matchers.len());
        let mut groups: BTreeMap<&[u8], BTreeSet<&[u8]>> = BTreeMap::new();
        let mut types: HashMap<&[u8], StringMatchType> = HashMap::new();
        let mut keywords = Vec::new();
        for m in matchers {
            let key = m.union_key().ok_or(FindError::Missing("union_key"))?;
            keyed.push(key);
            for s in m.using_strings().into_iter().flatten() {
                let value = s.value().ok_or(FindError::Missing("value"))?;
                let (text, ty) = normalize_similar_regex(value.as_bytes(), s.match_type());
                groups.entry(key.as_bytes()).or_default().insert(text);
                keywords.push((text, s.ignore_case()));
                types.insert(text, ty);
            }
        }
        let keys: Vec<&str> = BTreeSet::from_iter(keyed.iter().copied())
            .into_iter()
            .collect();
        let numbers: HashMap<&[u8], usize> = keys.iter().map(|k| k.as_bytes()).zip(0..).collect();
        if groups.is_empty() {
            let all = keyed.iter().map(|k| numbers[k.as_bytes()]).collect();
            let search = Search::All(all);
            return Ok(Plan { keys, search });
        }
        let trie = KeywordTrie::new(&keywords).ok_or(FindError::TooManyKeywords)?;
        let mut text_types = Vec::with_capacity(types.len());
        let mut texts: HashMap<&[u8], usize> = HashMap::with_capacity(types.len());
        for (&text, &ty) in &types {
            texts.insert(text, text_types.len());
            text_types.push(ty);
        }
        let search = Search::Keywords(Box::new(Keywords {
            text_of: keywords.iter().map(|(text, _)| texts[text]).collect(),
            empty_text: texts.get(&b""[..]).copied(),
            required: groups
                .iter()
                .map(|(key, required)| (numbers[key], required.iter().map(|t| texts[t]).collect()))
                .collect(),
            trie,
            groups,
            types,
            text_types,
        }));
        Ok(Plan { keys, search })
    }
}

/// The filters of a query.
struct Filter {
    packages: PackageFilter,
    in_classes: Option<IdSets>,
    in_methods: Option<IdSets>,
}

impl Filter {
    fn new(
        search: Packages<'_>,
        exclude: Packages<'_>,
        ignore_case: bool,
        in_classes: Ids<'_>,
        in_methods: Ids<'_>,
    ) -> Self {
        Filter {
            packages: PackageFilter::new(search, exclude, ignore_case),
            in_classes: id_sets(in_classes),
            in_methods: id_sets(in_methods),
        }
    }

    /// Whether the query restricts nothing. A list that is there but empty counts as a filter,
    /// like in C++.
    fn is_empty(&self) -> bool {
        !self.packages.any() && self.in_classes.is_none() && self.in_methods.is_none()
    }

    /// The types of `item` to search, in order: with methods, in the class set and packages.
    fn types<'i>(&'i self, item: &'i DexItem) -> impl Iterator<Item = u32> + 'i {
        let in_classes = slice(&self.in_classes, item);
        (0..item.type_count() as u32).filter(move |&t| {
            !item.class_method_ids(t).is_empty()
                && in_classes.accepts(t)
                && self.packages.accepts(item.type_name(t))
        })
    }
}

/// The slice of an id set for one dex.
enum Slice<'s> {
    Any,
    In(Option<&'s HashSet<u32>>),
}

fn slice<'s>(sets: &'s Option<IdSets>, item: &DexItem) -> Slice<'s> {
    match sets {
        None => Slice::Any,
        Some(sets) => Slice::In(sets.get(&u32::from(item.id()))),
    }
}

impl Slice<'_> {
    fn accepts(&self, id: u32) -> bool {
        match self {
            Slice::Any => true,
            Slice::In(set) => set.is_some_and(|s| s.contains(&id)),
        }
    }
}

/// The scan of a dex: the texts the strings of one entity hit (`search_set`).
struct Scan<'a, 'b> {
    keywords: &'a Keywords<'a>,
    item: &'a DexItem,
    memo: NegativeStringMemo<'b>,
    hit: Vec<bool>,
    /// The texts hit, to reset `hit`.
    hits: Vec<usize>,
}

impl<'a, 'b> Scan<'a, 'b> {
    fn new(keywords: &'a Keywords<'a>, item: &'a DexItem, budget: &'b StringMemoBudget) -> Self {
        Scan {
            keywords,
            item,
            memo: NegativeStringMemo::new(budget, item.string_count()),
            hit: vec![false; keywords.text_types.len()],
            hits: Vec::new(),
        }
    }

    /// Adds the strings of method `idx` to the entity.
    fn add_method(&mut self, idx: u32) {
        let Scan {
            keywords,
            item,
            memo,
            hit,
            hits,
        } = self;
        let mut record = |text: usize| {
            if !hit[text] {
                hit[text] = true;
                hits.push(text);
            }
        };
        let strings = item
            .method_using_strings()
            .map_or(&[][..], |t| t.get(idx as usize));
        for &id in strings {
            if id == item.empty_string_id() {
                keywords.empty_text.iter().for_each(|&t| record(t));
            }
            if memo.contains(id) {
                continue;
            }
            let string = item.string(id);
            let mut any = false;
            keywords.trie.parse_text(string, |h| {
                any = true;
                let text = keywords.text_of[h.keyword];
                if h.satisfies(keywords.text_types[text], string.len()) {
                    record(text);
                }
            });
            if !any {
                memo.record_empty(id);
            }
        }
    }

    /// Ends the entity: calls `group` for each group whose texts were all hit. An entity that
    /// hit nothing is in no group.
    fn finish_entity(&mut self, mut group: impl FnMut(usize)) {
        if self.hits.is_empty() {
            return;
        }
        for (g, texts) in &self.keywords.required {
            if texts.iter().all(|&t| self.hit[t]) {
                group(*g);
            }
        }
        for text in self.hits.drain(..) {
            self.hit[text] = false;
        }
    }
}

/// The candidates of each group from the inverted index, when the query has no filter and the
/// bitmaps fit (`BuildStringCandidateGroups`).
fn candidates(
    keywords: &Keywords<'_>,
    item: &DexItem,
    filter: &Filter,
    classes: bool,
) -> Option<Vec<(usize, Bits)>> {
    if !filter.is_empty() {
        return None;
    }
    let groups = item.build_string_candidate_groups(
        &keywords.trie,
        &keywords.groups,
        &keywords.types,
        classes,
    )?;
    let numbers = keywords.required.iter().map(|(g, _)| *g);
    Some(numbers.zip(groups.into_iter().map(|g| g.1)).collect())
}

/// The union of the candidates of every group.
fn union(candidates: &[(usize, Bits)], count: usize) -> Bits {
    let mut any = Bits::new(count);
    for (_, bits) in candidates {
        any.or(bits);
    }
    any
}

/// The rows of one dex: the matched ids per group.
type Rows = Vec<Vec<u32>>;

/// `DexItem::BatchFindClassUsingStrings`.
fn classes_of_dex(
    plan: &Plan<'_>,
    item: &DexItem,
    filter: &Filter,
    budget: &StringMemoBudget,
) -> Rows {
    let mut rows = vec![Vec::new(); plan.keys.len()];
    let types = filter.types(item);
    match &plan.search {
        Search::All(groups) => {
            for t in types {
                groups.iter().for_each(|&g| rows[g].push(t));
            }
        }
        Search::Keywords(keywords) => match candidates(keywords, item, filter, true) {
            Some(candidates) => {
                let any = union(&candidates, item.type_count());
                for t in types.filter(|&t| any.has(t as usize)) {
                    for (g, bits) in &candidates {
                        if bits.has(t as usize) {
                            rows[*g].push(t);
                        }
                    }
                }
            }
            None => {
                let mut scan = Scan::new(keywords, item, budget);
                for t in types {
                    for &m in item.class_method_ids(t) {
                        scan.add_method(m);
                    }
                    scan.finish_entity(|g| rows[g].push(t));
                }
            }
        },
    }
    rows
}

/// `DexItem::BatchFindMethodUsingStrings`.
fn methods_of_dex(
    plan: &Plan<'_>,
    item: &DexItem,
    filter: &Filter,
    budget: &StringMemoBudget,
) -> Rows {
    let mut rows = vec![Vec::new(); plan.keys.len()];
    let in_methods = slice(&filter.in_methods, item);
    let methods = filter
        .types(item)
        .flat_map(|t| item.class_method_ids(t).iter().copied())
        .filter(|&m| in_methods.accepts(m) && item.method_code_off(m) != 0);
    match &plan.search {
        Search::All(groups) => {
            for m in methods {
                groups.iter().for_each(|&g| rows[g].push(m));
            }
        }
        Search::Keywords(keywords) => match candidates(keywords, item, filter, false) {
            Some(candidates) => {
                let any = union(&candidates, item.dex().method_count());
                for m in methods.filter(|&m| any.has(m as usize)) {
                    for (g, bits) in &candidates {
                        if bits.has(m as usize) {
                            rows[*g].push(m);
                        }
                    }
                }
            }
            None => {
                let mut scan = Scan::new(keywords, item, budget);
                for m in methods {
                    scan.add_method(m);
                    scan.finish_entity(|g| rows[g].push(m));
                }
            }
        },
    }
    rows
}

/// Runs `search` on every dex. The rows of each group: `(position of the dex, id)`.
fn run(
    guard: &QueryGuard<'_>,
    plan: &Plan<'_>,
    filter: &Filter,
    trace: &QueryTrace,
    search: fn(&Plan<'_>, &DexItem, &Filter, &StringMemoBudget) -> Rows,
) -> Vec<Vec<(usize, u32)>> {
    let budget = StringMemoBudget::default();
    let budget = &budget;
    let tasks = guard
        .items()
        .iter()
        .map(|item: &Arc<DexItem>| {
            trace.task_submitted();
            move || trace.run_task(|| search(plan, item, filter, budget))
        })
        .collect();
    let mut merged = vec![Vec::new(); plan.keys.len()];
    trace.preprocess_completed();
    let exec = guard.traced_executor(next_query_id(), QueryPriority::Normal, trace);
    for (dex, rows) in run_all(&*exec, tasks).into_iter().enumerate() {
        for (group, ids) in merged.iter_mut().zip(rows) {
            group.extend(ids.into_iter().map(|id| (dex, id)));
        }
    }
    trace.workers_completed();
    merged
}

impl DexKit {
    /// `BatchFindClassUsingStrings`: a `BatchClassMetaArrayHolder` with one item per union key.
    pub fn batch_find_class_using_strings(
        &self,
        q: BatchFindClassUsingStrings<'_>,
    ) -> Result<Vec<u8>, FindError> {
        let trace = QueryTrace::begin(self);
        let plan = Plan::new(q.matchers())?;
        let filter = Filter::new(
            q.search_packages(),
            q.exclude_packages(),
            q.ignore_packages_case(),
            q.in_classes(),
            None,
        );
        let guard = self.enter_query(K_USING_STRING);
        let found = run(&guard, &plan, &filter, &trace, classes_of_dex);
        let mut b = FlatBufferBuilder::new();
        let mut items: Vec<WIPOffset<_>> = Vec::with_capacity(found.len());
        for (key, rows) in plan.keys.iter().zip(found) {
            let rows: Vec<_> = rows
                .into_iter()
                .map(|(dex, id)| class_meta(&mut b, guard.dexes(), &guard.items()[dex], id))
                .collect();
            let args = BatchClassMetaArgs {
                union_key: Some(b.create_string(key)),
                classes: Some(b.create_vector(&rows)),
            };
            items.push(BatchClassMeta::create(&mut b, &args));
        }
        let items = Some(b.create_vector(&items));
        let root =
            BatchClassMetaArrayHolder::create(&mut b, &BatchClassMetaArrayHolderArgs { items });
        let bytes = finish(b, root);
        trace.complete(
            self,
            QueryKind::BatchFindClassUsingStrings,
            QueryPriority::Normal,
        );
        Ok(bytes)
    }

    /// `BatchFindMethodUsingStrings`: a `BatchMethodMetaArrayHolder` with one item per union
    /// key.
    pub fn batch_find_method_using_strings(
        &self,
        q: BatchFindMethodUsingStrings<'_>,
    ) -> Result<Vec<u8>, FindError> {
        let trace = QueryTrace::begin(self);
        let plan = Plan::new(q.matchers())?;
        let filter = Filter::new(
            q.search_packages(),
            q.exclude_packages(),
            q.ignore_packages_case(),
            q.in_classes(),
            q.in_methods(),
        );
        let guard = self.enter_query(K_USING_STRING);
        let found = run(&guard, &plan, &filter, &trace, methods_of_dex);
        let mut b = FlatBufferBuilder::new();
        let mut items: Vec<WIPOffset<_>> = Vec::with_capacity(found.len());
        for (key, rows) in plan.keys.iter().zip(found) {
            let rows: Vec<_> = rows
                .into_iter()
                .map(|(dex, id)| method_meta(&mut b, guard.dexes(), &guard.items()[dex], id))
                .collect();
            let args = BatchMethodMetaArgs {
                union_key: Some(b.create_string(key)),
                methods: Some(b.create_vector(&rows)),
            };
            items.push(BatchMethodMeta::create(&mut b, &args));
        }
        let items = Some(b.create_vector(&items));
        let root =
            BatchMethodMetaArrayHolder::create(&mut b, &BatchMethodMetaArrayHolderArgs { items });
        let bytes = finish(b, root);
        trace.complete(
            self,
            QueryKind::BatchFindMethodUsingStrings,
            QueryPriority::Normal,
        );
        Ok(bytes)
    }
}
