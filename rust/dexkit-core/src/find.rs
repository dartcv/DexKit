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

//! The find queries: a port of `DexKit::FindClass` / `FindMethod` / `FindField`
//! (`Core/dexkit/dexkit.cpp`) and of `DexItem::FindClass` / `FindMethod` / `FindField`
//! (`Core/dexkit/dex_item_find.cpp`).
//!
//! A query is analysed (init flags, declared classes), entered, and then either takes the
//! declared-class fast path (a root class name `Equal`, case sensitive, of a class some dex
//! defines: only that class, or its members, are matched, in the dex that defines it) or is
//! split into tasks: per dex in ascending id, batches of `BATCH_SIZE / 2` class_defs or
//! `BATCH_SIZE` method / field ids, skipping a dex that misses a declared class. The task
//! results are concatenated in submission order, so the result order is per dex, then per
//! index, whatever runs the tasks. Methods and fields are deduplicated by descriptor (a class
//! defined in two dex files yields its members once, from the lower dex id); classes are not.
//!
//! `find_first` turns on early exit, and returns the first match in submission order (what
//! C++ returns on one thread) whatever runs the tasks (R38): a task stops at its own first
//! match, and a task stops or never starts only once a task submitted *before* it matched
//! ([`EarlyExit`]). So every task up to the first one with a match runs to its end, and the
//! first non-empty batch is that one's. C++ stops all tasks at any match, and so may return a
//! later one on several threads.
//!
//! Without `find_first`, a dex may narrow the root matcher's `using_strings` through its
//! inverted string index (`PlanRootStringCandidates`, see
//! [`DexItem::plan_root_string_candidates`]): such a dex runs as one task over the
//! candidates, in index order, and a candidate set that proves the whole list answers it
//! (`MatchScope`, [`MatchCtx::with_root_strings`]). The prefilter only skips entities that
//! cannot match, so results are the same with it off ([`DexKit::set_root_string_prefilter`]).
//!
//! A root matcher with a composite somewhere is preceded by the composite `using_strings`
//! prefilter ([`crate::find_prefilter`]), which does change results and applies with and
//! without the index and `find_first`.

use flatbuffers::{FlatBufferBuilder, ForwardsUOffset, Vector};
use hashbrown::hash_table::Entry;
use hashbrown::{DefaultHashBuilder, HashMap, HashSet, HashTable};
use std::hash::BuildHasher;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use thiserror::Error;

use crate::analyze::{analyze_find_class, analyze_find_field, analyze_find_method, AnalyzeError};
use crate::dex_item::DexItem;
use crate::dexkit::{DexKit, Dexes};
use crate::exec::{run_all, Executor};
use crate::find_prefilter::StringsPrefilter;
use crate::index::inverted_string::{QueryPlan, Route};
use crate::index::package_trie::PackageTrie;
use crate::matcher::class::{class_matches, name_to_descriptor};
use crate::matcher::field::field_matches;
use crate::matcher::method::method_matches;
use crate::matcher::{
    next_query_id, with_worker_cache, MatchCtx, MatchError, RootStrings, WorkerCacheGuard,
};
use crate::method_rows::{MethodRows, Row};
use crate::results::{class_meta, field_descriptor, field_meta};
use crate::scheduler::QueryPriority;
use crate::schema::*;
use crate::string_match::string_matches;
use crate::trace::{QueryKind, QueryTrace};

/// `BATCH_SIZE`: method and field ids per task; classes take half as many class_defs.
pub const BATCH_SIZE: usize = 1000;

/// Why a find or batch query was rejected: a malformed query (thrown as
/// `IllegalArgumentException`).
#[derive(Debug, Error)]
pub enum FindError {
    #[error(transparent)]
    Analyze(#[from] AnalyzeError),
    #[error(transparent)]
    Match(#[from] MatchError),
    /// A batch query without a field C++ dereferences unchecked (R27).
    #[error("{0} must be specified")]
    Missing(&'static str),
    /// More keywords than any automaton can hold.
    #[error("too many keywords")]
    TooManyKeywords,
}

pub(crate) type Ids<'a> = Option<Vector<'a, i64>>;
pub(crate) type Packages<'a> = Option<Vector<'a, ForwardsUOffset<&'a str>>>;

/// Ids by dex id.
pub(crate) type IdSets = HashMap<u32, HashSet<u32>>;

/// `dex_class_map` / `dex_method_map` / `dex_field_map`: the encoded ids of `in_classes`,
/// `in_methods` or `in_fields` by dex id (`encode_idx >> 32`, `encode_idx & UINT32_MAX`).
/// `None` when the query has no such list.
pub(crate) fn id_sets(ids: Ids<'_>) -> Option<IdSets> {
    let ids = ids?;
    let mut sets = IdSets::new();
    for id in ids {
        sets.entry((id >> 32) as u32).or_default().insert(id as u32);
    }
    Some(sets)
}

/// `BuildPackagesMatchTrie`: `a.b` becomes `La/b/`, searched packages white, excluded black.
fn package_trie(search: Packages<'_>, exclude: Packages<'_>, ignore_case: bool) -> PackageTrie {
    let mut trie = PackageTrie::new();
    for (packages, is_white) in [(search, true), (exclude, false)] {
        for package in packages.into_iter().flatten() {
            let mut p: Vec<u8> = package
                .bytes()
                .map(|c| if c == b'.' { b'/' } else { c })
                .collect();
            if p.first() != Some(&b'L') {
                p.insert(0, b'L');
            }
            if p.last() != Some(&b'/') {
                p.push(b'/');
            }
            trie.insert(&p, is_white, ignore_case);
        }
    }
    trie
}

/// The search and exclude packages of a query.
pub(crate) struct PackageFilter {
    trie: PackageTrie,
    search: bool,
    exclude: bool,
    ignore_case: bool,
}

impl PackageFilter {
    pub(crate) fn new(search: Packages<'_>, exclude: Packages<'_>, ignore_case: bool) -> Self {
        PackageFilter {
            trie: package_trie(search, exclude, ignore_case),
            search: search.is_some(),
            exclude: exclude.is_some(),
            ignore_case,
        }
    }

    /// Whether the query has a package list, even an empty one.
    pub(crate) fn any(&self) -> bool {
        self.search || self.exclude
    }

    /// Whether a class `desc` passes: in no excluded package, and in a searched one if asked.
    pub(crate) fn accepts(&self, desc: &[u8]) -> bool {
        if !self.any() {
            return true;
        }
        let hit = self.trie.matches(desc, self.ignore_case);
        !(self.exclude && hit.excluded) && !(self.search && !hit.included)
    }
}

/// `NormalizeDeclaredClassLookupName`: a descriptor, a primitive descriptor or the empty
/// name as is, any other name as a descriptor.
fn declared_lookup_name(name: &[u8]) -> Vec<u8> {
    let primitive = name.len() == 1 && b"ZBCSIJFDV".contains(&name[0]);
    if name.is_empty() || name[0] == b'L' || name[0] == b'[' || primitive {
        name.to_vec()
    } else {
        name_to_descriptor(name, true, true)
    }
}

/// The early exit state of a query (`EnableEarlyExit` / `RequestEarlyExit` / `ShouldEarlyExit`,
/// ordered). Tasks are numbered in submission order, across dex files.
struct EarlyExit {
    enabled: bool,
    /// The lowest task that matched, `usize::MAX` if none did.
    lowest_match: AtomicUsize,
}

impl EarlyExit {
    fn new(enabled: bool) -> Self {
        EarlyExit {
            enabled,
            lowest_match: AtomicUsize::new(usize::MAX),
        }
    }

    /// Whether the result of `task` can no longer matter: an earlier task matched.
    fn should_exit(&self, task: usize) -> bool {
        self.enabled && self.lowest_match.load(Ordering::Acquire) < task
    }

    /// The priority of the query (`ConfigureFindFirstQuery`).
    fn priority(&self) -> QueryPriority {
        match self.enabled {
            true => QueryPriority::LatencySensitive,
            false => QueryPriority::Normal,
        }
    }

    /// Records that `task` matched.
    fn request(&self, task: usize) {
        self.lowest_match.fetch_min(task, Ordering::AcqRel);
    }
}

/// What every task of one query shares.
struct Cx<'q> {
    dexes: &'q Dexes,
    /// The query buffer the worker caches are bound to.
    buf: &'q [u8],
    query_id: u64,
    early: EarlyExit,
    packages: PackageFilter,
    in_classes: Option<IdSets>,
    in_members: Option<IdSets>,
    empty: HashSet<u32>,
    /// `Get{Class,Method}UsingStringsPrefilterPlan` of the root matcher.
    prefilter: Option<StringsPrefilter>,
}

/// The scope of one dex: its slices of the id sets and the package filter.
#[derive(Clone, Copy)]
struct Scope<'q> {
    cx: &'q Cx<'q>,
    in_classes: Option<&'q HashSet<u32>>,
    in_members: Option<&'q HashSet<u32>>,
}

impl<'q> Cx<'q> {
    fn scope(&'q self, item: &DexItem) -> Scope<'q> {
        let dex = u32::from(item.id());
        let slice =
            |sets: &'q Option<IdSets>| sets.as_ref().map(|s| s.get(&dex).unwrap_or(&self.empty));
        Scope {
            cx: self,
            in_classes: slice(&self.in_classes),
            in_members: slice(&self.in_members),
        }
    }

    /// Whether the composite `using_strings` prefilter lets an entity through.
    fn strings_may_match(&self, test: impl FnOnce(&StringsPrefilter) -> bool) -> bool {
        self.prefilter.as_ref().is_none_or(test)
    }

    fn has_packages(&self) -> bool {
        self.packages.any()
    }

    /// `ScanFindRange` / `ScanFindItems`: `try_match` on every id. With early exit, `task`
    /// stops after its first match, and before any id once an earlier task matched.
    fn scan(
        &self,
        task: usize,
        ids: impl IntoIterator<Item = u32>,
        mut try_match: impl FnMut(u32) -> Result<bool, MatchError>,
    ) -> Result<(), MatchError> {
        for id in ids {
            if self.early.should_exit(task) {
                break;
            }
            if try_match(id)? && self.early.enabled {
                self.early.request(task);
                break;
            }
        }
        Ok(())
    }
}

impl Scope<'_> {
    /// The package filter on the declaring type `type_idx` of `item`.
    fn packages_ok(&self, item: &DexItem, type_idx: u32) -> bool {
        !self.cx.has_packages() || self.cx.packages.accepts(item.type_name(type_idx))
    }

    fn class_ok(&self, type_idx: u32) -> bool {
        self.in_classes.is_none_or(|s| s.contains(&type_idx))
    }

    fn member_ok(&self, idx: u32) -> bool {
        self.in_members.is_none_or(|s| s.contains(&idx))
    }
}

/// The result of one task: matched ids of its dex.
struct Batch(Result<Vec<u32>, MatchError>);

/// The batches of a query, in submission order, with the dex each searched.
struct Found {
    /// `(position of the dex in the entered items, idx)`.
    rows: Vec<(usize, u32)>,
}

/// Runs `tasks` and concatenates their results in order. Each task is given its number (its
/// position in `tasks`). With early exit a task is skipped once an earlier one matched, and
/// only the first non-empty batch is kept.
fn gather<F>(
    cx: &Cx<'_>,
    exec: &dyn Executor,
    trace: &QueryTrace,
    tasks: Vec<(usize, F)>,
    found: &mut Found,
) -> Result<(), MatchError>
where
    F: FnOnce(usize) -> Batch + Send,
{
    let mut dexes = Vec::with_capacity(tasks.len());
    let mut jobs = Vec::with_capacity(tasks.len());
    for (number, (dex, task)) in tasks.into_iter().enumerate() {
        dexes.push(dex);
        jobs.push(move || match cx.early.should_exit(number) {
            true => Batch(Ok(Vec::new())),
            false => trace.run_task(|| task(number)),
        });
        trace.task_submitted();
    }
    for (dex, Batch(batch)) in dexes.into_iter().zip(run_all(exec, jobs)) {
        let ids = batch?;
        if ids.is_empty() {
            continue;
        }
        found.rows.extend(ids.into_iter().map(|idx| (dex, idx)));
        if cx.early.enabled {
            break;
        }
    }
    Ok(())
}

/// The task layout of a dex: `(split_count, slice_size)` over `count` entities.
fn split(count: usize, slice: usize, plan: &QueryPlan) -> (usize, usize) {
    if plan.route == Route::Empty {
        (0, 0)
    } else if plan.admitted() {
        (1, count)
    } else {
        (count.div_ceil(slice), slice)
    }
}

/// `CheckAllTypeNamesDeclared`.
fn declares_all(item: &DexItem, names: &[String]) -> bool {
    names.iter().all(|n| {
        item.type_idx(&name_to_descriptor(n.as_bytes(), true, true))
            .is_some()
    })
}

/// What the candidates of the root string plan prove, if anything.
fn root_strings<'q>(
    item: &'q DexItem,
    matchers: Option<Vector<'q, ForwardsUOffset<StringMatcher<'q>>>>,
    classes: bool,
    plan: &QueryPlan,
    candidates: Option<&'q crate::index::inverted_string::Bits>,
) -> Option<RootStrings<'q>> {
    let proven = candidates.filter(|_| plan.proves_all_strings)?;
    Some(RootStrings::new(item, matchers?, classes, proven))
}

// ---- classes ---------------------------------------------------------------------------------

/// `DexItem::FindClass(..., start, end, ..., string_plan)`: the class_defs `start..end`.
fn class_batch(
    s: Scope<'_>,
    item: &DexItem,
    m: Option<ClassMatcher<'_>>,
    task: usize,
    Range { start, end }: Range<usize>,
    plan: QueryPlan,
) -> Result<Vec<u32>, MatchError> {
    if plan.route == Route::Empty {
        return Ok(Vec::new());
    }
    let cx = s.cx;
    let defs = item.dex().class_defs();
    let type_of = |i: usize| defs.get(i).map(|d| d.class_idx);
    let in_scope = |t: u32| s.class_ok(t) && s.packages_ok(item, t);
    let using_strings = m.and_then(|m| m.using_strings());

    let filter_strings =
        plan.route == Route::Keywords && (s.in_classes.is_some() || cx.has_packages());
    let mut local_strings = filter_strings
        && plan.index_ready
        && item
            .inverted_strings()
            .is_some_and(|s| s.bytes != usize::MAX);
    let mut filtered = Vec::new();
    if filter_strings {
        let mut bytes = 0;
        for i in start..end {
            let Some(t) = type_of(i) else { continue };
            if !in_scope(t) {
                continue;
            }
            filtered.push(i);
            if local_strings {
                for &method in item.class_method_ids(t) {
                    if !item.accumulate_method_string_bytes(method, &mut bytes) {
                        local_strings = false;
                        break;
                    }
                }
            }
        }
        if filtered.is_empty() {
            return Ok(Vec::new());
        }
    }
    let candidates = match using_strings {
        Some(v) if !local_strings && plan.admitted() => {
            item.build_root_string_candidates(v, true, &plan)
        }
        _ => None,
    };

    let proven = root_strings(item, using_strings, true, &plan, candidates.as_ref());
    with_worker_cache(cx.query_id, cx.buf, |cache| {
        let mut ctx = MatchCtx::new(cx.dexes, item, cache);
        if let Some(proven) = &proven {
            ctx = ctx.with_root_strings(proven);
        }
        let mut found = Vec::new();
        let mut try_match = |i: u32| -> Result<bool, MatchError> {
            let Some(t) = type_of(i as usize) else {
                return Ok(false);
            };
            if !in_scope(t)
                || !cx.strings_may_match(|p| p.may_match_class(item, t))
                || !class_matches(&ctx, t, m)?
            {
                return Ok(false);
            }
            found.push(t);
            Ok(true)
        };
        if filter_strings {
            for i in filtered {
                let keep = match &candidates {
                    Some(c) => type_of(i).is_some_and(|t| c.has(t as usize)),
                    None => true,
                };
                if keep {
                    try_match(i as u32)?;
                }
            }
        } else if let Some(c) = &candidates {
            let mut definitions = Vec::new();
            c.each(|t| {
                if let Some(def) = item.class_def_idx(t) {
                    definitions.push(u32::from(def));
                }
            });
            // class_def order need not equal type id order.
            definitions.sort_unstable();
            cx.scan(task, definitions, try_match)?;
        } else {
            cx.scan(task, start as u32..end as u32, try_match)?;
        }
        Ok(found)
    })
}

/// `DexItem::FindClass(..., type_idx, ...)`: the declared-class fast path.
fn class_declared(
    s: Scope<'_>,
    item: &DexItem,
    m: Option<ClassMatcher<'_>>,
    type_idx: u32,
) -> Result<Vec<u32>, MatchError> {
    let cx = s.cx;
    if !s.class_ok(type_idx)
        || !s.packages_ok(item, type_idx)
        || !cx.strings_may_match(|p| p.may_match_class(item, type_idx))
    {
        return Ok(Vec::new());
    }
    with_worker_cache(cx.query_id, cx.buf, |cache| {
        let ctx = MatchCtx::new(cx.dexes, item, cache);
        if !class_matches(&ctx, type_idx, m)? {
            return Ok(Vec::new());
        }
        Ok(vec![type_idx])
    })
}

// ---- methods ---------------------------------------------------------------------------------

/// The `in_scope` of `DexItem::FindMethod`: declared here, in the class and method sets and
/// in the packages.
fn method_in_scope(s: &Scope<'_>, item: &DexItem, idx: u32) -> bool {
    let Some(method) = item.method_id(idx) else {
        return false;
    };
    let class = u32::from(method.class_idx);
    item.is_type_defined(class)
        && s.class_ok(class)
        && s.packages_ok(item, class)
        && s.member_ok(idx)
}

/// `DexItem::FindMethod(..., start, end, ..., string_plan)`: the method ids `start..end`.
fn method_batch(
    s: Scope<'_>,
    item: &DexItem,
    m: Option<MethodMatcher<'_>>,
    task: usize,
    Range { start, end }: Range<usize>,
    plan: QueryPlan,
) -> Result<Vec<u32>, MatchError> {
    if plan.route == Route::Empty {
        return Ok(Vec::new());
    }
    let cx = s.cx;
    let dex = item.dex();
    let using_strings = m.and_then(|m| m.using_strings());
    let name = m
        .and_then(|m| m.method_name())
        .filter(|n| n.value().is_some() && n.match_type() == StringMatchType::Equal);
    let has_scope = s.in_classes.is_some() || s.in_members.is_some() || cx.has_packages();
    let filter_strings = plan.route == Route::Keywords && (name.is_some() || has_scope);
    let mut local_strings = filter_strings
        && plan.index_ready
        && item
            .inverted_strings()
            .is_some_and(|s| s.bytes != usize::MAX);
    let mut filtered = Vec::new();
    if filter_strings {
        let mut bytes = 0;
        for id in start as u32..end as u32 {
            let Some(method) = dex.try_method(id) else {
                continue;
            };
            let in_scope = if has_scope {
                method_in_scope(&s, item, id)
            } else {
                item.is_type_defined(u32::from(method.class_idx))
            };
            if !in_scope {
                continue;
            }
            if let Some(name) = &name {
                if !string_matches(item.string(method.name_idx), name) {
                    continue;
                }
            }
            filtered.push(id);
            if local_strings {
                local_strings = item.accumulate_method_string_bytes(id, &mut bytes);
            }
        }
        if filtered.is_empty() {
            return Ok(Vec::new());
        }
    }
    let candidates = match using_strings {
        Some(v) if !local_strings && plan.admitted() => {
            item.build_root_string_candidates(v, false, &plan)
        }
        _ => None,
    };

    let proven = root_strings(item, using_strings, false, &plan, candidates.as_ref());
    with_worker_cache(cx.query_id, cx.buf, |cache| {
        let mut ctx = MatchCtx::new(cx.dexes, item, cache);
        if let Some(proven) = &proven {
            ctx = ctx.with_root_strings(proven);
        }
        let mut found = Vec::new();
        let mut try_match = |id: u32| -> Result<bool, MatchError> {
            if !method_in_scope(&s, item, id)
                || !cx.strings_may_match(|p| p.may_match_method(item, id))
                || !method_matches(&ctx, id, m)?
            {
                return Ok(false);
            }
            found.push(id);
            Ok(true)
        };
        if filter_strings {
            for id in filtered {
                if candidates.as_ref().is_none_or(|c| c.has(id as usize)) {
                    try_match(id)?;
                }
            }
        } else if let Some(c) = &candidates {
            // Root results admit only locally defined owners; nested matches still resolve
            // cross-dex bindings through `method_matches` without the scope.
            let mut ids = Vec::new();
            c.each(|id| ids.push(id));
            cx.scan(task, ids, try_match)?;
        } else {
            cx.scan(task, start as u32..end as u32, try_match)?;
        }
        Ok(found)
    })
}

/// `DexItem::FindMethod(..., type_idx, ...)`: the methods of a declared class.
fn method_declared(
    s: Scope<'_>,
    item: &DexItem,
    m: Option<MethodMatcher<'_>>,
    type_idx: u32,
) -> Result<Vec<u32>, MatchError> {
    let cx = s.cx;
    if !s.class_ok(type_idx) {
        return Ok(Vec::new());
    }
    let dex = item.dex();
    with_worker_cache(cx.query_id, cx.buf, |cache| {
        let ctx = MatchCtx::new(cx.dexes, item, cache);
        let mut found = Vec::new();
        let try_match = |id: u32| -> Result<bool, MatchError> {
            if !s.member_ok(id) {
                return Ok(false);
            }
            let Some(method) = dex.try_method(id) else {
                return Ok(false);
            };
            if !s.packages_ok(item, u32::from(method.class_idx))
                || !cx.strings_may_match(|p| p.may_match_method(item, id))
                || !method_matches(&ctx, id, m)?
            {
                return Ok(false);
            }
            found.push(id);
            Ok(true)
        };
        let ids = item.class_method_ids(type_idx).iter().copied();
        cx.scan(0, ids, try_match)?;
        Ok(found)
    })
}

// ---- fields ----------------------------------------------------------------------------------

/// The scope checks of `DexItem::FindField` before `in_fields`: declared here, in the class
/// set and in the packages.
fn field_owner_ok(s: &Scope<'_>, item: &DexItem, class: u32) -> bool {
    item.is_type_defined(class) && s.class_ok(class) && s.packages_ok(item, class)
}

/// `DexItem::FindField(..., start, end, ...)`: the field ids `start..end`.
fn field_batch(
    s: Scope<'_>,
    item: &DexItem,
    m: Option<FieldMatcher<'_>>,
    task: usize,
    Range { start, end }: Range<usize>,
) -> Result<Vec<u32>, MatchError> {
    let cx = s.cx;
    let dex = item.dex();
    with_worker_cache(cx.query_id, cx.buf, |cache| {
        let ctx = MatchCtx::new(cx.dexes, item, cache);
        let mut found = Vec::new();
        let try_match = |id: u32| -> Result<bool, MatchError> {
            let Some(field) = dex.try_field(id) else {
                return Ok(false);
            };
            if !field_owner_ok(&s, item, u32::from(field.class_idx))
                || !s.member_ok(id)
                || !field_matches(&ctx, id, m)?
            {
                return Ok(false);
            }
            found.push(id);
            Ok(true)
        };
        cx.scan(task, start as u32..end as u32, try_match)?;
        Ok(found)
    })
}

/// `DexItem::FindField(..., type_idx, ...)`: the fields of a declared class.
fn field_declared(
    s: Scope<'_>,
    item: &DexItem,
    m: Option<FieldMatcher<'_>>,
    type_idx: u32,
) -> Result<Vec<u32>, MatchError> {
    let cx = s.cx;
    if !s.class_ok(type_idx) {
        return Ok(Vec::new());
    }
    let dex = item.dex();
    with_worker_cache(cx.query_id, cx.buf, |cache| {
        let ctx = MatchCtx::new(cx.dexes, item, cache);
        let mut found = Vec::new();
        let try_match = |id: u32| -> Result<bool, MatchError> {
            if !s.member_ok(id) {
                return Ok(false);
            }
            let Some(field) = dex.try_field(id) else {
                return Ok(false);
            };
            if !s.packages_ok(item, u32::from(field.class_idx)) || !field_matches(&ctx, id, m)? {
                return Ok(false);
            }
            found.push(id);
            Ok(true)
        };
        cx.scan(0, item.class_field_ids(type_idx).iter(), try_match)?;
        Ok(found)
    })
}

// ---- entry points ----------------------------------------------------------------------------

/// The declared class a root class name pins down (`GetClassDeclaredPair` of an `Equal`,
/// case-sensitive class name), as `(position in items, type_idx)`.
fn declared_class(dexes: &Dexes, name: Option<StringMatcher<'_>>) -> Option<(usize, u32)> {
    let name = name?;
    if name.match_type() != StringMatchType::Equal || name.ignore_case() {
        return None;
    }
    let value = name.value().map_or(&b""[..], |v| v.as_bytes());
    let (dex_id, type_idx) = dexes.class_decl(&declared_lookup_name(value))?;
    let position = usize::from(dex_id);
    (position < dexes.items().len()).then_some((position, type_idx))
}

pub(crate) fn finish<T>(mut b: FlatBufferBuilder<'_>, root: flatbuffers::WIPOffset<T>) -> Vec<u8> {
    b.finish(root, None);
    b.finished_data().to_vec()
}

/// The `MethodMetaArrayHolder` of `found`, without the rows whose descriptor an earlier one has.
fn unique_methods(dexes: &Dexes, items: &[Arc<DexItem>], found: &[(usize, u32)]) -> Vec<u8> {
    let mut rows = MethodRows::new(found.len());
    let hasher = DefaultHashBuilder::default();
    let mut seen: HashTable<Row> = HashTable::with_capacity(found.len());
    for &(dex, idx) in found {
        // A method is found in the dex that defines it, so this is its descriptor there.
        let Some(row) = rows.push(dexes, &items[dex], idx) else {
            continue;
        };
        let descriptor = rows.descriptor(row);
        let entry = seen.entry(
            hasher.hash_one(descriptor),
            |&other| rows.descriptor(other) == descriptor,
            |&other| hasher.hash_one(rows.descriptor(other)),
        );
        match entry {
            Entry::Vacant(slot) => drop(slot.insert(row)),
            Entry::Occupied(_) => rows.pop(row),
        }
    }
    rows.finish()
}

impl DexKit {
    /// The state every find query shares; `in_members` is `in_methods` / `in_fields`.
    #[allow(clippy::too_many_arguments)]
    fn find_cx<'q>(
        &self,
        dexes: &'q Dexes,
        buf: &'q [u8],
        search: Packages<'_>,
        exclude: Packages<'_>,
        ignore_case: bool,
        in_classes: Ids<'_>,
        in_members: Ids<'_>,
        find_first: bool,
    ) -> Cx<'q> {
        Cx {
            dexes,
            buf,
            query_id: next_query_id(),
            early: EarlyExit::new(find_first),
            packages: PackageFilter::new(search, exclude, ignore_case),
            in_classes: id_sets(in_classes),
            in_members: id_sets(in_members),
            empty: HashSet::new(),
            prefilter: None,
        }
    }

    /// `FindClass`: a `ClassMetaArrayHolder` of every matching class.
    pub fn find_class(&self, q: FindClass<'_>) -> Result<Vec<u8>, FindError> {
        let trace = QueryTrace::begin(self);
        let ret = analyze_find_class(&q)?;
        let guard = self.enter_query(ret.need_flags);
        let items = guard.items();
        let _cache = WorkerCacheGuard::new();
        let mut cx = self.find_cx(
            guard.dexes(),
            q._tab.buf(),
            q.search_packages(),
            q.exclude_packages(),
            q.ignore_packages_case(),
            q.in_classes(),
            None,
            q.find_first(),
        );
        let m = q.matcher();
        cx.prefilter = m
            .filter(|_| ret.composite)
            .and_then(StringsPrefilter::for_class);
        let cx = cx;
        let mut found = Found { rows: Vec::new() };
        let fast = m
            .filter(|_| !ret.composite)
            .and_then(|m| declared_class(guard.dexes(), m.class_name()));
        if let Some((dex, type_idx)) = fast {
            let item = &items[dex];
            let ids = class_declared(cx.scope(item), item, m, type_idx)?;
            found.rows.extend(ids.into_iter().map(|idx| (dex, idx)));
            trace.preprocess_completed();
        } else {
            trace.preprocess_completed();
            let exec = guard.traced_executor(cx.query_id, cx.early.priority(), &trace);
            let mut tasks = Vec::new();
            for (dex, item) in items.iter().enumerate() {
                if !declares_all(item, &ret.declare_class) {
                    continue;
                }
                let plan = match m {
                    Some(m) if !cx.early.enabled && self.root_string_prefilter() => {
                        item.plan_root_string_candidates(m.using_strings(), true)
                    }
                    _ => QueryPlan::default(),
                };
                let count = item.dex().class_defs().len();
                let (splits, slice) = split(count, BATCH_SIZE / 2, &plan);
                let s = cx.scope(item);
                for i in 0..splits {
                    let (start, end) = (i * slice, ((i + 1) * slice).min(count));
                    let item = &**item;
                    tasks.push((dex, move |task| {
                        Batch(class_batch(s, item, m, task, start..end, plan))
                    }));
                }
            }
            gather(&cx, &*exec, &trace, tasks, &mut found)?;
        }
        trace.workers_completed();

        let mut b = FlatBufferBuilder::new();
        let rows: Vec<_> = found
            .rows
            .iter()
            .map(|&(dex, idx)| class_meta(&mut b, guard.dexes(), &items[dex], idx))
            .collect();
        let classes = b.create_vector(&rows);
        let root = ClassMetaArrayHolder::create(
            &mut b,
            &ClassMetaArrayHolderArgs {
                classes: Some(classes),
            },
        );
        let bytes = finish(b, root);
        trace.complete(self, QueryKind::FindClass, cx.early.priority());
        Ok(bytes)
    }

    /// `FindMethod`: a `MethodMetaArrayHolder` of every matching method, once per descriptor.
    pub fn find_method(&self, q: FindMethod<'_>) -> Result<Vec<u8>, FindError> {
        let trace = QueryTrace::begin(self);
        let ret = analyze_find_method(&q)?;
        let guard = self.enter_query(ret.need_flags);
        let items = guard.items();
        let _cache = WorkerCacheGuard::new();
        let mut cx = self.find_cx(
            guard.dexes(),
            q._tab.buf(),
            q.search_packages(),
            q.exclude_packages(),
            q.ignore_packages_case(),
            q.in_classes(),
            q.in_methods(),
            q.find_first(),
        );
        let m = q.matcher();
        cx.prefilter = m
            .filter(|_| ret.composite)
            .and_then(StringsPrefilter::for_method);
        let cx = cx;
        let mut found = Found { rows: Vec::new() };
        let fast = m
            .filter(|_| !ret.composite)
            .and_then(|m| m.declaring_class())
            .and_then(|c| declared_class(guard.dexes(), c.class_name()));
        if let Some((dex, type_idx)) = fast {
            let item = &items[dex];
            let ids = method_declared(cx.scope(item), item, m, type_idx)?;
            found.rows.extend(ids.into_iter().map(|idx| (dex, idx)));
            trace.preprocess_completed();
        } else {
            trace.preprocess_completed();
            let exec = guard.traced_executor(cx.query_id, cx.early.priority(), &trace);
            let mut tasks = Vec::new();
            for (dex, item) in items.iter().enumerate() {
                if !declares_all(item, &ret.declare_class) {
                    continue;
                }
                let plan = match m {
                    Some(m) if !cx.early.enabled && self.root_string_prefilter() => {
                        item.plan_root_string_candidates(m.using_strings(), false)
                    }
                    _ => QueryPlan::default(),
                };
                let count = item.dex().method_count();
                let (splits, slice) = split(count, BATCH_SIZE, &plan);
                let s = cx.scope(item);
                for i in 0..splits {
                    let (start, end) = (i * slice, ((i + 1) * slice).min(count));
                    let item = &**item;
                    tasks.push((dex, move |task| {
                        Batch(method_batch(s, item, m, task, start..end, plan))
                    }));
                }
            }
            gather(&cx, &*exec, &trace, tasks, &mut found)?;
        }
        trace.workers_completed();

        let bytes = unique_methods(guard.dexes(), items, &found.rows);
        trace.complete(self, QueryKind::FindMethod, cx.early.priority());
        Ok(bytes)
    }

    /// `FindField`: a `FieldMetaArrayHolder` of every matching field, once per descriptor.
    pub fn find_field(&self, q: FindField<'_>) -> Result<Vec<u8>, FindError> {
        let trace = QueryTrace::begin(self);
        let ret = analyze_find_field(&q)?;
        let guard = self.enter_query(ret.need_flags);
        let items = guard.items();
        let _cache = WorkerCacheGuard::new();
        let cx = self.find_cx(
            guard.dexes(),
            q._tab.buf(),
            q.search_packages(),
            q.exclude_packages(),
            q.ignore_packages_case(),
            q.in_classes(),
            q.in_fields(),
            q.find_first(),
        );
        let m = q.matcher();
        let mut found = Found { rows: Vec::new() };
        let fast = m
            .filter(|_| !ret.composite)
            .and_then(|m| m.declaring_class())
            .and_then(|c| declared_class(guard.dexes(), c.class_name()));
        if let Some((dex, type_idx)) = fast {
            let item = &items[dex];
            let ids = field_declared(cx.scope(item), item, m, type_idx)?;
            found.rows.extend(ids.into_iter().map(|idx| (dex, idx)));
            trace.preprocess_completed();
        } else {
            trace.preprocess_completed();
            let exec = guard.traced_executor(cx.query_id, cx.early.priority(), &trace);
            let mut tasks = Vec::new();
            for (dex, item) in items.iter().enumerate() {
                if !declares_all(item, &ret.declare_class) {
                    continue;
                }
                let count = item.dex().field_count();
                let (splits, slice) = split(count, BATCH_SIZE, &QueryPlan::default());
                let s = cx.scope(item);
                for i in 0..splits {
                    let (start, end) = (i * slice, ((i + 1) * slice).min(count));
                    let item = &**item;
                    tasks.push((dex, move |task| {
                        Batch(field_batch(s, item, m, task, start..end))
                    }));
                }
            }
            gather(&cx, &*exec, &trace, tasks, &mut found)?;
        }
        trace.workers_completed();

        let mut b = FlatBufferBuilder::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut rows = Vec::with_capacity(found.rows.len());
        for &(dex, idx) in &found.rows {
            let item = &items[dex];
            if !seen.insert(field_descriptor(item, idx).unwrap_or_default()) {
                continue;
            }
            rows.push(field_meta(&mut b, guard.dexes(), item, idx));
        }
        let fields = b.create_vector(&rows);
        let root = FieldMetaArrayHolder::create(
            &mut b,
            &FieldMetaArrayHolderArgs {
                fields: Some(fields),
            },
        );
        let bytes = finish(b, root);
        trace.complete(self, QueryKind::FindField, cx.early.priority());
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{Job, ScopedExecutor, SerialExecutor};
    use crate::scheduler::{QueryExecutor, SharedScheduler};

    /// Runs every job on one thread, the last one first.
    struct Reversed;

    impl Executor for Reversed {
        fn should_skip(&self) -> bool {
            false
        }
        fn execute<'scope>(&self, jobs: Vec<Job<'scope>>) {
            for job in jobs.into_iter().rev() {
                job();
            }
        }
    }

    /// A find_first query on a pool of its own.
    fn pool(threads: u32) -> QueryExecutor {
        let priority = QueryPriority::LatencySensitive;
        QueryExecutor::new(
            SharedScheduler::new(threads),
            next_query_id(),
            priority,
            None,
        )
    }

    type TryMatch<'t> = Box<dyn FnMut(u32) -> bool + Send + 't>;

    /// A find_first query over `tasks`: each scans the ids `0..10` of its dex (its position),
    /// then runs its `after`. The rows found.
    fn find_first_rows<'t>(
        exec: &dyn Executor,
        tasks: Vec<(TryMatch<'t>, Box<dyn FnOnce() + Send + 't>)>,
    ) -> Vec<(usize, u32)> {
        let kit = DexKit::new();
        let dexes = kit.dexes();
        let cx = kit.find_cx(&dexes, &[], None, None, false, None, None, true);
        let cx = &cx;
        let tasks: Vec<_> = tasks
            .into_iter()
            .enumerate()
            .map(|(dex, (mut try_match, after))| {
                let run = move |task| {
                    let mut ids = Vec::new();
                    let scanned = cx.scan(task, 0..10, |id| {
                        let hit = try_match(id);
                        if hit {
                            ids.push(id);
                        }
                        Ok(hit)
                    });
                    after();
                    Batch(scanned.map(|()| ids))
                };
                (dex, run)
            })
            .collect();
        let mut found = Found { rows: Vec::new() };
        gather(cx, exec, &QueryTrace::default(), tasks, &mut found).expect("no task fails");
        found.rows
    }

    /// Two tasks run in parallel; the later one matches while the earlier one is in the middle
    /// of its scan. The earlier one must go on to its own match, which is the result.
    #[test]
    fn a_later_match_does_not_stop_an_earlier_scan() {
        use std::sync::mpsc::channel;
        const LIMIT: std::time::Duration = std::time::Duration::from_secs(60);
        for exec in [&ScopedExecutor::new(2) as &dyn Executor, &pool(2)] {
            let (scanning, earlier_scans) = channel();
            let (matched, later_matched) = channel();
            let earlier: TryMatch = Box::new(move |id| {
                if id == 0 {
                    scanning.send(()).expect("the later task waits");
                    later_matched
                        .recv_timeout(LIMIT)
                        .expect("the later task runs");
                }
                id == 4
            });
            let later: TryMatch = Box::new(move |_| {
                earlier_scans
                    .recv_timeout(LIMIT)
                    .expect("the earlier task runs");
                true
            });
            let rows = find_first_rows(
                exec,
                vec![
                    (earlier, Box::new(|| ())),
                    (later, Box::new(move || matched.send(()).expect("it waits"))),
                ],
            );
            assert_eq!(rows, vec![(0, 4)]);
        }
    }

    /// A later task (of a later dex) matched before the earlier ones even started.
    #[test]
    fn a_later_match_does_not_skip_an_earlier_task() {
        let at = |hit: Option<u32>| -> (TryMatch, Box<dyn FnOnce() + Send>) {
            (Box::new(move |id| Some(id) == hit), Box::new(|| ()))
        };
        for (hits, want) in [
            (vec![Some(3), Some(1), Some(0)], vec![(0, 3)]),
            (vec![None, Some(7), Some(0)], vec![(1, 7)]),
            (vec![None, None, Some(9)], vec![(2, 9)]),
            (vec![None, None, None], vec![]),
        ] {
            let tasks = || hits.iter().map(|h| at(*h)).collect();
            for exec in [
                &SerialExecutor::new() as &dyn Executor,
                &ScopedExecutor::new(3),
                &pool(1),
                &pool(3),
                &Reversed,
            ] {
                assert_eq!(find_first_rows(exec, tasks()), want, "{hits:?}");
            }
        }
    }

    /// A failed task fails the query, unless find_first already has its result.
    #[test]
    fn a_failed_batch_fails_the_query() {
        let kit = DexKit::new();
        for (find_first, ok) in [(false, false), (true, true)] {
            let dexes = kit.dexes();
            let cx = kit.find_cx(&dexes, &[], None, None, false, None, None, find_first);
            type Task<'t> = Box<dyn FnOnce(usize) -> Batch + Send + 't>;
            let tasks: Vec<(usize, Task)> = vec![
                (
                    0,
                    Box::new(|task| {
                        cx.early.request(task);
                        Batch(Ok(vec![1]))
                    }),
                ),
                (0, Box::new(|_| Batch(Err(MatchError::TooDeep)))),
            ];
            let mut found = Found { rows: Vec::new() };
            let result = gather(
                &cx,
                &SerialExecutor::new(),
                &QueryTrace::default(),
                tasks,
                &mut found,
            );
            assert_eq!(result.is_ok(), ok, "find_first={find_first}");
        }
    }

    /// A failed task before the first match fails the query, whatever runs first.
    #[test]
    fn a_failed_batch_before_the_match_fails_find_first() {
        let kit = DexKit::new();
        for exec in [
            &SerialExecutor::new() as &dyn Executor,
            &ScopedExecutor::new(2),
            &pool(2),
            &Reversed,
        ] {
            let dexes = kit.dexes();
            let cx = kit.find_cx(&dexes, &[], None, None, false, None, None, true);
            let tasks: Vec<_> = [false, true]
                .into_iter()
                .map(|hit| {
                    let cx = &cx;
                    let run = move |task| {
                        let scanned = cx.scan(task, 0..1, |_| match hit {
                            true => Ok(true),
                            false => Err(MatchError::TooDeep),
                        });
                        Batch(scanned.map(|()| vec![0]))
                    };
                    (0, run)
                })
                .collect();
            let mut found = Found { rows: Vec::new() };
            assert!(gather(&cx, exec, &QueryTrace::default(), tasks, &mut found).is_err());
        }
    }

    /// Early exit is still effective: no task after a match starts, and a task scanning stops
    /// as soon as an earlier one matched (and only an earlier one).
    #[test]
    fn scan_stops_at_the_first_match() {
        let kit = DexKit::new();
        let dexes = kit.dexes();
        let cx = kit.find_cx(&dexes, &[], None, None, false, None, None, true);
        let mut seen = Vec::new();
        cx.scan(5, 0..10, |id| {
            seen.push(id);
            Ok(id >= 3)
        })
        .expect("no matcher fails");
        assert_eq!(seen, vec![0, 1, 2, 3]);
        assert!(!cx.early.should_exit(4) && !cx.early.should_exit(5));
        assert!(cx.early.should_exit(6));
        // A later match recorded after an earlier one does not hide it.
        cx.early.request(8);
        assert!(cx.early.should_exit(6));
        cx.scan(6, 0..10, |_| panic!("an earlier task matched"))
            .expect("no matcher fails");
        let tasks: Vec<_> = (0..4)
            .map(|dex| {
                let cx = &cx;
                let run = move |task| {
                    assert!(task <= 1, "task {task} starts after task 1 matched");
                    cx.early.request(1);
                    Batch(Ok(Vec::new()))
                };
                (dex, run)
            })
            .collect();
        let mut found = Found { rows: Vec::new() };
        gather(
            &cx,
            &SerialExecutor::new(),
            &QueryTrace::default(),
            tasks,
            &mut found,
        )
        .expect("no task fails");

        // Without find_first nothing stops.
        let dexes = kit.dexes();
        let cx = kit.find_cx(&dexes, &[], None, None, false, None, None, false);
        let mut n = 0;
        for task in [0, 1] {
            cx.scan(task, 0..10, |_| {
                n += 1;
                Ok(true)
            })
            .expect("no matcher fails");
        }
        assert_eq!(n, 20);
    }
}
