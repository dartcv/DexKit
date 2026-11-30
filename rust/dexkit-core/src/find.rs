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
//! `find_first` turns on early exit: a task stops at its first match and asks every other
//! task to stop (`RequestEarlyExit`); tasks not yet started are skipped through
//! [`Executor::should_skip`]; the first non-empty batch in submission order is the result.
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
use hashbrown::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;

use crate::analyze::{analyze_find_class, analyze_find_field, analyze_find_method, AnalyzeError};
use crate::dex_item::DexItem;
use crate::dexkit::DexKit;
use crate::exec::{run_all_skippable, Executor};
use crate::find_prefilter::StringsPrefilter;
use crate::index::inverted_string::{QueryPlan, Route};
use crate::index::package_trie::PackageTrie;
use crate::matcher::class::{class_matches, name_to_descriptor};
use crate::matcher::field::field_matches;
use crate::matcher::method::method_matches;
use crate::matcher::{
    next_query_id, with_worker_cache, MatchCtx, MatchError, RootStrings, WorkerCacheGuard,
};
use crate::results::{class_meta, field_descriptor, field_meta, method_descriptor, method_meta};
use crate::schema::*;
use crate::string_match::string_matches;

/// `BATCH_SIZE`: method and field ids per task; classes take half as many class_defs.
pub const BATCH_SIZE: usize = 1000;

/// Why a find query was rejected: a malformed query (thrown as `IllegalArgumentException`).
#[derive(Debug, Error)]
pub enum FindError {
    #[error(transparent)]
    Analyze(#[from] AnalyzeError),
    #[error(transparent)]
    Match(#[from] MatchError),
}

type Ids<'a> = Option<Vector<'a, i64>>;
type Packages<'a> = Option<Vector<'a, ForwardsUOffset<&'a str>>>;

/// `dex_class_map` / `dex_method_map` / `dex_field_map`: the encoded ids of `in_classes`,
/// `in_methods` or `in_fields` by dex id (`encode_idx >> 32`, `encode_idx & UINT32_MAX`).
/// `None` when the query has no such list.
fn id_sets(ids: Ids<'_>) -> Option<HashMap<u32, HashSet<u32>>> {
    let ids = ids?;
    let mut sets: HashMap<u32, HashSet<u32>> = HashMap::new();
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

/// The early exit state of a query (`EnableEarlyExit` / `RequestEarlyExit` / `ShouldEarlyExit`).
struct EarlyExit {
    enabled: bool,
    requested: AtomicBool,
}

impl EarlyExit {
    fn new(enabled: bool) -> Self {
        EarlyExit {
            enabled,
            requested: AtomicBool::new(false),
        }
    }

    fn should_exit(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    fn request(&self) {
        self.requested.store(true, Ordering::Release);
    }
}

/// What every task of one query shares.
struct Cx<'q> {
    kit: &'q DexKit,
    /// The query buffer the worker caches are bound to.
    buf: &'q [u8],
    query_id: u64,
    early: EarlyExit,
    trie: PackageTrie,
    search_packages: bool,
    exclude_packages: bool,
    ignore_packages_case: bool,
    in_classes: Option<HashMap<u32, HashSet<u32>>>,
    in_members: Option<HashMap<u32, HashSet<u32>>>,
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
        let slice = |sets: &'q Option<HashMap<u32, HashSet<u32>>>| {
            sets.as_ref().map(|s| s.get(&dex).unwrap_or(&self.empty))
        };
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
        self.search_packages || self.exclude_packages
    }

    /// `ScanFindRange` / `ScanFindItems`: `try_match` on every id, stopping after the first
    /// match (and before any id once another task matched) when early exit is on.
    fn scan(
        &self,
        early: bool,
        ids: impl IntoIterator<Item = u32>,
        mut try_match: impl FnMut(u32) -> Result<bool, MatchError>,
    ) -> Result<(), MatchError> {
        for id in ids {
            if early && self.early.should_exit() {
                break;
            }
            if !try_match(id)? {
                continue;
            }
            if early {
                self.early.request();
                break;
            }
        }
        Ok(())
    }
}

impl Scope<'_> {
    /// The package filter on the declaring type `desc`.
    fn packages_ok(&self, desc: &[u8]) -> bool {
        let cx = self.cx;
        if !cx.has_packages() {
            return true;
        }
        let hit = cx.trie.matches(desc, cx.ignore_packages_case);
        !(cx.exclude_packages && hit.excluded) && !(cx.search_packages && !hit.included)
    }

    fn class_ok(&self, type_idx: u32) -> bool {
        self.in_classes.is_none_or(|s| s.contains(&type_idx))
    }

    fn member_ok(&self, idx: u32) -> bool {
        self.in_members.is_none_or(|s| s.contains(&idx))
    }
}

/// The result of one task: matched ids of its dex. A skipped task found nothing.
struct Batch(Result<Vec<u32>, MatchError>);

impl Default for Batch {
    fn default() -> Self {
        Batch(Ok(Vec::new()))
    }
}

/// The batches of a query, in submission order, with the dex each searched.
struct Found {
    /// `(position of the dex in the entered items, idx)`.
    rows: Vec<(usize, u32)>,
}

/// Runs `tasks` and concatenates their results in order; with early exit only the first
/// non-empty batch is kept (the others are drained).
fn gather<F>(
    cx: &Cx<'_>,
    exec: &dyn Executor,
    tasks: Vec<(usize, F)>,
    found: &mut Found,
) -> Result<(), MatchError>
where
    F: FnOnce() -> Batch + Send,
{
    let (dexes, tasks): (Vec<usize>, Vec<F>) = tasks.into_iter().unzip();
    let batches = run_all_skippable(exec, tasks);
    for (dex, Batch(batch)) in dexes.into_iter().zip(batches) {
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

/// The candidates of the root string plan and the context matching with them.
fn root_context<'q>(
    base: MatchCtx<'q>,
    item: &'q DexItem,
    matchers: Option<Vector<'q, ForwardsUOffset<StringMatcher<'q>>>>,
    classes: bool,
    plan: &QueryPlan,
    candidates: Option<&'q crate::index::inverted_string::Bits>,
) -> MatchCtx<'q> {
    match (candidates, matchers) {
        (Some(hits), Some(matchers)) if plan.proves_all_strings => {
            base.with_root_strings(RootStrings::new(item, matchers, classes, hits))
        }
        _ => base,
    }
}

// ---- classes ---------------------------------------------------------------------------------

/// `DexItem::FindClass(..., start, end, ..., string_plan)`: the class_defs `start..end`.
fn class_batch(
    s: Scope<'_>,
    item: &DexItem,
    m: Option<ClassMatcher<'_>>,
    start: usize,
    end: usize,
    plan: QueryPlan,
) -> Result<Vec<u32>, MatchError> {
    if plan.route == Route::Empty {
        return Ok(Vec::new());
    }
    let cx = s.cx;
    let defs = item.dex().class_defs();
    let type_of = |i: usize| defs.get(i).map(|d| d.class_idx);
    let in_scope = |t: u32| s.class_ok(t) && s.packages_ok(item.type_name(t));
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

    with_worker_cache(cx.query_id, cx.buf, |cache| {
        let base = MatchCtx::new(cx.kit, item, cache);
        let ctx = root_context(base, item, using_strings, true, &plan, candidates.as_ref());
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
            cx.scan(false, definitions, try_match)?;
        } else {
            cx.scan(cx.early.enabled, start as u32..end as u32, try_match)?;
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
        || !s.packages_ok(item.type_name(type_idx))
        || !cx.strings_may_match(|p| p.may_match_class(item, type_idx))
    {
        return Ok(Vec::new());
    }
    with_worker_cache(cx.query_id, cx.buf, |cache| {
        let ctx = MatchCtx::new(cx.kit, item, cache);
        if !class_matches(&ctx, type_idx, m)? {
            return Ok(Vec::new());
        }
        if cx.early.enabled {
            cx.early.request();
        }
        Ok(vec![type_idx])
    })
}

// ---- methods ---------------------------------------------------------------------------------

/// The `in_scope` of `DexItem::FindMethod`: declared here, in the class and method sets and
/// in the packages.
fn method_in_scope(s: &Scope<'_>, item: &DexItem, idx: u32) -> bool {
    let Some(method) = item.dex().try_method(idx) else {
        return false;
    };
    let class = u32::from(method.class_idx);
    item.is_type_defined(class)
        && s.class_ok(class)
        && s.packages_ok(item.type_name(class))
        && s.member_ok(idx)
}

/// `DexItem::FindMethod(..., start, end, ..., string_plan)`: the method ids `start..end`.
fn method_batch(
    s: Scope<'_>,
    item: &DexItem,
    m: Option<MethodMatcher<'_>>,
    start: usize,
    end: usize,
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

    with_worker_cache(cx.query_id, cx.buf, |cache| {
        let base = MatchCtx::new(cx.kit, item, cache);
        let ctx = root_context(base, item, using_strings, false, &plan, candidates.as_ref());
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
            cx.scan(false, ids, try_match)?;
        } else {
            cx.scan(cx.early.enabled, start as u32..end as u32, try_match)?;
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
        let ctx = MatchCtx::new(cx.kit, item, cache);
        let mut found = Vec::new();
        let try_match = |id: u32| -> Result<bool, MatchError> {
            if !s.member_ok(id) {
                return Ok(false);
            }
            let Some(method) = dex.try_method(id) else {
                return Ok(false);
            };
            if !s.packages_ok(item.type_name(u32::from(method.class_idx)))
                || !cx.strings_may_match(|p| p.may_match_method(item, id))
                || !method_matches(&ctx, id, m)?
            {
                return Ok(false);
            }
            found.push(id);
            Ok(true)
        };
        let ids = item.class_method_ids(type_idx).iter().copied();
        cx.scan(cx.early.enabled, ids, try_match)?;
        Ok(found)
    })
}

// ---- fields ----------------------------------------------------------------------------------

/// The scope checks of `DexItem::FindField` before `in_fields`: declared here, in the class
/// set and in the packages.
fn field_owner_ok(s: &Scope<'_>, item: &DexItem, class: u32) -> bool {
    item.is_type_defined(class) && s.class_ok(class) && s.packages_ok(item.type_name(class))
}

/// `DexItem::FindField(..., start, end, ...)`: the field ids `start..end`.
fn field_batch(
    s: Scope<'_>,
    item: &DexItem,
    m: Option<FieldMatcher<'_>>,
    start: usize,
    end: usize,
) -> Result<Vec<u32>, MatchError> {
    let cx = s.cx;
    let dex = item.dex();
    with_worker_cache(cx.query_id, cx.buf, |cache| {
        let ctx = MatchCtx::new(cx.kit, item, cache);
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
        cx.scan(cx.early.enabled, start as u32..end as u32, try_match)?;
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
        let ctx = MatchCtx::new(cx.kit, item, cache);
        let mut found = Vec::new();
        let try_match = |id: u32| -> Result<bool, MatchError> {
            if !s.member_ok(id) {
                return Ok(false);
            }
            let Some(field) = dex.try_field(id) else {
                return Ok(false);
            };
            if !s.packages_ok(item.type_name(u32::from(field.class_idx)))
                || !field_matches(&ctx, id, m)?
            {
                return Ok(false);
            }
            found.push(id);
            Ok(true)
        };
        cx.scan(
            cx.early.enabled,
            item.class_field_ids(type_idx).iter(),
            try_match,
        )?;
        Ok(found)
    })
}

// ---- entry points ----------------------------------------------------------------------------

/// The declared class a root class name pins down (`GetClassDeclaredPair` of an `Equal`,
/// case-sensitive class name), as `(position in items, type_idx)`.
fn declared_class(
    kit: &DexKit,
    items: &[std::sync::Arc<DexItem>],
    name: Option<StringMatcher<'_>>,
) -> Option<(usize, u32)> {
    let name = name?;
    if name.match_type() != StringMatchType::Equal || name.ignore_case() {
        return None;
    }
    let value = name.value().map_or(&b""[..], |v| v.as_bytes());
    let (dex_id, type_idx) = kit.class_decl(&declared_lookup_name(value))?;
    let position = usize::from(dex_id);
    (position < items.len()).then_some((position, type_idx))
}

fn finish<T>(mut b: FlatBufferBuilder<'_>, root: flatbuffers::WIPOffset<T>) -> Vec<u8> {
    b.finish(root, None);
    b.finished_data().to_vec()
}

impl DexKit {
    /// The state every find query shares; `in_members` is `in_methods` / `in_fields`.
    #[allow(clippy::too_many_arguments)]
    fn find_cx<'q>(
        &'q self,
        buf: &'q [u8],
        search: Packages<'_>,
        exclude: Packages<'_>,
        ignore_case: bool,
        in_classes: Ids<'_>,
        in_members: Ids<'_>,
        find_first: bool,
    ) -> Cx<'q> {
        Cx {
            kit: self,
            buf,
            query_id: next_query_id(),
            early: EarlyExit::new(find_first),
            trie: package_trie(search, exclude, ignore_case),
            search_packages: search.is_some(),
            exclude_packages: exclude.is_some(),
            ignore_packages_case: ignore_case,
            in_classes: id_sets(in_classes),
            in_members: id_sets(in_members),
            empty: HashSet::new(),
            prefilter: None,
        }
    }

    /// `FindClass`: a `ClassMetaArrayHolder` of every matching class.
    pub fn find_class(&self, q: FindClass<'_>) -> Result<Vec<u8>, FindError> {
        let ret = analyze_find_class(&q)?;
        let guard = self.enter_query(ret.need_flags);
        let items = guard.items();
        let _cache = WorkerCacheGuard::new();
        let mut cx = self.find_cx(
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
            .and_then(|m| declared_class(self, items, m.class_name()));
        if let Some((dex, type_idx)) = fast {
            let item = &items[dex];
            let ids = class_declared(cx.scope(item), item, m, type_idx)?;
            found.rows.extend(ids.into_iter().map(|idx| (dex, idx)));
        } else {
            let skip = || cx.early.should_exit();
            let exec = guard.executor_with_skip(&skip);
            let mut tasks = Vec::new();
            for (dex, item) in items.iter().enumerate() {
                if cx.early.enabled && exec.should_skip() {
                    break;
                }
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
                    tasks.push((dex, move || {
                        Batch(class_batch(s, item, m, start, end, plan))
                    }));
                }
            }
            gather(&cx, &exec, tasks, &mut found)?;
        }

        let mut b = FlatBufferBuilder::new();
        let rows: Vec<_> = found
            .rows
            .iter()
            .map(|&(dex, idx)| class_meta(&mut b, self, &items[dex], idx))
            .collect();
        let classes = b.create_vector(&rows);
        let root = ClassMetaArrayHolder::create(
            &mut b,
            &ClassMetaArrayHolderArgs {
                classes: Some(classes),
            },
        );
        Ok(finish(b, root))
    }

    /// `FindMethod`: a `MethodMetaArrayHolder` of every matching method, once per descriptor.
    pub fn find_method(&self, q: FindMethod<'_>) -> Result<Vec<u8>, FindError> {
        let ret = analyze_find_method(&q)?;
        let guard = self.enter_query(ret.need_flags);
        let items = guard.items();
        let _cache = WorkerCacheGuard::new();
        let mut cx = self.find_cx(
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
            .and_then(|c| declared_class(self, items, c.class_name()));
        if let Some((dex, type_idx)) = fast {
            let item = &items[dex];
            let ids = method_declared(cx.scope(item), item, m, type_idx)?;
            found.rows.extend(ids.into_iter().map(|idx| (dex, idx)));
        } else {
            let skip = || cx.early.should_exit();
            let exec = guard.executor_with_skip(&skip);
            let mut tasks = Vec::new();
            for (dex, item) in items.iter().enumerate() {
                if cx.early.enabled && exec.should_skip() {
                    break;
                }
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
                    tasks.push((dex, move || {
                        Batch(method_batch(s, item, m, start, end, plan))
                    }));
                }
            }
            gather(&cx, &exec, tasks, &mut found)?;
        }

        let mut b = FlatBufferBuilder::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut rows = Vec::with_capacity(found.rows.len());
        for &(dex, idx) in &found.rows {
            let item = &items[dex];
            if !seen.insert(method_descriptor(item, idx).unwrap_or_default()) {
                continue;
            }
            rows.push(method_meta(&mut b, self, item, idx));
        }
        let methods = b.create_vector(&rows);
        let root = MethodMetaArrayHolder::create(
            &mut b,
            &MethodMetaArrayHolderArgs {
                methods: Some(methods),
            },
        );
        Ok(finish(b, root))
    }

    /// `FindField`: a `FieldMetaArrayHolder` of every matching field, once per descriptor.
    pub fn find_field(&self, q: FindField<'_>) -> Result<Vec<u8>, FindError> {
        let ret = analyze_find_field(&q)?;
        let guard = self.enter_query(ret.need_flags);
        let items = guard.items();
        let _cache = WorkerCacheGuard::new();
        let cx = self.find_cx(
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
            .and_then(|c| declared_class(self, items, c.class_name()));
        if let Some((dex, type_idx)) = fast {
            let item = &items[dex];
            let ids = field_declared(cx.scope(item), item, m, type_idx)?;
            found.rows.extend(ids.into_iter().map(|idx| (dex, idx)));
        } else {
            let skip = || cx.early.should_exit();
            let exec = guard.executor_with_skip(&skip);
            let mut tasks = Vec::new();
            for (dex, item) in items.iter().enumerate() {
                if cx.early.enabled && exec.should_skip() {
                    break;
                }
                if !declares_all(item, &ret.declare_class) {
                    continue;
                }
                let count = item.dex().field_count();
                let (splits, slice) = split(count, BATCH_SIZE, &QueryPlan::default());
                let s = cx.scope(item);
                for i in 0..splits {
                    let (start, end) = (i * slice, ((i + 1) * slice).min(count));
                    let item = &**item;
                    tasks.push((dex, move || Batch(field_batch(s, item, m, start, end))));
                }
            }
            gather(&cx, &exec, tasks, &mut found)?;
        }

        let mut b = FlatBufferBuilder::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut rows = Vec::with_capacity(found.rows.len());
        for &(dex, idx) in &found.rows {
            let item = &items[dex];
            if !seen.insert(field_descriptor(item, idx).unwrap_or_default()) {
                continue;
            }
            rows.push(field_meta(&mut b, self, item, idx));
        }
        let fields = b.create_vector(&rows);
        let root = FieldMetaArrayHolder::create(
            &mut b,
            &FieldMetaArrayHolderArgs {
                fields: Some(fields),
            },
        );
        Ok(finish(b, root))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{ScopedExecutor, SerialExecutor};

    fn gathered(
        find_first: bool,
        exec: &dyn Executor,
        batches: Vec<Vec<u32>>,
    ) -> Vec<(usize, u32)> {
        let kit = DexKit::new();
        let cx = kit.find_cx(&[], None, None, false, None, None, find_first);
        let tasks: Vec<_> = batches
            .into_iter()
            .enumerate()
            .map(|(dex, ids)| (dex, move || Batch(Ok(ids))))
            .collect();
        let mut found = Found { rows: Vec::new() };
        gather(&cx, exec, tasks, &mut found).expect("no task fails");
        found.rows
    }

    /// Several tasks may have matched before they saw the early exit (a parallel executor):
    /// only the first non-empty batch in submission order is the result.
    #[test]
    fn find_first_keeps_only_the_first_non_empty_batch() {
        let batches = || vec![vec![], vec![7], vec![3], vec![], vec![9]];
        let serial = SerialExecutor::new();
        let scoped = ScopedExecutor::new(4);
        for exec in [&serial as &dyn Executor, &scoped] {
            assert_eq!(gathered(true, exec, batches()), vec![(1, 7)]);
            assert_eq!(
                gathered(false, exec, batches()),
                vec![(1, 7), (2, 3), (4, 9)]
            );
        }
    }

    /// A failed task fails the query, unless find_first already has its result.
    #[test]
    fn a_failed_batch_fails_the_query() {
        let kit = DexKit::new();
        for (find_first, ok) in [(false, false), (true, true)] {
            let cx = kit.find_cx(&[], None, None, false, None, None, find_first);
            let tasks: Vec<(usize, Box<dyn FnOnce() -> Batch + Send>)> = vec![
                (0, Box::new(|| Batch(Ok(vec![1])))),
                (0, Box::new(|| Batch(Err(MatchError::TooDeep)))),
            ];
            let mut found = Found { rows: Vec::new() };
            let result = gather(&cx, &SerialExecutor::new(), tasks, &mut found);
            assert_eq!(result.is_ok(), ok, "find_first={find_first}");
        }
    }

    /// The search of a task stops at its first match, and at once when another one matched.
    #[test]
    fn scan_stops_at_the_first_match() {
        let kit = DexKit::new();
        let cx = kit.find_cx(&[], None, None, false, None, None, true);
        let mut seen = Vec::new();
        cx.scan(true, 0..10, |id| {
            seen.push(id);
            Ok(id >= 3)
        })
        .expect("no matcher fails");
        assert_eq!(seen, vec![0, 1, 2, 3]);
        assert!(cx.early.should_exit());
        cx.scan(true, 0..10, |_| panic!("another task already matched"))
            .expect("no matcher fails");
    }
}
