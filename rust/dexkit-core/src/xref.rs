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

//! Cross references: the cross-ref phase of `DexKit::InitDexCache` and the getters reading its
//! tables (`GetCallMethods`, `GetInvokeMethods`, `FieldGetMethods`, `FieldPutMethods` of
//! `Core/dexkit/dexkit.cpp`).
//!
//! The phase runs in two steps, as in C++:
//!
//! 1. Bindings, per dex (`DexItem::PutCrossRef`, dex_item.cpp:549-622): each method
//!    (`K_CALLER_METHOD`) or field (`K_FIELD_IDENTITY`) of a type this dex references but
//!    another dex defines is bound to its definition there (`method_cross_info`,
//!    `field_cross_info`). Bound rows with local edges become pending aggregate work items.
//! 2. Aggregates, across all dex files (`DexKit::BuildCrossRefAggregates`,
//!    dexkit_method_index.cpp): the local caller / field reader / field writer counts of every
//!    dex are laid out into final rows. A bound row is emptied and its edges go to the row of
//!    its definition; in each row, local edges come first, then imports by ascending source dex
//!    and work-item order.
//!
//! The flag split follows `InitDexCache` (dexkit.cpp:1533-1593): bindings for
//! `required & K_CROSS_REF_IDENTITY_FLAGS`, aggregates for
//! `required & (K_CALLER_METHOD | K_RW_FIELD_METHOD)`. `K_RW_FIELD_METHOD` implies
//! `K_FIELD_IDENTITY` (`normalize_init_flags`), so both steps see their inputs.
//!
//! Each step is built once: per dex behind the item's cross-ref gate, and for the aggregates
//! behind the engine's aggregate gate (`Begin...` / `Finish...` / `Wait...`), with claims that
//! are released if a build unwinds.

use std::sync::Arc;

use crate::dex_item::{AggregateWork, Bindings, CrossBindings, DexItem};
use crate::dexkit::{DexKit, Dexes};
use crate::exec::{run_all, ScopedExecutor};
use crate::flags::*;
use crate::index::{decode_field_use, try_decode_id, CompactMethodIndex, MethodReference};
use crate::method_rows::MethodRows;

/// The aggregate flags of `BuildCrossRefAggregates`.
pub const K_CROSS_REF_AGGREGATE_FLAGS: u32 = K_CALLER_METHOD | K_RW_FIELD_METHOD;

/// `HasSameMethodIdentity`: same name, declaring type, return type and parameter types.
fn same_method_identity(item: &DexItem, idx: u32, other: &DexItem, other_idx: u32) -> bool {
    let (Some(left), Some(right)) = (
        item.dex().try_method(idx),
        other.dex().try_method(other_idx),
    ) else {
        return false;
    };
    if item.string(left.name_idx) != other.string(right.name_idx)
        || item.type_name(u32::from(left.class_idx)) != other.type_name(u32::from(right.class_idx))
    {
        return false;
    }
    let left_types = item.proto_parameters(u32::from(left.proto_idx));
    let right_types = other.proto_parameters(u32::from(right.proto_idx));
    if left_types.len() != right_types.len() {
        return false;
    }
    let left_ret = item.dex().proto(u32::from(left.proto_idx)).return_type_idx;
    let right_ret = other
        .dex()
        .proto(u32::from(right.proto_idx))
        .return_type_idx;
    if item.type_name(left_ret) != other.type_name(right_ret) {
        return false;
    }
    left_types
        .iter()
        .zip(right_types.iter())
        .all(|(l, r)| item.type_name(u32::from(l)) == other.type_name(u32::from(r)))
}

/// `HasSameFieldIdentity`: same name, declaring type and type.
fn same_field_identity(item: &DexItem, idx: u32, other: &DexItem, other_idx: u32) -> bool {
    let (Some(left), Some(right)) = (item.dex().try_field(idx), other.dex().try_field(other_idx))
    else {
        return false;
    };
    item.string(left.name_idx) == other.string(right.name_idx)
        && item.type_name(u32::from(left.class_idx)) == other.type_name(u32::from(right.class_idx))
        && item.type_name(u32::from(left.type_idx)) == other.type_name(u32::from(right.type_idx))
}

/// The two-pointer walk of `PutCrossRef`: `current` (this dex's member ids of one type, in
/// order) against `origin` (the defining dex's ids of that type, in order). Each origin id is
/// visited once; a current id advances only when it matches, so a current member the origin
/// does not define (say, an inherited method referenced through a subclass) leaves it and every
/// later one unbound, exactly like C++.
fn bind_members(
    mut current: impl Iterator<Item = u32>,
    origin: impl Iterator<Item = u32>,
    mut same: impl FnMut(u32, u32) -> bool,
    mut bind: impl FnMut(u32, u32),
) {
    let mut next = current.next();
    for origin_idx in origin {
        let Some(curr_idx) = next else {
            break;
        };
        if !same(curr_idx, origin_idx) {
            continue;
        }
        bind(curr_idx, origin_idx);
        next = current.next();
    }
}

/// `DexItem::PutCrossRef(flags)` for `item`, `flags` a subset of
/// `K_CROSS_REF_IDENTITY_FLAGS`. Returns the method and field bindings it computed.
fn put_cross_ref(
    dexes: &Dexes,
    item: &DexItem,
    flags: u32,
) -> (Option<CrossBindings>, Option<CrossBindings>) {
    let need_caller = flags & K_CALLER_METHOD != 0;
    let need_field = flags & K_FIELD_IDENTITY != 0;
    // Without reverse field rows in this dex, every field binding becomes a work item
    // (dex_item.cpp:553-555); otherwise only bindings with local readers or writers.
    let keep_empty_field_bindings = item.ready_flags() & K_RW_FIELD_METHOD == 0;
    let dex = item.dex();
    let method_count = dex.method_count();
    let mut methods = need_caller.then(|| (Bindings::new(method_count), Vec::new()));
    let mut fields = need_field.then(|| (Bindings::new(dex.field_count()), Vec::new()));
    let callers = item.method_caller_counts();
    let local_callers = |m: u32| callers.map_or(0, |c| c.local_count(m));
    let (gets, puts) = (item.field_get_counts(), item.field_put_counts());
    let local_rw = |f: u32| {
        gets.map_or(0, |c| c.local_count(f)) != 0 || puts.map_or(0, |c| c.local_count(f)) != 0
    };

    let mut method_end = 0u32;
    for t in 0..item.type_count() as u32 {
        let method_begin = method_end;
        if need_caller {
            // Method ids are grouped by declaring type.
            while (method_end as usize) < method_count
                && dex
                    .try_method(method_end)
                    .is_some_and(|m| u32::from(m.class_idx) == t)
            {
                method_end += 1;
            }
        }
        if item.is_type_defined(t) || item.type_name(t).first() == Some(&b'[') {
            continue;
        }
        // Not declared in any dex.
        let Some((origin_dex, origin_type)) = dexes.class_decl(item.type_name(t)) else {
            continue;
        };
        let Some(origin) = dexes.dex_item(origin_dex) else {
            continue;
        };
        if let Some((info, work)) = methods.as_mut() {
            bind_members(
                method_begin..method_end,
                origin.class_method_ids(origin_type).iter().copied(),
                |cur, ori| same_method_identity(item, cur, origin, ori),
                |cur, ori| {
                    info.set(cur, origin_dex, ori);
                    if local_callers(cur) != 0 {
                        work.push(AggregateWork {
                            source: cur,
                            target_dex: origin_dex,
                            target: ori,
                        });
                    }
                },
            );
        }
        if let Some((info, work)) = fields.as_mut() {
            bind_members(
                item.field_ids(t).iter(),
                origin.class_field_ids(origin_type).iter(),
                |cur, ori| same_field_identity(item, cur, origin, ori),
                |cur, ori| {
                    info.set(cur, origin_dex, ori);
                    if keep_empty_field_bindings || local_rw(cur) {
                        work.push(AggregateWork {
                            source: cur,
                            target_dex: origin_dex,
                            target: ori,
                        });
                    }
                },
            );
        }
    }
    (methods, fields)
}

/// `f` on every element, in parallel. What it returns, in order.
fn for_each<T: Send, R: Send>(
    exec: &ScopedExecutor,
    all: impl IntoIterator<Item = T>,
    f: impl Fn(usize, T) -> R + Sync,
) -> Vec<R> {
    let f = &f;
    let jobs = all.into_iter().enumerate();
    run_all(exec, jobs.map(|(i, x)| move || f(i, x)).collect())
}

/// `PrepareCompactMethodIndex`: lays out the final rows of one reverse table across all dex
/// files. `indexes[i]` holds dex `i`'s local counts as row sizes
/// ([`layout_of`](CompactMethodIndex::layout_of)); `work[i]` its pending work items;
/// `bound(i)` which rows of dex `i` are bound to another dex.
///
/// Afterwards every bound row's cursor is at the slot its edges take in the definition's row.
/// Those of the unbound rows are still to be set, by [`source_cursors`].
///
/// `false` when some dex's total (local plus imported edges) does not fit a `u32` boundary,
/// where C++ `CompactMethodIndex::Allocate` calls `std::abort()`. See [`empty_rows`].
///
/// What concerns one dex runs in parallel; the imports, which concern two, do not.
fn prepare_layout<'b>(
    exec: &ScopedExecutor,
    indexes: &mut [CompactMethodIndex],
    work: &[Vec<AggregateWork>],
    bound: impl Fn(usize) -> Option<&'b Bindings> + Sync,
) -> bool {
    for (owner, items) in work.iter().enumerate() {
        for w in items {
            let count = indexes[owner].local_count(w.source);
            if count == 0 {
                continue;
            }
            indexes[owner].empty_row(w.source);
            if let Some(target) = indexes.get_mut(usize::from(w.target_dex)) {
                target.add_row_count(w.target, count);
            }
        }
    }
    let allocated = for_each(exec, indexes.iter_mut(), |owner, index| {
        if !index.allocate() {
            return false;
        }
        let bound = bound(owner);
        for row in 0..index.rows() as u32 {
            if !is_bound(bound, row) {
                index.reserve_local(row);
            }
        }
        true
    });
    if allocated.contains(&false) {
        return false;
    }
    for (owner, items) in work.iter().enumerate() {
        for w in items {
            let count = indexes[owner].local_count(w.source);
            if count == 0 {
                continue;
            }
            let Some(next) = indexes
                .get_mut(usize::from(w.target_dex))
                .and_then(|t| t.cursor(w.target))
            else {
                continue;
            };
            let begin = *next;
            *next = next.saturating_add(count);
            indexes[owner].set_import_cursor(w.source, begin);
        }
    }
    true
}

/// Whether a row is bound to another dex.
#[inline]
fn is_bound(bindings: Option<&Bindings>, row: u32) -> bool {
    bindings.is_some_and(|b| b.get(row).is_some())
}

/// The cursors the edges of dex `owner` are written with: `cursors`, those of
/// [`prepare_layout`], with the ones of unbound rows at their begin.
fn source_cursors(
    index: &CompactMethodIndex,
    mut cursors: Vec<u32>,
    bound: Option<&Bindings>,
) -> Vec<u32> {
    for (row, cursor) in cursors.iter_mut().enumerate() {
        if !is_bound(bound, row as u32) {
            *cursor = index.row_begin(row as u32);
        }
    }
    cursors
}

/// A laid-out index of `rows` empty rows.
///
/// What the aggregation publishes for every dex when the layout overflows `u32`
/// ([`prepare_layout`] returns `false`). C++ aborts the process there (`Allocate`); ruling R27
/// allows a clean result instead. Publishing empty rows keeps the invariant that a ready
/// aggregate flag means every dex has its table, so readers never meet a ready flag without
/// one. Leaving the flag unset instead would make every later query redo the same O(edges)
/// layout and fail again: the overflow depends only on the loaded dex files, which do not
/// change.
fn empty_rows(rows: usize) -> CompactMethodIndex {
    let mut index = CompactMethodIndex::begin_counts(rows);
    index.finish_counts(0);
    index.begin_layout();
    let allocated = index.allocate();
    debug_assert!(allocated);
    index.finish();
    index
}

/// Writes one edge: takes the next slot of `source_row` in `cursors`, the cursors of the dex
/// the edge comes from, and stores the edge in `target` at it (the source's own table for an
/// unbound row).
#[inline]
fn write_edge(
    cursors: &mut [u32],
    source_row: u32,
    target: Option<&CompactMethodIndex>,
    edge: MethodReference,
) {
    let Some(cursor) = cursors.get_mut(source_row as usize) else {
        return;
    };
    let pos = *cursor;
    *cursor = cursor.saturating_add(1);
    if let Some(t) = target {
        t.write(pos as usize, edge.dex, edge.idx);
    }
}

impl DexKit {
    /// The cross-ref part of `NeedWarmUp`: whether [`ensure_cross_ref`](Self::ensure_cross_ref)
    /// has something to build. Takes no lock.
    pub(crate) fn needs_cross_ref(&self, items: &[Arc<DexItem>], required: u32) -> bool {
        let cross_flags = required & K_CROSS_REF_IDENTITY_FLAGS;
        let aggregate_flags = required & K_CROSS_REF_AGGREGATE_FLAGS;
        items.iter().any(|i| i.cross_gate().need(cross_flags))
            || self.aggregate_gate().need(aggregate_flags)
    }

    /// The cross-ref phase of `InitDexCache` for the normalized init flags `required`.
    pub(crate) fn ensure_cross_ref(&self, dexes: &Dexes, required: u32) {
        let items = dexes.items();
        let cross_flags = required & K_CROSS_REF_IDENTITY_FLAGS;
        if cross_flags == 0 {
            return;
        }
        let aggregate_flags = required & K_CROSS_REF_AGGREGATE_FLAGS;
        if !self.needs_cross_ref(items, required) {
            return;
        }

        // `BeginPutCrossRef` on every dex, then `PutCrossRef` on the claimed ones in parallel.
        let claims: Vec<_> = items
            .iter()
            .map(|item| (item, item.cross_gate().begin(cross_flags)))
            .filter(|(_, claim)| claim.flags() != 0)
            .collect();
        if !claims.is_empty() {
            let threads = (self.thread_num() as usize).min(claims.len());
            let jobs: Vec<_> = claims
                .into_iter()
                .map(|(item, claim)| {
                    move || {
                        let (methods, fields) = put_cross_ref(dexes, item, claim.flags());
                        item.publish_cross_ref(methods, fields);
                        claim.finish();
                    }
                })
                .collect();
            run_all(&ScopedExecutor::new(threads), jobs);
        }
        for item in items {
            item.cross_gate().wait(cross_flags);
        }

        let claim = self.aggregate_gate().begin(aggregate_flags);
        if claim.flags() != 0 {
            self.build_cross_ref_aggregates(items, claim.flags());
            claim.finish();
        }
        self.aggregate_gate().wait(aggregate_flags);
    }

    /// `BuildCrossRefAggregates`: `BuildCompactCallers` and / or `BuildCompactFields`.
    fn build_cross_ref_aggregates(&self, items: &[Arc<DexItem>], flags: u32) {
        #[cfg(test)]
        self.count_aggregate_build(flags);
        let threads = (self.thread_num() as usize).min(items.len());
        let exec = ScopedExecutor::new(threads);
        if flags & K_CALLER_METHOD != 0 {
            self.build_compact_callers(&exec, items);
        }
        if flags & K_RW_FIELD_METHOD != 0 {
            self.build_compact_fields(&exec, items);
        }
    }

    /// The local counts of one reverse table of every dex, ready for layout.
    fn local_counts(
        exec: &ScopedExecutor,
        items: &[Arc<DexItem>],
        table: impl for<'d> Fn(&'d DexItem) -> Option<&'d CompactMethodIndex> + Sync,
        rows: impl Fn(&DexItem) -> usize + Sync,
    ) -> Vec<CompactMethodIndex> {
        for_each(exec, items, |_, item| match table(item) {
            Some(counted) => CompactMethodIndex::layout_of(counted),
            None => {
                let mut empty = CompactMethodIndex::begin_counts(rows(item));
                empty.finish_counts(0);
                empty.begin_layout();
                empty
            }
        })
    }

    /// `BuildCompactCallers`.
    fn build_compact_callers(&self, exec: &ScopedExecutor, items: &[Arc<DexItem>]) {
        let rows = |i: &DexItem| i.dex().method_count();
        let mut callers = Self::local_counts(exec, items, DexItem::method_caller_counts, rows);
        let work: Vec<_> = items.iter().map(|i| i.pending_work(false)).collect();
        let bound = |d: usize| items[d].method_bindings();
        if !prepare_layout(exec, &mut callers, &work, bound) {
            for item in items {
                item.publish_callers(empty_rows(item.dex().method_count()));
            }
            return;
        }
        let cursors: Vec<_> = callers.iter_mut().map(|c| c.take_cursors()).collect();
        for_each(exec, cursors, |s, cursors| {
            let source = &items[s];
            let Some(invoking) = source.method_invokings() else {
                return;
            };
            let bindings = bound(s);
            let mut cursors = source_cursors(&callers[s], cursors, bindings);
            for t in source.class_def_types() {
                for &caller in source.class_method_ids(t) {
                    for &invoked in invoking.get(caller as usize) {
                        let invoked = u32::from(invoked);
                        let target = bindings
                            .and_then(|b| b.get(invoked))
                            .map_or(s, |(d, _)| usize::from(d));
                        let edge = MethodReference {
                            dex: source.id(),
                            idx: caller,
                        };
                        write_edge(&mut cursors, invoked, callers.get(target), edge);
                    }
                }
            }
        });
        for_each(exec, items.iter().zip(callers), |_, (item, mut index)| {
            index.finish();
            item.publish_callers(index);
        });
    }

    /// `BuildCompactFields`.
    fn build_compact_fields(&self, exec: &ScopedExecutor, items: &[Arc<DexItem>]) {
        let rows = |i: &DexItem| i.dex().field_count();
        let mut gets = Self::local_counts(exec, items, DexItem::field_get_counts, rows);
        let mut puts = Self::local_counts(exec, items, DexItem::field_put_counts, rows);
        let work: Vec<_> = items.iter().map(|i| i.pending_work(true)).collect();
        let bound = |d: usize| items[d].field_bindings();
        if !prepare_layout(exec, &mut gets, &work, bound)
            || !prepare_layout(exec, &mut puts, &work, bound)
        {
            for item in items {
                let rows = item.dex().field_count();
                item.publish_field_rw(empty_rows(rows), empty_rows(rows));
            }
            return;
        }
        let cursors: Vec<_> = gets
            .iter_mut()
            .zip(&mut puts)
            .map(|(g, p)| (g.take_cursors(), p.take_cursors()))
            .collect();
        for_each(exec, cursors, |s, (get_cursors, put_cursors)| {
            let source = &items[s];
            let Some(uses) = source.method_using_fields() else {
                return;
            };
            let bindings = bound(s);
            let mut get_cursors = source_cursors(&gets[s], get_cursors, bindings);
            let mut put_cursors = source_cursors(&puts[s], put_cursors, bindings);
            for t in source.class_def_types() {
                for &method in source.class_method_ids(t) {
                    for &field_use in uses.get(method as usize) {
                        let (field, is_getter) = decode_field_use(field_use);
                        let target = bindings
                            .and_then(|b| b.get(field))
                            .map_or(s, |(d, _)| usize::from(d));
                        let edge = MethodReference {
                            dex: source.id(),
                            idx: method,
                        };
                        let (cursors, table) = match is_getter {
                            true => (&mut get_cursors, &gets),
                            false => (&mut put_cursors, &puts),
                        };
                        write_edge(cursors, field, table.get(target), edge);
                    }
                }
            }
        });
        let built = items.iter().zip(gets.into_iter().zip(puts));
        for_each(exec, built, |_, (item, (mut get, mut put))| {
            get.finish();
            put.finish();
            item.publish_field_rw(get, put);
        });
    }

    /// `GetCallMethods`: every method invoking method `id`, as a `MethodMetaArrayHolder`.
    /// Empty for a method another dex defines: its callers are on the definition.
    pub fn get_call_methods(&self, id: i64) -> Vec<u8> {
        let guard = self.enter_query(K_CALLER_METHOD | K_METHOD_INVOKING);
        self.reverse_rows(guard.dexes(), id, DexItem::method_callers)
    }

    /// `GetInvokeMethods`: every method invoked by method `id` (one row per `invoke-*`).
    pub fn get_invoke_methods(&self, id: i64) -> Vec<u8> {
        let guard = self.enter_query(K_CALLER_METHOD | K_METHOD_INVOKING);
        let dexes = guard.dexes();
        let invoked = try_decode_id(id)
            .and_then(|(dex, idx)| Some((dexes.dex_item(dex)?, idx)))
            .and_then(|(item, idx)| Some((item, item.method_invokings()?.get(idx as usize))));
        let Some((item, invoked)) = invoked else {
            return MethodRows::new(0).finish();
        };
        let mut rows = MethodRows::new(invoked.len());
        for &m in invoked {
            rows.push(dexes, item, u32::from(m));
        }
        rows.finish()
    }

    /// `FieldGetMethods`: every method reading field `id`.
    pub fn field_get_methods(&self, id: i64) -> Vec<u8> {
        let guard = self.enter_query(K_RW_FIELD_METHOD | K_METHOD_USING_FIELD);
        self.reverse_rows(guard.dexes(), id, DexItem::field_get_methods)
    }

    /// `FieldPutMethods`: every method writing field `id`.
    pub fn field_put_methods(&self, id: i64) -> Vec<u8> {
        let guard = self.enter_query(K_RW_FIELD_METHOD | K_METHOD_USING_FIELD);
        self.reverse_rows(guard.dexes(), id, DexItem::field_put_methods)
    }

    /// The methods of row `id` of an aggregated reverse table. An id naming no dex or no row
    /// gives an empty holder (C++ reads out of bounds).
    fn reverse_rows(
        &self,
        dexes: &Dexes,
        id: i64,
        table: impl for<'d> Fn(&'d DexItem) -> Option<&'d CompactMethodIndex>,
    ) -> Vec<u8> {
        let references = try_decode_id(id)
            .and_then(|(dex, idx)| Some(table(dexes.dex_item(dex)?)?.get(idx as usize)))
            .unwrap_or_default();
        let mut rows = MethodRows::new(references.len());
        for r in references {
            if let Some(item) = dexes.dex_item(r.dex) {
                rows.push(dexes, item, r.idx);
            }
        }
        rows.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::path::PathBuf;
    use std::sync::Barrier;

    fn multidex_apk() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../dexkit-diff/fixtures/multidex/multidex.apk")
    }

    /// Ids of every method and field of every dex.
    fn all_ids(kit: &DexKit) -> (Vec<i64>, Vec<i64>) {
        let (mut methods, mut fields) = (Vec::new(), Vec::new());
        for item in kit.dex_items() {
            let dex = item.dex();
            methods.extend(
                (0..dex.method_count() as u32).map(|m| crate::index::encode_id(item.id(), m)),
            );
            fields.extend(
                (0..dex.field_count() as u32).map(|f| crate::index::encode_id(item.id(), f)),
            );
        }
        (methods, fields)
    }

    fn snapshot(kit: &DexKit) -> Vec<Vec<u8>> {
        let (methods, fields) = all_ids(kit);
        let mut out = Vec::new();
        for &m in &methods {
            out.push(kit.get_call_methods(m));
            out.push(kit.get_invoke_methods(m));
        }
        for &f in &fields {
            out.push(kit.field_get_methods(f));
            out.push(kit.field_put_methods(f));
        }
        out
    }

    #[test]
    fn concurrent_queries_build_each_aggregate_once() {
        let kit = DexKit::open(&multidex_apk(), 0).expect("open multidex.apk");
        assert_eq!(kit.dex_num(), 3);
        let (methods, fields) = all_ids(&kit);
        let barrier = Barrier::new(16);
        std::thread::scope(|s| {
            for t in 0..16 {
                let (kit, barrier, methods, fields) = (&kit, &barrier, &methods, &fields);
                s.spawn(move || {
                    barrier.wait();
                    match t % 3 {
                        0 => drop(kit.get_call_methods(methods[t % methods.len()])),
                        1 => drop(kit.field_put_methods(fields[t % fields.len()])),
                        _ => drop(kit.get_using_fields(methods[t % methods.len()])),
                    }
                });
            }
        });
        assert_eq!(kit.aggregate_builds_of(K_CALLER_METHOD), 1);
        assert_eq!(kit.aggregate_builds_of(K_RW_FIELD_METHOD), 1);
        assert_eq!(kit.cross_ref_aggregate_flags(), K_CROSS_REF_AGGREGATE_FLAGS);
        for item in kit.dex_items() {
            assert_eq!(
                item.cross_ready_flags(),
                K_CROSS_REF_IDENTITY_FLAGS,
                "dex {}",
                item.id()
            );
            assert!(item.method_callers().is_some() && item.field_get_methods().is_some());
        }
        // Ready aggregates are never rebuilt.
        let first = snapshot(&kit);
        assert_eq!(kit.aggregate_builds_of(K_CALLER_METHOD), 1);
        assert_eq!(kit.aggregate_builds_of(K_RW_FIELD_METHOD), 1);
        let fresh = DexKit::open(&multidex_apk(), 0).expect("open multidex.apk");
        assert_eq!(first, snapshot(&fresh));
    }

    #[test]
    fn unwound_aggregate_build_is_retried() {
        let kit = DexKit::open(&multidex_apk(), 0).expect("open multidex.apk");
        let (methods, _) = all_ids(&kit);
        kit.fail_next_aggregate();
        let failed = catch_unwind(AssertUnwindSafe(|| kit.get_call_methods(methods[0])));
        assert!(failed.is_err());
        assert_eq!(kit.cross_ref_aggregate_flags(), 0);
        // The claim was released: the next query builds the aggregate instead of hanging.
        let rows = snapshot(&kit);
        assert_eq!(kit.aggregate_builds_of(K_CALLER_METHOD), 2);
        assert_eq!(
            kit.cross_ref_aggregate_flags() & K_CALLER_METHOD,
            K_CALLER_METHOD
        );
        let fresh = DexKit::open(&multidex_apk(), 0).expect("open multidex.apk");
        assert_eq!(rows, snapshot(&fresh));
    }

    #[test]
    fn overflowing_layout_is_reported_and_empty_rows_are_empty() {
        // Dex 0 row 0 holds u32::MAX local edges bound to dex 1 row 0, which has one local
        // edge of its own: dex 1's row would need u32::MAX + 1 slots.
        let owner = CompactMethodIndex::with_local_counts(vec![u32::MAX]);
        let target = CompactMethodIndex::with_local_counts(vec![1]);
        let mut indexes = vec![owner, target];
        let work = vec![
            vec![AggregateWork {
                source: 0,
                target_dex: 1,
                target: 0,
            }],
            Vec::new(),
        ];
        let exec = ScopedExecutor::new(1);
        indexes.iter_mut().for_each(|i| i.begin_layout());
        let mut bindings = Bindings::new(1);
        bindings.set(0, 1, 0);
        let bound = |d: usize| (d == 0).then_some(&bindings);
        assert!(!prepare_layout(&exec, &mut indexes, &work, bound));

        let empty = empty_rows(3);
        assert_eq!(empty.rows(), 3);
        assert_eq!(empty.edges(), 0);
        assert!((0..4).all(|r| empty.get(r).is_empty()));
    }

    #[test]
    fn using_fields_binds_field_identities_without_aggregates() {
        let kit = DexKit::open(&multidex_apk(), 0).expect("open multidex.apk");
        let (methods, _) = all_ids(&kit);
        let _ = kit.get_using_fields(methods[0]);
        assert_eq!(kit.cross_ref_aggregate_flags(), 0);
        for item in kit.dex_items() {
            assert_eq!(item.cross_ready_flags(), K_FIELD_IDENTITY);
            assert!(item.field_get_methods().is_none());
        }
        // classes.dex binds Lp2/Helper;->sField to its definition in classes2.dex.
        let item = kit.dex_item(0).unwrap();
        let dex = item.dex();
        let bound = (0..dex.field_count() as u32).find(|&f| {
            let fid = dex.field(f);
            item.type_name(u32::from(fid.class_idx)) == b"Lp2/Helper;"
                && item.string(fid.name_idx) == b"sField"
        });
        let (origin_dex, origin_field) = item.field_cross_info(bound.unwrap()).expect("bound");
        assert_eq!(origin_dex, 1);
        let origin = kit.dex_item(1).unwrap();
        assert!(origin.is_type_defined(u32::from(origin.dex().field(origin_field).class_idx)));
    }
}
