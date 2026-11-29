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

//! The per-worker matcher cache: `GetMatcherCache`, `MatcherThreadLocalQueryCache` and the
//! thread registry of `matcher_thread_cache_registry.h`.
//!
//! C++ memoizes, per query and per worker thread, what a matcher derives from the query
//! alone: the descriptor a class name pattern stands for, the keyword set of a `using_strings`
//! list, the op code pattern, the decoded `using_numbers`. Entries are keyed by the address of
//! the matcher table they come from and dropped when the worker is rebound to another query
//! (`Rebind(query_id)`) or exits (`ReleaseCurrentThreadLocalCaches`).
//!
//! [`WorkerCache`] is the same arena: a `RefCell` map keyed by `(scope, table address)`,
//! holding owned values only (nothing borrows the query buffer). It is purely an optimization:
//! a cached value is a function of the bytes at its key, so a matcher returns the same result
//! on a cold, warm or shared cache. That holds as long as the key still names the same bytes,
//! which is the one rule a user of the cache must keep: **a cache is used with one set of live
//! query buffers at a time**; before matching against a buffer that may reuse the address of
//! a dropped one, [`WorkerCache::detach`] it or [`WorkerCache::rebind`] it to a new query id
//! (what the find entry points do through [`with_worker_cache`]).
//!
//! The C++ cache of the `TypeNameDescriptor` scope is keyed by the class name *string*, not
//! by its `StringMatcher`, so two matchers sharing one (deduplicated) string under different
//! match types share the first one's descriptor there. The Kotlin builder never shares
//! strings; here the key is the matcher, which gives every matcher its own descriptor.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use flatbuffers::Table;

/// `MatcherCacheScope`: what a cache entry holds. The value type is fixed per scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CacheScope {
    /// `AnnotationUsingStringsKeywords`: [`super::using::UsingStrings`].
    AnnotationUsingStrings,
    /// `TypeNameDescriptor` (+ `StringMatcherNormalized`): [`super::class::TypeNamePattern`].
    TypeNameDescriptor,
    /// `ClassUsingStringsKeywords`: [`super::using::UsingStrings`].
    ClassUsingStrings,
    /// `MethodUsingStringsKeywords`: [`super::using::UsingStrings`].
    MethodUsingStrings,
    /// `OpCodeMatchers`: [`super::op_codes::OpCodePattern`].
    OpCodes,
    /// `UsingNumbers`: `Vec<QueryNumber>`.
    UsingNumbers,
}

/// The address of a matcher table: its cache key.
#[inline]
pub(crate) fn table_key(t: &Table<'_>) -> usize {
    t.buf().as_ptr() as usize + t.loc()
}

/// Per-worker matcher scratch space; see the module docs. Not `Sync`: each worker owns one.
#[derive(Default)]
pub struct WorkerCache {
    query_id: Cell<u64>,
    entries: RefCell<hashbrown::HashMap<(CacheScope, usize), Rc<dyn Any>>>,
}

impl std::fmt::Debug for WorkerCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerCache")
            .field("query_id", &self.query_id.get())
            .field("entries", &self.len())
            .finish()
    }
}

impl WorkerCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// `Rebind(query_id)`: drops every entry if the cache was last used by another query.
    pub fn rebind(&self, query_id: u64) {
        if self.query_id.get() != query_id {
            self.detach();
            self.query_id.set(query_id);
        }
    }

    /// Drops every entry (the query this worker ran is over).
    pub fn detach(&self) {
        self.entries.borrow_mut().clear();
    }

    /// Number of cached values.
    pub fn len(&self) -> usize {
        self.entries.borrow().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The value cached under `(scope, key)`, built by `build` on a miss. An error of `build`
    /// is returned and nothing is cached.
    pub(crate) fn get_or_try_insert<T: 'static, E>(
        &self,
        scope: CacheScope,
        key: usize,
        build: impl FnOnce() -> Result<T, E>,
    ) -> Result<Rc<T>, E> {
        let hit = self.entries.borrow().get(&(scope, key)).cloned();
        if let Some(value) = hit.and_then(|v| v.downcast::<T>().ok()) {
            return Ok(value);
        }
        // Built without holding the borrow: `build` may use the cache itself.
        let value = Rc::new(build()?);
        self.entries
            .borrow_mut()
            .insert((scope, key), value.clone() as Rc<dyn Any>);
        Ok(value)
    }

    pub(crate) fn get_or_insert<T: 'static>(
        &self,
        scope: CacheScope,
        key: usize,
        build: impl FnOnce() -> T,
    ) -> Rc<T> {
        match self.get_or_try_insert::<T, std::convert::Infallible>(scope, key, || Ok(build())) {
            Ok(value) => value,
            Err(never) => match never {},
        }
    }
}

thread_local! {
    /// The cache of the current worker thread (the C++ `thread_local` slots; dropped when the
    /// thread exits, like `ReleaseCurrentThreadLocalCaches`).
    static WORKER_CACHE: WorkerCache = WorkerCache::default();
}

/// A fresh query id (`QueryContext::GetQueryId`); never 0, the id of an unbound cache.
pub fn next_query_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Runs `f` with the current thread's cache rebound to `query_id` (`GetMatcherCache` ->
/// `GetMatcherThreadLocalQueryCache().Rebind(query_id)`).
pub fn with_worker_cache<R>(query_id: u64, f: impl FnOnce(&WorkerCache) -> R) -> R {
    WORKER_CACHE.with(|cache| {
        cache.rebind(query_id);
        f(cache)
    })
}

/// Drops the current thread's entries (the query it worked for detached).
pub fn detach_worker_cache() {
    WORKER_CACHE.with(WorkerCache::detach);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_live_until_rebound_or_detached() {
        let cache = WorkerCache::new();
        cache.rebind(7);
        let built = std::cell::Cell::new(0);
        let get = |key| {
            cache.get_or_insert(CacheScope::OpCodes, key, || {
                built.set(built.get() + 1);
                key * 2
            })
        };
        assert_eq!(*get(3), 6);
        assert_eq!(*get(3), 6);
        assert_eq!(built.get(), 1);
        cache.rebind(7);
        assert_eq!(cache.len(), 1);
        cache.rebind(8);
        assert!(cache.is_empty());
        assert_eq!(*get(3), 6);
        assert_eq!(built.get(), 2);
        cache.detach();
        assert!(cache.is_empty());
    }

    #[test]
    fn a_failed_build_caches_nothing() {
        let cache = WorkerCache::new();
        let r: Result<Rc<u32>, &str> =
            cache.get_or_try_insert(CacheScope::UsingNumbers, 1, || Err("bad"));
        assert!(r.is_err());
        assert!(cache.is_empty());
    }

    #[test]
    fn thread_cache_rebinds_per_query() {
        let q1 = next_query_id();
        with_worker_cache(q1, |c| {
            c.get_or_insert(CacheScope::OpCodes, 1, || 1u8);
        });
        with_worker_cache(q1, |c| assert_eq!(c.len(), 1));
        with_worker_cache(next_query_id(), |c| assert!(c.is_empty()));
        with_worker_cache(q1, |c| {
            c.get_or_insert(CacheScope::OpCodes, 1, || 1u8);
        });
        detach_worker_cache();
        with_worker_cache(q1, |c| assert!(c.is_empty()));
    }
}
