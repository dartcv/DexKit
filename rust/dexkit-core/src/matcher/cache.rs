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
//! holding owned values only. It is purely an optimization: a cached value is a function of
//! the bytes at its key, so a matcher returns the same result on a cold or a warm cache.
//!
//! # Binding (the reset contract, enforced)
//!
//! A key is an address, so an entry is only valid while the buffer it came from is alive and
//! unchanged. The types make that hold:
//!
//! - matchers only see a cache through a [`BoundCache`], and [`MatchCtx::new`](super::MatchCtx::new)
//!   only takes one;
//! - [`WorkerCache::bind`]`(query_id, buf)` borrows the query buffer for as long as the
//!   binding (and every context built on it) lives, so the buffer cannot be dropped or
//!   mutated meanwhile;
//! - binding to another query id, or to another buffer (address or length), drops every entry
//!   and starts a new generation; a binding of an older generation (still alive after the
//!   cache was rebound) no longer reads or writes entries, and neither does a lookup whose key
//!   lies outside the bound buffer. Such lookups just build the value.
//!
//! [`BoundCache::disabled`] never caches, for callers without a query buffer at hand.
//!
//! # Call protocol (find and batch entry points, Tasks 16 / 20)
//!
//! 1. Take one id per find or batch call: `let id = next_query_id();`.
//! 2. Inside each job (on whatever thread runs it), get the thread's cache bound to that id
//!    and the call's query buffer: `with_worker_cache(id, query_bytes, |cache| { let ctx =
//!    MatchCtx::new(dexes, item, cache); ... })`.
//! 3. On the caller thread, hold a [`WorkerCacheGuard`] (`let _g = WorkerCacheGuard::new();`)
//!    for the call, so the caller's entries are dropped when it returns or unwinds.
//!
//! The entries of other threads are the executor's business. A worker of the shared pool
//! ([`crate::scheduler`]) drops its entries before it runs a task of another query and before
//! it goes idle, so it outlives queries but its entries do not. Helper threads of
//! `ScopedExecutor` exit with the call.
//!
//! # R36: no `TypeNameDescriptor` sharing
//!
//! The C++ cache of the `TypeNameDescriptor` scope is keyed by the class name *string*, not
//! by its `StringMatcher`, so two matchers sharing one deduplicated string under different
//! match types share the first one's descriptor there. That key is incomplete; ruling R36
//! keeps the Rust key (the matcher), which gives every matcher its own descriptor. Kotlin
//! never builds shared strings (`createSharedString` has no use in `dexkit/src/main/java`),
//! so no Kotlin query can tell the two apart. Intentional divergence.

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
    /// `OpCodeMatchers`: [`super::op_codes::OpCodeFinder`].
    OpCodes,
    /// `UsingNumbers`: `Vec<QueryNumber>`.
    UsingNumbers,
}

/// The address of a matcher table: its cache key.
#[inline]
pub(crate) fn table_key(t: &Table<'_>) -> usize {
    t.buf().as_ptr() as usize + t.loc()
}

/// What a cache is bound to: the query id and the address range of its buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Binding {
    query_id: u64,
    begin: usize,
    end: usize,
}

/// Cached values by scope and table address. A query has few of them, and a matcher asks for
/// one per candidate: the first ones are found by comparing, without a hash.
#[derive(Default)]
struct Entries {
    few: Vec<(usize, CacheScope, Rc<dyn Any>)>,
    many: hashbrown::HashMap<(CacheScope, usize), Rc<dyn Any>>,
}

impl Entries {
    /// How many are found by comparing.
    const FEW: usize = 8;

    #[inline]
    fn get(&self, scope: CacheScope, key: usize) -> Option<&Rc<dyn Any>> {
        for (k, s, value) in &self.few {
            if *k == key && *s == scope {
                return Some(value);
            }
        }
        match self.many.is_empty() {
            true => None,
            false => self.many.get(&(scope, key)),
        }
    }

    /// Inserts or replaces.
    fn insert(&mut self, scope: CacheScope, key: usize, value: Rc<dyn Any>) {
        let known = self
            .few
            .iter_mut()
            .find(|(k, s, _)| (*k, *s) == (key, scope));
        if let Some(entry) = known {
            entry.2 = value;
        } else if self.few.len() < Self::FEW && !self.many.contains_key(&(scope, key)) {
            self.few.push((key, scope, value));
        } else {
            self.many.insert((scope, key), value);
        }
    }

    fn len(&self) -> usize {
        self.few.len() + self.many.len()
    }

    fn clear(&mut self) {
        self.few.clear();
        self.many.clear();
    }
}

/// Per-worker matcher scratch space; see the module docs. Not `Sync`: each worker owns one.
#[derive(Default)]
pub struct WorkerCache {
    binding: Cell<Binding>,
    /// Bumped on every reset; a [`BoundCache`] of another generation bypasses the entries.
    generation: Cell<u64>,
    entries: RefCell<Entries>,
}

impl std::fmt::Debug for WorkerCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerCache")
            .field("binding", &self.binding.get())
            .field("generation", &self.generation.get())
            .field("entries", &self.len())
            .finish()
    }
}

impl WorkerCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds the cache to query `query_id` and its buffer `buf` (`Rebind(query_id)`): every
    /// entry is dropped unless the cache was last bound to the same id and the same buffer.
    pub fn bind<'b>(&'b self, query_id: u64, buf: &'b [u8]) -> BoundCache<'b> {
        let binding = Binding {
            query_id,
            begin: buf.as_ptr() as usize,
            end: buf.as_ptr() as usize + buf.len(),
        };
        if self.binding.get() != binding {
            self.detach();
            self.binding.set(binding);
        }
        BoundCache {
            cache: Some(self),
            generation: self.generation.get(),
        }
    }

    /// Drops every entry (the query this worker ran is over) and invalidates every binding.
    pub fn detach(&self) {
        self.entries.borrow_mut().clear();
        self.binding.set(Binding::default());
        self.generation.set(self.generation.get() + 1);
    }

    /// Number of cached values.
    pub fn len(&self) -> usize {
        self.entries.borrow().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A [`WorkerCache`] bound to one query buffer (see the module docs); what the matchers use.
#[derive(Clone, Copy)]
pub struct BoundCache<'b> {
    cache: Option<&'b WorkerCache>,
    generation: u64,
}

impl std::fmt::Debug for BoundCache<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundCache")
            .field("enabled", &self.cache.is_some())
            .field("generation", &self.generation)
            .finish()
    }
}

impl BoundCache<'static> {
    /// A binding that caches nothing: every lookup builds its value.
    pub fn disabled() -> Self {
        BoundCache {
            cache: None,
            generation: 0,
        }
    }
}

impl BoundCache<'_> {
    /// The cache, if this binding is still the cache's current one and `key` lies in the
    /// bound buffer.
    fn usable(&self, key: usize) -> Option<&WorkerCache> {
        let cache = self.cache?;
        // Every binding is of a generation of its own, so this is the binding `self` is of.
        let Binding { begin, end, .. } = cache.binding.get();
        (cache.generation.get() == self.generation && (begin..end).contains(&key)).then_some(cache)
    }

    /// The value cached under `(scope, key)`, built by `build` on a miss. An error of `build`
    /// is returned and nothing is cached.
    pub(crate) fn get_or_try_insert<T: 'static, E>(
        &self,
        scope: CacheScope,
        key: usize,
        build: impl FnOnce() -> Result<T, E>,
    ) -> Result<Rc<T>, E> {
        let Some(cache) = self.usable(key) else {
            return build().map(Rc::new);
        };
        let hit = cache.entries.borrow().get(scope, key).cloned();
        if let Some(value) = hit.and_then(|v| v.downcast::<T>().ok()) {
            return Ok(value);
        }
        // Built without holding the borrow: `build` may use the cache itself.
        let value = Rc::new(build()?);
        if cache.generation.get() == self.generation {
            cache
                .entries
                .borrow_mut()
                .insert(scope, key, value.clone() as Rc<dyn Any>);
        }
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

/// Runs `f` with the current thread's cache bound to `query_id` and its buffer `buf`
/// (`GetMatcherCache` -> `GetMatcherThreadLocalQueryCache().Rebind(query_id)`).
pub fn with_worker_cache<R>(query_id: u64, buf: &[u8], f: impl FnOnce(BoundCache<'_>) -> R) -> R {
    WORKER_CACHE.with(|cache| f(cache.bind(query_id, buf)))
}

/// Drops the current thread's entries (the query it worked for detached).
pub fn detach_worker_cache() {
    WORKER_CACHE.with(WorkerCache::detach);
}

/// Number of values the current thread's cache holds.
#[cfg(test)]
pub(crate) fn worker_cache_len() -> usize {
    WORKER_CACHE.with(WorkerCache::len)
}

/// Calls [`detach_worker_cache`] on drop: held by a find or batch call on its caller thread.
#[derive(Debug)]
pub struct WorkerCacheGuard(std::marker::PhantomData<*const ()>);

impl WorkerCacheGuard {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        WorkerCacheGuard(std::marker::PhantomData)
    }
}

impl Drop for WorkerCacheGuard {
    fn drop(&mut self) {
        detach_worker_cache();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_live_until_rebound_or_detached() {
        let cache = WorkerCache::new();
        let buf = vec![0u8; 64];
        let key = buf.as_ptr() as usize + 3;
        let built = Cell::new(0);
        let get = |bound: BoundCache<'_>| {
            *bound.get_or_insert(CacheScope::OpCodes, key, || {
                built.set(built.get() + 1);
                7u32
            })
        };
        assert_eq!(get(cache.bind(7, &buf)), 7);
        assert_eq!(get(cache.bind(7, &buf)), 7);
        assert_eq!(built.get(), 1);
        assert_eq!(cache.len(), 1);
        // Another query id, the same buffer: a reset.
        let bound = cache.bind(8, &buf);
        assert!(cache.is_empty());
        assert_eq!(get(bound), 7);
        assert_eq!(built.get(), 2);
        // Another buffer under the same id: a reset too.
        let other = vec![0u8; 32];
        let _ = cache.bind(8, &other);
        assert!(cache.is_empty());
        cache.detach();
        assert!(cache.is_empty());
    }

    #[test]
    fn stale_bindings_and_foreign_keys_bypass_the_entries() {
        let cache = WorkerCache::new();
        let a = vec![0u8; 16];
        let b = vec![0u8; 16];
        let old = cache.bind(1, &a);
        let _new = cache.bind(2, &b);
        // `old` is of a dropped generation: it neither reads nor writes entries.
        old.get_or_insert(CacheScope::OpCodes, a.as_ptr() as usize, || 1u8);
        assert!(cache.is_empty());
        // Also if another query has the same buffer.
        let of_2 = cache.bind(2, &b);
        let of_3 = cache.bind(3, &b);
        of_2.get_or_insert(CacheScope::OpCodes, b.as_ptr() as usize, || 1u8);
        assert!(cache.is_empty());
        of_3.get_or_insert(CacheScope::OpCodes, b.as_ptr() as usize, || 1u8);
        assert_eq!(cache.len(), 1);
        let stale = of_2.get_or_insert(CacheScope::OpCodes, b.as_ptr() as usize, || 2u8);
        assert_eq!(*stale, 2);
        // A key outside the bound buffer is not cached either.
        let bound = cache.bind(2, &b);
        bound.get_or_insert(CacheScope::OpCodes, a.as_ptr() as usize, || 1u8);
        assert!(cache.is_empty());
        bound.get_or_insert(CacheScope::OpCodes, b.as_ptr() as usize, || 1u8);
        assert_eq!(cache.len(), 1);
        // The disabled binding never caches.
        let built = BoundCache::disabled().get_or_insert(CacheScope::OpCodes, 0, || 5u8);
        assert_eq!(*built, 5);
    }

    #[test]
    fn a_failed_build_caches_nothing() {
        let cache = WorkerCache::new();
        let buf = [0u8; 4];
        let r: Result<Rc<u32>, &str> = cache.bind(1, &buf).get_or_try_insert(
            CacheScope::UsingNumbers,
            buf.as_ptr() as usize,
            || Err("bad"),
        );
        assert!(r.is_err());
        assert!(cache.is_empty());
    }

    #[test]
    fn thread_cache_rebinds_per_query_and_detaches_on_guard_drop() {
        let buf = vec![0u8; 8];
        let key = buf.as_ptr() as usize;
        let q1 = next_query_id();
        {
            let _guard = WorkerCacheGuard::new();
            with_worker_cache(q1, &buf, |c| {
                c.get_or_insert(CacheScope::OpCodes, key, || 1u8);
            });
            with_worker_cache(q1, &buf, |_| ());
            assert_eq!(worker_cache_len(), 1);
            with_worker_cache(next_query_id(), &buf, |_| ());
            assert_eq!(worker_cache_len(), 0);
            with_worker_cache(q1, &buf, |c| {
                c.get_or_insert(CacheScope::OpCodes, key, || 1u8);
            });
            assert_eq!(worker_cache_len(), 1);
        }
        assert_eq!(worker_cache_len(), 0);
    }
}
