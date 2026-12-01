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

//! The engine: the set of loaded images and dex files.
//!
//! Loading follows the C++ core (`DexKit::AddDexPath`, `AddZip`, `AddImage`,
//! `AddDex`, `ExportDexFile` in `Core/dexkit/dexkit.cpp`), which is the
//! oracle for what is accepted, how dex ids are assigned and how files are
//! exported.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use parking_lot::Mutex;

use crate::admission::{Admission, AdmissionState, Entrant};
use crate::dex::header::{HEADER_V40_SIZE, HEADER_V41_SIZE, VERSION_41};
use crate::dex::{check_dex_magic, Header};
use crate::dex_item::DexItem;
use crate::error::{Error, Result};
use crate::exec::{run_all, Executor, ScopedExecutor};
use crate::flags::{normalize_init_flags, K_FIELD_IDENTITY};
use crate::gate::FlagGate;
use crate::index::ClassDeclMap;
use crate::mmap::{map_file, Image};
use crate::scheduler::{QueryExecutor, QueryPriority, SharedScheduler};
use crate::trace::QueryTrace;
use crate::zip::extract_dex_images;

/// `sizeof(dex::Header)` in the C++ core: the largest (v41) header.
const HEADER_SIZE: usize = HEADER_V41_SIZE;
/// `alignof(dex::Header)`.
const HEADER_ALIGN: usize = 4;
/// Byte offset of `file_size` inside a dex header.
const FILE_SIZE_OFF: usize = 32;

/// The dex files of an engine at some moment, and which of them defines a class.
///
/// A query looks at the ones it entered with ([`QueryGuard::dexes`]), so its tasks, which look
/// up dex files and classes for every cross-dex reference, share nothing that they would write
/// to: no lock, no reference count. Adding dex files replaces the engine's `Dexes`, or changes
/// them in place if nobody looks at them.
#[derive(Clone, Default)]
pub struct Dexes {
    /// Every image ever added, in order, including those without any dex.
    images: Vec<Arc<Image>>,
    /// All dex files; `items[i].id() == i`.
    items: Vec<Arc<DexItem>>,
    /// `class_declare_dex_map`: descriptor -> `(dex_id, type_idx)` of its
    /// definition in the highest dex id (ruling R30).
    class_decl: ClassDeclMap,
}

impl Dexes {
    /// Every dex file, ordered by id.
    pub fn items(&self) -> &[Arc<DexItem>] {
        &self.items
    }

    /// The dex with the given id (`GetDexItem`).
    #[inline]
    pub fn dex_item(&self, id: u16) -> Option<&DexItem> {
        self.items.get(usize::from(id)).map(|item| &**item)
    }

    /// See [`DexKit::class_decl`].
    pub fn class_decl(&self, desc: &[u8]) -> Option<(u16, u32)> {
        let items = &self.items;
        self.class_decl.get(desc, |(d, t)| {
            items
                .get(usize::from(d))
                .map_or(&[][..], |i| i.type_name(t))
        })
    }

    /// `PutDeclaredClass` for every class_def of `items[from..]`.
    ///
    /// Ruling R30: a class defined in several dex files resolves to the
    /// highest dex id; within one dex the later class_def wins. C++ assigns
    /// `class_declare_dex_map[name] = ...` (dexkit.cpp:1479) as each item is
    /// built, which gives exactly this on its serial `AddDex`/`AddImage`
    /// paths and is one possible outcome of its parallel multi-image paths.
    /// The rule is applied by comparing dex ids at insert time, so the
    /// result does not depend on the order or parallelism of the builds.
    fn put_declared_classes(&mut self, from: usize) {
        let Dexes {
            items, class_decl, ..
        } = self;
        for item in &items[from..] {
            for t in item.class_def_types() {
                let key_of = |(d, t): (u16, u32)| {
                    items
                        .get(usize::from(d))
                        .map_or(&[][..], |i| i.type_name(t))
                };
                // `>=`: class_defs of one dex are visited in order, so a
                // later duplicate replaces an earlier one, as in C++.
                class_decl.insert_if(item.type_name(t), (item.id(), t), key_of, |old, new| {
                    new.0 >= old.0
                });
            }
        }
    }
}

/// An entered query (`QueryExecutionGuard`): the dex files it runs on, warm
/// with the flags it asked for, and the source of the executor for its tasks.
///
/// The query leaves when the guard is dropped, also by a panic. A thread that has a guard must
/// not enter again on the same engine: it would wait for itself if the limit of concurrent
/// queries is reached or a warm-up is needed. No query or getter does.
#[must_use = "the query runs while the guard is alive"]
pub struct QueryGuard<'k> {
    kit: &'k DexKit,
    dexes: Arc<Dexes>,
    test_executor: Option<Arc<dyn Executor + Send + Sync>>,
}

impl Drop for QueryGuard<'_> {
    fn drop(&mut self) {
        self.kit.admission.leave();
    }
}

impl QueryGuard<'_> {
    /// Every dex file, ordered by id, as of entering.
    pub fn items(&self) -> &[Arc<DexItem>] {
        self.dexes.items()
    }

    /// The dex files, as of entering.
    pub fn dexes(&self) -> &Dexes {
        &self.dexes
    }

    /// `CreateQueryExecutor`: attaches query `query_id` to the engine's pool, which is created
    /// if need be, until the executor is dropped. A query without tasks never calls this, so it
    /// starts no threads.
    ///
    /// Unlike C++ it has no skip hint for `find_first` queries, see [`crate::exec`] (R38).
    pub fn executor(&self, query_id: u64, priority: QueryPriority) -> Box<dyn Executor + '_> {
        self.traced_executor(query_id, priority, &QueryTrace::default())
    }

    /// [`executor`](Self::executor) of a query measured by `trace`.
    pub(crate) fn traced_executor(
        &self,
        query_id: u64,
        priority: QueryPriority,
        trace: &QueryTrace,
    ) -> Box<dyn Executor + '_> {
        match &self.test_executor {
            Some(exec) => Box::new(&**exec),
            None => {
                let pool = self.kit.query_scheduler(self.kit.thread_num());
                let exec = QueryExecutor::new(pool, query_id, priority, None);
                Box::new(exec.traced(trace))
            }
        }
    }
}

/// What a warm-up calls before it builds, with its flags (tests only).
pub type WarmUpHook = Arc<dyn Fn(u32) + Send + Sync>;

/// A query about to enter: the dex files as of `version`.
struct Entering<'k> {
    kit: &'k DexKit,
    required: u32,
    dexes: Arc<Dexes>,
    version: u64,
}

impl<'k> Entering<'k> {
    fn new(kit: &'k DexKit, required: u32) -> Self {
        let (dexes, version) = kit.versioned_dexes();
        Entering {
            kit,
            required,
            dexes,
            version,
        }
    }
}

impl Entrant for Entering<'_> {
    fn is_current(&self) -> bool {
        self.version == self.kit.items_version.load(Ordering::Acquire)
    }

    fn refresh(&mut self) {
        (self.dexes, self.version) = self.kit.versioned_dexes();
    }

    /// `NeedWarmUp`: reads the flags of what is built, and takes no lock.
    fn needs_warm_up(&self) -> bool {
        let cache_flags = self.required & !K_FIELD_IDENTITY;
        let items = self.dexes.items();
        items.iter().any(|item| item.need_init(cache_flags))
            || self.kit.needs_cross_ref(items, self.required)
    }

    fn warm_up(&mut self, flags: u32) {
        self.refresh();
        self.kit.warm_up(&self.dexes, flags);
    }
}

/// A set of loaded dex files. Shared between threads behind an `Arc`.
pub struct DexKit {
    state: RwLock<Arc<Dexes>>,
    /// How often `state` changed. Written under the lock of `state`.
    items_version: AtomicU64,
    thread_num: AtomicU32,
    admission: Admission,
    /// The pool every query runs on and the thread count it was made for
    /// (`shared_query_scheduler_`, `shared_query_pool_thread_num_`). `None` until a query needs
    /// it. A query holds its own handle to the pool, and no task takes this lock.
    query_pool: Mutex<Option<(u32, Arc<SharedScheduler>)>>,
    /// `cross_ref_aggregate_flag` and its claims (`cross_ref_aggregate_inflight_flags`).
    aggregate_gate: FlagGate,
    /// Whether find queries plan root string candidates (always, as C++; off only to test
    /// that the prefilter does not change results).
    root_string_prefilter: AtomicBool,
    /// Runs the tasks of every query instead of the default executor, if set (tests only).
    test_executor: RwLock<Option<Arc<dyn Executor + Send + Sync>>>,
    /// Called by every warm-up, if set (tests only).
    test_warm_up: RwLock<Option<WarmUpHook>>,
    #[cfg(feature = "internal-metrics")]
    metrics: crate::metrics::EngineMetrics,
    /// Aggregate builds per flag bit, to prove each is built once.
    #[cfg(test)]
    aggregate_builds: [AtomicU32; 32],
    /// Makes the next aggregate build panic, to test that its claim is released.
    #[cfg(test)]
    fail_next_aggregate: std::sync::atomic::AtomicBool,
}

impl Default for DexKit {
    fn default() -> Self {
        Self::new()
    }
}

impl DexKit {
    /// An engine with nothing loaded. The thread count starts at the
    /// available parallelism, like `std::thread::hardware_concurrency()`.
    pub fn new() -> Self {
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        DexKit {
            state: RwLock::default(),
            items_version: AtomicU64::new(0),
            thread_num: AtomicU32::new(u32::try_from(threads).unwrap_or(u32::MAX)),
            admission: Admission::default(),
            query_pool: Mutex::new(None),
            aggregate_gate: FlagGate::default(),
            root_string_prefilter: AtomicBool::new(true),
            test_executor: RwLock::new(None),
            test_warm_up: RwLock::new(None),
            #[cfg(feature = "internal-metrics")]
            metrics: Default::default(),
            #[cfg(test)]
            aggregate_builds: Default::default(),
            #[cfg(test)]
            fail_next_aggregate: Default::default(),
        }
    }

    /// `cross_ref_aggregate_flag` and its claims.
    pub(crate) fn aggregate_gate(&self) -> &FlagGate {
        &self.aggregate_gate
    }

    /// Aggregate flags (`K_CALLER_METHOD`, `K_RW_FIELD_METHOD`) whose cross-dex rows are built
    /// (`cross_ref_aggregate_flag`).
    pub fn cross_ref_aggregate_flags(&self) -> u32 {
        self.aggregate_gate.ready()
    }

    #[cfg(test)]
    pub(crate) fn count_aggregate_build(&self, flags: u32) {
        for (bit, count) in self.aggregate_builds.iter().enumerate() {
            if flags & (1 << bit) != 0 {
                count.fetch_add(1, Ordering::SeqCst);
            }
        }
        if self.fail_next_aggregate.swap(false, Ordering::SeqCst) {
            panic!("injected aggregate build failure");
        }
    }

    #[cfg(test)]
    pub(crate) fn aggregate_builds_of(&self, flag: u32) -> u32 {
        self.aggregate_builds[flag.trailing_zeros() as usize].load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn fail_next_aggregate(&self) {
        self.fail_next_aggregate.store(true, Ordering::SeqCst);
    }

    /// Loads an APK, zip or dex file (`DexKit(path, unzip_thread_num)`).
    /// A positive `unzip_threads` also becomes the engine's thread count.
    pub fn open(path: &Path, unzip_threads: usize) -> Result<Self> {
        let kit = Self::new();
        if unzip_threads > 0 {
            kit.set_thread_num(u32::try_from(unzip_threads).unwrap_or(u32::MAX));
        }
        kit.add_dex_path(path, unzip_threads)?;
        Ok(kit)
    }

    fn read(&self) -> RwLockReadGuard<'_, Arc<Dexes>> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Arc<Dexes>> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Number of dex files loaded (`GetDexNum`).
    pub fn dex_num(&self) -> usize {
        self.read().items.len()
    }

    /// A snapshot of all dex files, ordered by id.
    pub fn dex_items(&self) -> Vec<Arc<DexItem>> {
        self.read().items.clone()
    }

    /// `GetClassDeclaredPair`: `(dex_id, type_idx)` of the dex that defines
    /// class `desc` (a descriptor such as `La/B;`). A class defined in
    /// several dex files resolves to the highest dex id (ruling R30).
    pub fn class_decl(&self, desc: &[u8]) -> Option<(u16, u32)> {
        self.read().class_decl(desc)
    }

    /// `EnterQueryExecution`: waits until the query may run, with every dex warm with the tables
    /// `required` (init flags) needs, and returns the guard it runs under. See
    /// [`crate::admission`] for what it waits for.
    ///
    /// A warm-up that panics re-raises the panic here, if it was for this query.
    pub fn enter_query(&self, required: u32) -> QueryGuard<'_> {
        let required = normalize_init_flags(required);
        let test_executor = self
            .test_executor
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut entering = Entering::new(self, required);
        self.admission.enter(required, &mut entering);
        QueryGuard {
            kit: self,
            dexes: entering.dexes,
            test_executor,
        }
    }

    /// `InitFullCache`: builds every table. Adding dex files afterwards is allowed, as in C++
    /// (ruling R25); their tables are built when a query needs them.
    pub fn init_full_cache(&self) -> Result<()> {
        drop(self.enter_query(u32::MAX));
        Ok(())
    }

    /// Who is entered and who waits. For tests.
    #[doc(hidden)]
    pub fn admission(&self) -> AdmissionState {
        self.admission.state()
    }

    /// Calls `hook` at the start of every later warm-up (`None`: no longer). For tests that
    /// hold a warm-up or make it fail.
    #[doc(hidden)]
    pub fn set_test_warm_up(&self, hook: Option<WarmUpHook>) {
        *self
            .test_warm_up
            .write()
            .unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// The dex files loaded now.
    pub fn dexes(&self) -> Arc<Dexes> {
        self.read().clone()
    }

    fn versioned_dexes(&self) -> (Arc<Dexes>, u64) {
        let state = self.read();
        let version = self.items_version.load(Ordering::Acquire);
        (state.clone(), version)
    }

    /// `GetOrCreateSharedQueryScheduler`: the pool for `threads` threads, made anew if the
    /// current one has another size.
    fn query_scheduler(&self, threads: u32) -> Arc<SharedScheduler> {
        let mut pool = self.query_pool.lock();
        if let Some((_, scheduler)) = pool.as_ref().filter(|(n, _)| *n == threads) {
            return scheduler.clone();
        }
        let scheduler = SharedScheduler::new(threads);
        if scheduler.worker_count() == 0 {
            // The query runs its tasks itself; the next one tries again to start threads.
            return scheduler;
        }
        let old = pool.replace((threads, scheduler.clone()));
        // Dropping a pool may join its workers.
        drop(pool);
        drop(old);
        scheduler
    }

    #[cfg(feature = "internal-metrics")]
    pub(crate) fn metrics(&self) -> &crate::metrics::EngineMetrics {
        &self.metrics
    }

    /// The current query pool, if a query made one.
    #[cfg(feature = "internal-metrics")]
    pub(crate) fn current_query_pool(&self) -> Option<Arc<SharedScheduler>> {
        self.query_pool
            .lock()
            .as_ref()
            .map(|(_, pool)| pool.clone())
    }

    /// The workers of the current query pool, 0 if there is none. For tests that queries run
    /// on it.
    #[doc(hidden)]
    pub fn query_pool_threads(&self) -> usize {
        let pool = self.query_pool.lock();
        pool.as_ref().map_or(0, |(_, pool)| pool.worker_count())
    }

    /// `InitDexCache`. Dex files are warmed in parallel on up to `thread_num` threads. The
    /// per-dex caches come first (`flags` minus `K_FIELD_IDENTITY`), then the cross-ref phase
    /// (`xref`), which splits the flags into per-dex bindings and cross-dex aggregates.
    fn warm_up(&self, dexes: &Dexes, flags: u32) {
        let hook = self
            .test_warm_up
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(flags);
        }
        let cache_flags = flags & !K_FIELD_IDENTITY;
        let pending: Vec<_> = dexes
            .items()
            .iter()
            .filter(|item| item.need_init(cache_flags))
            .map(|item| move || item.ensure_init(cache_flags))
            .collect();
        if !pending.is_empty() {
            run_all(&ScopedExecutor::new(self.thread_num() as usize), pending);
        }
        self.ensure_cross_ref(dexes, flags);
    }

    /// The dex with the given id (`GetDexItem`).
    pub fn dex_item(&self, id: u16) -> Option<Arc<DexItem>> {
        self.read().items.get(usize::from(id)).cloned()
    }

    /// Worker threads used by queries and by loading; never 0.
    pub fn thread_num(&self) -> u32 {
        self.thread_num.load(Ordering::Acquire)
    }

    /// Sets the number of worker threads; 0 is raised to 1 (`SetThreadNum`). The next query
    /// makes a new pool; queries that are running finish on the one they have.
    pub fn set_thread_num(&self, n: u32) {
        self.thread_num.store(n.max(1), Ordering::Release);
        let old = self.query_pool.lock().take();
        // Not under the lock: dropping a pool may join its workers.
        drop(old);
    }

    /// Whether find queries narrow root `using_strings` through the inverted string index.
    pub fn root_string_prefilter(&self) -> bool {
        self.root_string_prefilter.load(Ordering::Relaxed)
    }

    /// Turns the root string prefilter of the find queries off or on (on by default). It is a
    /// pure optimization; turning it off is for tests that prove so.
    #[doc(hidden)]
    pub fn set_root_string_prefilter(&self, enabled: bool) {
        self.root_string_prefilter.store(enabled, Ordering::Relaxed);
    }

    /// Runs the tasks of every later query on `exec` (`None`: the default executor). For tests
    /// that a query's result does not depend on how its tasks are scheduled.
    #[doc(hidden)]
    pub fn set_test_executor(&self, exec: Option<Arc<dyn Executor + Send + Sync>>) {
        *self
            .test_executor
            .write()
            .unwrap_or_else(PoisonError::into_inner) = exec;
    }

    /// Maximum number of queries running at once; 0 means unlimited.
    pub fn max_concurrent_queries(&self) -> u32 {
        self.admission.max_concurrent()
    }

    /// `SetMaxConcurrentQueries`: 0 is no limit. Queries that wait see the change at once; a
    /// lower limit does not stop queries that run.
    pub fn set_max_concurrent_queries(&self, n: u32) {
        self.admission.set_max_concurrent(n);
    }

    /// Loads a file the way `AddDexPath` does. A file that does not start
    /// with `dex\n` is a zip whose `classes*.dex` entries are loaded; a dex
    /// file must consist of well-formed headers back to back, each with its
    /// own magic and a container matching the file.
    ///
    /// `unzip_threads == 0` uses the engine's thread count.
    pub fn add_dex_path(&self, path: &Path, unzip_threads: usize) -> Result<()> {
        // C++ reports every file it cannot map (missing, empty, a directory,
        // no permission) as FILE_NOT_FOUND.
        let image = map_file(path).map_err(|_| Error::FileNotFound)?;
        if image.is_empty() {
            return Err(Error::FileNotFound);
        }
        let image = Arc::new(image);
        if !image.bytes().starts_with(b"dex\n") {
            return self.add_zip(image, unzip_threads);
        }
        Self::check_dex_file(image.bytes())?;
        self.add_shared_images(vec![image])
    }

    /// The header loop of `AddDexPath`, run on every dex of the file.
    fn check_dex_file(bytes: &[u8]) -> Result<()> {
        let len = bytes.len();
        let mut offset = 0usize;
        loop {
            let rest = &bytes[offset..];
            if rest.len() < HEADER_SIZE || !offset.is_multiple_of(HEADER_ALIGN) {
                return Err(Error::InvalidDexFile);
            }
            check_dex_magic(rest)?;
            let h = Header::read(rest).ok_or(Error::InvalidDexFile)?;
            let header_size = if h.version() < VERSION_41 {
                HEADER_V40_SIZE
            } else {
                HEADER_V41_SIZE
            };
            let file_size = h.file_size as usize;
            if h.header_size as usize != header_size
                || h.endian_tag != crate::dex::header::ENDIAN_CONSTANT
                || file_size < HEADER_SIZE
                || file_size > rest.len()
                || h.container_off() as usize != offset
                || h.container_size() as usize != len
            {
                return Err(Error::InvalidDexFile);
            }
            offset += file_size;
            if offset >= len {
                return Ok(());
            }
        }
    }

    /// `AddZip`: loads `classes.dex`, `classes2.dex`, ... of a zip image.
    ///
    /// Intentional divergence from C++: an entry that cannot be extracted (empty, encrypted,
    /// corrupt) is dropped. C++ keeps a null image in its `images` list for it, which adds no
    /// dex items (so dex ids agree) but which `ExportDexFile` would then dereference.
    fn add_zip(&self, image: Arc<Image>, unzip_threads: usize) -> Result<()> {
        let threads = if unzip_threads == 0 {
            self.thread_num() as usize
        } else {
            unzip_threads
        };
        let images = extract_dex_images(image, threads)?;
        self.add_images(images)
    }

    /// `AddDex`: copies `bytes` into a new image.
    pub fn add_dex_bytes(&self, bytes: Vec<u8>) -> Result<()> {
        self.add_images(vec![Image::Owned(bytes)])
    }

    /// `AddImage`: adds every dex found in `imgs`, in order.
    ///
    /// Either everything is added or, on error, nothing is.
    pub fn add_images(&self, imgs: Vec<Image>) -> Result<()> {
        self.add_shared_images(imgs.into_iter().map(Arc::new).collect())
    }

    fn add_shared_images(&self, imgs: Vec<Arc<Image>>) -> Result<()> {
        // Validate outside the lock; ids are assigned under it.
        let mut found = Vec::new();
        for image in &imgs {
            for off in logical_dex_offsets(image.bytes()) {
                found.push((Arc::clone(image), off));
            }
        }
        let mut state = self.write();
        let base = state.items.len();
        let mut tasks = Vec::with_capacity(found.len());
        for (i, (image, off)) in found.into_iter().enumerate() {
            // C++ stores the id in a uint16_t. Reject a count that would not
            // fit instead of wrapping around.
            let id = u16::try_from(base + i).map_err(|_| Error::InvalidDexFile)?;
            tasks.push(move || DexItem::new(id, image, off).map(Arc::new));
        }
        // Base tables are built in parallel like the C++ `ThreadPool`.
        let exec = ScopedExecutor::new(self.thread_num() as usize);
        let items = run_all(&exec, tasks)
            .into_iter()
            .collect::<Result<Vec<_>>>()?;
        let dexes = Arc::make_mut(&mut *state);
        dexes.images.extend(imgs);
        dexes.items.extend(items);
        dexes.put_declared_classes(base);
        self.items_version.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// `ExportDexFile`: writes every loaded image to `dir` as
    /// `classes_<byte length>.dex`. Images of equal length share a file name
    /// and the later one overwrites the earlier, as in C++.
    ///
    /// Intentional divergence from C++: zip entries that failed to extract leave no image
    /// behind (see `add_zip`), so there is nothing to export for them; C++ would crash on their
    /// null slot.
    pub fn export_dex_file(&self, dir: &Path) -> Result<()> {
        let images = self.read().images.clone();
        for image in images {
            let mut name: OsString = dir.as_os_str().to_owned();
            if !name.as_encoded_bytes().ends_with(b"/") {
                name.push("/");
            }
            name.push(format!("classes_{}.dex", image.len()));
            let mut file = File::create(&name).map_err(|_| Error::OpenFileFailed)?;
            file.write_all(image.bytes())
                .map_err(|_| Error::WriteFileIncomplete)?;
        }
        Ok(())
    }
}

/// `ParseLogicalDexOffsets`: header offsets of the dex files laid out back to
/// back in `bytes`, stopping at the first header that does not announce a
/// file inside the image.
fn logical_dex_offsets(bytes: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut off = 0usize;
    while let Some(header) = bytes.get(off..).filter(|rest| rest.len() >= HEADER_SIZE) {
        let size = u32::from_le_bytes([
            header[FILE_SIZE_OFF],
            header[FILE_SIZE_OFF + 1],
            header[FILE_SIZE_OFF + 2],
            header[FILE_SIZE_OFF + 3],
        ]) as usize;
        if size < HEADER_SIZE || size > header.len() {
            break;
        }
        offsets.push(off);
        off += size;
        if off >= bytes.len() {
            break;
        }
    }
    offsets
}
