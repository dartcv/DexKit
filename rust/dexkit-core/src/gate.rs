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

//! Build-once protocol for flag-keyed tables.
//!
//! The C++ core guards each family of lazily built tables with a ready mask, an in-flight mask
//! and a condition variable: `BeginInitCache` / `FinishInitCache` / `WaitInitCache` for the
//! per-dex caches, `BeginPutCrossRef` / `FinishPutCrossRef` / `WaitPutCrossRef` for the per-dex
//! cross-ref bindings, and `BeginBuildCrossRefAggregates` / `Finish...` / `Wait...` for the
//! cross-dex aggregates. [`FlagGate`] is that protocol once.
//!
//! [`FlagGate::begin`] claims the missing flags when nothing is in flight, and otherwise waits
//! for the in-flight build and looks again; so after it returns, every requested flag is ready
//! or claimed by the caller. The [`Claim`] it returns publishes its flags on
//! [`Claim::finish`]. A claim dropped without finishing (its build unwound) releases the flags
//! unpublished, so the next caller claims and builds them instead of waiting forever.

use std::sync::atomic::{AtomicU32, Ordering};

use parking_lot::{Condvar, Mutex};

#[derive(Debug, Default)]
pub(crate) struct FlagGate {
    /// Flags whose tables are published.
    ready: AtomicU32,
    /// Flags claimed by a build in flight.
    inflight: Mutex<u32>,
    cv: Condvar,
}

/// Flags claimed through [`FlagGate::begin`]; see the module docs.
#[must_use = "a claim releases its flags unpublished when dropped"]
#[derive(Debug)]
pub(crate) struct Claim<'a> {
    gate: &'a FlagGate,
    flags: u32,
}

impl FlagGate {
    /// Flags whose tables are published.
    #[inline]
    pub(crate) fn ready(&self) -> u32 {
        self.ready.load(Ordering::Acquire)
    }

    /// Whether some of `flags` is not published yet.
    #[inline]
    pub(crate) fn need(&self, flags: u32) -> bool {
        self.ready() & flags != flags
    }

    /// `Begin*`: claims the flags of `flags` that are missing; the claim is empty when all are
    /// ready. While another build is in flight it waits, then looks again.
    pub(crate) fn begin(&self, flags: u32) -> Claim<'_> {
        let mut inflight = self.inflight.lock();
        loop {
            let missing = flags & !self.ready();
            if missing == 0 {
                return Claim {
                    gate: self,
                    flags: 0,
                };
            }
            if *inflight == 0 {
                *inflight = missing;
                return Claim {
                    gate: self,
                    flags: missing,
                };
            }
            self.cv.wait_while(&mut inflight, |f| *f != 0);
        }
    }

    /// `Wait*`: blocks until every flag of `flags` is published.
    pub(crate) fn wait(&self, flags: u32) {
        let mut inflight = self.inflight.lock();
        self.cv
            .wait_while(&mut inflight, |_| self.ready() & flags != flags);
    }

    fn release(&self, flags: u32, publish: bool) {
        {
            let mut inflight = self.inflight.lock();
            if publish {
                self.ready.fetch_or(flags, Ordering::Release);
            }
            *inflight &= !flags;
        }
        self.cv.notify_all();
    }
}

impl Claim<'_> {
    /// The claimed flags; 0 when there is nothing to build.
    #[inline]
    pub(crate) fn flags(&self) -> u32 {
        self.flags
    }

    /// `Finish*`: publishes the claimed flags and releases the claim.
    pub(crate) fn finish(mut self) {
        let flags = std::mem::take(&mut self.flags);
        if flags != 0 {
            self.gate.release(flags, true);
        }
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if self.flags != 0 {
            self.gate.release(self.flags, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Barrier;

    #[test]
    fn concurrent_begin_claims_each_flag_once() {
        let gate = FlagGate::default();
        let builds = AtomicUsize::new(0);
        let barrier = Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    barrier.wait();
                    let claim = gate.begin(0b11);
                    if claim.flags() != 0 {
                        builds.fetch_add(1, Ordering::SeqCst);
                        claim.finish();
                    }
                    gate.wait(0b11);
                });
            }
        });
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert_eq!(gate.ready(), 0b11);
        assert_eq!(gate.begin(0b01).flags(), 0);
    }

    #[test]
    fn dropped_claim_is_rebuilt_by_the_next_caller() {
        let gate = FlagGate::default();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _claim = gate.begin(0b100);
            panic!("build failed");
        }));
        assert!(result.is_err());
        assert!(gate.need(0b100));
        let claim = gate.begin(0b110);
        assert_eq!(claim.flags(), 0b110);
        claim.finish();
        gate.wait(0b110);
        assert!(!gate.need(0b110));
    }
}
