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
//! The points of a query where the internal metrics count (the `Mark*` calls of `QueryContext`,
//! `query_context.h`). Without the feature `internal-metrics` a [`QueryTrace`] is empty and its
//! methods do nothing.

#[cfg(feature = "internal-metrics")]
use std::sync::Arc;

use crate::dexkit::DexKit;
#[cfg(feature = "internal-metrics")]
use crate::metrics::{self, QueryMetrics};
use crate::scheduler::QueryPriority;

/// `QueryKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QueryKind {
    FindClass = 0,
    FindMethod = 1,
    FindField = 2,
    BatchFindClassUsingStrings = 3,
    BatchFindMethodUsingStrings = 4,
}

/// What measures one query.
#[derive(Clone, Default)]
pub(crate) struct QueryTrace {
    /// `None` if the engine did not measure when the query began, or for no query at all.
    #[cfg(feature = "internal-metrics")]
    metrics: Option<Arc<QueryMetrics>>,
}

#[cfg_attr(not(feature = "internal-metrics"), allow(unused_variables))]
impl QueryTrace {
    /// A query begins (the constructor of `QueryContext`), before it enters.
    pub(crate) fn begin(kit: &DexKit) -> Self {
        QueryTrace {
            #[cfg(feature = "internal-metrics")]
            metrics: kit.metrics().begin(),
        }
    }

    /// `MarkPreprocessCompleted`.
    pub(crate) fn preprocess_completed(&self) {
        #[cfg(feature = "internal-metrics")]
        if let Some(metrics) = &self.metrics {
            metrics.mark_preprocess_completed();
        }
    }

    /// `MarkTaskSubmitted`.
    pub(crate) fn task_submitted(&self) {
        #[cfg(feature = "internal-metrics")]
        if let Some(metrics) = &self.metrics {
            metrics.mark_task_submitted();
        }
    }

    /// `MarkSubmissionCompleted`; only the first call counts.
    pub(crate) fn submission_completed(&self) {
        #[cfg(feature = "internal-metrics")]
        if let Some(metrics) = &self.metrics {
            metrics.mark_submission_completed();
        }
    }

    /// `MarkWorkersCompleted`, preceded by `MarkSubmissionCompleted` if nothing was submitted to
    /// the pool.
    pub(crate) fn workers_completed(&self) {
        self.submission_completed();
        #[cfg(feature = "internal-metrics")]
        if let Some(metrics) = &self.metrics {
            metrics.mark_workers_completed();
        }
    }

    /// Runs a task (`TrackTaskExecution`, `MarkTaskCompleted`).
    pub(crate) fn run_task<R>(&self, task: impl FnOnce() -> R) -> R {
        #[cfg(feature = "internal-metrics")]
        if let Some(metrics) = &self.metrics {
            return metrics.run_task(task);
        }
        task()
    }

    /// The query has its answer: `MarkCompleted`, `PublishLastQueryMetrics` and
    /// `RecordQueryMetrics`. A query that fails never gets here.
    pub(crate) fn complete(self, kit: &DexKit, kind: QueryKind, priority: QueryPriority) {
        #[cfg(feature = "internal-metrics")]
        {
            let snapshot = self.metrics.map(|metrics| {
                metrics.mark_completed();
                metrics.snapshot()
            });
            metrics::publish_last(snapshot.unwrap_or_default());
            if let Some(snapshot) = snapshot {
                kit.metrics().record(kind, priority, snapshot);
            }
        }
    }

    #[cfg(feature = "internal-metrics")]
    pub(crate) fn metrics(&self) -> Option<Arc<QueryMetrics>> {
        self.metrics.clone()
    }
}
