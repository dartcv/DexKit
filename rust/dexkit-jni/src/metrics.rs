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
//! `InternalMetricsBridge` JNI entry points (feature `internal-metrics`): a port of
//! `dexkit/src/main/cpp/native-bridge-metrics.cpp` (removed after commit 14166bb; read it with
//! `git show 14166bb:<path>`). For the zero token the getters return zeros and the others do
//! nothing; a released one throws like everywhere else.

use dexkit_core::metrics::{
    QueryMetricsHistorySnapshot, QueryMetricsSnapshot, QuerySchedulerMetricsSnapshot,
};
use dexkit_core::DexKit;
use jni::objects::JClass;
use jni::sys::{jboolean, jint, jlong, jlongArray, JNI_TRUE};
use jni::JNIEnv;

use crate::bridge::handle_or_null;
use crate::exceptions::{guard, guard_obj, jni_fail, JniFail};

/// `kSchedulerMetricCount`.
const SCHEDULER_METRIC_COUNT: usize = 11;
/// `kQueryMetricCount`.
const QUERY_METRIC_COUNT: usize = 17;

/// `static_cast<jlong>(size_t)`.
fn long(n: usize) -> jlong {
    n as jlong
}

fn scheduler_values(s: &QuerySchedulerMetricsSnapshot) -> [jlong; SCHEDULER_METRIC_COUNT] {
    [
        long(s.share_count_syncs),
        long(s.share_count_changes),
        long(s.budget_rebalances),
        long(s.runnable_queue_rebuilds),
        long(s.refill_rounds),
        long(s.dispatched_tasks),
        long(s.base_dispatched_tasks),
        long(s.bonus_dispatched_tasks),
        long(s.max_total_in_flight),
        long(s.max_visible_query_share_count),
        long(s.max_runnable_queue_size),
    ]
}

fn query_values(s: &QueryMetricsSnapshot) -> [jlong; QUERY_METRIC_COUNT] {
    [
        s.submitted_tasks.into(),
        s.dispatched_tasks.into(),
        s.base_dispatched_tasks.into(),
        s.bonus_dispatched_tasks.into(),
        s.completed_tasks.into(),
        s.max_in_flight.into(),
        s.max_query_share_count.into(),
        s.first_dispatch_delay_ns,
        s.first_bonus_dispatch_delay_ns,
        s.first_task_start_delay_ns,
        s.last_task_finish_delay_ns,
        s.task_runtime_total_ns,
        s.task_runtime_max_ns,
        s.preprocess_completed_ns,
        s.submission_completed_ns,
        s.workers_completed_ns,
        s.completed_ns,
    ]
}

/// Dropped records, number of records, then kind, priority and the 17 values of each.
fn history_values(s: &QueryMetricsHistorySnapshot) -> Vec<jlong> {
    let mut values = vec![s.dropped_records as jlong, long(s.records.len())];
    for record in &s.records {
        values.push(jlong::from(record.kind as u8));
        values.push(jlong::from(record.priority as u8));
        values.extend(query_values(&record.metrics));
    }
    values
}

fn long_array(env: &mut JNIEnv, values: &[jlong]) -> Result<jlongArray, JniFail> {
    let len =
        jint::try_from(values.len()).map_err(|_| JniFail::Jni("array too long".to_owned()))?;
    let array = env.new_long_array(len).map_err(jni_fail)?;
    env.set_long_array_region(&array, 0, values)
        .map_err(jni_fail)?;
    Ok(array.into_raw())
}

/// The values `get` reads of the engine, or `zeros` for the zero token.
fn values(
    env: &mut JNIEnv,
    token: jlong,
    zeros: &[jlong],
    get: impl FnOnce(&DexKit) -> Vec<jlong>,
) -> Result<jlongArray, JniFail> {
    match handle_or_null(token)? {
        Some(kit) => long_array(env, &get(&kit)),
        None => long_array(env, zeros),
    }
}

/// Runs `f` on the engine, if there is one.
fn control(token: jlong, f: impl FnOnce(&DexKit)) -> Result<(), JniFail> {
    if let Some(kit) = handle_or_null(token)? {
        f(&kit);
    }
    Ok(())
}

/// Defines each entry point and the `EXPORTED_METRICS_JNI` table from one list, like
/// `jni_exports!`.
macro_rules! metrics_exports {
    ($( $guard:ident fn $name:ident($token:ident $(, $arg:ident : $ty:ty)*) -> $ret:ty => $body:expr; )*) => {
        $(
            #[no_mangle]
            #[allow(non_snake_case, clippy::unused_unit)]
            pub extern "system" fn $name(mut env: JNIEnv, _class: JClass, $token: jlong $(, $arg: $ty)*) -> $ret {
                $guard(&mut env, $body)
            }
        )*

        /// Every JNI symbol exported for `InternalMetricsBridge`.
        pub const EXPORTED_METRICS_JNI: &[&str] = &[$( stringify!($name) ),*];
    };
}

metrics_exports! {
    guard fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeSetQueryMetricsEnabled(token, enabled: jboolean) -> ()
        => |_| control(token, |kit| kit.set_query_metrics_enabled(enabled == JNI_TRUE));
    guard_obj fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeGetSchedulerMetrics(token) -> jlongArray
        => |env| values(env, token, &[0; SCHEDULER_METRIC_COUNT], |kit| {
            scheduler_values(&kit.query_scheduler_metrics_snapshot()).to_vec()
        });
    guard_obj fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeGetLastQueryMetrics(token) -> jlongArray
        => |env| values(env, token, &[0; QUERY_METRIC_COUNT], |_| {
            query_values(&DexKit::last_query_metrics_snapshot()).to_vec()
        });
    guard_obj fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeGetQueryMetricsHistory(token) -> jlongArray
        => |env| values(env, token, &[0; 2], |kit| {
            history_values(&kit.query_metrics_history_snapshot())
        });
    guard fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeResetSchedulerMetrics(token) -> ()
        => |_| control(token, DexKit::reset_query_scheduler_metrics);
    guard fn Java_org_luckypray_dexkit_InternalMetricsBridge_nativeResetQueryMetricsHistory(token) -> ()
        => |_| control(token, DexKit::reset_query_metrics_history);
}

#[cfg(test)]
mod tests {
    use super::*;
    use dexkit_core::metrics::{QueryKind, QueryMetricsRecord};
    use dexkit_core::scheduler::QueryPriority;

    fn query() -> QueryMetricsSnapshot {
        QueryMetricsSnapshot {
            submitted_tasks: 1,
            dispatched_tasks: 2,
            base_dispatched_tasks: 3,
            bonus_dispatched_tasks: 4,
            completed_tasks: 5,
            max_in_flight: 6,
            max_query_share_count: 7,
            first_dispatch_delay_ns: 8,
            first_bonus_dispatch_delay_ns: 9,
            first_task_start_delay_ns: 10,
            last_task_finish_delay_ns: 11,
            task_runtime_total_ns: 12,
            task_runtime_max_ns: 13,
            preprocess_completed_ns: 14,
            submission_completed_ns: 15,
            workers_completed_ns: 16,
            completed_ns: 17,
        }
    }

    /// The order of `native-bridge-metrics.cpp`.
    #[test]
    fn values_are_in_the_order_of_cpp() {
        let scheduler = QuerySchedulerMetricsSnapshot {
            share_count_syncs: 1,
            share_count_changes: 2,
            budget_rebalances: 3,
            runnable_queue_rebuilds: 4,
            refill_rounds: 5,
            dispatched_tasks: 6,
            base_dispatched_tasks: 7,
            bonus_dispatched_tasks: 8,
            max_total_in_flight: 9,
            max_visible_query_share_count: 10,
            max_runnable_queue_size: 11,
        };
        assert_eq!(scheduler_values(&scheduler).to_vec(), range(11));
        assert_eq!(query_values(&query()).to_vec(), range(17));
        let history = QueryMetricsHistorySnapshot {
            dropped_records: 5,
            records: vec![
                QueryMetricsRecord {
                    kind: QueryKind::FindField,
                    priority: QueryPriority::LatencySensitive,
                    metrics: query(),
                },
                QueryMetricsRecord {
                    kind: QueryKind::BatchFindMethodUsingStrings,
                    priority: QueryPriority::Normal,
                    metrics: query(),
                },
            ],
        };
        let want = [vec![5, 2, 2, 1], range(17), vec![4, 0], range(17)].concat();
        assert_eq!(history_values(&history), want);
        let empty = QueryMetricsHistorySnapshot::default();
        assert_eq!(history_values(&empty), [0, 0]);
    }

    fn range(n: jlong) -> Vec<jlong> {
        (1..=n).collect()
    }
}
