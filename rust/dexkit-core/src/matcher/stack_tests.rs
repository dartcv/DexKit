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

//! Stack headroom of the deepest matchers the depth bound allows ([`MAX_MATCHER_DEPTH`],
//! ruling R11). Each test walks real recursion cycles of the fixtures to the full depth:
//!
//! * `invoke`: a self-recursive method of the demo, `invoking_methods` nested in itself;
//! * `caller`: the same method through `method_callers`;
//! * `method_value`: the multi-dex `p1.Main$1` (classes2.dex), whose `@EnclosingMethod` value
//!   is `p1.Main.run` (classes.dex), which invokes `Main$1.<init>`: class -> annotation ->
//!   method value -> invoke -> declaring class, crossing dex files twice per hop;
//! * `type_value`: an inner class of the demo and its outer class through
//!   `@EnclosingClass(value = Outer)` and `@MemberClasses(value = {..., Inner, ...})`:
//!   class -> annotation -> class value -> annotation -> array -> class value.
//!
//! [`stack_probe`] records the lowest stack address a matcher was entered at; the tests print
//! the bytes each chain takes and run every chain on a thread with the smallest stack a query
//! worker gets ([`WORKER_STACK`]).
//!
//! Measured (x86_64, 256 levels): release 204 KB (invoke), 217 KB (caller), 278 KB
//! (method_value), 366 KB (type_value), at most 1.4 KB a level; debug 1.49 - 1.66 MB, at most
//! 6.5 KB a level. The bound stays at 256: release builds keep more than half of a 1 MiB
//! caller thread after the reserve.
//!
//! A query from Java never gets this deep: `flatbuffers::root` verifies with the default limit
//! of 64 nested tables, and every matcher level is at least one table. The chains here are
//! verified with raised limits, as an in-process caller could.

use std::sync::Arc;

use flatbuffers::WIPOffset;

use super::class::class_matches;
use super::method::method_matches;
use super::stack_probe;
use super::test_support::*;
use super::*;
use crate::schema::*;

/// The smallest stack a matcher runs on: helpers of `ScopedExecutor` are `std::thread`s with
/// the default 2 MiB stack, and the JNI caller thread, which drains jobs too, has the 1 MiB of
/// an ART thread, of which Java and the bridge have used some. Debug builds take about 4.5
/// times the stack of release builds (unoptimized frames); they are held to the 2 MiB of the
/// helpers, release builds (what ships) to the 1 MiB of a caller thread.
const WORKER_STACK: usize = if cfg!(debug_assertions) {
    2 << 20
} else {
    1 << 20
};

/// Room the Java frames above the native call and the find entry point may take.
const CALLER_RESERVE: usize = 128 * 1024;

/// A self-recursive method of the demo.
fn self_recursive(kit: &DexKit) -> (Arc<DexItem>, u32) {
    for item in kit.dex_items() {
        let table = item.method_invokings().unwrap();
        for m in 0..item.dex().method_count() as u32 {
            if table.get(m as usize).iter().any(|&t| u32::from(t) == m) {
                return (item.clone(), m);
            }
        }
    }
    panic!("no self-recursive method");
}

/// `depth` method matchers, each the only `invoking_methods` (or `method_callers`) matcher of
/// the one above it.
fn invoke_chain(depth: u32, callers: bool) -> Vec<u8> {
    method_query(move |b| {
        let mut m = MethodMatcher::create(b, &MethodMatcherArgs::default());
        for _ in 1..depth {
            let methods = Some(b.create_vector(&[m]));
            let list = Some(MethodsMatcher::create(
                b,
                &MethodsMatcherArgs {
                    methods,
                    ..Default::default()
                },
            ));
            let (invoking_methods, method_callers) =
                if callers { (None, list) } else { (list, None) };
            m = MethodMatcher::create(
                b,
                &MethodMatcherArgs {
                    invoking_methods,
                    method_callers,
                    ..Default::default()
                },
            );
        }
        m
    })
}

/// `annotations { [ { elements { [ { name = "value", value } ] } } ] }`.
fn value_annotation<'a>(
    b: &mut B<'a>,
    value_type: AnnotationEncodeValueMatcher,
    value: WIPOffset<flatbuffers::UnionWIPOffset>,
) -> WIPOffset<AnnotationsMatcher<'a>> {
    let name = Some(eq(b, "value"));
    let element = AnnotationElementMatcher::create(
        b,
        &AnnotationElementMatcherArgs {
            name,
            value_type,
            value: Some(value),
        },
    );
    let elements = Some(b.create_vector(&[element]));
    let elements = Some(AnnotationElementsMatcher::create(
        b,
        &AnnotationElementsMatcherArgs {
            elements,
            ..Default::default()
        },
    ));
    let annotation = AnnotationMatcher::create(
        b,
        &AnnotationMatcherArgs {
            elements,
            ..Default::default()
        },
    );
    let annotations = Some(b.create_vector(&[annotation]));
    AnnotationsMatcher::create(
        b,
        &AnnotationsMatcherArgs {
            annotations,
            ..Default::default()
        },
    )
}

fn named_class<'a>(
    b: &mut B<'a>,
    name: &str,
    annotations: Option<WIPOffset<AnnotationsMatcher<'a>>>,
) -> WIPOffset<ClassMatcher<'a>> {
    let class_name = Some(eq(b, name));
    ClassMatcher::create(
        b,
        &ClassMatcherArgs {
            class_name,
            annotations,
            ..Default::default()
        },
    )
}

/// `class` wrapped in `all_of` until the chain is `depth` levels deep.
fn pad<'a>(
    b: &mut B<'a>,
    mut class: WIPOffset<ClassMatcher<'a>>,
    from: u32,
    depth: u32,
) -> WIPOffset<ClassMatcher<'a>> {
    for _ in from..depth {
        let all_of = Some(b.create_vector(&[class]));
        class = ClassMatcher::create(
            b,
            &ClassMatcherArgs {
                all_of,
                ..Default::default()
            },
        );
    }
    class
}

/// Class `p1.Main$1` -> `@EnclosingMethod` value `Main.run` -> invoke of `Main$1.<init>` ->
/// its declaring class, 4 levels a hop, `depth` levels in all.
fn method_value_chain(depth: u32) -> Vec<u8> {
    const ANON: &str = "p1.Main$1";
    class_query(move |b| {
        let mut class = named_class(b, ANON, None);
        let mut levels = 1;
        while levels + 4 <= depth {
            let method_name = Some(eq(b, "<init>"));
            let init = MethodMatcher::create(
                b,
                &MethodMatcherArgs {
                    method_name,
                    declaring_class: Some(class),
                    ..Default::default()
                },
            );
            let methods = Some(b.create_vector(&[init]));
            let invoking_methods = Some(MethodsMatcher::create(
                b,
                &MethodsMatcherArgs {
                    methods,
                    ..Default::default()
                },
            ));
            let run = MethodMatcher::create(
                b,
                &MethodMatcherArgs {
                    invoking_methods,
                    ..Default::default()
                },
            );
            let annotations = Some(value_annotation(
                b,
                AnnotationEncodeValueMatcher::MethodMatcher,
                run.as_union_value(),
            ));
            class = named_class(b, ANON, annotations);
            levels += 4;
        }
        pad(b, class, levels, depth)
    })
}

/// An inner class of the demo and its outer class: the inner one's `@EnclosingClass` names
/// the outer one, whose `@MemberClasses` lists the inner one.
fn inner_outer(kit: &DexKit) -> (String, String) {
    let item = &kit.dex_items()[0];
    let type_value = |t: u32, annotation: &[u8]| -> Option<Vec<u32>> {
        let set = crate::getters::class_annotation_set(item, t)?;
        let (_, a) = set
            .iter()
            .find(|(_, a)| item.type_name(a.type_idx) == annotation)?;
        let e = a.elements().next()?;
        Some(match e.value {
            crate::dex::EncodedValue::Type(x) => vec![x],
            crate::dex::EncodedValue::Array(values) => values
                .iter()
                .filter_map(|v| match v {
                    crate::dex::EncodedValue::Type(x) => Some(x),
                    _ => None,
                })
                .collect(),
            _ => return None,
        })
    };
    let java = |t: u32| {
        String::from_utf8_lossy(item.type_name(t))
            .trim_start_matches('L')
            .trim_end_matches(';')
            .replace('/', ".")
    };
    for inner in item.class_def_types() {
        let Some(outer) = type_value(inner, b"Ldalvik/annotation/EnclosingClass;") else {
            continue;
        };
        let Some(&outer) = outer.first() else {
            continue;
        };
        if item.is_type_defined(outer)
            && type_value(outer, b"Ldalvik/annotation/MemberClasses;")
                .is_some_and(|m| m.contains(&inner))
        {
            return (java(inner), java(outer));
        }
    }
    panic!("no inner/outer class pair");
}

/// Inner -> `@EnclosingClass` value Outer -> `@MemberClasses` array -> class value Inner, 5
/// levels a hop, `depth` levels in all.
fn type_value_chain(inner: &str, outer: &str, depth: u32) -> Vec<u8> {
    let (inner, outer) = (inner.to_owned(), outer.to_owned());
    class_query(move |b| {
        let mut class = named_class(b, &inner, None);
        let mut levels = 1;
        while levels + 5 <= depth {
            let types = Some(b.create_vector(&[AnnotationEncodeValueMatcher::ClassMatcher.0]));
            let values =
                Some(b.create_vector(&[WIPOffset::<UnionVectorElement<'_>>::new(class.value())]));
            let array = AnnotationEncodeArrayMatcher::create(
                b,
                &AnnotationEncodeArrayMatcherArgs {
                    values_type: types,
                    values,
                    ..Default::default()
                },
            );
            let members = Some(value_annotation(
                b,
                AnnotationEncodeValueMatcher::AnnotationEncodeArrayMatcher,
                array.as_union_value(),
            ));
            let outer_class = named_class(b, &outer, members);
            let enclosing = Some(value_annotation(
                b,
                AnnotationEncodeValueMatcher::ClassMatcher,
                outer_class.as_union_value(),
            ));
            class = named_class(b, &inner, enclosing);
            levels += 5;
        }
        pad(b, class, levels, depth)
    })
}

/// Runs `f` on a thread with a `stack`-byte stack; returns its result and the stack the
/// matchers took below the entry point.
fn on_stack<T: Send>(stack: usize, f: impl FnOnce() -> T + Send) -> (T, usize) {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(stack)
            .spawn_scoped(s, || {
                let top = stack_probe::reset();
                let r = f();
                (r, top.saturating_sub(stack_probe::low()))
            })
            .unwrap()
            .join()
            .unwrap()
    })
}

type Chain = (
    &'static str,
    &'static DexKit,
    Arc<DexItem>,
    u32,
    Box<dyn Fn(u32) -> Vec<u8> + Sync>,
    bool,
);

fn chains() -> Vec<Chain> {
    let demo = demo();
    let (item, recursive) = self_recursive(demo);
    let (inner, outer) = inner_outer(demo);
    let (inner_item, inner_idx) = class_in(demo, &format!("L{};", inner.replace('.', "/")));
    let multi = multidex();
    let (anon_item, anon_idx) = class_in(multi, "Lp1/Main$1;");
    vec![
        (
            "invoke",
            demo,
            item.clone(),
            recursive,
            Box::new(|d| invoke_chain(d, false)),
            false,
        ),
        (
            "caller",
            demo,
            item,
            recursive,
            Box::new(|d| invoke_chain(d, true)),
            false,
        ),
        (
            "method_value",
            multi,
            anon_item,
            anon_idx,
            Box::new(method_value_chain),
            true,
        ),
        (
            "type_value",
            demo,
            inner_item,
            inner_idx,
            Box::new(move |d| type_value_chain(&inner, &outer, d)),
            true,
        ),
    ]
}

/// A verified root matcher of a chain.
#[derive(Clone, Copy)]
enum Root<'a> {
    Class(ClassMatcher<'a>),
    Method(MethodMatcher<'a>),
}

/// Verifies `query` with a depth limit past the chains' (the default 64 tables stops a
/// FlatBuffers caller far earlier: see the module docs). The verifier recurses per table, so
/// this runs on a large stack.
fn verified(query: &[u8], class: bool) -> Root<'_> {
    let opts = flatbuffers::VerifierOptions {
        max_depth: 1 << 16,
        max_tables: 1 << 24,
        ..Default::default()
    };
    on_stack(64 << 20, || {
        if class {
            Root::Class(
                flatbuffers::root_with_opts::<FindClass>(&opts, query)
                    .unwrap()
                    .matcher()
                    .unwrap(),
            )
        } else {
            Root::Method(
                flatbuffers::root_with_opts::<FindMethod>(&opts, query)
                    .unwrap()
                    .matcher()
                    .unwrap(),
            )
        }
    })
    .0
}

fn run(kit: &DexKit, item: &DexItem, idx: u32, query: &[u8], root: Root<'_>) -> MatchResult {
    let cache = WorkerCache::default();
    let ctx = MatchCtx::new(kit, item, cache.bind(next_query_id(), query));
    match root {
        Root::Class(m) => class_matches(&ctx, idx, Some(m)),
        Root::Method(m) => method_matches(&ctx, idx, Some(m)),
    }
}

#[test]
fn deepest_matchers_fit_the_smallest_worker_stack() {
    for (name, kit, item, idx, chain, class) in chains() {
        let query = chain(MAX_MATCHER_DEPTH);
        let root = verified(&query, class);
        // Measured on a roomy stack first, so a regression reports numbers, not a crash.
        let (r, used) = on_stack(64 << 20, || run(kit, &item, idx, &query, root));
        assert!(r.unwrap(), "{name}: the full-depth chain matches");
        eprintln!(
            "{name}: {used} bytes for {MAX_MATCHER_DEPTH} levels ({} per level)",
            used / MAX_MATCHER_DEPTH as usize
        );
        if std::env::var_os("STACK_MEASURE").is_some() {
            continue;
        }
        assert!(
            used + CALLER_RESERVE <= WORKER_STACK,
            "{name}: {used} bytes of stack at full depth"
        );
        let (r, _) = on_stack(WORKER_STACK - CALLER_RESERVE, || {
            run(kit, &item, idx, &query, root)
        });
        assert!(r.unwrap(), "{name}");
        // One level more is a malformed query.
        let deeper_query = chain(MAX_MATCHER_DEPTH + 1);
        let deeper = verified(&deeper_query, class);
        let (r, _) = on_stack(WORKER_STACK, || run(kit, &item, idx, &deeper_query, deeper));
        assert!(matches!(r, Err(MatchError::TooDeep)), "{name}: {r:?}");
    }
}
