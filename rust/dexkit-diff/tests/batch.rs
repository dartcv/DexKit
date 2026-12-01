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

//! Batch parity: `BatchFindClassUsingStrings` and `BatchFindMethodUsingStrings` of the Rust core
//! must return what the full C++ `DexKit::Batch*` returns: the groups in C++ order, and the rows
//! of every group in C++ order, for
//!
//! - the batch examples of the README and KDoc, with exact row counts, and one 300-group query;
//! - hand-written groups for every merge rule of the keyword map (duplicate keys, texts, types
//!   and case flags, empty and missing texts, anchors), each under every kind of scope;
//! - random batches;
//! - keywords that normalize to the empty text, whose C++ automaton hits are observable.
//!
//! Every query runs as both operations, with C++ and Rust on 1 thread and then on N. `diff` makes
//! two passes over one pair of engines per thread setting, and only its first query is cold (both
//! cores build the string table and the inverted index of every dex for it). Tests that open
//! their own engines make one pass; `cold_engines_match_cpp` opens them for every query, and
//! `parallel_tasks_match_cpp` loads five dex files whose tasks are made to overlap (a batch has
//! one task per dex, so only APKs with several run in parallel). A scope with an empty exclude
//! list filters nothing but takes the scanning path, so the inverted index path and the scan are
//! both diffed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use dexkit_core::exec::{Executor, Job, ScopedExecutor};
use dexkit_core::index::encode_id;
use dexkit_core::schema::*;
use dexkit_core::DexItem;
use dexkit_diff::{assert_same, demo_apk, multidex_apk, Backend, CppBackend, Op, RustBackend};
use flatbuffers::{FlatBufferBuilder, ForwardsUOffset, Vector, WIPOffset};
use StringMatchType as T;

#[path = "common/gen_dex.rs"]
mod gen_dex;

type B<'a> = FlatBufferBuilder<'a>;

const OPS: [Op; 2] = [
    Op::BatchFindClassUsingStrings,
    Op::BatchFindMethodUsingStrings,
];

// ---- building ------------------------------------------------------------------------------

/// A text of a group: its value, match type and case flag.
type Text = (String, T, bool);

/// A `BatchUsingStringsMatcher`. `None` leaves the field out of the table.
#[derive(Clone, Debug)]
struct Group {
    key: Option<String>,
    texts: Option<Vec<(Option<String>, T, bool)>>,
}

fn group(key: &str, texts: &[(&str, T, bool)]) -> Group {
    Group {
        key: Some(key.to_owned()),
        texts: Some(
            texts
                .iter()
                .map(|&(v, t, ic)| (Some(v.to_owned()), t, ic))
                .collect(),
        ),
    }
}

/// `groups(mapOf(key to texts), matchType, ignoreCase)`.
fn keywords(key: &str, texts: &[&str], ty: T, ignore_case: bool) -> Group {
    let texts: Vec<_> = texts.iter().map(|&v| (v, ty, ignore_case)).collect();
    group(key, &texts)
}

#[derive(Default, Clone, Debug)]
struct Scope {
    search: Option<Vec<String>>,
    exclude: Option<Vec<String>>,
    ignore_case: bool,
    in_classes: Option<Vec<i64>>,
    in_methods: Option<Vec<i64>>,
}

fn owned(xs: &[&str]) -> Option<Vec<String>> {
    Some(xs.iter().map(|x| (*x).to_owned()).collect())
}

type Groups<'a> = WIPOffset<Vector<'a, ForwardsUOffset<BatchUsingStringsMatcher<'a>>>>;

fn matchers<'a>(b: &mut B<'a>, groups: &[Group]) -> Groups<'a> {
    let groups: Vec<_> = groups
        .iter()
        .map(|g| {
            let using_strings = g.texts.as_ref().map(|texts| {
                let texts: Vec<_> = texts
                    .iter()
                    .map(|(value, match_type, ignore_case)| {
                        let value = value.as_ref().map(|v| b.create_string(v));
                        StringMatcher::create(
                            b,
                            &StringMatcherArgs {
                                value,
                                match_type: *match_type,
                                ignore_case: *ignore_case,
                            },
                        )
                    })
                    .collect();
                b.create_vector(&texts)
            });
            let union_key = g.key.as_ref().map(|k| b.create_string(k));
            BatchUsingStringsMatcher::create(
                b,
                &BatchUsingStringsMatcherArgs {
                    union_key,
                    using_strings,
                },
            )
        })
        .collect();
    b.create_vector(&groups)
}

type Packages<'a> = WIPOffset<Vector<'a, ForwardsUOffset<&'a str>>>;

fn packages<'a>(b: &mut B<'a>, ps: &Option<Vec<String>>) -> Option<Packages<'a>> {
    let ps: Vec<_> = ps.as_ref()?.iter().map(|p| b.create_string(p)).collect();
    Some(b.create_vector(&ps))
}

/// The query of `op`; `groups == None` leaves the matchers out.
fn batch(op: Op, s: &Scope, groups: Option<&[Group]>) -> Vec<u8> {
    let mut b = FlatBufferBuilder::new();
    let search_packages = packages(&mut b, &s.search);
    let exclude_packages = packages(&mut b, &s.exclude);
    let in_classes = s.in_classes.as_ref().map(|v| b.create_vector(v));
    let in_methods = s.in_methods.as_ref().map(|v| b.create_vector(v));
    let matchers = groups.map(|g| matchers(&mut b, g));
    let ignore_packages_case = s.ignore_case;
    match op {
        Op::BatchFindClassUsingStrings => {
            let root = BatchFindClassUsingStrings::create(
                &mut b,
                &BatchFindClassUsingStringsArgs {
                    search_packages,
                    exclude_packages,
                    ignore_packages_case,
                    in_classes,
                    matchers,
                },
            );
            b.finish(root, None);
        }
        _ => {
            let root = BatchFindMethodUsingStrings::create(
                &mut b,
                &BatchFindMethodUsingStringsArgs {
                    search_packages,
                    exclude_packages,
                    ignore_packages_case,
                    in_classes,
                    in_methods,
                    matchers,
                },
            );
            b.finish(root, None);
        }
    }
    b.finished_data().to_vec()
}

// ---- reading -------------------------------------------------------------------------------

/// The `(union key, row count)` pairs of a batch result, in order.
fn counts(op: Op, bytes: &[u8]) -> Counts {
    let row = |key: Option<&str>, n: usize| (key.unwrap_or("<none>").to_owned(), n);
    match op {
        Op::BatchFindClassUsingStrings => flatbuffers::root::<BatchClassMetaArrayHolder>(bytes)
            .unwrap()
            .items()
            .into_iter()
            .flatten()
            .map(|i| row(i.union_key(), i.classes().map_or(0, |v| v.len())))
            .collect(),
        _ => flatbuffers::root::<BatchMethodMetaArrayHolder>(bytes)
            .unwrap()
            .items()
            .into_iter()
            .flatten()
            .map(|i| row(i.union_key(), i.methods().map_or(0, |v| v.len())))
            .collect(),
    }
}

fn threads() -> u32 {
    std::thread::available_parallelism()
        .map_or(4, |n| n.get() as u32)
        .max(2)
}

/// A query of a corpus: its groups under one scope, run as both operations.
struct Case {
    label: String,
    scope: Scope,
    groups: Vec<Group>,
}

fn case(label: impl Into<String>, scope: &Scope, groups: Vec<Group>) -> Case {
    Case {
        label: label.into(),
        scope: scope.clone(),
        groups,
    }
}

/// The `(union key, row count)` pairs of a result, in order.
type Counts = Vec<(String, usize)>;

/// What was diffed: per `(apk, setting)`, `(queries, groups, non-empty groups, rows)`, and per
/// `(apk, op, label)` the C++ `(key, rows)` list, which no setting may change.
#[derive(Default)]
struct Tally {
    settings: BTreeMap<String, [usize; 4]>,
    results: BTreeMap<(String, &'static str, String), Counts>,
}

impl Tally {
    fn add(&mut self, apk: &str, setting: &str, op: Op, label: &str, got: Counts) {
        let e = self
            .settings
            .entry(format!("{apk} {setting} {}", op.name()))
            .or_default();
        e[0] += 1;
        e[1] += got.len();
        e[2] += got.iter().filter(|g| g.1 > 0).count();
        e[3] += got.iter().map(|g| g.1).sum::<usize>();
        let key = (apk.to_owned(), op.name(), label.to_owned());
        let first = self.results.entry(key).or_insert_with(|| got.clone());
        assert_eq!(*first, got, "{apk} {label}: C++ varies between runs");
    }

    fn report(&self, test: &str) {
        for (key, [queries, groups, non_empty, rows]) in &self.settings {
            println!(
                "{test}[{key}]: {queries} queries, {groups} groups ({non_empty} non-empty), \
                 {rows} rows"
            );
        }
    }

    /// Every one of the `settings` settings diffed at least these `(apk, [class batches, method
    /// batches])` numbers of `(non-empty groups, rows)`.
    fn floor(&self, settings: usize, floors: &[(&str, [(usize, usize); 2])]) {
        assert_eq!(self.settings.len(), settings * 2 * floors.len());
        for (key, got) in &self.settings {
            let apk = key.split(' ').next();
            let floor = floors.iter().find(|f| Some(f.0) == apk).expect("a floor");
            let (non_empty, rows) = floor.1[usize::from(key.ends_with(OPS[1].name()))];
            assert!(
                got[2] >= non_empty && got[3] >= rows,
                "{key}: {got:?} (queries, groups, non-empty, rows), want at least {non_empty} \
                 non-empty groups and {rows} rows"
            );
        }
    }

    fn rows(&self, apk: &str, op: Op, label: &str) -> &[(String, usize)] {
        &self.results[&(apk.to_owned(), op.name(), label.to_owned())]
    }
}

/// Diffs every case on `path` as both operations: fresh engines per thread setting, two passes.
fn diff(apk: &str, path: &Path, cases: impl Fn(&RustBackend) -> Vec<Case>, tally: &mut Tally) {
    for n in [1, threads()] {
        let cpp = CppBackend::open(path);
        let rust = RustBackend::open(path);
        cpp.set_thread_num(n);
        rust.run_on_threads(n);
        let cases = cases(&rust);
        for pass in ["first", "second"] {
            for c in &cases {
                for op in OPS {
                    diff_one(
                        apk,
                        &cpp,
                        &rust,
                        op,
                        c,
                        &format!("threads={n}/{pass}"),
                        tally,
                    );
                }
            }
        }
    }
}

fn diff_one(
    apk: &str,
    cpp: &CppBackend,
    rust: &RustBackend,
    op: Op,
    c: &Case,
    setting: &str,
    tally: &mut Tally,
) {
    let bytes = batch(op, &c.scope, Some(&c.groups));
    let want = cpp
        .try_query(op, &bytes)
        .unwrap_or_else(|e| panic!("{apk} {}: C++ failed: {e}", c.label));
    let got = rust.query(op, &bytes);
    let rows = counts(op, &want);
    assert_eq!(
        counts(op, &got),
        rows,
        "{apk} {} {} {setting}: (key, rows), Rust on the left",
        op.name(),
        c.label
    );
    assert_same(op, &bytes, &want, &got);
    tally.add(apk, setting, op, &c.label, rows);
}

/// `(apk label, path, names)` of both fixtures.
fn apks() -> [(&'static str, std::path::PathBuf, &'static Names); 2] {
    [
        ("demo", demo_apk(), &DEMO),
        ("multidex", multidex_apk(), &MULTIDEX),
    ]
}

/// The literals the hand-written cases use.
struct Names {
    pkg: &'static str,
    case_pkg: &'static str,
    other_pkg: &'static str,
    /// A literal, and the same with the case of its letters swapped.
    equal: &'static str,
    equal_swapped: &'static str,
    /// Another literal, used by some method together with `equal` (`and`), or not (`other`).
    and: &'static str,
    other: &'static str,
    part: &'static str,
    prefix: &'static str,
    suffix: &'static str,
}

const DEMO: Names = Names {
    pkg: "org.luckypray.dexkit.demo",
    case_pkg: "ORG.LuckyPray.DexKit.Demo",
    other_pkg: "androidx",
    equal: "PlayActivity",
    equal_swapped: "pLAYaCTIVITY",
    and: "onCreate",
    other: "getRandomDice: ",
    part: "Activity",
    prefix: "on",
    suffix: ": ",
};

const MULTIDEX: Names = Names {
    pkg: "p2",
    case_pkg: "P2",
    other_pkg: "p3",
    equal: "helper",
    equal_swapped: "HELPER",
    and: "u",
    other: "hello",
    part: "el",
    prefix: "he",
    suffix: "r",
};

/// Every distinct UTF-8 literal, and the literals of every method that uses some.
fn literals(rust: &RustBackend) -> (Vec<String>, Vec<Vec<String>>) {
    let mut all = BTreeSet::new();
    let mut methods = Vec::new();
    for item in rust.kit().dex_items() {
        for m in 0..item.dex().method_count() as u32 {
            let strings: BTreeSet<String> = item
                .method_using_string_ids(m)
                .into_iter()
                .filter_map(|id| String::from_utf8(item.string(id).to_vec()).ok())
                .filter(|s| !s.is_empty())
                .collect();
            if !strings.is_empty() {
                all.extend(strings.iter().cloned());
                methods.push(strings.into_iter().collect());
            }
        }
    }
    (all.into_iter().collect(), methods)
}

// ---- random ----------------------------------------------------------------------------------

/// A small deterministic generator (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.next(100) < percent
    }
    fn pick<'x, X>(&mut self, xs: &'x [X]) -> &'x X {
        &xs[self.next(xs.len())]
    }
}

/// A piece of `s` (a head, a tail, a middle or all of it), cut at character boundaries, under a
/// match type; it matches `s` most of the time.
fn piece(r: &mut Rng, s: &str) -> Text {
    let chars: Vec<char> = s.chars().take(60).collect();
    let cut = 1 + r.next(chars.len());
    let (text, ty): (String, T) = match r.next(8) {
        0 | 1 => (s.to_owned(), T::Equal),
        2 => (chars[..cut].iter().collect(), T::StartWith),
        3 => (s.chars().skip(cut - 1).collect(), T::EndWith),
        4 => (format!("^{s}$"), T::SimilarRegex),
        5 => (
            format!("^{}", chars[..cut].iter().collect::<String>()),
            T::SimilarRegex,
        ),
        6 => (
            format!("{}$", s.chars().skip(cut - 1).collect::<String>()),
            T::SimilarRegex,
        ),
        _ => (chars[r.next(cut)..cut].iter().collect(), T::Contains),
    };
    match r.next(6) {
        0 => (text.to_ascii_uppercase(), ty, true),
        1 => (text, ty, true),
        2 => (
            text,
            *r.pick(&[T::Contains, T::StartWith, T::EndWith, T::Equal]),
            false,
        ),
        _ => (text, ty, false),
    }
}

fn text_group(key: String, texts: Vec<Text>) -> Group {
    Group {
        key: Some(key),
        texts: Some(texts.into_iter().map(|(v, t, i)| (Some(v), t, i)).collect()),
    }
}

/// `count` groups of 1 to 3 pieces of the literals of one method each.
fn sampled_groups(r: &mut Rng, methods: &[Vec<String>], count: usize) -> Vec<Group> {
    (0..count)
        .map(|i| {
            let strings = r.pick(methods);
            let texts = (0..1 + r.next(3))
                .map(|_| {
                    let s = r.pick(strings);
                    piece(r, s)
                })
                .collect();
            text_group(format!("group {:03}", (i * 7) % count), texts)
        })
        .collect()
}

// ---- the README batch ------------------------------------------------------------------------

/// The batch queries of the KDoc of `BatchFind*UsingStrings` and of `UnitTest.kt`, the only
/// batch examples there are (the README describes the feature without one).
fn example_cases(rust: &RustBackend) -> Vec<Case> {
    let class = |name: &str| -> Vec<i64> {
        let (dex, t) = rust
            .kit()
            .class_decl(format!("L{};", name.replace('.', "/")).as_bytes())
            .expect("a demo class");
        vec![encode_id(dex, t)]
    };
    let pkg = Scope {
        search: owned(&["org.luckypray.dexkit.demo"]),
        ..Default::default()
    };
    let no_hook = Scope {
        exclude: owned(&["org.luckypray.dexkit.demo.hook"]),
        ..Default::default()
    };
    let within = |name: &str| Scope {
        in_classes: Some(class(&format!("org.luckypray.dexkit.demo.{name}"))),
        ..Default::default()
    };
    let play = || {
        vec![keywords(
            "SearchGroup",
            &["PlayActivity"],
            T::Contains,
            true,
        )]
    };
    let dice = || {
        vec![keywords(
            "SearchGroup",
            &["getRandomDice: "],
            T::Contains,
            false,
        )]
    };
    let mut cases = vec![
        case(
            "kdoc",
            &Scope::default(),
            vec![
                keywords("Class1", &["TAG", "TAG1", "TAG2"], T::Equal, false),
                keywords(
                    "Class2",
                    &["Handler", "Handler1", "Handler2"],
                    T::Equal,
                    false,
                ),
            ],
        ),
        case("play", &Scope::default(), play()),
        case("play in PlayActivity", &within("PlayActivity"), play()),
        case("play in MainActivity", &within("MainActivity"), play()),
        case("dice outside hook", &no_hook, dice()),
        case("dice in RandomUtil", &within("RandomUtil"), dice()),
        case("dice in MainActivity", &within("MainActivity"), dice()),
        case(
            "activities",
            &pkg,
            vec![
                keywords(
                    "main_activity",
                    &["onClick: playButton"],
                    T::Contains,
                    false,
                ),
                keywords(
                    "play_activity",
                    &["onClick: rollButton"],
                    T::Contains,
                    false,
                ),
            ],
        ),
    ];
    for ty in [
        T::Contains,
        T::StartWith,
        T::EndWith,
        T::SimilarRegex,
        T::Equal,
    ] {
        for ic in [false, true] {
            let modes = [
                ("missing", &["dexkit-no-such-literal-9187"][..]),
                ("hit", &["PlayActivity"]),
                ("empty", &[""]),
                ("case", &["playactivity"]),
                ("and", &["PlayActivity", "onCreate"]),
            ];
            let groups = modes
                .iter()
                .map(|&(key, words)| {
                    // `StringMatcher.innerBuild`: an empty value is always `Equals`.
                    let ty = if words == [""] { T::Equal } else { ty };
                    keywords(key, words, ty, ic)
                })
                .collect();
            cases.push(case(
                format!("modes {ty:?} {ic}"),
                &Scope::default(),
                groups,
            ));
        }
    }
    cases
}

/// The key of a group, its class rows and its method rows.
type ExampleRow = (&'static str, usize, usize);

/// The rows of the examples on the demo APK, by group in key order.
const EXAMPLE_ROWS: &[(&str, &[ExampleRow])] = &[
    ("kdoc", &[("Class1", 0, 0), ("Class2", 0, 0)]),
    ("play", &[("SearchGroup", 1, 3)]),
    ("play in PlayActivity", &[("SearchGroup", 1, 3)]),
    ("play in MainActivity", &[("SearchGroup", 0, 0)]),
    ("dice outside hook", &[("SearchGroup", 1, 1)]),
    ("dice in RandomUtil", &[("SearchGroup", 1, 1)]),
    ("dice in MainActivity", &[("SearchGroup", 0, 0)]),
    (
        "activities",
        &[("main_activity", 1, 1), ("play_activity", 1, 1)],
    ),
];

/// The same for the "modes" examples, which differ only in the case flag.
fn mode_rows(ignore_case: bool) -> Vec<ExampleRow> {
    let case = if ignore_case { (1, 3) } else { (0, 0) };
    vec![
        ("and", 1, 1),
        ("case", case.0, case.1),
        ("empty", 87, 150),
        ("hit", 1, 3),
        ("missing", 0, 0),
    ]
}

/// The README batch examples with their exact row counts, and one 300-group query sampled from
/// the demo strings.
#[test]
fn batch_queries_match_cpp() {
    let mut tally = Tally::default();
    diff("demo", &demo_apk(), example_cases, &mut tally);
    let mut expected: Vec<(String, Vec<_>)> = EXAMPLE_ROWS
        .iter()
        .map(|(label, groups)| ((*label).to_owned(), groups.to_vec()))
        .collect();
    for ty in [
        T::Contains,
        T::StartWith,
        T::EndWith,
        T::SimilarRegex,
        T::Equal,
    ] {
        for ic in [false, true] {
            expected.push((format!("modes {ty:?} {ic}"), mode_rows(ic)));
        }
    }
    assert_eq!(expected.len() * 2, tally.results.len());
    for (label, groups) in &expected {
        for (op, column) in OPS.into_iter().zip([0, 1]) {
            let want: Vec<_> = groups
                .iter()
                .map(|&(key, classes, methods)| (key.to_owned(), [classes, methods][column]))
                .collect();
            assert_eq!(tally.rows("demo", op, label), want, "{label} {}", op.name());
        }
    }
    tally.report("examples");

    let mut tally = Tally::default();
    let sampled = |rust: &RustBackend| {
        let (_, methods) = literals(rust);
        let groups = sampled_groups(&mut Rng(0xDE7C), &methods, 300);
        let scan = Scope {
            exclude: owned(&[]),
            ..Default::default()
        };
        vec![
            case("300 groups", &Scope::default(), groups.clone()),
            case("300 groups, scanning", &scan, groups),
        ]
    };
    diff("demo", &demo_apk(), sampled, &mut tally);
    tally.report("300 groups");
    for op in OPS {
        let rows = tally.rows("demo", op, "300 groups");
        assert_eq!(rows.len(), 300);
        assert_eq!(rows, tally.rows("demo", op, "300 groups, scanning"));
    }
    tally.floor(4, &[("demo", [(490, 37782), (488, 375008)])]);
}

// ---- hand-written cases ----------------------------------------------------------------------

/// The scopes every hand-written case runs under.
fn scopes(rust: &RustBackend, n: &Names) -> Vec<(&'static str, Scope)> {
    let none = Scope::default();
    let mut classes = Vec::new();
    let mut other_classes = Vec::new();
    let mut methods = Vec::new();
    for item in rust.kit().dex_items() {
        let id = item.id();
        let (chosen, rest): (Vec<_>, Vec<_>) = item.class_def_types().partition(|t| t % 2 == 0);
        classes.extend(chosen.into_iter().map(|t| encode_id(id, t)));
        other_classes.extend(rest.into_iter().map(|t| encode_id(id, t)));
        let all = 0..item.dex().method_count() as u32;
        methods.extend(all.step_by(2).map(|m| encode_id(id, m)));
    }
    // Ids of no dex, of no class, and one whose high bits are not a dex id: they select nothing.
    classes.extend([encode_id(999, 0), encode_id(0, u32::MAX), -1, i64::MIN]);
    methods.extend([encode_id(999, 0), encode_id(0, u32::MAX), -1, i64::MIN]);
    let descriptor = format!("L{}/", n.pkg.replace('.', "/"));
    vec![
        ("none", none.clone()),
        (
            "scan",
            Scope {
                exclude: owned(&[]),
                ..none.clone()
            },
        ),
        (
            "search",
            Scope {
                search: owned(&[n.pkg]),
                ..none.clone()
            },
        ),
        (
            "search descriptor and other",
            Scope {
                search: owned(&[&descriptor, n.other_pkg]),
                ..none.clone()
            },
        ),
        (
            "search, wrong case",
            Scope {
                search: owned(&[n.case_pkg]),
                ..none.clone()
            },
        ),
        (
            "search, ignoring case",
            Scope {
                search: owned(&[n.case_pkg]),
                ignore_case: true,
                ..none.clone()
            },
        ),
        (
            "exclude",
            Scope {
                exclude: owned(&[n.pkg]),
                ..none.clone()
            },
        ),
        (
            "exclude, ignoring case",
            Scope {
                exclude: owned(&[n.case_pkg]),
                ignore_case: true,
                ..none.clone()
            },
        ),
        (
            "search and exclude",
            Scope {
                search: owned(&[n.pkg, n.other_pkg]),
                exclude: owned(&[n.other_pkg]),
                ..none.clone()
            },
        ),
        (
            "search nothing",
            Scope {
                search: owned(&[]),
                ..none.clone()
            },
        ),
        (
            "odd packages",
            Scope {
                search: owned(&["", "L", "/", n.pkg]),
                ..none.clone()
            },
        ),
        (
            "in_classes",
            Scope {
                in_classes: Some(classes.clone()),
                ..none.clone()
            },
        ),
        (
            "in_classes, the others",
            Scope {
                in_classes: Some(other_classes),
                ..none.clone()
            },
        ),
        (
            "in_classes, none",
            Scope {
                in_classes: Some(Vec::new()),
                ..none.clone()
            },
        ),
        (
            "in_methods",
            Scope {
                in_methods: Some(methods.clone()),
                ..none.clone()
            },
        ),
        (
            "in_methods, none",
            Scope {
                in_methods: Some(Vec::new()),
                ..none.clone()
            },
        ),
        (
            "everything",
            Scope {
                search: owned(&[n.pkg]),
                exclude: owned(&["no.such.package"]),
                ignore_case: true,
                in_classes: Some(classes),
                in_methods: Some(methods),
            },
        ),
    ]
}

/// One scope per dex and list, holding the ids of that dex only: rows of the other dex files
/// must not come back, also where their ids are the same numbers. Method ids of the multi-dex
/// fixture are; its type ids of classes are not, those of `parallel_tasks_match_cpp` are.
fn one_dex_scopes(rust: &RustBackend) -> Vec<(String, Scope)> {
    let mut scopes = Vec::new();
    for item in rust.kit().dex_items() {
        let id = item.id();
        let classes = item.class_def_types().map(|t| encode_id(id, t)).collect();
        let methods = 0..item.dex().method_count() as u32;
        let in_classes = Scope {
            in_classes: Some(classes),
            ..Default::default()
        };
        let in_methods = Scope {
            in_methods: Some(methods.map(|m| encode_id(id, m)).collect()),
            ..Default::default()
        };
        scopes.push((format!("in_classes of dex {id}"), in_classes));
        scopes.push((format!("in_methods of dex {id}"), in_methods));
    }
    scopes
}

/// Groups for every rule of the keyword map. Texts that normalize to the empty one, other than
/// an `Equal` empty one, have their own test.
fn groups(n: &Names) -> Vec<(&'static str, Vec<Group>)> {
    let (c, s, e, q, x) = (
        T::Contains,
        T::StartWith,
        T::EndWith,
        T::Equal,
        T::SimilarRegex,
    );
    let none: &[(&str, T, bool)] = &[];
    let (head, tail) = (format!("^{}", n.prefix), format!("{}$", n.suffix));
    let whole = format!("^{}$", n.equal);
    let inner = format!("a^{}$b", n.equal);
    vec![
        ("no groups", vec![]),
        (
            "every type",
            vec![
                group("contains", &[(n.part, c, false)]),
                group("start", &[(n.prefix, s, false)]),
                group("end", &[(n.suffix, e, false)]),
                group("equal", &[(n.equal, q, false)]),
                group("missing", &[("zz-none", c, false)]),
                group("part of no string", &[(&n.part[1..], q, false)]),
            ],
        ),
        (
            "every type, ignoring case",
            vec![
                group("contains", &[(&n.part.to_uppercase(), c, true)]),
                group("start", &[(&n.prefix.to_uppercase(), s, true)]),
                group("end", &[(&n.suffix.to_uppercase(), e, true)]),
                group("equal", &[(n.equal_swapped, q, true)]),
                group("equal, with case", &[(n.equal_swapped, q, false)]),
            ],
        ),
        (
            "SimilarRegex",
            vec![
                group("contains", &[(n.equal, x, false)]),
                group("start", &[(&head, x, false)]),
                group("end", &[(&tail, x, false)]),
                group("equal", &[(&whole, x, false)]),
                group("literal", &[(&inner, x, false)]),
            ],
        ),
        (
            "and",
            vec![
                group("both", &[(n.equal, q, false), (n.and, q, false)]),
                group(
                    "with a missing one",
                    &[(n.equal, q, false), ("zz", c, false)],
                ),
                group(
                    "same text twice",
                    &[(n.equal, q, false), (n.equal, q, false)],
                ),
            ],
        ),
        // Byte order, not query order, and not a code point or locale order.
        (
            "key order",
            vec![
                group("\u{10000}", &[(n.equal, c, false)]),
                group("\u{ffee}", &[(n.equal, c, false)]),
                group("é", &[(n.part, c, false)]),
                group("z", &[(n.part, c, false)]),
                group("Z", &[(n.prefix, s, false)]),
                group("", &[(n.equal, c, false)]),
                group("a\0b", &[(n.equal, c, false)]),
                group("a", &[(n.equal, c, false)]),
            ],
        ),
        (
            "same key, other texts",
            vec![
                group("k", &[(n.equal, q, false)]),
                group("l", &[(n.equal, q, false)]),
                group("k", &[(n.and, q, false)]),
            ],
        ),
        (
            "same key, same text",
            vec![
                group("k", &[(n.equal, q, false)]),
                group("k", &[(n.equal, q, false)]),
            ],
        ),
        (
            "same key, no text in one",
            vec![group("k", none), group("k", &[(n.equal, q, false)])],
        ),
        (
            "same text, the last type wins",
            vec![
                group("1", &[(n.prefix, q, false), (n.prefix, s, false)]),
                group("2", &[(n.suffix, e, false), (n.suffix, q, false)]),
            ],
        ),
        (
            "same text in two groups, loosened by the second",
            vec![
                group("1", &[(n.part, q, false)]),
                group("2", &[(n.part, c, false)]),
            ],
        ),
        (
            "same text in two groups, tightened by the second",
            vec![
                group("1", &[(n.part, c, false)]),
                group("2", &[(n.part, q, false)]),
            ],
        ),
        (
            "a regex sets the type of its stripped text",
            vec![
                group("1", &[(n.prefix, c, false)]),
                group("2", &[(&head, x, false)]),
                group("3", &[(&whole, x, false)]),
                group("4", &[(n.equal, c, false)]),
                group("5", &[(n.suffix, q, false)]),
                group("6", &[(&tail, x, false)]),
            ],
        ),
        (
            "same text, both case flags",
            vec![
                group("1", &[(n.equal_swapped, q, false)]),
                group("2", &[(n.equal_swapped, q, true)]),
            ],
        ),
        (
            "same text, both case flags and types",
            vec![
                group("1", &[(n.part, q, true)]),
                group("2", &[(n.part, c, false)]),
                group("3", &[(&n.part.to_uppercase(), c, true)]),
                group("4", &[(&n.part.to_uppercase(), q, false)]),
            ],
        ),
        (
            "texts differing in case",
            vec![
                group("1", &[(n.equal, q, false)]),
                group("2", &[(n.equal_swapped, q, false)]),
                group("3", &[(n.equal_swapped, c, true)]),
                group("4", &[(n.equal, q, false), (n.equal_swapped, c, true)]),
            ],
        ),
        (
            "overlapping texts",
            vec![
                group("1", &[(n.equal, q, false)]),
                group("2", &[(&n.equal[..1], s, false)]),
                group("3", &[(&n.equal[1..], e, false)]),
                group("4", &[(&n.equal[1..2], c, false)]),
                group("5", &[(n.part, c, false), (n.other, q, false)]),
            ],
        ),
        (
            "empty text",
            vec![
                group("empty", &[("", q, false)]),
                group("ignoring case", &[("", q, true)]),
                group("and", &[("", q, false), (n.part, c, false)]),
                group("other", &[(n.part, c, false)]),
            ],
        ),
        (
            "only the empty text",
            vec![group("empty", &[("", q, false)])],
        ),
        (
            "only a missing text",
            vec![group("m", &[("zz-none", c, false)])],
        ),
        (
            "a group without texts",
            vec![group("none", none), group("some", &[(n.part, c, false)])],
        ),
        (
            "texts with characters the dex encodes as more than ASCII",
            vec![
                group("1", &[("é", c, false)]),
                group("2", &[("É", c, true)]),
                group("3", &[("…", e, false)]),
                group("4", &[("\u{1f600}", c, false)]),
                group("5", &[("\0", c, false)]),
            ],
        ),
    ]
}

/// Queries where every class or method is a row: only under the scopes that keep them small.
fn unbounded_groups() -> Vec<(&'static str, Vec<Group>)> {
    vec![
        ("every group empty", vec![group("b", &[]), group("a", &[])]),
        (
            "every group empty, same key",
            vec![group("k", &[]), group("a", &[]), group("k", &[])],
        ),
    ]
}

/// Every merge rule of the keyword map under every scope.
#[test]
fn handwritten_batches_match_cpp() {
    let mut tally = Tally::default();
    for (apk, path, n) in apks() {
        let cases = |rust: &RustBackend| {
            let mut cases = Vec::new();
            for (scope_label, scope) in scopes(rust, n) {
                for (label, groups) in groups(n) {
                    cases.push(case(format!("{label} / {scope_label}"), &scope, groups));
                }
                if apk == "multidex" || ["search", "in_classes, none"].contains(&scope_label) {
                    for (label, groups) in unbounded_groups() {
                        cases.push(case(format!("{label} / {scope_label}"), &scope, groups));
                    }
                }
            }
            cases
        };
        diff(apk, &path, cases, &mut tally);
    }
    tally.report("handwritten");
    tally.floor(
        4,
        &[
            ("demo", [(697, 25726), (632, 49684)]),
            ("multidex", [(584, 1078), (436, 1509)]),
        ],
    );

    // Cases that must not pass vacuously, on both APKs and for both operations.
    for (apk, _, _) in apks() {
        for op in OPS {
            let name = op.name();
            let rows = |label: &str| -> Vec<usize> {
                tally.rows(apk, op, label).iter().map(|r| r.1).collect()
            };
            for label in ["none", "scan", "search"] {
                let got = rows(&format!("every type / {label}"));
                // Sorted: contains, end, equal, missing, part of no string, start.
                assert!(
                    got[0] > 0 && got[1] > 0 && got[2] > 0 && got[5] > 0,
                    "{name} {got:?}"
                );
                assert_eq!((got[3], got[4]), (0, 0), "{apk} {name}");
            }
            // Same text, other type: the last one decides for both groups.
            let loose = rows("same text in two groups, loosened by the second / none");
            assert!(
                loose[0] > 0 && loose[0] == loose[1],
                "{apk} {name} {loose:?}"
            );
            let tight = rows("same text in two groups, tightened by the second / none");
            assert_eq!(tight, [0, 0], "{apk} {name}");
            // Same text, other case flag: either is enough for both groups.
            let icase = rows("same text, both case flags / none");
            assert!(
                icase[0] > 0 && icase[0] == icase[1],
                "{apk} {name} {icase:?}"
            );
            // Same key: one item that needs the texts of both groups.
            let merged = rows("same key, other texts / none");
            assert!(
                merged.len() == 2 && merged[0] <= merged[1],
                "{name} {merged:?}"
            );
            if (apk, op) == ("demo", OPS[1]) {
                assert!(0 < merged[0] && merged[0] < merged[1], "{merged:?}");
            }
            assert_eq!(rows("same key, same text / none").len(), 1);
            // A group without texts has rows only when no group has any, once per group of its
            // key.
            let some = rows("a group without texts / none");
            assert!(some[0] == 0 && some[1] > 0, "{apk} {name} {some:?}");
            let all = rows("every group empty / search");
            assert!(all[0] > 0 && all[0] == all[1], "{apk} {name} {all:?}");
            let twice = rows("every group empty, same key / search");
            assert_eq!(twice, [all[0], 2 * all[0]], "{apk} {name}");
            assert_eq!(rows("every type / search nothing").iter().sum::<usize>(), 0);
        }
        // The class sets split the rows; the method set drops some.
        for op in OPS {
            let sum = |scope: &str| -> usize {
                let rows = tally.rows(apk, op, &format!("every type / {scope}"));
                rows.iter().map(|r| r.1).sum()
            };
            let all = sum("none");
            let (some, others) = (sum("in_classes"), sum("in_classes, the others"));
            assert_eq!(some + others, all, "{apk} {}", op.name());
            assert!(some > 0 && sum("in_classes, none") == 0, "{apk}");
            // A method set is no filter for classes: their table has no such field.
            let methods = sum("in_methods");
            assert_eq!(methods < all, op == OPS[1], "{apk} {methods} of {all}");
            assert!(apk == "multidex" || (others > 0 && methods > 0), "{apk}");
        }
    }
    let empty = |op| {
        tally
            .rows("demo", op, "empty text / none")
            .iter()
            .map(|r| r.1)
            .min()
    };
    assert!(OPS.into_iter().all(|op| empty(op) > Some(0)));
}

/// Ids with the bits of a real one below a higher bit of the dex id or of the entity id: they
/// are of no dex or no entity, however few bits of either an engine keeps.
#[test]
fn high_dex_ids_match_cpp() {
    let mut tally = Tally::default();
    let highs: [i64; 7] = [0, 1 << 40, 1 << 48, 1 << 63, 1 << 16, 1 << 24, 1 << 31];
    for (apk, path, n) in apks() {
        let cases = |rust: &RustBackend| {
            let mut cases = Vec::new();
            for high in highs {
                let (mut classes, mut methods) = (Vec::new(), Vec::new());
                for item in rust.kit().dex_items() {
                    let dex = high | encode_id(item.id(), 0);
                    classes.extend(item.class_def_types().map(|t| dex | i64::from(t)));
                    methods.extend((0..item.dex().method_count() as i64).map(|m| dex | m));
                }
                for (label, in_classes, in_methods) in [
                    ("classes", Some(classes), None),
                    ("methods", None, Some(methods)),
                ] {
                    let scope = Scope {
                        in_classes,
                        in_methods,
                        ..Default::default()
                    };
                    let groups = vec![group("k", &[(n.equal, T::Equal, false)])];
                    cases.push(case(format!("{label} {high:#x}"), &scope, groups));
                }
            }
            cases
        };
        diff(apk, &path, cases, &mut tally);
        for op in OPS {
            let rows =
                |label: &str, high: i64| tally.rows(apk, op, &format!("{label} {high:#x}"))[0].1;
            // Every class and every method is listed, so nothing is dropped; a method list is
            // no filter for classes, whose table has no such field.
            let all = rows("classes", 0);
            assert!(all > 0 && rows("methods", 0) == all, "{apk}");
            for high in &highs[1..] {
                assert_eq!(rows("classes", *high), 0, "{apk} {} {high:#x}", op.name());
                let unfiltered = if op == OPS[0] { all } else { 0 };
                assert_eq!(rows("methods", *high), unfiltered, "{apk} {high:#x}");
            }
        }
    }
    tally.report("high dex ids");
}

/// The rows of the ids of one dex are the rows of that dex: the per-dex results add up to the
/// unfiltered one. A dex that answers for the ids of another shows here for method ids (see
/// `one_dex_scopes`).
#[test]
fn ids_of_one_dex_match_cpp() {
    let mut tally = Tally::default();
    let n = &MULTIDEX;
    // Without a text every class with methods, or method with code, is a row.
    let all = vec![group("all", &[])];
    let cases = |rust: &RustBackend| {
        let mut cases = vec![case("none", &Scope::default(), all.clone())];
        for (label, scope) in one_dex_scopes(rust) {
            let text = group("k", &[(n.equal, T::Equal, false)]);
            cases.push(case(format!("text, {label}"), &scope, vec![text]));
            cases.push(case(label, &scope, all.clone()));
        }
        cases
    };
    diff("multidex", &multidex_apk(), cases, &mut tally);
    let dexes = RustBackend::open(multidex_apk()).dex_num();
    for op in OPS {
        let rows = |label: String| -> usize {
            tally.rows("multidex", op, &label).iter().map(|r| r.1).sum()
        };
        let all = rows("none".to_owned());
        assert!(all > 0);
        let per_dex = |kind: &str| -> Vec<usize> {
            (0..dexes)
                .map(|d| rows(format!("{kind} of dex {d}")))
                .collect()
        };
        for kind in ["in_classes", "in_methods"] {
            // Class batches have no method list: it is not read.
            if kind == "in_methods" && op == OPS[0] {
                assert!(per_dex(kind).iter().all(|&r| r == all));
                continue;
            }
            let per_dex = per_dex(kind);
            assert_eq!(per_dex.iter().sum::<usize>(), all, "{kind} {per_dex:?}");
            let with_rows = per_dex.iter().filter(|r| **r > 0).count();
            assert!(with_rows >= 2, "{kind} {per_dex:?}");
        }
    }
    tally.report("ids of one dex");
}

// ---- keywords that normalize to the empty text -----------------------------------------------

/// What each group of an empty-text query is: the matchers whose text normalizes to `""`.
fn empty_texts() -> Vec<(&'static str, &'static str, T)> {
    vec![
        // Reachable from Kotlin, which only rewrites an empty *value* to `Equals`.
        ("$", "$", T::SimilarRegex),
        ("^", "^", T::SimilarRegex),
        ("^$", "^$", T::SimilarRegex),
        // Only reachable with a hand-built buffer.
        ("contains", "", T::Contains),
        ("start", "", T::StartWith),
        ("end", "", T::EndWith),
        ("equal", "", T::Equal),
        ("regex", "", T::SimilarRegex),
    ]
}

type Texts<'t> = Vec<(&'t str, T, bool)>;

/// The C++ automaton reports an empty keyword in every state of depth 2 and more whose failure
/// chain does not end in a state of depth 1, and an `EndWith` (or `Contains`) accepts such a
/// hit: `usingStrings("$", SimilarRegex)` finds more than the users of the empty string, and
/// what it finds depends on the other keywords of the query. A `^` finds them only.
#[test]
fn empty_keyword_hits_match_cpp() {
    let mut tally = Tally::default();
    for (apk, path, n) in apks() {
        let cases = |_: &RustBackend| {
            let c = T::Contains;
            let one: &[(&str, T, bool)] = &[(&n.equal[..1], c, false)];
            let last = &n.equal[n.equal.len() - 1..];
            let others: Vec<(&str, Texts)> = vec![
                ("alone", vec![]),
                ("with a literal", vec![(n.equal, c, false)]),
                (
                    "with a literal ignoring case",
                    vec![(n.equal_swapped, c, true)],
                ),
                ("with a prefix of depth 1", one.to_vec()),
                (
                    "with a literal and its first letter",
                    vec![(n.equal, c, false), one[0]],
                ),
                (
                    "with a literal and its last letter",
                    vec![(n.equal, c, false), (last, c, false)],
                ),
                // The state after the whole literal fails to one of depth 2 and more.
                (
                    "with overlapping literals",
                    vec![(n.equal, c, false), (&n.equal[1..], c, false)],
                ),
                ("with a part", vec![(n.part, T::Equal, false)]),
                (
                    "with several",
                    vec![(n.part, c, false), (n.suffix, c, true), (n.and, c, false)],
                ),
                ("with a literal no string has", vec![("onzzzz", c, false)]),
            ];
            let mut cases = Vec::new();
            for (scope_label, scope) in scopes(&RustBackend::open(&path), n) {
                if !["none", "scan"].contains(&scope_label) {
                    continue;
                }
                for (other_label, other) in &others {
                    for (empty_label, text, ty) in empty_texts() {
                        for ic in [false, true] {
                            let mut groups = vec![group("empty", &[(text, ty, ic)])];
                            if !other.is_empty() {
                                groups.push(group("other", other));
                                let mut both = other.clone();
                                both.push((text, ty, ic));
                                groups.push(group("and", &both));
                            }
                            let label = format!("{empty_label} {other_label} {ic} / {scope_label}");
                            cases.push(case(label, &scope, groups));
                        }
                    }
                    // Two empty texts: one keyword twice, under the type of the last.
                    for texts in [["$", "^$"], ["^$", "$"], ["^", "$"], ["$", "$"]] {
                        let mut groups: Vec<_> = texts
                            .iter()
                            .zip(["1", "2"])
                            .map(|(t, key)| group(key, &[(t, T::SimilarRegex, false)]))
                            .collect();
                        if !other.is_empty() {
                            groups.insert(1, group("other", other));
                        }
                        let label = format!("{texts:?} {other_label} / {scope_label}");
                        cases.push(case(label, &scope, groups));
                    }
                }
            }
            cases
        };
        diff(apk, &path, cases, &mut tally);
        for op in OPS {
            let row = |label: &str| -> usize {
                let rows = tally.rows(apk, op, &format!("{label} false / none"));
                rows.iter().find(|r| r.0 == "empty").expect("the group").1
            };
            let name = op.name();
            // The users of the empty string, whatever else the query asks.
            let empty = row("^$ alone");
            assert_eq!(row("^ with several"), empty, "{apk} {name}");
            assert_eq!(row("^$ with several"), empty, "{apk} {name}");
            assert_eq!(row("$ alone"), empty, "{apk} {name}");
            assert_eq!(row("$ with a prefix of depth 1"), empty, "{apk} {name}");
            // The users of any string ending inside a keyword.
            let more = row("$ with a literal");
            assert!(more > empty, "{apk} {name}: {more} > {empty}");
            assert!(row("contains with a literal") >= more, "{apk} {name}");
        }
    }
    tally.report("empty keywords");
    tally.floor(
        4,
        &[
            ("demo", [(880, 100768), (824, 224688)]),
            ("multidex", [(448, 448), (448, 448)]),
        ],
    );
}

// ---- random batches --------------------------------------------------------------------------

/// `count` random queries: groups of pieces of real literals, of literals shared by the groups
/// (so texts repeat under other types and case flags), and of the odd texts; keys that repeat;
/// and a random scope.
fn random_cases(
    rust: &RustBackend,
    n: &Names,
    count: usize,
    seed: u64,
    odd_texts: &[&str],
) -> Vec<Case> {
    let (all, methods) = literals(rust);
    let scopes = scopes(rust, n);
    let mut r = Rng(seed);
    let types = [
        T::Contains,
        T::StartWith,
        T::EndWith,
        T::Equal,
        T::SimilarRegex,
    ];
    (0..count)
        .map(|i| {
            let shared: Vec<String> = (0..3)
                .map(|_| {
                    let s = r.pick(&all).clone();
                    piece(&mut r, &s).0
                })
                .collect();
            let groups = (0..1 + r.next(8))
                .map(|_| {
                    let strings = r.pick(&methods);
                    let texts = (0..r.next(4))
                        .map(|_| match r.next(10) {
                            0..=4 => {
                                let s = r.pick(strings);
                                piece(&mut r, s)
                            }
                            5..=7 => (r.pick(&shared).clone(), *r.pick(&types), r.chance(40)),
                            8 => {
                                let text = r.pick(odd_texts).to_string();
                                let ty = match text.as_str() {
                                    "" => T::Equal, // `StringMatcher.innerBuild`
                                    _ => *r.pick(&types),
                                };
                                (text, ty, r.chance(40))
                            }
                            _ => {
                                let known = [n.equal, n.equal_swapped, n.part, n.prefix];
                                let t = r.pick(&known);
                                (t.to_string(), *r.pick(&types), r.chance(40))
                            }
                        })
                        .collect();
                    text_group(format!("k{}", r.next(12)), texts)
                })
                .collect::<Vec<_>>();
            // Half the queries are unfiltered (the inverted index).
            let (label, mut scope) = match r.chance(50) {
                true => ("none", Scope::default()),
                false => r.pick(&scopes).clone(),
            };
            if groups
                .iter()
                .all(|g| g.texts.as_ref().is_none_or(Vec::is_empty))
                && n.pkg != "p2"
            {
                // Every class or method is a row: keep it small on the demo APK.
                scope.search = owned(&[n.pkg]);
            }
            case(format!("random {i} / {label}"), &scope, groups)
        })
        .collect()
}

#[test]
fn random_batches_match_cpp() {
    let mut tally = Tally::default();
    let odd = [
        "", "$", "^", "^$", "$$", "^^", "^$^$", "ab", "er", "zz-none",
    ];
    for (apk, path, n) in apks() {
        let cases = |rust: &RustBackend| random_cases(rust, n, 300, 0x17B_A7C4, &odd);
        diff(apk, &path, cases, &mut tally);
    }
    tally.report("random");
    tally.floor(
        4,
        &[
            ("demo", [(243, 19001), (222, 128865)]),
            ("multidex", [(256, 337), (222, 418)]),
        ],
    );
}

// ---- cold engines ----------------------------------------------------------------------------

/// How many dex files of `rust` have their string table, and their inverted index.
fn warmth(rust: &RustBackend) -> (usize, usize) {
    let items = rust.kit().dex_items();
    let strings = items.iter().filter(|i| i.method_using_strings().is_some());
    let indexes = items.iter().filter(|i| i.inverted_strings().is_some());
    (strings.count(), indexes.count())
}

/// A sample of every kind of query, each on engines that have run nothing before. Both cores
/// build the string table and the inverted index of every dex when a query first needs the
/// strings, whatever its route, so every query here builds them (checked for Rust).
#[test]
fn cold_engines_match_cpp() {
    let mut tally = Tally::default();
    for (apk, path, n) in apks() {
        let sampler = RustBackend::open(&path);
        // Opening the demo APK is slow: fewer queries, the thread settings taking turns.
        let demo = apk == "demo";
        let mut cases = Vec::new();
        if demo {
            cases.extend(example_cases(&sampler).into_iter().step_by(3));
        }
        // Other groups under every scope.
        let step = if demo { 20 } else { 5 };
        for (i, (scope_label, scope)) in scopes(&sampler, n).into_iter().enumerate() {
            for (label, groups) in groups(n).into_iter().skip(i % step).step_by(step) {
                cases.push(case(format!("{label} / {scope_label}"), &scope, groups));
            }
        }
        for (i, (label, text, ty)) in empty_texts().into_iter().enumerate() {
            for (scope_label, scope) in &scopes(&sampler, n)[i % 2..=i % 2] {
                let texts = [(n.equal, T::Contains, false), (text, ty, false)];
                let groups = vec![group("k", &texts), group("l", &texts[1..])];
                cases.push(case(
                    format!("{label} empty / {scope_label}"),
                    scope,
                    groups,
                ));
            }
        }
        let random = if demo { 10 } else { 60 };
        cases.extend(random_cases(
            &sampler,
            n,
            random,
            0xC01D,
            &["", "$", "^", "zz-none"],
        ));
        for threads in [1, threads()] {
            for (i, c) in cases.iter().enumerate() {
                if demo && (i % 2 == 0) != (threads == 1) {
                    continue;
                }
                for op in OPS {
                    let cpp = CppBackend::open(&path);
                    let rust = RustBackend::open(&path);
                    cpp.set_thread_num(threads);
                    rust.run_on_threads(threads);
                    assert_eq!(warmth(&rust), (0, 0), "{apk} {}", c.label);
                    let setting = format!("threads={threads}/cold");
                    diff_one(apk, &cpp, &rust, op, c, &setting, &mut tally);
                    let all = rust.dex_num();
                    assert_eq!(warmth(&rust), (all, all), "{apk} {}", c.label);
                }
            }
        }
    }
    tally.report("cold engines");
    tally.floor(
        2,
        &[
            ("demo", [(38, 1314), (34, 2077)]),
            ("multidex", [(198, 235), (162, 247)]),
        ],
    );
}

// ---- the empty string ------------------------------------------------------------------------

/// The empty string is string 0 of a dex that has it, and no string of one that has not: there
/// string 0 is a literal like any other.
#[test]
fn the_empty_string_is_per_dex() {
    let class = |descriptor: &str, literals: &[&str]| gen_dex::Class {
        descriptor: descriptor.to_owned(),
        methods: vec![(
            "m".to_owned(),
            literals.iter().map(|l| (*l).to_owned()).collect(),
        )],
    };
    let first = "\u{1}first";
    let without = gen_dex::write(&[class("La/Without;", &[first])], &[]);
    let with = gen_dex::write(&[class("Lb/With;", &["", first])], &[]);
    let images: [&[u8]; 2] = [&without, &with];
    let rust = RustBackend::open_images(&images).expect("Rust loads");
    let empties: Vec<u32> = rust
        .kit()
        .dex_items()
        .iter()
        .map(|i| i.empty_string_id())
        .collect();
    assert_eq!(empties[1], 0);
    assert_ne!(empties[0], 0);
    let scan = Scope {
        exclude: owned(&[]),
        ..Default::default()
    };
    for t in [1, threads()] {
        let cpp = CppBackend::open_images(&images).expect("C++ loads");
        let rust = RustBackend::open_images(&images).expect("Rust loads");
        cpp.set_thread_num(t);
        rust.run_on_threads(t);
        for (label, scope) in [("index", &Scope::default()), ("scan", &scan)] {
            for (texts, rows) in [
                (vec![("", T::Equal, false)], 1),
                (vec![(first, T::Equal, false)], 2),
                (vec![("", T::Equal, false), (first, T::Equal, false)], 1),
                (vec![("\u{1}", T::StartWith, false)], 2),
            ] {
                let c = case(label, scope, vec![group("k", &texts)]);
                for op in OPS {
                    let mut tally = Tally::default();
                    diff_one("empty", &cpp, &rust, op, &c, &format!("t={t}"), &mut tally);
                    assert_eq!(tally.rows("empty", op, label)[0].1, rows, "{texts:?}");
                }
            }
        }
    }
}

// ---- large batches ---------------------------------------------------------------------------

/// Enough keywords to leave the DFA of the Rust automaton and to exceed the bitmap budget of
/// the inverted index, so an unfiltered query scans.
#[test]
fn a_batch_past_the_bitmap_budget_matches_cpp() {
    let mut tally = Tally::default();
    let cases = |rust: &RustBackend| {
        let (all, _) = literals(rust);
        let groups = all
            .iter()
            .step_by(all.len() / 2500)
            .enumerate()
            .map(|(i, s)| text_group(format!("{i:04}"), vec![(s.clone(), T::Equal, false)]))
            .collect::<Vec<_>>();
        assert!(groups.len() >= 2500);
        vec![case("2500 groups", &Scope::default(), groups)]
    };
    diff("demo", &demo_apk(), cases, &mut tally);
    let item = RustBackend::open(demo_apk()).kit().dex_items()[0].clone();
    let methods = item.dex().method_count();
    let bytes = dexkit_core::index::inverted_string::bitmap_plan_bytes(
        methods,
        item.type_count(),
        2500,
        2500,
    );
    assert_eq!(bytes, None, "2500 groups do not fit the budget");
    tally.report("large");
    tally.floor(4, &[("demo", [(3260, 4920), (3260, 8891)])]);
}

// ---- duplicate classes -----------------------------------------------------------------------

/// The bytes of every dex file of an APK, in `classes.dex`, `classes2.dex`, ... order.
fn dex_files(apk: &Path) -> Vec<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(apk).expect("the APK");
    let mut zip = zip::ZipArchive::new(file).expect("a zip");
    (1..)
        .map_while(|i| {
            let name = match i {
                1 => "classes.dex".to_owned(),
                _ => format!("classes{i}.dex"),
            };
            let mut bytes = Vec::new();
            zip.by_name(&name).ok()?.read_to_end(&mut bytes).ok()?;
            Some(bytes)
        })
        .collect()
}

/// Every class defined in two dex files: batches have the rows of both, the lower dex id first.
#[test]
fn duplicate_classes_match_cpp() {
    let dexes = dex_files(&multidex_apk());
    let images: Vec<&[u8]> = dexes.iter().chain(&dexes).map(Vec::as_slice).collect();
    let mut tally = Tally::default();
    for t in [1, threads()] {
        let cpp = CppBackend::open_images(&images).expect("C++ loads");
        let rust = RustBackend::open_images(&images).expect("Rust loads");
        cpp.set_thread_num(t);
        rust.run_on_threads(t);
        let mut cases = Vec::new();
        for (scope_label, scope) in scopes(&rust, &MULTIDEX) {
            for (label, groups) in groups(&MULTIDEX) {
                cases.push(case(format!("{label} / {scope_label}"), &scope, groups));
            }
            for (label, groups) in unbounded_groups() {
                cases.push(case(format!("{label} / {scope_label}"), &scope, groups));
            }
        }
        for c in &cases {
            for op in OPS {
                diff_one(
                    "twice",
                    &cpp,
                    &rust,
                    op,
                    c,
                    &format!("threads={t}"),
                    &mut tally,
                );
            }
        }
    }
    tally.report("duplicate classes");
    tally.floor(2, &[("twice", [(584, 2156), (436, 3018)])]);

    let once = RustBackend::open(multidex_apk());
    for op in OPS {
        let bytes = batch(op, &Scope::default(), Some(&groups(&MULTIDEX)[1].1));
        let single = counts(op, &once.query(op, &bytes));
        let twice = tally.rows("twice", op, "every type / none");
        let doubled: Vec<_> = single.into_iter().map(|(k, n)| (k, 2 * n)).collect();
        assert_eq!(twice, doubled, "{}", op.name());
    }
}

// ---- parallel tasks --------------------------------------------------------------------------

/// Runs every job on its own thread and lets none begin before all have arrived: unlike a pool,
/// it cannot end up running them one after the other. A job that cannot be started, or does not
/// arrive, fails the query instead of leaving the others waiting. Logs every call.
#[derive(Default)]
struct Together {
    runs: Mutex<Vec<Run>>,
    /// The job whose thread is given a stack no system can map (to test the failure).
    unstartable: Option<usize>,
}

/// One `execute` call: when each job began and ended, by position.
struct Run {
    spans: Vec<(Instant, Instant)>,
}

impl Run {
    /// Whether jobs `a` and `b` were running at the same time.
    fn overlapped(&self, a: usize, b: usize) -> bool {
        let (a, b) = (self.spans[a], self.spans[b]);
        a.0 < b.1 && b.0 < a.1
    }
}

/// Where the jobs of one call wait for each other.
#[derive(Default)]
struct Gate {
    /// The jobs that arrived, and why the call failed.
    state: Mutex<(usize, Option<String>)>,
    changed: Condvar,
}

impl Gate {
    fn fail(&self, why: String) {
        self.state.lock().unwrap().1.get_or_insert(why);
        self.changed.notify_all();
    }

    /// Waits until all `jobs` arrived; false if the call failed.
    fn pass(&self, jobs: usize) -> bool {
        let mut state = self.state.lock().unwrap();
        state.0 += 1;
        self.changed.notify_all();
        let waiting = |s: &mut (usize, Option<String>)| s.0 < jobs && s.1.is_none();
        let (state, timeout) = self
            .changed
            .wait_timeout_while(state, Duration::from_secs(60), waiting)
            .unwrap();
        let failed = state.1.is_some();
        drop(state);
        if timeout.timed_out() {
            self.fail("a job did not arrive".to_owned());
        }
        !failed && !timeout.timed_out()
    }
}

impl Together {
    /// The calls since the last `take`.
    fn take(&self) -> Vec<Run> {
        std::mem::take(&mut *self.runs.lock().unwrap())
    }
}

impl Executor for Together {
    fn should_skip(&self) -> bool {
        false
    }
    fn execute<'scope>(&self, jobs: Vec<Job<'scope>>) {
        let (gate, count) = (&Gate::default(), jobs.len());
        let spans: &Mutex<Vec<_>> = &Mutex::new(vec![None; count]);
        std::thread::scope(|s| {
            for (i, job) in jobs.into_iter().enumerate() {
                let mut thread = std::thread::Builder::new();
                if self.unstartable == Some(i) {
                    thread = thread.stack_size(usize::MAX / 8);
                }
                let spawned = thread.spawn_scoped(s, move || {
                    if gate.pass(count) {
                        let begin = Instant::now();
                        job();
                        spans.lock().unwrap()[i] = Some((begin, Instant::now()));
                    }
                });
                if let Err(e) = spawned {
                    gate.fail(format!("job {i} could not be started: {e}"));
                    break;
                }
            }
        });
        if let Some(why) = gate.state.lock().unwrap().1.take() {
            panic!("{why}");
        }
        let spans = std::mem::take(&mut *spans.lock().unwrap());
        self.runs.lock().unwrap().push(Run {
            spans: spans.into_iter().map(|s| s.expect("ran")).collect(),
        });
    }
}

/// A thread that cannot be started fails the call; the jobs already waiting do not hang.
#[test]
fn together_fails_when_a_job_cannot_start() {
    for unstartable in 0..3 {
        let exec = Together {
            unstartable: Some(unstartable),
            ..Default::default()
        };
        let ran = AtomicUsize::new(0);
        let jobs = || -> Vec<Job<'_>> {
            (0..3)
                .map(|_| {
                    Box::new(|| {
                        ran.fetch_add(1, Ordering::SeqCst);
                    }) as Job<'_>
                })
                .collect()
        };
        let call = std::panic::AssertUnwindSafe(|| exec.execute(jobs()));
        let payload = std::panic::catch_unwind(call).expect_err("the call fails");
        let why = payload.downcast_ref::<String>().expect("a message");
        assert!(
            why.starts_with(&format!("job {unstartable} could not be started")),
            "{why}"
        );
        assert_eq!((ran.load(Ordering::SeqCst), exec.take().len()), (0, 0));
        Together::default().execute(jobs());
        assert_eq!(ran.load(Ordering::SeqCst), 3);
    }
}

/// The literals of the methods of `item`, those a generated dex can hold.
fn method_literals(item: &DexItem) -> Vec<Vec<String>> {
    let usable = |s: &String| s.chars().all(|c| c != '\0' && u32::from(c) < 0x1_0000);
    (0..item.dex().method_count() as u32)
        .map(|m| {
            let ids = item.method_using_string_ids(m);
            let strings = ids.into_iter().map(|id| item.string(id).to_vec());
            strings
                .filter_map(|s| String::from_utf8(s).ok())
                .filter(usable)
                .collect()
        })
        .collect()
}

/// A dex of 6000 classes with 4 methods of 3 literals each, unlike `demo` in its ids: two
/// literals of every method are literals of demo methods, in another order, and one is its own
/// and sorts right behind one of those, so the ids of the shared ones spread out.
fn generated_dex(demo: &DexItem) -> Vec<u8> {
    let literals: Vec<String> = method_literals(demo)
        .into_iter()
        .flatten()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut r = Rng(0x6E4_DE8);
    let pick = |r: &mut Rng| -> String { r.pick(&literals).clone() };
    let names = ["onCreate", "run", "a", "toString"];
    let classes: Vec<gen_dex::Class> = (0..6000)
        .map(|i| gen_dex::Class {
            descriptor: match i % 3 {
                0 => format!("Lorg/luckypray/dexkit/demo/gen/C{i};"),
                1 => format!("Landroidx/gen/C{i};"),
                _ => format!("Lgen/C{i};"),
            },
            methods: names
                .iter()
                .map(|name| {
                    let mut strings: Vec<String> = (0..2).map(|_| pick(&mut r)).collect();
                    strings.push(format!("{}\u{1}{i}{name}", pick(&mut r)));
                    ((*name).to_owned(), strings)
                })
                .collect(),
        })
        .collect();
    // Sorted before every literal but the empty one: they shift the ids of all the others.
    let extra: Vec<String> = (0..3000).map(|i| format!("\u{1}{i:04}")).collect();
    gen_dex::write(&classes, &extra)
}

/// The two large dex files really are large, and number the strings they share differently.
fn check_generated_dex(demo: &DexItem, generated: &DexItem) {
    let ids = |item: &DexItem| -> BTreeMap<Vec<u8>, u32> {
        (0..item.dex().method_count() as u32)
            .flat_map(|m| item.method_using_string_ids(m))
            .map(|id| (item.string(id).to_vec(), id))
            .collect()
    };
    for (name, item) in [("demo", demo), ("generated", generated)] {
        let methods = item.dex().method_count();
        let uses: usize = method_literals(item).iter().map(Vec::len).sum();
        println!(
            "parallel: {name}: {methods} methods, {} strings, {uses} literal uses",
            item.string_count()
        );
        assert!(methods >= 20_000 && uses >= 20_000, "{name}");
    }
    let (demo_ids, generated_ids) = (ids(demo), ids(generated));
    let shared = || generated_ids.iter().filter(|e| demo_ids.contains_key(e.0));
    let same = shared().filter(|e| demo_ids[e.0] == *e.1).count();
    // An id of both dex files that is a literal of both, but not the same one.
    let demo_used: BTreeSet<u32> = demo_ids.values().copied().collect();
    let crossed = generated_ids
        .iter()
        .filter(|e| demo_used.contains(e.1) && demo_ids.get(e.0) != Some(e.1))
        .count();
    println!(
        "parallel: {} literals shared, {same} under the same id; {crossed} ids are another \
         literal in the other dex",
        shared().count()
    );
    assert!(shared().count() >= 5000 && same * 100 <= shared().count());
    assert!(crossed >= 2000, "{crossed}");
    let types = |item: &DexItem| -> BTreeMap<Vec<u8>, u32> {
        let all = 0..item.type_count() as u32;
        all.map(|t| (item.type_name(t).to_vec(), t)).collect()
    };
    let (demo_types, generated_types) = (types(demo), types(generated));
    assert!(generated_types
        .iter()
        .all(|(name, t)| demo_types.get(name) != Some(t)));
}

/// A batch has one task per dex and the demo APK has one dex, so no thread setting runs its
/// batches in parallel. Here the demo dex and a generated one, whose ids differ, are loaded
/// around the multi-dex ones: five tasks, two of them large, that Rust runs at the same time,
/// against C++ on 1 and on N threads. The sampled groups hit literals all over both dex files,
/// so state one task leaks into another shows.
#[test]
fn parallel_tasks_match_cpp() {
    let demo = dex_files(&demo_apk());
    let multidex = dex_files(&multidex_apk());
    let demo_item = RustBackend::open(demo_apk()).kit().dex_items()[0].clone();
    let generated = generated_dex(&demo_item);
    let images: Vec<&[u8]> = [&demo[0]]
        .into_iter()
        .chain(&multidex)
        .chain([&generated])
        .map(Vec::as_slice)
        .collect();
    assert_eq!((demo.len(), images.len()), (1, 5));
    let mut tally = Tally::default();
    let mut overlaps: BTreeMap<bool, (usize, usize)> = BTreeMap::new();
    for t in [1, threads()] {
        let cpp = CppBackend::open_images(&images).expect("C++ loads");
        let rust = RustBackend::open_images(&images).expect("Rust loads");
        cpp.set_thread_num(t);
        let exec = Arc::new(Together::default());
        rust.kit().set_test_executor(Some(exec.clone()));
        let items = rust.kit().dex_items();
        if t == 1 {
            check_generated_dex(&items[0], &items[4]);
        }
        let mut cases = Vec::new();
        for (scope_label, scope) in scopes(&rust, &DEMO) {
            if ["none", "scan", "search", "in_methods"].contains(&scope_label) {
                for (label, groups) in groups(&DEMO).into_iter().step_by(2) {
                    cases.push(case(format!("{label} / {scope_label}"), &scope, groups));
                }
            }
            if ["none", "scan", "in_classes"].contains(&scope_label) {
                let (demo, generated) = (method_literals(&items[0]), method_literals(&items[4]));
                let both: Vec<_> = demo
                    .into_iter()
                    .chain(generated)
                    .filter(|m| !m.is_empty())
                    .collect();
                let mut r = Rng(0xFA11);
                for i in 0..2 {
                    let groups = literal_groups(&mut r, &both, 40);
                    cases.push(case(format!("sampled {i} / {scope_label}"), &scope, groups));
                }
            }
        }
        for (label, scope) in one_dex_scopes(&rust) {
            let part = group("part", &[(DEMO.part, T::Contains, false)]);
            let equal = group("equal", &[(DEMO.equal, T::Equal, false)]);
            cases.push(case(label, &scope, vec![part, equal]));
        }
        for (text, ty) in [("$", T::SimilarRegex), ("^$", T::SimilarRegex)] {
            let texts = [(DEMO.equal, T::Contains, false), (text, ty, false)];
            for (label, scope) in &scopes(&rust, &DEMO)[..2] {
                let groups = vec![group("k", &texts), group("l", &texts[1..])];
                cases.push(case(format!("{text} / {label}"), scope, groups));
            }
        }
        for c in &cases {
            for op in OPS {
                diff_one("five", &cpp, &rust, op, c, &format!("cpp={t}"), &mut tally);
                let runs = exec.take();
                assert_eq!(runs.len(), 1, "{}: calls of the executor", c.label);
                assert_eq!(runs[0].spans.len(), 5, "{}: tasks", c.label);
                let e = overlaps.entry(c.scope.exclude.is_some()).or_insert((0, 0));
                e.0 += 1;
                e.1 += usize::from(runs[0].overlapped(0, 4));
            }
        }
    }
    println!("parallel: (queries, queries whose large tasks overlapped) by scan: {overlaps:?}");
    for (queries, overlapped) in overlaps.values() {
        assert!(
            overlapped * 2 > *queries,
            "{overlapped} of {queries} overlapped"
        );
    }
    tally.report("parallel");
    tally.floor(2, &[("five", [(356, 73469), (348, 135338)])]);
}

/// `count` groups of one whole literal each.
fn literal_groups(r: &mut Rng, methods: &[Vec<String>], count: usize) -> Vec<Group> {
    (0..count)
        .map(|i| {
            let strings = r.pick(methods);
            let text = (r.pick(strings).clone(), T::Equal, r.chance(20));
            text_group(format!("{i:02}"), vec![text])
        })
        .collect()
}

// ---- executors -------------------------------------------------------------------------------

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

/// The bytes of a result do not depend on what runs the tasks.
#[test]
fn results_do_not_depend_on_the_executor() {
    type Exec = Arc<dyn Executor + Send + Sync>;
    let mut rows = 0;
    for (apk, path, n) in apks() {
        let serial = RustBackend::open(&path);
        serial.run_inline();
        let cases = random_cases(&serial, n, 60, 0xE8EC, &["", "$", "e"]);
        let execs: [(Option<Exec>, usize); 4] = [
            (Some(Arc::new(Reversed)), 1),
            (Some(Arc::new(ScopedExecutor::new(2))), 4),
            (Some(Arc::new(ScopedExecutor::new(threads() as usize))), 4),
            // The engine's own pool.
            (None, 4),
        ];
        for (exec, times) in execs {
            for _ in 0..times {
                let other = RustBackend::open(&path);
                other.kit().set_test_executor(exec.clone());
                for c in &cases {
                    for op in OPS {
                        let bytes = batch(op, &c.scope, Some(&c.groups));
                        let want = serial.query(op, &bytes);
                        assert!(other.query(op, &bytes) == want, "{apk} {}", c.label);
                        rows += counts(op, &want).iter().map(|r| r.1).sum::<usize>();
                    }
                }
            }
        }
    }
    assert!(rows > 10_000, "{rows}");
}

// ---- malformed queries -----------------------------------------------------------------------

/// Runs `bytes` as a batch; `None` when the verifier rejects them, else whether it succeeded.
fn run_malformed(kit: &dexkit_core::DexKit, op: Op, bytes: &[u8]) -> Option<bool> {
    match op {
        Op::BatchFindClassUsingStrings => flatbuffers::root::<BatchFindClassUsingStrings>(bytes)
            .ok()
            .map(|q| kit.batch_find_class_using_strings(q).is_ok()),
        _ => flatbuffers::root::<BatchFindMethodUsingStrings>(bytes)
            .ok()
            .map(|q| kit.batch_find_method_using_strings(q).is_ok()),
    }
}

/// Every truncation and byte flip of a batch is rejected by the verifier, is an error, or runs.
#[test]
fn malformed_batches_are_errors_not_panics() {
    let rust = RustBackend::open(multidex_apk());
    let kit = rust.kit();
    let ids = vec![encode_id(0, 1), encode_id(1, 2)];
    let full = Scope {
        search: owned(&["p2", "p1"]),
        exclude: owned(&["p3"]),
        ignore_case: true,
        in_classes: Some(ids.clone()),
        in_methods: Some(ids),
    };
    let mut groups = groups(&MULTIDEX)[2].1.clone();
    groups.extend([
        group("$", &[("$", T::SimilarRegex, false)]),
        group("e", &[]),
    ]);
    for op in OPS {
        let (mut rejected, mut errors, mut ran) = (0, 0, 0);
        for scope in [&Scope::default(), &full] {
            let bytes = batch(op, scope, Some(&groups));
            assert_eq!(run_malformed(kit, op, &bytes), Some(true), "{}", op.name());
            let mut count = |outcome| match outcome {
                None => rejected += 1,
                Some(false) => errors += 1,
                Some(true) => ran += 1,
            };
            for len in 0..bytes.len() {
                count(run_malformed(kit, op, &bytes[..len]));
            }
            for i in 0..bytes.len() {
                for flip in [1u8, 2, 4, 8, 0x80, 0xff] {
                    let mut bad = bytes.clone();
                    bad[i] ^= flip;
                    count(run_malformed(kit, op, &bad));
                }
            }
        }
        println!(
            "{}: {rejected} rejected, {errors} errors, {ran} ran",
            op.name()
        );
        assert!(
            rejected > 1000 && errors > 10 && ran > 1000,
            "{}",
            op.name()
        );
    }
}

/// What C++ dereferences unchecked (a null field, R27) and an unknown match type (an
/// uninitialized `bool`).
#[test]
fn missing_fields_are_errors_and_unknown_types_match_nothing() {
    let rust = RustBackend::open(multidex_apk());
    let kit = rust.kit();
    let n = &MULTIDEX;
    let some = || group("some", &[(n.equal, T::Equal, false)]);
    let no_key = Group {
        key: None,
        ..some()
    };
    let no_value = Group {
        key: Some("g".to_owned()),
        texts: Some(vec![(None, T::Equal, false)]),
    };
    let no_texts = |key: &str| Group {
        key: Some(key.to_owned()),
        texts: None,
    };
    let pkg = Scope {
        search: owned(&[n.pkg]),
        ..Default::default()
    };
    for op in OPS {
        for scope in [&Scope::default(), &pkg] {
            let run = |groups: Option<&[Group]>| {
                let bytes = batch(op, scope, groups);
                assert_eq!(dexkit_diff::cpp_verify(op, &bytes), Some(true));
                run_malformed(kit, op, &bytes)
            };
            assert_eq!(run(None), Some(false), "no matchers");
            assert_eq!(run(Some(&[some(), no_key.clone()])), Some(false), "no key");
            assert_eq!(
                run(Some(&[some(), no_value.clone()])),
                Some(false),
                "no value"
            );

            // An absent list of texts is an empty one.
            let rows =
                |groups: &[Group]| counts(op, &rust.query(op, &batch(op, scope, Some(groups))));
            let mixed = [no_texts("absent"), some()];
            assert_eq!(rows(&mixed), rows(&[group("absent", &[]), some()]));
            assert!(rows(&mixed)[0].1 == 0 && rows(&mixed)[1].1 > 0);
            let absent = [no_texts("a"), no_texts("b")];
            assert_eq!(rows(&absent), rows(&[group("a", &[]), group("b", &[])]));
            assert!(rows(&absent)[0].1 > 0);

            let odd = group(
                "odd",
                &[(n.other, T(9), false), (n.part, T::Contains, false)],
            );
            let odd = rows(&[odd, some(), group("part", &[(n.part, T::Contains, false)])]);
            assert_eq!((odd[0].1, odd[1].1 > 0, odd[2].1 > 0), (0, true, true));
        }
    }
}
