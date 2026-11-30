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

//! Ruling R40: a method matcher that is an annotation value (`methodValue { }` in Kotlin) gets
//! every table it needs. The answer is the one of C++ with every table built (it crashes on a fresh
//! engine, where its `Analyze` did not ask for them), on a fresh engine, after another query and
//! once every table is built.
//!
//! `fixtures/method-values` has such values in every place a matcher can be about: an element, an
//! array, a nested annotation and arrays of those, naming a method of the same dex and of another.

use std::path::Path;

use dexkit_core::schema::{MatchType, OpCodeMatchType, StringMatchType, UsingType};
use dexkit_diff::determinism::{images_identity, row_count};
use dexkit_diff::gen::spec::{
    Annotation, Class, Element, Field, List, Method, Num, Ops, Root, Scope, Spec, Str, Use, Val,
};
use dexkit_diff::gen::warming_queries;
use dexkit_diff::normalize::decode;
use dexkit_diff::{
    annotations_dex, assert_same, demo_apk, multidex_apk, Backend, CppBackend, Op, RustBackend,
    Value,
};

fn list<T>(items: Vec<T>) -> Option<List<T>> {
    Some(List {
        items: Some(items),
        match_type: MatchType::Contains,
        count: None,
    })
}

/// At least one, of anything.
fn some<T>() -> Option<List<T>> {
    Some(List {
        items: None,
        match_type: MatchType::Contains,
        count: Some((1, i32::MAX)),
    })
}

fn annotation(value: Val) -> Annotation {
    Annotation {
        elements: list(vec![Element {
            name: None,
            value: Some(value),
        }]),
        ..Default::default()
    }
}

fn array(value: Val) -> Val {
    Val::Array(list(vec![value]).unwrap())
}

fn nested(value: Val) -> Val {
    Val::Annotation(Box::new(annotation(value)))
}

/// Where the method value is: the class names of the fixture start with the name.
type Place = (&'static str, fn(Val) -> Val);

const PLACES: [Place; 4] = [
    ("Element", |v| v),
    ("Array", array),
    ("Nested", nested),
    ("Deep", |v| array(nested(array(array(v))))),
];

/// The classes annotated with a value that the method matcher accepts.
fn query(place: fn(Val) -> Val, m: Method) -> (Op, Vec<u8>) {
    let root = Root::Class(Some(Class {
        annotations: list(vec![annotation(place(Val::Method(m)))]),
        ..Default::default()
    }));
    let spec = Spec {
        scope: Scope::default(),
        root,
        force_defaults: false,
        warm: true,
    };
    (spec.op(), spec.encode().0)
}

/// One matcher per thing a method matcher can need, all true of `rich()V` of the fixture only.
fn needs() -> Vec<(&'static str, Method)> {
    let m = Method::default;
    let named = |name| Method {
        name: Some(Str::new(name, StringMatchType::Equal)),
        ..m()
    };
    let ops = |n| {
        Some(Ops {
            ops: Some(vec![0x60]),
            ty: OpCodeMatchType::Contains,
            count: Some((n, i32::MAX)),
        })
    };
    let field = Field {
        name: Some(Str::new("f", StringMatchType::Equal)),
        ..Default::default()
    };
    let using = |ty| {
        Some(vec![Use {
            field: Some(field.clone()),
            ty,
        }])
    };
    let text = || Some(vec![Str::new("method value", StringMatchType::Equal)]);
    vec![
        ("name", named("rich")),
        (
            "invokes",
            Method {
                invokes: list(vec![named("poor")]),
                ..m()
            },
        ),
        (
            "callers",
            Method {
                callers: list(vec![named("caller")]),
                ..m()
            },
        ),
        (
            "reads",
            Method {
                uses: using(UsingType::Get),
                ..m()
            },
        ),
        (
            "writes",
            Method {
                uses: using(UsingType::Put),
                ..m()
            },
        ),
        ("op codes", Method { ops: ops(2), ..m() }),
        (
            "strings",
            Method {
                strings: text(),
                ..m()
            },
        ),
        (
            "numbers",
            Method {
                numbers: Some(vec![Num::Int(0x2a)]),
                ..m()
            },
        ),
        (
            "annotations",
            Method {
                annotations: some(),
                ..m()
            },
        ),
        (
            "modifiers",
            Method {
                modifiers: Some((0x10, MatchType::Contains)),
                ..m()
            },
        ),
        (
            "access flags",
            Method {
                access: Some((0x30, MatchType::Contains)),
                ..m()
            },
        ),
        (
            "a group",
            Method {
                any_of: Some(vec![Method {
                    invokes: some(),
                    ..m()
                }]),
                ..m()
            },
        ),
        (
            "a relation of a relation",
            Method {
                callers: list(vec![Method {
                    invokes: list(vec![named("rich")]),
                    ..m()
                }]),
                ..m()
            },
        ),
    ]
}

/// Builds every table.
fn warm_up(backend: &impl Backend) {
    for spec in warming_queries() {
        backend.query(spec.op(), &spec.encode().0);
    }
}

/// A query that needs none of the tables and one that needs some of them.
fn unrelated() -> Vec<Spec> {
    let class = |m: Class| Spec {
        scope: Scope::default(),
        root: Root::Class(Some(m)),
        force_defaults: false,
        warm: false,
    };
    let name = Some(Str::new("T", StringMatchType::EndWith));
    let method = Method {
        uses: Some(vec![]),
        ..Default::default()
    };
    vec![
        class(Class {
            name,
            ..Default::default()
        }),
        class(Class {
            methods: list(vec![method]),
            ..Default::default()
        }),
    ]
}

/// What Rust answers on a fresh engine, after it has been checked to be what the warmed C++
/// answers, the same at several threads, after unrelated queries and when every table is built.
fn answer(
    label: &str,
    rust: &dyn Fn() -> RustBackend,
    cpp: &CppBackend,
    (op, query): &(Op, Vec<u8>),
) -> Value {
    let want = cpp.query(*op, query);
    let check = |state: &str, got: Vec<u8>| {
        println!("{label}: {state}");
        assert_same(*op, query, &want, &got);
    };
    let fresh = rust();
    check("fresh", fresh.query(*op, query));
    check("again", fresh.query(*op, query));
    warm_up(&fresh);
    check("with every table", fresh.query(*op, query));
    let fresh = rust();
    for spec in unrelated() {
        fresh.query(spec.op(), &spec.encode().0);
    }
    check("after unrelated queries", fresh.query(*op, query));
    let fresh = rust();
    fresh.run_on_threads(4);
    check("on 4 threads", fresh.query(*op, query));
    decode(*op, &want).expect("a C++ result")
}

/// The class names of a `FindClass` result.
fn names(value: &Value) -> Vec<String> {
    let Value::Table(fields) = value else {
        panic!("{value}");
    };
    let Some(Value::List(rows)) = fields.get("classes") else {
        panic!("{value}");
    };
    rows.iter()
        .map(|row| match row {
            Value::Table(row) => match &row["dex_descriptor"] {
                Value::Scalar(name) => name.clone(),
                other => panic!("{other}"),
            },
            other => panic!("{other}"),
        })
        .collect()
}

#[test]
fn a_method_value_finds_the_same_on_a_fresh_engine() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/method-values");
    let images = ["one.dex", "two.dex"].map(|f| std::fs::read(dir.join(f)).expect("the fixture"));
    let images = [&images[0][..], &images[1][..]];
    let rust = || RustBackend::open_images(&images).expect("the fixture loads");
    let cpp = CppBackend::open_images(&images).expect("the fixture loads");
    cpp.set_thread_num(1);
    warm_up(&cpp);
    for (place, wrap) in PLACES {
        for (need, m) in needs() {
            let label = format!("{place}, {need}");
            let found = answer(&label, &rust, &cpp, &query(wrap, m));
            let mut found = names(&found);
            found.sort();
            assert_eq!(
                found,
                [format!("Lm/{place}Here;"), format!("Lm/{place}There;")],
                "{label}"
            );
        }
    }
}

/// `EnclosingMethod` values of real classes: `(need, rows)` per APK. The counts of `demo.apk`,
/// which is not in the repository, are only asserted for the build they were measured on.
#[test]
fn enclosing_methods_are_found_on_a_fresh_engine() {
    let m = Method::default;
    let few = || {
        Some(List {
            items: None,
            match_type: MatchType::Contains,
            count: Some((1, 50)),
        })
    };
    let needs = || {
        [
            (
                "invokes",
                Method {
                    invokes: few(),
                    ..m()
                },
            ),
            (
                "callers",
                Method {
                    callers: few(),
                    ..m()
                },
            ),
            (
                "uses",
                Method {
                    uses: Some(vec![Use {
                        field: None,
                        ty: UsingType::Any,
                    }]),
                    ..m()
                },
            ),
            (
                "op codes",
                Method {
                    ops: Some(Ops {
                        ops: None,
                        ty: OpCodeMatchType::Contains,
                        count: Some((1, i32::MAX)),
                    }),
                    ..m()
                },
            ),
        ]
    };
    let apks = [
        (demo_apk(), [1262, 929, 869, 1291]),
        (annotations_dex(), [10, 0, 10, 10]),
        (multidex_apk(), [1, 0, 1, 1]),
    ];
    for (apk, counts) in apks {
        let name = apk.file_name().unwrap().to_str().unwrap().to_owned();
        let rust = || RustBackend::open(&apk);
        let known = name != "demo.apk" || images_identity(rust().kit()) == DEMO_IDENTITY;
        let cpp = CppBackend::open(&apk);
        cpp.set_thread_num(1);
        warm_up(&cpp);
        for ((need, m), count) in needs().into_iter().zip(counts) {
            let label = format!("{name}, {need}");
            let rows = row_count(&answer(&label, &rust, &cpp, &query(|v| v, m)));
            println!("{label}: {rows} rows");
            match known {
                true => assert_eq!(rows, count, "{label}"),
                false => assert!(rows > 0, "{label}"),
            }
        }
    }
}

/// The identity of the `demo.apk` the counts are of.
const DEMO_IDENTITY: u64 = 0x2f66_ef87_b18a_3a1d;
