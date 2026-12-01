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

//! Find parity: `FindClass`, `FindMethod` and `FindField` of the Rust core must return what the
//! full C++ `DexKit::Find*` returns (content and order, the root string prefilter of C++ being
//! active), for
//!
//! - one hand-built query per example of `KtReadMeTest.kt` and `JavaReadMeTest.java`;
//! - a generated corpus on the demo APK and the multi-dex fixture exercising search / exclude
//!   packages, the search id sets, `find_first`, `using_strings` (every root prefilter route),
//!   cross-dex superclasses and interfaces.
//!
//! Every query runs twice per engine (cold, then with the inverted string index and the
//! cross-ref tables built), at 1 and at N threads on both cores. `find_first` must pick the
//! same single result (see `FIND_FIRST_RACES` for the one thing multi-threaded C++ varies in).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dexkit_core::exec::{Executor, Job, ScopedExecutor};
use dexkit_core::index::encode_id;
use dexkit_core::schema::*;
use dexkit_diff::{
    assert_same, demo_apk, multidex_apk, Backend, CppBackend, Op, RustBackend, Value,
};
use flatbuffers::{FlatBufferBuilder, ForwardsUOffset, Vector, WIPOffset};

#[path = "common/gen_dex.rs"]
mod gen_dex;

type B<'a> = FlatBufferBuilder<'a>;
type Strings<'a> = WIPOffset<Vector<'a, ForwardsUOffset<StringMatcher<'a>>>>;

// ---- builders ------------------------------------------------------------------------------

fn sm<'a>(b: &mut B<'a>, v: &str, ty: StringMatchType, ic: bool) -> WIPOffset<StringMatcher<'a>> {
    let value = b.create_string(v);
    StringMatcher::create(
        b,
        &StringMatcherArgs {
            value: Some(value),
            match_type: ty,
            ignore_case: ic,
        },
    )
}

fn eq<'a>(b: &mut B<'a>, v: &str) -> WIPOffset<StringMatcher<'a>> {
    sm(b, v, StringMatchType::Equal, false)
}

/// `usingStrings(...)`: each with its own match type and `ignore_case`.
fn strings<'a>(b: &mut B<'a>, xs: &[(&str, StringMatchType, bool)]) -> Strings<'a> {
    let ms: Vec<_> = xs.iter().map(|&(v, t, ic)| sm(b, v, t, ic)).collect();
    b.create_vector(&ms)
}

/// `usingStrings("a", "b")`: Kotlin's default `Contains`.
fn contains_all<'a>(b: &mut B<'a>, xs: &[&str]) -> Strings<'a> {
    let xs: Vec<_> = xs
        .iter()
        .map(|&v| (v, StringMatchType::Contains, false))
        .collect();
    strings(b, &xs)
}

/// `ClassMatcher().className(name)` (Equal).
fn named<'a>(b: &mut B<'a>, name: &str) -> WIPOffset<ClassMatcher<'a>> {
    let class_name = Some(eq(b, name));
    ClassMatcher::create(
        b,
        &ClassMatcherArgs {
            class_name,
            ..Default::default()
        },
    )
}

fn access<'a>(b: &mut B<'a>, flags: u32) -> WIPOffset<AccessFlagsMatcher<'a>> {
    AccessFlagsMatcher::create(
        b,
        &AccessFlagsMatcherArgs {
            flags,
            match_type: MatchType::Contains,
        },
    )
}

fn range<'a>(b: &mut B<'a>, min: i32, max: i32) -> WIPOffset<IntRange<'a>> {
    IntRange::create(b, &IntRangeArgs { min, max })
}

/// `paramTypes(...)`: one parameter matcher per type, `None` for any type.
fn params<'a>(b: &mut B<'a>, types: &[Option<&str>]) -> WIPOffset<ParametersMatcher<'a>> {
    let ps: Vec<_> = types
        .iter()
        .map(|t| {
            let parameter_type = t.map(|t| named(b, t));
            ParameterMatcher::create(
                b,
                &ParameterMatcherArgs {
                    parameter_type,
                    ..Default::default()
                },
            )
        })
        .collect();
    let parameters = Some(b.create_vector(&ps));
    ParametersMatcher::create(
        b,
        &ParametersMatcherArgs {
            parameters,
            ..Default::default()
        },
    )
}

fn method<'a>(b: &mut B<'a>, args: MethodMatcherArgs<'a>) -> WIPOffset<MethodMatcher<'a>> {
    MethodMatcher::create(b, &args)
}

fn field<'a>(b: &mut B<'a>, args: FieldMatcherArgs<'a>) -> WIPOffset<FieldMatcher<'a>> {
    FieldMatcher::create(b, &args)
}

fn class<'a>(b: &mut B<'a>, args: ClassMatcherArgs<'a>) -> WIPOffset<ClassMatcher<'a>> {
    ClassMatcher::create(b, &args)
}

fn methods<'a>(
    b: &mut B<'a>,
    ms: &[WIPOffset<MethodMatcher<'a>>],
    count: Option<(i32, i32)>,
) -> WIPOffset<MethodsMatcher<'a>> {
    let methods = Some(b.create_vector(ms));
    let method_count = count.map(|(min, max)| range(b, min, max));
    MethodsMatcher::create(
        b,
        &MethodsMatcherArgs {
            methods,
            method_count,
            ..Default::default()
        },
    )
}

fn fields<'a>(
    b: &mut B<'a>,
    fs: &[WIPOffset<FieldMatcher<'a>>],
    count: Option<(i32, i32)>,
) -> WIPOffset<FieldsMatcher<'a>> {
    let fields = Some(b.create_vector(fs));
    let field_count = count.map(|(min, max)| range(b, min, max));
    FieldsMatcher::create(
        b,
        &FieldsMatcherArgs {
            fields,
            field_count,
            ..Default::default()
        },
    )
}

fn as_element<T>(offset: WIPOffset<T>) -> WIPOffset<UnionVectorElement<'static>> {
    WIPOffset::new(offset.value())
}

/// `usingNumbers(0.01, -1, 0.987, 0, 114514)`: Kotlin encodes doubles and ints.
#[allow(clippy::type_complexity)]
fn readme_numbers<'a>(
    b: &mut B<'a>,
) -> (
    WIPOffset<Vector<'a, u8>>,
    WIPOffset<Vector<'a, ForwardsUOffset<UnionVectorElement<'a>>>>,
) {
    let mut types = Vec::new();
    let mut values = Vec::new();
    let d1 = EncodeValueDouble::create(b, &EncodeValueDoubleArgs { value: 0.01 });
    let i1 = EncodeValueInt::create(b, &EncodeValueIntArgs { value: -1 });
    let d2 = EncodeValueDouble::create(b, &EncodeValueDoubleArgs { value: 0.987 });
    let i2 = EncodeValueInt::create(b, &EncodeValueIntArgs { value: 0 });
    let i3 = EncodeValueInt::create(b, &EncodeValueIntArgs { value: 114514 });
    for (t, v) in [
        (Number::EncodeValueDouble, as_element(d1)),
        (Number::EncodeValueInt, as_element(i1)),
        (Number::EncodeValueDouble, as_element(d2)),
        (Number::EncodeValueInt, as_element(i2)),
        (Number::EncodeValueInt, as_element(i3)),
    ] {
        types.push(t.0);
        values.push(v);
    }
    (b.create_vector(&types), b.create_vector(&values))
}

fn packages<'a>(b: &mut B<'a>, ps: &[&str]) -> WIPOffset<Vector<'a, ForwardsUOffset<&'a str>>> {
    let ps: Vec<_> = ps.iter().map(|p| b.create_string(p)).collect();
    b.create_vector(&ps)
}

/// The scope of a find query (everything but the matcher).
#[derive(Default, Clone)]
struct Scope<'s> {
    search: Option<&'s [&'s str]>,
    exclude: Option<&'s [&'s str]>,
    ignore_case: bool,
    in_classes: Option<&'s [i64]>,
    in_members: Option<&'s [i64]>,
    find_first: bool,
}

type PackageVec<'a> = Option<WIPOffset<Vector<'a, ForwardsUOffset<&'a str>>>>;
type IdVec<'a> = Option<WIPOffset<Vector<'a, i64>>>;

fn scope_vectors<'a>(
    b: &mut B<'a>,
    s: &Scope<'_>,
) -> (PackageVec<'a>, PackageVec<'a>, IdVec<'a>, IdVec<'a>) {
    let search = s.search.map(|p| packages(b, p));
    let exclude = s.exclude.map(|p| packages(b, p));
    let classes = s.in_classes.map(|ids| b.create_vector(ids));
    let members = s.in_members.map(|ids| b.create_vector(ids));
    (search, exclude, classes, members)
}

fn find_class<'a>(
    b: &mut B<'a>,
    s: &Scope<'_>,
    matcher: Option<WIPOffset<ClassMatcher<'a>>>,
) -> (Op, Vec<u8>) {
    let (search_packages, exclude_packages, in_classes, _) = scope_vectors(b, s);
    let root = FindClass::create(
        b,
        &FindClassArgs {
            search_packages,
            exclude_packages,
            ignore_packages_case: s.ignore_case,
            in_classes,
            find_first: s.find_first,
            matcher,
        },
    );
    b.finish(root, None);
    (Op::FindClass, b.finished_data().to_vec())
}

fn find_method<'a>(
    b: &mut B<'a>,
    s: &Scope<'_>,
    matcher: Option<WIPOffset<MethodMatcher<'a>>>,
) -> (Op, Vec<u8>) {
    let (search_packages, exclude_packages, in_classes, in_methods) = scope_vectors(b, s);
    let root = FindMethod::create(
        b,
        &FindMethodArgs {
            search_packages,
            exclude_packages,
            ignore_packages_case: s.ignore_case,
            in_classes,
            in_methods,
            find_first: s.find_first,
            matcher,
        },
    );
    b.finish(root, None);
    (Op::FindMethod, b.finished_data().to_vec())
}

fn find_field<'a>(
    b: &mut B<'a>,
    s: &Scope<'_>,
    matcher: Option<WIPOffset<FieldMatcher<'a>>>,
) -> (Op, Vec<u8>) {
    let (search_packages, exclude_packages, in_classes, in_fields) = scope_vectors(b, s);
    let root = FindField::create(
        b,
        &FindFieldArgs {
            search_packages,
            exclude_packages,
            ignore_packages_case: s.ignore_case,
            in_classes,
            in_fields,
            find_first: s.find_first,
            matcher,
        },
    );
    b.finish(root, None);
    (Op::FindField, b.finished_data().to_vec())
}

/// One query of a corpus.
struct Query {
    label: String,
    op: Op,
    bytes: Vec<u8>,
    find_first: bool,
}

/// Collects queries, each built on a fresh builder.
#[derive(Default)]
struct Corpus(Vec<Query>);

impl Corpus {
    fn add(&mut self, label: impl Into<String>, build: impl FnOnce(&mut B<'_>) -> (Op, Vec<u8>)) {
        let mut b = FlatBufferBuilder::new();
        let (op, bytes) = build(&mut b);
        let find_first = match op {
            Op::FindClass => flatbuffers::root::<FindClass>(&bytes).unwrap().find_first(),
            Op::FindMethod => flatbuffers::root::<FindMethod>(&bytes)
                .unwrap()
                .find_first(),
            Op::FindField => flatbuffers::root::<FindField>(&bytes).unwrap().find_first(),
            _ => unreachable!(),
        };
        self.0.push(Query {
            label: label.into(),
            op,
            bytes,
            find_first,
        });
    }
}

// ---- README queries -----------------------------------------------------------------------

/// The class matcher of `readmeEnTest` / `readmeZhTest`. The Kotlin examples name no class and
/// the third method matcher sets no modifiers; the Java ones name the class and require
/// `public` on the third method.
fn readme_class<'a>(b: &mut B<'a>, java: bool) -> WIPOffset<ClassMatcher<'a>> {
    let tag_name = Some(eq(b, "TAG"));
    let tag_type = Some(named(b, "java.lang.String"));
    let tag_modifiers = Some(access(b, 0x2 | 0x8 | 0x10));
    let tag = field(
        b,
        FieldMatcherArgs {
            field_name: tag_name,
            modifiers: tag_modifiers,
            type_class: tag_type,
            ..Default::default()
        },
    );
    let text_view = Some(named(b, "android.widget.TextView"));
    let f_text = field(
        b,
        FieldMatcherArgs {
            type_class: text_view,
            ..Default::default()
        },
    );
    let handler = Some(named(b, "android.os.Handler"));
    let f_handler = field(
        b,
        FieldMatcherArgs {
            type_class: handler,
            ..Default::default()
        },
    );
    let fs = Some(fields(b, &[tag, f_text, f_handler], Some((3, 3))));

    let on_create = Some(eq(b, "onCreate"));
    let void = Some(named(b, "void"));
    let bundle = Some(params(b, &[Some("android.os.Bundle")]));
    let us = Some(contains_all(b, &["onCreate"]));
    let m1 = method(
        b,
        MethodMatcherArgs {
            method_name: on_create,
            return_type: void,
            parameters: bundle,
            using_strings: us,
            ..Default::default()
        },
    );
    let view = Some(params(b, &[Some("android.view.View")]));
    let (nt, nv) = readme_numbers(b);
    let m2 = method(
        b,
        MethodMatcherArgs {
            parameters: view,
            using_numbers_type: Some(nt),
            using_numbers: Some(nv),
            ..Default::default()
        },
    );
    let int = Some(named(b, "int"));
    let dice = Some(strings(
        b,
        &[("getRandomDice: ", StringMatchType::Equal, false)],
    ));
    let public_static = Some(access(b, 0x1 | 0x8));
    let invoked = method(
        b,
        MethodMatcherArgs {
            modifiers: public_static,
            return_type: int,
            using_strings: dice,
            ..Default::default()
        },
    );
    let invoking = Some(methods(b, &[invoked], None));
    let boolean = Some(params(b, &[Some("boolean")]));
    let public = java.then(|| access(b, 0x1));
    let m3 = method(
        b,
        MethodMatcherArgs {
            modifiers: public,
            parameters: boolean,
            invoking_methods: invoking,
            ..Default::default()
        },
    );
    let ms = Some(methods(b, &[m1, m2, m3], Some((1, 10))));

    let router = Some(named(b, "org.luckypray.dexkit.demo.annotations.Router"));
    let path_name = Some(eq(b, "path"));
    let play = sm(b, "/play", StringMatchType::Contains, false);
    let element = AnnotationElementMatcher::create(
        b,
        &AnnotationElementMatcherArgs {
            name: path_name,
            value_type: AnnotationEncodeValueMatcher::StringMatcher,
            value: Some(play.as_union_value()),
        },
    );
    let elements = Some({
        let elements = Some(b.create_vector(&[element]));
        AnnotationElementsMatcher::create(
            b,
            &AnnotationElementsMatcherArgs {
                elements,
                ..Default::default()
            },
        )
    });
    let annotation = AnnotationMatcher::create(
        b,
        &AnnotationMatcherArgs {
            type_: router,
            elements,
            ..Default::default()
        },
    );
    let annotations = Some({
        let annotations = Some(b.create_vector(&[annotation]));
        AnnotationsMatcher::create(
            b,
            &AnnotationsMatcherArgs {
                annotations,
                ..Default::default()
            },
        )
    });
    let us = Some(contains_all(b, &["PlayActivity", "onClick", "onCreate"]));
    let class_name = java.then(|| eq(b, "org.luckypray.dexkit.demo.PlayActivity"));
    class(
        b,
        ClassMatcherArgs {
            class_name,
            fields: fs,
            methods: ms,
            annotations,
            using_strings: us,
            ..Default::default()
        },
    )
}

/// The README examples on `demo.apk`.
fn readme_corpus(play_activity: i64) -> Corpus {
    let mut c = Corpus::default();
    let scope = Scope {
        search: Some(&["org.luckypray.dexkit.demo"]),
        exclude: Some(&["org.luckypray.dexkit.demo.annotations"]),
        ..Default::default()
    };
    for java in [false, true] {
        let label = if java {
            "JavaReadMeTest.readme{En,Zh}Test"
        } else {
            "KtReadMeTest.readme{En,Zh}Test"
        };
        let s = scope.clone();
        c.add(label, move |b| {
            let m = readme_class(b, java);
            find_class(b, &s, Some(m))
        });
    }
    // KtReadMeTest.ormReadmeExample: `PlayActivity.onCreate` resolves through
    // `findMethod { searchInClass(PlayActivity); matcher { name = "onCreate"; paramTypes(Bundle) } }`.
    let in_classes = [play_activity];
    let s = Scope {
        in_classes: Some(&in_classes),
        ..Default::default()
    };
    c.add("KtReadMeTest.ormReadmeExample", |b| {
        let name = Some(eq(b, "onCreate"));
        let ps = Some(params(b, &[Some("android.os.Bundle")]));
        let m = method(
            b,
            MethodMatcherArgs {
                method_name: name,
                parameters: ps,
                ..Default::default()
            },
        );
        find_method(b, &s, Some(m))
    });
    c
}

/// `modifiersAndRawFlagsExample` on the access-flags fixture.
fn access_flags_corpus() -> Corpus {
    let mut c = Corpus::default();
    c.add("{Kt,Java}ReadMeTest.modifiersAndRawFlagsExample", |b| {
        let modifiers = Some(access(b, 0x20)); // Modifier.SYNCHRONIZED
        let access_flags = Some(access(b, 0x0002_0000)); // DexAccessFlags.DECLARED_SYNCHRONIZED
        let m = method(
            b,
            MethodMatcherArgs {
                modifiers,
                access_flags,
                ..Default::default()
            },
        );
        find_method(b, &Scope::default(), Some(m))
    });
    c
}

// ---- generated corpus ---------------------------------------------------------------------

/// What the generated queries name in one APK.
struct Names {
    pkg: &'static str,
    sub_pkg: &'static str,
    exclude: &'static str,
    case_pkg: &'static str,
    class: &'static str,
    class_part: &'static str,
    super_class: &'static str,
    iface: &'static str,
    contains: &'static str,
    equal: &'static str,
    prefix: &'static str,
    icase: &'static str,
    method: &'static str,
    field: &'static str,
    field_type: &'static str,
    invoke_class: &'static str,
    invoke_method: &'static str,
}

const DEMO: Names = Names {
    pkg: "org.luckypray.dexkit.demo",
    sub_pkg: "org.luckypray.dexkit.demo.annotations",
    exclude: "androidx",
    case_pkg: "ORG.LuckyPray.DexKit.Demo",
    class: "org.luckypray.dexkit.demo.PlayActivity",
    class_part: "Activity",
    super_class: "androidx.appcompat.app.AppCompatActivity",
    iface: "android.view.View$OnClickListener",
    contains: "PlayActivity",
    equal: "onCreate",
    prefix: "getRandomDice",
    icase: "playACTIVITY",
    method: "onCreate",
    field: "TAG",
    field_type: "java.lang.String",
    invoke_class: "org.luckypray.dexkit.demo.RandomUtil",
    invoke_method: "getRandomDice",
};

const MULTIDEX: Names = Names {
    pkg: "p2",
    sub_pkg: "p2.Helper",
    exclude: "p3",
    case_pkg: "P2",
    class: "p2.Derived",
    class_part: "e",
    super_class: "p2.Base",
    iface: "p2.Iface",
    contains: "elp",
    equal: "u",
    prefix: "hel",
    icase: "HELPER",
    method: "run",
    field: "sField",
    field_type: "int",
    invoke_class: "p2.Helper",
    invoke_method: "staticCall",
};

/// Ids sampled from every dex of an APK, encoded like `getEncodeId()`.
struct Samples {
    classes: Vec<i64>,
    methods: Vec<i64>,
    fields: Vec<i64>,
}

fn samples(rust: &RustBackend) -> Samples {
    let mut s = Samples {
        classes: Vec::new(),
        methods: Vec::new(),
        fields: Vec::new(),
    };
    for item in rust.kit().dex_items() {
        let id = item.id();
        let dex = item.dex();
        s.classes
            .extend(item.class_def_types().step_by(5).map(|t| encode_id(id, t)));
        s.methods.extend(
            (0..dex.method_count() as u32)
                .step_by(3)
                .map(|m| encode_id(id, m)),
        );
        s.fields.extend(
            (0..dex.field_count() as u32)
                .step_by(2)
                .map(|f| encode_id(id, f)),
        );
    }
    // An id of a dex that does not exist selects nothing.
    s.classes.push(encode_id(999, 0));
    s
}

fn generated_corpus(n: &'static Names, ids: &Samples) -> Corpus {
    const CONTAINS: StringMatchType = StringMatchType::Contains;
    const EQUAL: StringMatchType = StringMatchType::Equal;
    const START_WITH: StringMatchType = StringMatchType::StartWith;
    const SIMILAR_REGEX: StringMatchType = StringMatchType::SimilarRegex;
    let mut c = Corpus::default();
    let none = Scope::default();
    let pkg = [n.pkg];
    let sub = [n.sub_pkg];
    let excl = [n.exclude];
    let case_pkg = [n.case_pkg];
    let in_pkg = Scope {
        search: Some(&pkg),
        ..Default::default()
    };
    let first = Scope {
        find_first: true,
        ..Default::default()
    };

    // ---- classes
    c.add("class: all", |b| find_class(b, &none, None));
    c.add("class: search packages", |b| find_class(b, &in_pkg, None));
    c.add("class: search and exclude packages", |b| {
        let s = Scope {
            search: Some(&pkg),
            exclude: Some(&sub),
            ..Default::default()
        };
        find_class(b, &s, None)
    });
    c.add("class: exclude packages", |b| {
        let s = Scope {
            exclude: Some(&excl),
            ..Default::default()
        };
        find_class(b, &s, None)
    });
    c.add("class: ignore packages case", |b| {
        let s = Scope {
            search: Some(&case_pkg),
            ignore_case: true,
            ..Default::default()
        };
        find_class(b, &s, None)
    });
    c.add("class: packages case sensitive", |b| {
        let s = Scope {
            search: Some(&case_pkg),
            ..Default::default()
        };
        find_class(b, &s, None)
    });
    c.add("class: empty search packages", |b| {
        let s = Scope {
            search: Some(&[]),
            ..Default::default()
        };
        find_class(b, &s, None)
    });
    c.add("class: name equal (declared fast path)", |b| {
        let m = named(b, n.class);
        find_class(b, &none, Some(m))
    });
    c.add("class: name equal find_first", |b| {
        let m = named(b, n.class);
        find_class(b, &first, Some(m))
    });
    c.add("class: name equal undeclared", |b| {
        let m = named(b, "does.not.Exist");
        find_class(b, &none, Some(m))
    });
    c.add("class: name contains in package", |b| {
        let class_name = Some(sm(b, n.class_part, CONTAINS, false));
        let m = class(
            b,
            ClassMatcherArgs {
                class_name,
                ..Default::default()
            },
        );
        find_class(b, &in_pkg, Some(m))
    });
    c.add("class: super class (cross dex)", |b| {
        let super_class = Some(named(b, n.super_class));
        let m = class(
            b,
            ClassMatcherArgs {
                super_class,
                ..Default::default()
            },
        );
        find_class(b, &none, Some(m))
    });
    c.add("class: interfaces", |b| {
        let i = named(b, n.iface);
        let interfaces = Some(b.create_vector(&[i]));
        let im = Some(InterfacesMatcher::create(
            b,
            &InterfacesMatcherArgs {
                interfaces,
                ..Default::default()
            },
        ));
        let m = class(
            b,
            ClassMatcherArgs {
                interfaces: im,
                ..Default::default()
            },
        );
        find_class(b, &none, Some(m))
    });
    let using_class = |label: &str,
                       c: &mut Corpus,
                       s: Scope<'_>,
                       xs: Vec<(&'static str, StringMatchType, bool)>| {
        c.add(format!("class: using strings {label}"), move |b| {
            let using_strings = Some(strings(b, &xs));
            let m = class(
                b,
                ClassMatcherArgs {
                    using_strings,
                    ..Default::default()
                },
            );
            find_class(b, &s, Some(m))
        });
    };
    // First the routes that differ on a cold index: `Empty` without building it, then `Range`,
    // which builds it.
    using_class(
        "missing (empty)",
        &mut c,
        none.clone(),
        vec![("zz-no-such-string-zz", EQUAL, false)],
    );
    using_class(
        "equal (range, proves)",
        &mut c,
        none.clone(),
        vec![(n.equal, EQUAL, false)],
    );
    using_class(
        "contains (keywords)",
        &mut c,
        none.clone(),
        vec![(n.contains, CONTAINS, false)],
    );
    using_class(
        "empty pattern (legacy)",
        &mut c,
        none.clone(),
        vec![("", EQUAL, false)],
    );
    using_class(
        "prefix and contains (range seed)",
        &mut c,
        none.clone(),
        vec![(n.prefix, START_WITH, false), (n.contains, CONTAINS, false)],
    );
    using_class(
        "ignore case (keywords)",
        &mut c,
        none.clone(),
        vec![(n.icase, CONTAINS, true)],
    );
    using_class(
        "ambiguous equal and prefix",
        &mut c,
        none.clone(),
        vec![(n.equal, EQUAL, false), (n.equal, START_WITH, false)],
    );
    using_class(
        "similar regex",
        &mut c,
        none.clone(),
        vec![
            ("^hel", SIMILAR_REGEX, false),
            (n.contains, CONTAINS, false),
        ],
    );
    using_class(
        "in package (filtered keywords)",
        &mut c,
        in_pkg.clone(),
        vec![(n.contains, CONTAINS, false)],
    );
    using_class(
        "in classes (filtered keywords)",
        &mut c,
        Scope {
            in_classes: Some(&ids.classes),
            ..Default::default()
        },
        vec![(n.contains, CONTAINS, false)],
    );
    using_class(
        "find_first (no prefilter)",
        &mut c,
        first.clone(),
        vec![(n.contains, CONTAINS, false)],
    );
    c.add("class: find_first all", |b| find_class(b, &first, None));
    c.add("class: in classes", |b| {
        let s = Scope {
            in_classes: Some(&ids.classes),
            ..Default::default()
        };
        find_class(b, &s, None)
    });
    c.add("class: any of (composite)", |b| {
        let a = named(b, n.class);
        let super_class = Some(named(b, n.super_class));
        let s = class(
            b,
            ClassMatcherArgs {
                super_class,
                ..Default::default()
            },
        );
        let any_of = Some(b.create_vector(&[a, s]));
        let m = class(
            b,
            ClassMatcherArgs {
                any_of,
                ..Default::default()
            },
        );
        find_class(b, &none, Some(m))
    });

    // ---- methods
    c.add("method: all", |b| find_method(b, &none, None));
    c.add("method: name equal", |b| {
        let method_name = Some(eq(b, n.method));
        let m = method(
            b,
            MethodMatcherArgs {
                method_name,
                ..Default::default()
            },
        );
        find_method(b, &none, Some(m))
    });
    let using_method = |label: &str,
                        c: &mut Corpus,
                        s: Scope<'_>,
                        name: Option<&'static str>,
                        xs: Vec<(&'static str, StringMatchType, bool)>| {
        c.add(format!("method: using strings {label}"), move |b| {
            let method_name = name.map(|v| eq(b, v));
            let using_strings = Some(strings(b, &xs));
            let m = method(
                b,
                MethodMatcherArgs {
                    method_name,
                    using_strings,
                    ..Default::default()
                },
            );
            find_method(b, &s, Some(m))
        });
    };
    using_method(
        "contains (keywords)",
        &mut c,
        none.clone(),
        None,
        vec![(n.contains, CONTAINS, false)],
    );
    using_method(
        "named contains (filtered keywords)",
        &mut c,
        none.clone(),
        Some(n.method),
        vec![(n.contains, CONTAINS, false)],
    );
    using_method(
        "equal (range, proves)",
        &mut c,
        none.clone(),
        None,
        vec![(n.equal, EQUAL, false)],
    );
    using_method(
        "prefix and contains (range seed)",
        &mut c,
        none.clone(),
        None,
        vec![(n.prefix, START_WITH, false), (n.icase, CONTAINS, true)],
    );
    using_method(
        "missing (empty)",
        &mut c,
        none.clone(),
        None,
        vec![("zz-no-such-string-zz", START_WITH, false)],
    );
    using_method(
        "in package (filtered keywords)",
        &mut c,
        Scope {
            search: Some(&pkg),
            exclude: Some(&sub),
            ..Default::default()
        },
        None,
        vec![(n.contains, CONTAINS, false)],
    );
    using_method(
        "in methods (filtered keywords)",
        &mut c,
        Scope {
            in_members: Some(&ids.methods),
            ..Default::default()
        },
        None,
        vec![(n.icase, CONTAINS, true)],
    );
    c.add("method: declaring class (declared fast path)", |b| {
        let declaring_class = Some(named(b, n.class));
        let m = method(
            b,
            MethodMatcherArgs {
                declaring_class,
                ..Default::default()
            },
        );
        find_method(b, &none, Some(m))
    });
    c.add("method: declaring class find_first", |b| {
        let declaring_class = Some(named(b, n.class));
        let m = method(
            b,
            MethodMatcherArgs {
                declaring_class,
                ..Default::default()
            },
        );
        find_method(b, &first, Some(m))
    });
    c.add("method: declaring class undefined", |b| {
        let declaring_class = Some(named(b, "java.lang.Object"));
        let m = method(
            b,
            MethodMatcherArgs {
                declaring_class,
                ..Default::default()
            },
        );
        find_method(b, &none, Some(m))
    });
    c.add("method: in methods", |b| {
        let s = Scope {
            in_members: Some(&ids.methods),
            ..Default::default()
        };
        find_method(b, &s, None)
    });
    c.add("method: in classes and methods", |b| {
        let s = Scope {
            in_classes: Some(&ids.classes),
            in_members: Some(&ids.methods),
            ..Default::default()
        };
        find_method(b, &s, None)
    });
    c.add("method: packages", |b| {
        let s = Scope {
            search: Some(&pkg),
            exclude: Some(&sub),
            ..Default::default()
        };
        find_method(b, &s, None)
    });
    c.add("method: find_first void", |b| {
        let return_type = Some(named(b, "void"));
        let m = method(
            b,
            MethodMatcherArgs {
                return_type,
                ..Default::default()
            },
        );
        find_method(b, &first, Some(m))
    });
    c.add("method: invoking (cross dex)", |b| {
        let declaring_class = Some(named(b, n.invoke_class));
        let method_name = Some(eq(b, n.invoke_method));
        let target = method(
            b,
            MethodMatcherArgs {
                declaring_class,
                method_name,
                ..Default::default()
            },
        );
        let invoking_methods = Some(methods(b, &[target], None));
        let m = method(
            b,
            MethodMatcherArgs {
                invoking_methods,
                ..Default::default()
            },
        );
        find_method(b, &none, Some(m))
    });
    c.add("method: callers", |b| {
        let declaring_class = Some(named(b, n.class));
        let caller = method(
            b,
            MethodMatcherArgs {
                declaring_class,
                ..Default::default()
            },
        );
        let method_callers = Some(methods(b, &[caller], None));
        let m = method(
            b,
            MethodMatcherArgs {
                method_callers,
                ..Default::default()
            },
        );
        find_method(b, &none, Some(m))
    });
    c.add("method: return int one parameter in package", |b| {
        let return_type = Some(named(b, "int"));
        let parameters = Some(params(b, &[None]));
        let m = method(
            b,
            MethodMatcherArgs {
                return_type,
                parameters,
                ..Default::default()
            },
        );
        find_method(b, &in_pkg, Some(m))
    });

    // ---- fields
    c.add("field: all", |b| find_field(b, &none, None));
    c.add("field: name equal", |b| {
        let field_name = Some(eq(b, n.field));
        let m = field(
            b,
            FieldMatcherArgs {
                field_name,
                ..Default::default()
            },
        );
        find_field(b, &none, Some(m))
    });
    c.add("field: declaring class (declared fast path)", |b| {
        let declaring_class = Some(named(b, n.class));
        let m = field(
            b,
            FieldMatcherArgs {
                declaring_class,
                ..Default::default()
            },
        );
        find_field(b, &none, Some(m))
    });
    c.add("field: type in package", |b| {
        let type_class = Some(named(b, n.field_type));
        let m = field(
            b,
            FieldMatcherArgs {
                type_class,
                ..Default::default()
            },
        );
        find_field(b, &in_pkg, Some(m))
    });
    c.add("field: type excluding package", |b| {
        let type_class = Some(named(b, n.field_type));
        let m = field(
            b,
            FieldMatcherArgs {
                type_class,
                ..Default::default()
            },
        );
        let s = Scope {
            exclude: Some(&excl),
            ..Default::default()
        };
        find_field(b, &s, Some(m))
    });
    c.add("field: in fields", |b| {
        let s = Scope {
            in_members: Some(&ids.fields),
            ..Default::default()
        };
        find_field(b, &s, None)
    });
    c.add("field: in classes", |b| {
        let s = Scope {
            in_classes: Some(&ids.classes),
            ..Default::default()
        };
        find_field(b, &s, None)
    });
    c.add("field: find_first name", |b| {
        let field_name = Some(eq(b, n.field));
        let m = field(
            b,
            FieldMatcherArgs {
                field_name,
                ..Default::default()
            },
        );
        find_field(b, &first, Some(m))
    });
    c.add("field: read by class methods", |b| {
        let declaring_class = Some(named(b, n.class));
        let reader = method(
            b,
            MethodMatcherArgs {
                declaring_class,
                ..Default::default()
            },
        );
        let get_methods = Some(methods(b, &[reader], None));
        let m = field(
            b,
            FieldMatcherArgs {
                get_methods,
                ..Default::default()
            },
        );
        find_field(b, &none, Some(m))
    });
    c
}

// ---- running ------------------------------------------------------------------------------

fn threads() -> u32 {
    std::thread::available_parallelism()
        .map_or(4, |n| n.get() as u32)
        .max(2)
}

/// The row count of a find result.
fn rows(op: Op, bytes: &[u8]) -> usize {
    match op {
        Op::FindClass => flatbuffers::root::<ClassMetaArrayHolder>(bytes)
            .unwrap()
            .classes()
            .map_or(0, |v| v.len()),
        Op::FindMethod => flatbuffers::root::<MethodMetaArrayHolder>(bytes)
            .unwrap()
            .methods()
            .map_or(0, |v| v.len()),
        Op::FindField => flatbuffers::root::<FieldMetaArrayHolder>(bytes)
            .unwrap()
            .fields()
            .map_or(0, |v| v.len()),
        _ => unreachable!(),
    }
}

/// Diff statistics: queries diffed per `(apk, setting)`, rows compared, non-empty results.
#[derive(Default)]
struct Tally {
    counts: BTreeMap<String, (usize, usize, usize)>,
    /// `find_first` queries where multi-threaded C++ picked another match than the first.
    find_first_diverged: Vec<String>,
    /// Row counts of the C++ result per `(apk, label)`, over every setting and pass.
    rows: BTreeMap<(String, String), std::collections::BTreeSet<usize>>,
    /// `(queries, non-empty, rows)` per `(apk, kind)`, over every setting and pass.
    kinds: BTreeMap<(String, &'static str), (usize, usize, usize)>,
}

impl Tally {
    fn add(&mut self, key: &str, rows: usize) {
        let e = self.counts.entry(key.to_owned()).or_default();
        e.0 += 1;
        e.1 += rows;
        e.2 += usize::from(rows > 0);
    }
    fn note(&mut self, apk: &str, q: &Query, rows: usize) {
        let label = (apk.to_owned(), q.label.clone());
        self.rows.entry(label).or_default().insert(rows);
        let e = self.kinds.entry((apk.to_owned(), q.op.name())).or_default();
        e.0 += 1;
        e.1 += usize::from(rows > 0);
        e.2 += rows;
    }

    /// The corpus diffed something: at least `non_empty` results and `rows` rows per kind.
    fn floor(&self, apk: &str, op: Op, non_empty: usize, rows: usize) {
        let key = (apk.to_owned(), op.name());
        let got = self.kinds.get(&key).copied().unwrap_or_default();
        assert!(
            got.1 >= non_empty && got.2 >= rows,
            "{apk} {}: {got:?} (queries, non-empty, rows), want at least {non_empty} non-empty, \
             {rows} rows",
            op.name()
        );
    }

    fn report(&self) {
        println!("find kinds: {:?}", self.kinds);
        for (key, (queries, rows, non_empty)) in &self.counts {
            println!("find[{key}]: {queries} queries diffed, {rows} rows, {non_empty} non-empty");
        }
        println!(
            "find: multi-threaded C++ find_first picked a later match in {} runs: {:?}",
            self.find_first_diverged.len(),
            self.find_first_diverged
        );
    }
}

/// Diffs every query of `corpus` on `path`: fresh engines per thread setting, two passes each.
fn diff_corpus(apk: &str, path: &Path, corpus: impl Fn(&RustBackend) -> Corpus, tally: &mut Tally) {
    let n = threads();
    for (cpp_threads, rust_threads) in [(1, 1), (n, n)] {
        let cpp = CppBackend::open(path);
        let rust = RustBackend::open(path);
        cpp.set_thread_num(cpp_threads);
        rust.run_on_threads(rust_threads);
        let corpus = corpus(&rust);
        let key = format!("{apk} cpp={cpp_threads} rust={rust_threads}");
        for pass in ["cold", "warm"] {
            for q in &corpus.0 {
                let c = cpp
                    .try_query(q.op, &q.bytes)
                    .unwrap_or_else(|e| panic!("{apk} {}: C++ failed: {e}", q.label));
                let r = rust.query(q.op, &q.bytes);
                println!("{apk}/{pass}/{key} {}: {} rows", q.label, rows(q.op, &c));
                if q.find_first {
                    check_find_first(apk, &cpp, cpp_threads, q, &c, &r, tally);
                } else {
                    assert_same(q.op, &q.bytes, &c, &r);
                }
                tally.add(&key, rows(q.op, &c));
                tally.note(apk, q, rows(q.op, &c));
            }
        }
    }
}

/// `(dex_id, id)` of every row of a find result.
fn row_ids(op: Op, bytes: &[u8]) -> Vec<(u32, u32)> {
    match op {
        Op::FindClass => flatbuffers::root::<ClassMetaArrayHolder>(bytes)
            .unwrap()
            .classes()
            .map_or(Vec::new(), |v| {
                v.iter().map(|r| (r.dex_id(), r.id())).collect()
            }),
        Op::FindMethod => flatbuffers::root::<MethodMetaArrayHolder>(bytes)
            .unwrap()
            .methods()
            .map_or(Vec::new(), |v| {
                v.iter().map(|r| (r.dex_id(), r.id())).collect()
            }),
        Op::FindField => flatbuffers::root::<FieldMetaArrayHolder>(bytes)
            .unwrap()
            .fields()
            .map_or(Vec::new(), |v| {
                v.iter().map(|r| (r.dex_id(), r.id())).collect()
            }),
        _ => unreachable!(),
    }
}

/// The same query with `find_first` cleared (the flag byte patched in place).
fn without_find_first(op: Op, bytes: &[u8]) -> Vec<u8> {
    let (table, slot) = match op {
        Op::FindClass => (
            flatbuffers::root::<FindClass>(bytes).unwrap()._tab,
            FindClass::VT_FIND_FIRST,
        ),
        Op::FindMethod => (
            flatbuffers::root::<FindMethod>(bytes).unwrap()._tab,
            FindMethod::VT_FIND_FIRST,
        ),
        Op::FindField => (
            flatbuffers::root::<FindField>(bytes).unwrap()._tab,
            FindField::VT_FIND_FIRST,
        ),
        _ => unreachable!(),
    };
    let offset = usize::from(table.vtable().get(slot));
    assert_ne!(offset, 0, "find_first is stored");
    let mut out = bytes.to_vec();
    out[table.loc() + offset] = 0;
    out
}

/// The only `find_first` queries whose multi-threaded C++ result varies from run to run (see
/// `cpp_find_first_race_evidence`): they scan several tasks and have matches in more than one,
/// and whichever task matches first stops the others. Every other `find_first` query is
/// compared strictly at every thread count. (`UNORDERED_OPS` cannot express this: it reorders
/// the rows of a list, while here the one row is another row.)
const FIND_FIRST_RACES: &[(&str, &str)] = &[
    ("demo", "class: find_first all"),
    ("demo", "method: find_first void"),
    ("demo", "field: find_first name"),
    ("multidex", "class: find_first all"),
    ("multidex", "method: find_first void"),
];

/// The rows of a decoded find result.
fn decoded_rows(op: Op, bytes: &[u8]) -> Vec<Value> {
    match dexkit_diff::normalize::decode(op, bytes).expect("decodes") {
        Value::Table(t) => match t.into_values().next() {
            Some(Value::List(rows)) => rows,
            other => panic!("not a row list: {other:?}"),
        },
        other => panic!("not a table: {other:?}"),
    }
}

/// `find_first`: at any thread count Rust returns exactly what single-threaded C++ returns.
/// Multi-threaded C++ must return that too, except for [`FIND_FIRST_RACES`], where it must
/// return one of the rows of its own full result.
fn check_find_first(
    apk: &str,
    cpp: &CppBackend,
    cpp_threads: u32,
    q: &Query,
    c: &[u8],
    r: &[u8],
    tally: &mut Tally,
) {
    assert!(
        rows(q.op, r) <= 1,
        "{}: find_first returned more than one row",
        q.label
    );
    if cpp_threads == 1 {
        assert_same(q.op, &q.bytes, c, r);
        return;
    }
    cpp.set_thread_num(1);
    let serial = cpp.try_query(q.op, &q.bytes).expect("C++ query");
    cpp.set_thread_num(cpp_threads);
    assert_same(q.op, &q.bytes, &serial, r);
    if !FIND_FIRST_RACES.contains(&(apk, q.label.as_str())) {
        assert_same(q.op, &q.bytes, c, r);
        return;
    }
    let full = cpp
        .try_query(q.op, &without_find_first(q.op, &q.bytes))
        .expect("C++ full query");
    let full = decoded_rows(q.op, &full);
    let picked = decoded_rows(q.op, c);
    assert!(
        picked.len() == 1 && full.contains(&picked[0]),
        "{}: C++ find_first {picked:?} is not one of its own matches",
        q.label
    );
    if row_ids(q.op, c) != row_ids(q.op, r) {
        tally.find_first_diverged.push(q.label.clone());
    }
}

/// Why `FIND_FIRST_RACES` exists: prints how often each `find_first` result of multi-threaded
/// C++ occurs. Asserts what the list relies on: one thread never varies, and a query outside
/// the list never does.
#[test]
fn cpp_find_first_race_evidence() {
    for (apk, path, names) in [
        ("demo", demo_apk(), &DEMO),
        ("multidex", multidex_apk(), &MULTIDEX),
    ] {
        let corpus = generated_corpus(names, &samples(&RustBackend::open(&path)));
        for n in [1, 2, 4, threads()] {
            let cpp = CppBackend::open(&path);
            cpp.set_thread_num(n);
            for q in corpus.0.iter().filter(|q| q.find_first) {
                let mut seen: BTreeMap<Vec<(u32, u32)>, usize> = BTreeMap::new();
                for _ in 0..200 {
                    let c = cpp.try_query(q.op, &q.bytes).expect("C++ query");
                    *seen.entry(row_ids(q.op, &c)).or_default() += 1;
                }
                println!("find_first {apk} threads={n} {}: {seen:?}", q.label);
                if n == 1 || !FIND_FIRST_RACES.contains(&(apk, q.label.as_str())) {
                    assert_eq!(seen.len(), 1, "{apk} threads={n} {}", q.label);
                }
            }
        }
    }
}

#[test]
fn readme_queries_match_cpp() {
    let mut tally = Tally::default();
    diff_corpus(
        "demo",
        &demo_apk(),
        |rust| {
            let (dex, idx) = rust
                .kit()
                .class_decl(b"Lorg/luckypray/dexkit/demo/PlayActivity;")
                .expect("PlayActivity is declared");
            readme_corpus(encode_id(dex, idx))
        },
        &mut tally,
    );
    let access_flags = access_flags_dex();
    diff_corpus(
        "access-flags",
        &access_flags,
        |_| access_flags_corpus(),
        &mut tally,
    );
    tally.report();
    // Exactly the rows the README examples find.
    let want = [
        (
            "access-flags",
            "{Kt,Java}ReadMeTest.modifiersAndRawFlagsExample",
            2,
        ),
        ("demo", "JavaReadMeTest.readme{En,Zh}Test", 1),
        ("demo", "KtReadMeTest.ormReadmeExample", 1),
        ("demo", "KtReadMeTest.readme{En,Zh}Test", 1),
    ];
    let got: Vec<_> = tally
        .rows
        .iter()
        .map(|((apk, label), n)| (apk.as_str(), label.as_str(), n.iter().copied().collect()))
        .collect();
    let want: Vec<(&str, &str, Vec<usize>)> =
        want.iter().map(|&(a, l, n)| (a, l, vec![n])).collect();
    assert_eq!(got, want);
}

#[test]
fn generated_queries_match_cpp() {
    let mut tally = Tally::default();
    for (apk, path, names) in [
        ("demo", demo_apk(), &DEMO),
        ("multidex", multidex_apk(), &MULTIDEX),
    ] {
        diff_corpus(
            apk,
            &path,
            |rust| generated_corpus(names, &samples(rust)),
            &mut tally,
        );
    }
    tally.report();
    for (apk, op, non_empty, rows) in [
        ("demo", Op::FindClass, 64, 43766),
        ("demo", Op::FindMethod, 44, 245113),
        ("demo", Op::FindField, 28, 171705),
        ("multidex", Op::FindClass, 70, 224),
        ("multidex", Op::FindMethod, 51, 300),
        ("multidex", Op::FindField, 28, 163),
    ] {
        tally.floor(apk, op, non_empty, rows);
    }
}

/// The dex of `fixtures/access-flags` (rebuilt by its `build.sh`).
fn access_flags_dex() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/access-flags/classes.dex")
}

/// The root string prefilter (`PlanRootStringCandidates`, `MatchScope`) is a pure
/// optimization: with it off, every query returns the same bytes. Each query runs cold and
/// then with the inverted string index built, and every plan route is taken.
#[test]
fn root_string_prefilter_changes_no_result() {
    use dexkit_core::index::inverted_string::Route;
    let mut routes = std::collections::BTreeSet::new();
    let mut compared = 0;
    for (path, names) in [(demo_apk(), &DEMO), (multidex_apk(), &MULTIDEX)] {
        let ids = samples(&RustBackend::open(&path));
        let mut corpus = generated_corpus(names, &ids);
        if names.pkg == MULTIDEX.pkg {
            // Cheap to reload per query: also the composite shapes and random scopes.
            corpus.0.extend(composite_corpus(names, false).0);
            corpus.0.extend(random_corpus(names, &ids, 400, 0xD1B5).0);
        }
        for q in &corpus.0 {
            // Fresh engines per query: each query plans on a cold, then on a built index.
            let on = RustBackend::open(&path);
            let off = RustBackend::open(&path);
            off.kit().set_root_string_prefilter(false);
            for _pass in 0..2 {
                // The plan each dex takes for this query, before it runs.
                let (using, classes) = match q.op {
                    Op::FindClass => (
                        flatbuffers::root::<FindClass>(&q.bytes)
                            .unwrap()
                            .matcher()
                            .and_then(|m| m.using_strings()),
                        true,
                    ),
                    Op::FindMethod => (
                        flatbuffers::root::<FindMethod>(&q.bytes)
                            .unwrap()
                            .matcher()
                            .and_then(|m| m.using_strings()),
                        false,
                    ),
                    _ => (None, false),
                };
                if using.is_some() {
                    for item in on.kit().dex_items() {
                        let plan = item.plan_root_string_candidates(using, classes);
                        routes.insert(format!("{:?}/index_ready={}", plan.route, plan.index_ready));
                    }
                }
                assert_eq!(
                    on.query(q.op, &q.bytes),
                    off.query(q.op, &q.bytes),
                    "{}",
                    q.label
                );
                compared += 1;
            }
        }
    }
    println!("prefilter: {compared} queries compared; plans seen: {routes:?}");
    for route in [Route::Legacy, Route::Keywords, Route::Range, Route::Empty] {
        for ready in [false, true] {
            if route == Route::Legacy && ready {
                continue;
            }
            let key = format!("{route:?}/index_ready={ready}");
            assert!(routes.contains(&key), "plan {key} not exercised");
        }
    }
}

// ---- composite matchers and using_strings ----------------------------------------------------

type Text = (&'static str, StringMatchType, bool);

/// How `composite_corpus` wraps a `using_strings` list.
const SHAPES: [&str; 8] = [
    "plain",
    "root and empty any_of",
    "all_of",
    "any_of",
    "any_of one unextractable",
    "none_of",
    "nested any_of in all_of",
    "root and composite super/declaring class",
];

fn composite_class<'a>(b: &mut B<'a>, shape: &str, xs: &[Text]) -> WIPOffset<ClassMatcher<'a>> {
    let leaf = |b: &mut B<'a>, xs: &[Text]| {
        let using_strings = Some(strings(b, xs));
        class(
            b,
            ClassMatcherArgs {
                using_strings,
                ..Default::default()
            },
        )
    };
    let empty = class(b, ClassMatcherArgs::default());
    let mut args = ClassMatcherArgs::default();
    match shape {
        "plain" => args.using_strings = Some(strings(b, xs)),
        "root and empty any_of" => {
            args.using_strings = Some(strings(b, xs));
            args.any_of = Some(b.create_vector(&[empty]));
        }
        "all_of" => {
            let ms: Vec<_> = xs.iter().map(|x| leaf(b, &[*x])).collect();
            args.all_of = Some(b.create_vector(&ms));
        }
        "any_of" => {
            let ms: Vec<_> = xs.iter().map(|x| leaf(b, &[*x])).collect();
            let all = leaf(b, xs);
            args.any_of = Some(b.create_vector(&[&[all][..], &ms].concat()));
        }
        "any_of one unextractable" => {
            let l = leaf(b, xs);
            args.any_of = Some(b.create_vector(&[l, empty]));
        }
        "none_of" => {
            let l = leaf(b, xs);
            args.none_of = Some(b.create_vector(&[l]));
        }
        "nested any_of in all_of" => {
            let l = leaf(b, xs);
            let any_of = Some(b.create_vector(&[l]));
            let inner = class(
                b,
                ClassMatcherArgs {
                    any_of,
                    ..Default::default()
                },
            );
            args.all_of = Some(b.create_vector(&[inner]));
        }
        _ => {
            let any_of = Some(b.create_vector(&[empty]));
            let parent = class(
                b,
                ClassMatcherArgs {
                    any_of,
                    ..Default::default()
                },
            );
            args.using_strings = Some(strings(b, xs));
            args.super_class = Some(parent);
        }
    }
    class(b, args)
}

fn composite_method<'a>(b: &mut B<'a>, shape: &str, xs: &[Text]) -> WIPOffset<MethodMatcher<'a>> {
    let leaf = |b: &mut B<'a>, xs: &[Text]| {
        let using_strings = Some(strings(b, xs));
        method(
            b,
            MethodMatcherArgs {
                using_strings,
                ..Default::default()
            },
        )
    };
    let empty = method(b, MethodMatcherArgs::default());
    let mut args = MethodMatcherArgs::default();
    match shape {
        "plain" => args.using_strings = Some(strings(b, xs)),
        "root and empty any_of" => {
            args.using_strings = Some(strings(b, xs));
            args.any_of = Some(b.create_vector(&[empty]));
        }
        "all_of" => {
            let ms: Vec<_> = xs.iter().map(|x| leaf(b, &[*x])).collect();
            args.all_of = Some(b.create_vector(&ms));
        }
        "any_of" => {
            let ms: Vec<_> = xs.iter().map(|x| leaf(b, &[*x])).collect();
            let all = leaf(b, xs);
            args.any_of = Some(b.create_vector(&[&[all][..], &ms].concat()));
        }
        "any_of one unextractable" => {
            let l = leaf(b, xs);
            args.any_of = Some(b.create_vector(&[l, empty]));
        }
        "none_of" => {
            let l = leaf(b, xs);
            args.none_of = Some(b.create_vector(&[l]));
        }
        "nested any_of in all_of" => {
            let l = leaf(b, xs);
            let any_of = Some(b.create_vector(&[l]));
            let inner = method(
                b,
                MethodMatcherArgs {
                    any_of,
                    ..Default::default()
                },
            );
            args.all_of = Some(b.create_vector(&[inner]));
        }
        _ => {
            let c = class(b, ClassMatcherArgs::default());
            let any_of = Some(b.create_vector(&[c]));
            let owner = class(
                b,
                ClassMatcherArgs {
                    any_of,
                    ..Default::default()
                },
            );
            args.using_strings = Some(strings(b, xs));
            args.declaring_class = Some(owner);
        }
    }
    method(b, args)
}

/// Every shape over `using_strings` lists whose texts repeat under another match type or case
/// flag. The composite prefilter (`using_strings_prefilter.cpp`) wants every distinct
/// `(text, type, ignore_case)` hit, the matcher one hit per text: they disagree here.
fn composite_corpus(n: &'static Names, find_first: bool) -> Corpus {
    use StringMatchType as T;
    let lists: Vec<(&str, Vec<Text>)> = vec![
        ("one", vec![(n.contains, T::Contains, false)]),
        (
            "two texts",
            vec![
                (n.contains, T::Contains, false),
                (n.prefix, T::StartWith, false),
            ],
        ),
        (
            "same text, equal then prefix",
            vec![(n.prefix, T::Equal, false), (n.prefix, T::StartWith, false)],
        ),
        (
            "same text, prefix then equal",
            vec![(n.prefix, T::StartWith, false), (n.prefix, T::Equal, false)],
        ),
        (
            "same text, both case flags",
            vec![(n.icase, T::Contains, true), (n.icase, T::Contains, false)],
        ),
        (
            "same text, both case flags, types differ",
            vec![(n.icase, T::Contains, false), (n.icase, T::StartWith, true)],
        ),
        (
            "case variants of one text",
            vec![
                (n.icase, T::Contains, true),
                (n.contains, T::Contains, true),
            ],
        ),
        (
            "regex and its equivalent",
            vec![
                (n.equal, T::Equal, false),
                (n.contains, T::SimilarRegex, false),
            ],
        ),
        ("empty equal", vec![("", T::Equal, false)]),
        (
            "empty equal and text",
            vec![("", T::Equal, false), (n.contains, T::Contains, false)],
        ),
        (
            "missing",
            vec![("zz-no-such-string-zz", T::Contains, false)],
        ),
        ("none", vec![]),
    ];
    let mut c = Corpus::default();
    for (label, xs) in &lists {
        for shape in SHAPES {
            // Lists and shapes nearly everything satisfies are confined to one package: their
            // results would only be large.
            let wide = matches!(shape, "none_of" | "any_of one unextractable") || xs.is_empty();
            let pkg = [n.pkg];
            let s = Scope {
                search: wide.then_some(&pkg[..]),
                find_first,
                ..Default::default()
            };
            c.add(format!("class: composite {shape}: {label}"), |b| {
                let m = composite_class(b, shape, xs);
                find_class(b, &s, Some(m))
            });
            c.add(format!("method: composite {shape}: {label}"), |b| {
                let m = composite_method(b, shape, xs);
                find_method(b, &s, Some(m))
            });
        }
    }
    c
}

#[test]
fn composite_using_strings_match_cpp() {
    let mut tally = Tally::default();
    for (apk, path, names) in [
        ("demo", demo_apk(), &DEMO),
        ("multidex", multidex_apk(), &MULTIDEX),
    ] {
        diff_corpus(apk, &path, |_| composite_corpus(names, false), &mut tally);
    }
    tally.report();
    for (apk, op, non_empty, rows) in [
        ("demo", Op::FindClass, 198, 5747),
        ("demo", Op::FindMethod, 198, 15142),
        ("multidex", Op::FindClass, 179, 720),
        ("multidex", Op::FindMethod, 179, 2112),
    ] {
        tally.floor(apk, op, non_empty, rows);
    }
}

/// `using_strings` lists with a text that normalizes to the empty one, under every type and
/// next to other texts: the C++ keyword trie hits the empty keyword inside the other keywords
/// of its list, and `EndWith` (a lone `$`, reachable from Kotlin) and `Contains` count it.
fn empty_text_corpus(n: &'static Names) -> Corpus {
    use StringMatchType as T;
    let empties: [(&str, Text); 6] = [
        ("$", ("$", T::SimilarRegex, false)),
        ("$ ignoring case", ("$", T::SimilarRegex, true)),
        ("^", ("^", T::SimilarRegex, false)),
        ("^$", ("^$", T::SimilarRegex, false)),
        ("contains", ("", T::Contains, false)),
        ("end", ("", T::EndWith, false)),
    ];
    let others: [(&str, Vec<Text>); 5] = [
        ("alone", vec![]),
        ("text", vec![(n.contains, T::Contains, false)]),
        ("first letter", vec![(&n.prefix[..1], T::Contains, true)]),
        (
            "prefix and text",
            vec![
                (n.prefix, T::StartWith, false),
                (&n.contains[1..], T::Contains, false),
            ],
        ),
        (
            "other empty",
            vec![
                ("", T::Equal, false),
                ("^$", T::SimilarRegex, true),
                (n.prefix, T::StartWith, false),
            ],
        ),
    ];
    let mut c = Corpus::default();
    for (empty_label, empty) in empties {
        for (label, texts) in &others {
            for first in [false, true] {
                let mut xs = texts.clone();
                xs.insert(if first { 0 } else { xs.len() }, empty);
                let xs = &xs;
                let label = format!("{empty_label} {label} first={first}");
                let s = Scope::default();
                c.add(format!("class: {label}"), |b| {
                    let using_strings = Some(strings(b, xs));
                    let args = ClassMatcherArgs {
                        using_strings,
                        ..Default::default()
                    };
                    let m = class(b, args);
                    find_class(b, &s, Some(m))
                });
                c.add(format!("method: {label}"), |b| {
                    let using_strings = Some(strings(b, xs));
                    let args = MethodMatcherArgs {
                        using_strings,
                        ..Default::default()
                    };
                    let m = method(b, args);
                    find_method(b, &s, Some(m))
                });
                for shape in ["all_of", "any_of", "nested any_of in all_of"] {
                    c.add(format!("method: {shape} {label}"), |b| {
                        let m = composite_method(b, shape, xs);
                        find_method(b, &s, Some(m))
                    });
                }
                c.add(format!("class: annotation {label}"), |b| {
                    let using_strings = Some(strings(b, xs));
                    let annotation = AnnotationMatcher::create(
                        b,
                        &AnnotationMatcherArgs {
                            using_strings,
                            ..Default::default()
                        },
                    );
                    let list = Some(b.create_vector(&[annotation]));
                    let annotations = Some(AnnotationsMatcher::create(
                        b,
                        &AnnotationsMatcherArgs {
                            annotations: list,
                            ..Default::default()
                        },
                    ));
                    let args = ClassMatcherArgs {
                        annotations,
                        ..Default::default()
                    };
                    let m = class(b, args);
                    find_class(b, &s, Some(m))
                });
            }
        }
    }
    c
}

#[test]
fn empty_texts_match_cpp() {
    let mut tally = Tally::default();
    for (apk, path, names) in [
        ("demo", demo_apk(), &DEMO),
        ("multidex", multidex_apk(), &MULTIDEX),
    ] {
        diff_corpus(apk, &path, |_| empty_text_corpus(names), &mut tally);
    }
    tally.report();
    for (apk, op, non_empty, rows) in [
        ("demo", Op::FindClass, 228, 193864),
        ("demo", Op::FindMethod, 596, 163304),
        ("multidex", Op::FindClass, 68, 68),
        ("multidex", Op::FindMethod, 228, 228),
    ] {
        tally.floor(apk, op, non_empty, rows);
    }
    let rows = |label: &str| -> usize {
        let key = ("demo".to_owned(), label.to_owned());
        *tally.rows[&key].first().expect("a row count")
    };
    for kind in ["class", "method"] {
        // `^` and `^$` find the users of the empty string, `$` those of more strings.
        let text = |empty: &str| rows(&format!("{kind}: {empty} text first=false"));
        assert_eq!(text("^"), text("^$"));
        assert!(text("^") < text("$"), "{} {}", text("^"), text("$"));
    }
}

// ---- random queries --------------------------------------------------------------------------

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
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.next(xs.len())]
    }
}

/// A random `using_strings` list. An empty text is only used as `Equal` (C++ `DEXKIT_CHECK`s
/// it) and a regex never normalizes to one.
fn random_texts(r: &mut Rng, n: &'static Names) -> Vec<Text> {
    use StringMatchType as T;
    (0..1 + r.next(3))
        .map(|_| {
            let text = r.pick(&[n.contains, n.equal, n.prefix, n.icase, "", "zz-none", "e"]);
            let ty = match text {
                "" => T::Equal,
                _ => r.pick(&[
                    T::Contains,
                    T::StartWith,
                    T::EndWith,
                    T::Equal,
                    T::SimilarRegex,
                ]),
            };
            (text, ty, r.chance(40))
        })
        .collect()
}

/// `count` random queries: every scope field, `using_strings` (every type and case flag),
/// names, declared classes and composites, in every combination.
fn random_corpus(n: &'static Names, ids: &Samples, count: usize, seed: u64) -> Corpus {
    let mut r = Rng(seed);
    let mut c = Corpus::default();
    let pkgs = [n.pkg, n.sub_pkg, n.exclude, n.case_pkg, "", "no.such.pkg"];
    for i in 0..count {
        let search = [r.pick(&pkgs), r.pick(&pkgs)];
        let exclude = [r.pick(&pkgs)];
        let wide = [n.pkg];
        let kind = r.next(3);
        let members = [&ids.methods, &ids.methods, &ids.fields][kind];
        let s = Scope {
            search: match r.next(6) {
                0 => Some(&search[..]),
                1 => Some(&wide[..]),
                _ => None,
            },
            exclude: r.chance(30).then_some(&exclude[..]),
            ignore_case: r.chance(30),
            in_classes: r.chance(15).then_some(&ids.classes[..]),
            in_members: r.chance(15).then_some(&members[..]),
            find_first: r.chance(15),
        };
        let texts = random_texts(&mut r, n);
        let has_texts = r.chance(80);
        let name = r.pick(&[
            None,
            None,
            None,
            None,
            Some(n.method),
            Some(n.class),
            Some("e"),
        ]);
        let name_type = r.pick(&[StringMatchType::Equal, StringMatchType::Contains]);
        let icase = r.chance(25);
        let composite = r.pick(&["", "", "any", "all", "none"]);
        let owner = r.chance(20);
        c.add(format!("random {seed:x}/{i}"), |b| match kind {
            0 => {
                let using_strings = has_texts.then(|| strings(b, &texts));
                let class_name = name.map(|v| sm(b, v, name_type, icase));
                let child = {
                    let using_strings = Some(strings(b, &texts));
                    class(
                        b,
                        ClassMatcherArgs {
                            using_strings,
                            ..Default::default()
                        },
                    )
                };
                let empty = class(b, ClassMatcherArgs::default());
                let super_class = owner.then(|| named(b, n.super_class));
                let list = b.create_vector(&[child, empty]);
                let one = b.create_vector(&[child]);
                let m = class(
                    b,
                    ClassMatcherArgs {
                        using_strings,
                        class_name,
                        super_class,
                        any_of: (composite == "any").then_some(list),
                        all_of: (composite == "all").then_some(one),
                        none_of: (composite == "none").then_some(one),
                        ..Default::default()
                    },
                );
                find_class(b, &s, Some(m))
            }
            1 => {
                let using_strings = has_texts.then(|| strings(b, &texts));
                let method_name = name.map(|v| sm(b, v, name_type, icase));
                let child = {
                    let using_strings = Some(strings(b, &texts));
                    method(
                        b,
                        MethodMatcherArgs {
                            using_strings,
                            ..Default::default()
                        },
                    )
                };
                let declaring_class = owner.then(|| named(b, n.class));
                let one = b.create_vector(&[child]);
                let m = method(
                    b,
                    MethodMatcherArgs {
                        using_strings,
                        method_name,
                        declaring_class,
                        any_of: (composite == "any").then_some(one),
                        all_of: (composite == "all").then_some(one),
                        none_of: (composite == "none").then_some(one),
                        ..Default::default()
                    },
                );
                find_method(b, &s, Some(m))
            }
            _ => {
                let field_name = name.map(|v| sm(b, v, name_type, icase));
                let type_class = owner.then(|| named(b, n.field_type));
                let declaring_class = r_owner(b, owner && !icase, n.class);
                let child = field(
                    b,
                    FieldMatcherArgs {
                        type_class,
                        ..Default::default()
                    },
                );
                let one = b.create_vector(&[child]);
                let m = field(
                    b,
                    FieldMatcherArgs {
                        field_name,
                        declaring_class,
                        any_of: (composite == "any").then_some(one),
                        all_of: (composite == "all").then_some(one),
                        none_of: (composite == "none").then_some(one),
                        ..Default::default()
                    },
                );
                find_field(b, &s, Some(m))
            }
        });
    }
    c
}

fn r_owner<'a>(b: &mut B<'a>, set: bool, name: &str) -> Option<WIPOffset<ClassMatcher<'a>>> {
    set.then(|| named(b, name))
}

/// Random queries, on one thread and on N. `find_first` runs on one thread only: with more,
/// C++ varies (see `FIND_FIRST_RACES`), and any of these queries may be such a query.
#[test]
fn random_queries_match_cpp() {
    let mut tally = Tally::default();
    for (apk, path, names, count) in [
        ("demo", demo_apk(), &DEMO, 150),
        ("multidex", multidex_apk(), &MULTIDEX, 1500),
    ] {
        let n = threads();
        for t in [1, n] {
            let cpp = CppBackend::open(&path);
            let rust = RustBackend::open(&path);
            cpp.set_thread_num(t);
            rust.run_on_threads(t);
            let corpus = random_corpus(names, &samples(&rust), count, 0x9E37_79B9_7F4A_7C15);
            let (mut compared, mut non_empty) = (0, 0);
            for q in &corpus.0 {
                if q.find_first {
                    cpp.set_thread_num(1);
                }
                let c = cpp.try_query(q.op, &q.bytes).expect("C++ query");
                cpp.set_thread_num(t);
                assert_same(q.op, &q.bytes, &c, &rust.query(q.op, &q.bytes));
                compared += 1;
                non_empty += usize::from(rows(q.op, &c) > 0);
                tally.note(apk, q, rows(q.op, &c));
            }
            println!("find[random {apk} threads={t}]: {compared} compared, {non_empty} non-empty");
            assert!(
                non_empty * 5 > compared,
                "too few non-empty results to mean anything"
            );
        }
    }
    tally.report();
    for (apk, op, non_empty, rows) in [
        ("demo", Op::FindClass, 22, 37214),
        ("demo", Op::FindMethod, 22, 263668),
        ("demo", Op::FindField, 51, 496512),
        ("multidex", Op::FindClass, 118, 548),
        ("multidex", Op::FindMethod, 91, 990),
        ("multidex", Op::FindField, 371, 3323),
    ] {
        tally.floor(apk, op, non_empty, rows);
    }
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

/// The empty string is string 0 of a dex that has it, and no string of one that has not. The
/// lists are asked for at the root, where a prefilter answers for them, and where only the
/// matcher can: in a declared class and, as a composite, in a member of a class.
#[test]
fn the_empty_string_is_per_dex() {
    use StringMatchType as T;
    let class_def = |descriptor: &str, literals: &[&str]| gen_dex::Class {
        descriptor: descriptor.to_owned(),
        methods: vec![(
            "m".to_owned(),
            literals.iter().map(|l| (*l).to_owned()).collect(),
        )],
    };
    let first = "\u{1}first";
    let without = gen_dex::write(&[class_def("La/Without;", &[first])], &[]);
    let with = gen_dex::write(&[class_def("Lb/With;", &["", first])], &[]);
    let images: [&[u8]; 2] = [&without, &with];
    for t in [1, threads()] {
        let cpp = CppBackend::open_images(&images).expect("C++ loads");
        let rust = RustBackend::open_images(&images).expect("Rust loads");
        cpp.set_thread_num(t);
        rust.run_on_threads(t);
        let empty_id = |i: usize| rust.kit().dex_items()[i].empty_string_id();
        assert!(empty_id(0) != 0 && empty_id(1) == 0);
        let both = [("", T::Equal, false), (first, T::Equal, false)];
        for (texts, want) in [(&both[..1], 1), (&both[1..], 2), (&both[..], 1)] {
            let none = Scope::default();
            let mut c = Corpus::default();
            c.add("class", |b| {
                let using_strings = Some(strings(b, texts));
                let args = ClassMatcherArgs {
                    using_strings,
                    ..Default::default()
                };
                let m = class(b, args);
                find_class(b, &none, Some(m))
            });
            c.add("method", |b| {
                let using_strings = Some(strings(b, texts));
                let args = MethodMatcherArgs {
                    using_strings,
                    ..Default::default()
                };
                let m = method(b, args);
                find_method(b, &none, Some(m))
            });
            c.add("method of a class", |b| {
                let using_strings = Some(strings(b, texts));
                let args = ClassMatcherArgs {
                    using_strings,
                    ..Default::default()
                };
                let declaring_class = Some(class(b, args));
                let args = MethodMatcherArgs {
                    declaring_class,
                    ..Default::default()
                };
                let m = method(b, args);
                find_method(b, &none, Some(m))
            });
            for q in &c.0 {
                let cpp_rows = cpp.try_query(q.op, &q.bytes).expect("C++ query");
                assert_same(q.op, &q.bytes, &cpp_rows, &rust.query(q.op, &q.bytes));
                assert_eq!(rows(q.op, &cpp_rows), want, "{} {texts:?}", q.label);
            }
        }
    }
}

/// The dex files of the multi-dex fixture, every one loaded twice. Every class is then defined
/// in two dex files: find_class returns both, find_method and find_field each member once, from
/// the lower dex id. (Which dex *declares* such a class is nondeterministic in C++, R30, so
/// only queries that do not depend on it are diffed.)
#[test]
fn duplicate_classes_match_cpp() {
    let dexes = dex_files(&multidex_apk());
    let images: Vec<&[u8]> = dexes.iter().chain(&dexes).map(|d| d.as_slice()).collect();
    let n = &MULTIDEX;
    let mut dup_rows = 0;
    for t in [1, threads()] {
        let cpp = CppBackend::open_images(&images).expect("C++ loads");
        let rust = RustBackend::open_images(&images).expect("Rust loads");
        cpp.set_thread_num(t);
        rust.run_on_threads(t);
        let (none, texts) = (
            Scope::default(),
            [(n.contains, StringMatchType::Contains, false)],
        );
        let pkg = [n.pkg];
        let in_pkg = Scope {
            search: Some(&pkg),
            ..Default::default()
        };
        let mut c = Corpus::default();
        c.add("class all", |b| find_class(b, &none, None));
        c.add("class in package", |b| find_class(b, &in_pkg, None));
        c.add("class strings", |b| {
            let using_strings = Some(strings(b, &texts));
            let m = class(
                b,
                ClassMatcherArgs {
                    using_strings,
                    ..Default::default()
                },
            );
            find_class(b, &none, Some(m))
        });
        c.add("method all", |b| find_method(b, &none, None));
        c.add("method in package", |b| find_method(b, &in_pkg, None));
        c.add("field all", |b| find_field(b, &none, None));
        for q in &c.0 {
            let c = cpp.try_query(q.op, &q.bytes).expect("C++ query");
            assert_same(q.op, &q.bytes, &c, &rust.query(q.op, &q.bytes));
            if q.label == "class all" {
                dup_rows += rows(q.op, &c);
            }
        }
    }
    assert!(dup_rows > 0);

    // The declared fast path picks the highest dex id (R30). Not diffed: C++ may pick either.
    let rust = RustBackend::open_images(&images).expect("Rust loads");
    let mut b = FlatBufferBuilder::new();
    let m = named(&mut b, n.class);
    let (op, bytes) = find_class(&mut b, &Scope::default(), Some(m));
    let ids = row_ids(op, &rust.query(op, &bytes));
    let defining: Vec<u32> = rust
        .kit()
        .dex_items()
        .iter()
        .filter(|item| {
            item.class_def_types()
                .any(|t| item.type_name(t) == b"Lp2/Derived;")
        })
        .map(|item| u32::from(item.id()))
        .collect();
    assert_eq!(defining.len(), 2, "the class is defined twice");
    assert_eq!(
        ids.iter().map(|id| id.0).collect::<Vec<_>>(),
        vec![defining[1]]
    );
}

// ---- malformed queries -----------------------------------------------------------------------

/// Runs `bytes` as a query of `op`; `None` when the verifier rejects it. A matcher error is
/// fine, a panic is not.
fn run_malformed(kit: &dexkit_core::DexKit, op: Op, bytes: &[u8]) -> Option<bool> {
    match op {
        Op::FindClass => flatbuffers::root::<FindClass>(bytes)
            .ok()
            .map(|q| kit.find_class(q).is_ok()),
        Op::FindMethod => flatbuffers::root::<FindMethod>(bytes)
            .ok()
            .map(|q| kit.find_method(q).is_ok()),
        Op::FindField => flatbuffers::root::<FindField>(bytes)
            .ok()
            .map(|q| kit.find_field(q).is_ok()),
        _ => unreachable!(),
    }
}

/// Query input never panics: every truncation and every byte flip of a verified query of each
/// kind is rejected by the verifier, is an error, or runs. The queries carry the README class
/// matcher (as the class, as the declaring class), a full scope and a composite.
#[test]
fn malformed_queries_are_errors_not_panics() {
    let rust = RustBackend::open(multidex_apk());
    let kit = rust.kit();
    let ids = [encode_id(0, 1), encode_id(1, 2)];
    let s = Scope {
        search: Some(&["p2", "p1"]),
        exclude: Some(&["p3"]),
        in_classes: Some(&ids),
        in_members: Some(&ids),
        ..Default::default()
    };
    let texts = [("hel", StringMatchType::StartWith, true)];
    let mut queries = Vec::new();
    for scope in [Scope::default(), s] {
        let mut b = FlatBufferBuilder::new();
        let m = readme_class(&mut b, true);
        queries.push(find_class(&mut b, &scope, Some(m)));
        let mut b = FlatBufferBuilder::new();
        let c = readme_class(&mut b, false);
        let child = composite_method(&mut b, "nested any_of in all_of", &texts);
        let (nt, nv) = readme_numbers(&mut b);
        let args = MethodMatcherArgs {
            declaring_class: Some(c),
            all_of: Some(b.create_vector(&[child])),
            using_numbers_type: Some(nt),
            using_numbers: Some(nv),
            ..Default::default()
        };
        let m = method(&mut b, args);
        queries.push(find_method(&mut b, &scope, Some(m)));
        let mut b = FlatBufferBuilder::new();
        let c = readme_class(&mut b, false);
        let reader = method(&mut b, MethodMatcherArgs::default());
        let args = FieldMatcherArgs {
            declaring_class: Some(c),
            get_methods: Some(methods(&mut b, &[reader], Some((0, 9)))),
            ..Default::default()
        };
        let child = field(&mut b, args);
        let args = FieldMatcherArgs {
            any_of: Some(b.create_vector(&[child])),
            ..Default::default()
        };
        let m = field(&mut b, args);
        queries.push(find_field(&mut b, &scope, Some(m)));
    }
    let mut tally: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
    for (op, bytes) in &queries {
        assert_eq!(run_malformed(kit, *op, bytes), Some(true), "{}", op.name());
        let e = tally.entry(op.name()).or_default();
        let mut count = |outcome| match outcome {
            None => e.0 += 1,
            Some(false) => e.1 += 1,
            Some(true) => e.2 += 1,
        };
        for len in 0..bytes.len() {
            count(run_malformed(kit, *op, &bytes[..len]));
        }
        for i in 0..bytes.len() {
            for flip in [1u8, 0x80, 0xff] {
                let mut bad = bytes.clone();
                bad[i] ^= flip;
                count(run_malformed(kit, *op, &bad));
            }
        }
    }
    println!("malformed (rejected, errors, ran): {tally:?}");
    for (kind, (rejected, _, ran)) in &tally {
        assert!(*rejected > 1000 && *ran > 1000, "{kind}: {rejected} {ran}");
    }

    // Nested past the depth bound: an error for each kind, through a class matcher chain.
    let deep = |b: &mut B<'static>| {
        let mut m = named(b, "p2.Derived");
        for _ in 0..dexkit_core::matcher::MAX_MATCHER_DEPTH + 1 {
            m = class(
                b,
                ClassMatcherArgs {
                    super_class: Some(m),
                    ..Default::default()
                },
            );
        }
        m
    };
    let opts = flatbuffers::VerifierOptions {
        max_depth: 1 << 16,
        ..Default::default()
    };
    let none = Scope::default();
    let mut b = FlatBufferBuilder::new();
    let m = deep(&mut b);
    let (_, bytes) = find_class(&mut b, &none, Some(m));
    let q = flatbuffers::root_with_opts::<FindClass>(&opts, &bytes).expect("verifies");
    assert!(kit.find_class(q).is_err());
    let mut b = FlatBufferBuilder::new();
    let declaring_class = Some(deep(&mut b));
    let m = method(
        &mut b,
        MethodMatcherArgs {
            declaring_class,
            ..Default::default()
        },
    );
    let (_, bytes) = find_method(&mut b, &none, Some(m));
    let q = flatbuffers::root_with_opts::<FindMethod>(&opts, &bytes).expect("verifies");
    assert!(kit.find_method(q).is_err());
    let mut b = FlatBufferBuilder::new();
    let type_class = Some(deep(&mut b));
    let m = field(
        &mut b,
        FieldMatcherArgs {
            type_class,
            ..Default::default()
        },
    );
    let (_, bytes) = find_field(&mut b, &none, Some(m));
    let q = flatbuffers::root_with_opts::<FindField>(&opts, &bytes).expect("verifies");
    assert!(kit.find_field(q).is_err());
}

// ---- probe coverage: long lists and odd ids ----------------------------------------------------

/// `using_strings` lists around the 64 atoms the composite prefilter holds. Every filler is a
/// substring of one string of the demo APK, and the list ends with one text under two types,
/// of which only the last counts for the matcher: the list matches unless the prefilter still
/// had room for the stricter atom.
#[test]
fn long_using_strings_lists_match_cpp() {
    const TEXT: &str = "getRandomDice: ";
    let mut fillers: Vec<&'static str> = Vec::new();
    for len in (1..TEXT.len()).rev() {
        for start in 0..=TEXT.len() - len {
            let filler = &TEXT[start..start + len];
            if !fillers.contains(&filler) && filler != "getRandom" {
                fillers.push(filler);
            }
        }
    }
    let path = demo_apk();
    let mut found: BTreeMap<(usize, &str, bool), [usize; 2]> = BTreeMap::new();
    for t in [1, threads()] {
        let cpp = CppBackend::open(&path);
        let rust = RustBackend::open(&path);
        cpp.set_thread_num(t);
        rust.run_on_threads(t);
        for n in [1, 61, 62, 63, 64, 65, 80] {
            for shape in ["plain", "root and empty any_of"] {
                for ambiguous in [false, true] {
                    let mut xs: Vec<Text> = fillers[..n]
                        .iter()
                        .map(|f| (*f, StringMatchType::Contains, false))
                        .collect();
                    if ambiguous {
                        xs.push(("getRandom", StringMatchType::Equal, false));
                        xs.push(("getRandom", StringMatchType::StartWith, false));
                    }
                    let s = Scope::default();
                    let mut b = FlatBufferBuilder::new();
                    let m = composite_class(&mut b, shape, &xs);
                    let c = find_class(&mut b, &s, Some(m));
                    let mut b = FlatBufferBuilder::new();
                    let m = composite_method(&mut b, shape, &xs);
                    let m = find_method(&mut b, &s, Some(m));
                    for (kind, (op, bytes)) in [c, m].into_iter().enumerate() {
                        let want = cpp.try_query(op, &bytes).expect("C++ query");
                        assert_same(op, &bytes, &want, &rust.query(op, &bytes));
                        found.entry((n, shape, ambiguous)).or_default()[kind] = rows(op, &want);
                    }
                }
            }
        }
    }
    println!("long lists: {found:?}");
    // The whole point: rows without the prefilter, none with it, rows again past its limit.
    for ((n, shape, ambiguous), counts) in found {
        let strict = ambiguous && shape != "plain" && n < 64;
        assert!(
            counts.iter().all(|c| (*c == 0) == strict),
            "{n} {shape} ambiguous={ambiguous}: {counts:?}"
        );
    }
}

/// Id lists with duplicates, negative ids, dex files and ids that do not exist, and ids of
/// another dex than meant, together with valid ones and alone, on every kind.
#[test]
fn odd_ids_match_cpp() {
    let mut selected: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (apk, path) in [("demo", demo_apk()), ("multidex", multidex_apk())] {
        for t in [1, threads()] {
            let cpp = CppBackend::open(&path);
            let rust = RustBackend::open(&path);
            cpp.set_thread_num(t);
            rust.run_on_threads(t);
            let ids = samples(&rust);
            let dexes = rust.kit().dex_items().len() as u16;
            let odd = |valid: &[i64]| -> Vec<(&'static str, Vec<i64>)> {
                let some: Vec<i64> = valid.iter().copied().take(20).collect();
                let wrong_dex = some
                    .iter()
                    .map(|id| id + ((i64::from(dexes)) << 32))
                    .collect();
                let negative = some.iter().map(|id| -id - 1).collect();
                let out_of_range = some.iter().map(|id| id + 0x7fff_0000).collect();
                let high_bits = some.iter().map(|id| id | (1 << 62)).collect();
                let other_dex = (0..i64::from(dexes))
                    .flat_map(|d| some.iter().map(move |id| (id & 0xffff_ffff) | (d << 32)))
                    .collect();
                let mut all = vec![
                    ("duplicates", [&some[..], &some, &some[..1]].concat()),
                    ("reversed", some.iter().rev().copied().collect()),
                    ("wrong dex", wrong_dex),
                    ("negative", negative),
                    ("out of range", out_of_range),
                    ("high bits", high_bits),
                    ("extremes", vec![i64::MIN, i64::MAX, -1, 0]),
                    ("other dex", other_dex),
                    ("empty", vec![]),
                ];
                let mixed = all.iter().flat_map(|(_, v)| v.clone()).chain(some.clone());
                let mixed = mixed.collect();
                all.push(("mixed with valid", mixed));
                all
            };
            for (label, classes) in odd(&ids.classes) {
                let mut queries = vec![];
                let of_classes = Scope {
                    in_classes: Some(&classes),
                    ..Default::default()
                };
                let mut b = FlatBufferBuilder::new();
                queries.push(find_class(&mut b, &of_classes, None));
                let mut b = FlatBufferBuilder::new();
                queries.push(find_method(&mut b, &of_classes, None));
                let mut b = FlatBufferBuilder::new();
                queries.push(find_field(&mut b, &of_classes, None));
                // The declared fast path filters by the list too.
                let mut b = FlatBufferBuilder::new();
                let m = named(&mut b, MULTIDEX.class);
                queries.push(find_class(&mut b, &of_classes, Some(m)));
                for (op, bytes) in &queries {
                    let want = cpp.try_query(*op, bytes).expect("C++ query");
                    assert_same(*op, bytes, &want, &rust.query(*op, bytes));
                    *selected.entry((apk, label)).or_default() += rows(*op, &want);
                }
            }
            for (valid, is_method) in [(&ids.methods, true), (&ids.fields, false)] {
                for (label, members) in odd(valid) {
                    let s = Scope {
                        in_members: Some(&members),
                        ..Default::default()
                    };
                    let mut b = FlatBufferBuilder::new();
                    let (op, bytes) = match is_method {
                        true => find_method(&mut b, &s, None),
                        false => find_field(&mut b, &s, None),
                    };
                    let want = cpp.try_query(op, &bytes).expect("C++ query");
                    assert_same(op, &bytes, &want, &rust.query(op, &bytes));
                    *selected.entry((apk, label)).or_default() += rows(op, &want);
                }
            }
        }
    }
    println!("odd ids: {selected:?}");
    for apk in ["demo", "multidex"] {
        for label in ["duplicates", "reversed", "other dex", "mixed with valid"] {
            assert!(selected[&(apk, label)] > 0, "{apk} {label} selects nothing");
        }
        for label in [
            "wrong dex",
            "negative",
            "out of range",
            "high bits",
            "empty",
        ] {
            assert_eq!(selected[&(apk, label)], 0, "{apk} {label}");
        }
    }
}

// ---- find_first on a parallel executor (R38) ---------------------------------------------------

/// Runs every job on one thread, the last one first: whatever order a scheduler picks, the
/// hardest one for `find_first`.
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

/// `find_first` returns the row single-threaded C++ returns however the tasks are scheduled:
/// the generated and composite `find_first` queries, in reverse task order and in stress loops
/// on scoped threads and on the engine's own pool.
#[test]
fn find_first_is_the_first_match_on_any_executor() {
    let mut raced = 0;
    for (apk, path, names) in [
        ("demo", demo_apk(), &DEMO),
        ("multidex", multidex_apk(), &MULTIDEX),
    ] {
        let cpp = CppBackend::open(&path);
        cpp.set_thread_num(1);
        let rust = RustBackend::open(&path);
        rust.set_thread_num(8);
        // The generated queries in a long stress loop, the composite ones (find_first goes
        // through the composite prefilter too) and random ones in a short one.
        let ids = samples(&rust);
        let mut random = random_corpus(names, &ids, 400, 0x0F1B_5EED).0;
        random.retain(|q| q.find_first);
        let queries: Vec<(Query, usize)> = generated_corpus(names, &ids)
            .0
            .into_iter()
            .filter(|q| q.find_first)
            .map(|q| (q, 500))
            .chain(composite_corpus(names, true).0.into_iter().map(|q| (q, 10)))
            .chain(random.into_iter().map(|q| (q, 10)))
            .collect();
        let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
        for (q, stress) in &queries {
            let stress = *stress;
            let want = cpp.try_query(q.op, &q.bytes).expect("C++ query");
            let run = |exec: Option<Arc<dyn Executor + Send + Sync>>, times: usize| -> usize {
                rust.kit().set_test_executor(exec);
                (0..times)
                    .filter(|_| row_ids(q.op, &rust.query(q.op, &q.bytes)) != row_ids(q.op, &want))
                    .count()
            };
            let reversed = run(Some(Arc::new(Reversed)), 1);
            let scoped = run(Some(Arc::new(ScopedExecutor::new(8))), stress);
            let pool = run(None, stress);
            let found = rows(q.op, &want);
            assert!(found <= 1, "{}: {found} rows", q.label);
            *kinds.entry(q.op.name()).or_default() += found;
            if stress == 500 || reversed + scoped + pool > 0 {
                println!(
                    "R38 {apk} {}: reversed wrong {reversed}/1, scoped(8) wrong {scoped}/{stress}, \
                     pool(8) wrong {pool}/{stress}",
                    q.label
                );
            }
            raced += reversed + scoped + pool;
            if reversed + scoped + pool == 0 {
                assert_same(q.op, &q.bytes, &want, &rust.query(q.op, &q.bytes));
            }
        }
        assert_eq!(rust.threads(), (8, 8), "queries ran on the pool");
        println!(
            "R38 {apk}: {} queries, found per kind {kinds:?}",
            queries.len()
        );
        for op in [Op::FindClass, Op::FindMethod, Op::FindField] {
            let found = kinds.get(op.name()).copied().unwrap_or(0);
            assert!(found >= 8, "{apk} {}: only {found} results", op.name());
        }
    }
    assert_eq!(raced, 0, "find_first depended on the task schedule");
}

/// Task order holds across dex files: the first match is in a later task of the first dex,
/// while the first task of a later dex matches too. Were tasks numbered per dex, the later
/// dex's match would stop the first dex before it finds its own.
#[test]
fn find_first_order_holds_across_dex_files() {
    let mut dexes = dex_files(&demo_apk());
    dexes.extend(dex_files(&multidex_apk()));
    let images: Vec<&[u8]> = dexes.iter().map(|d| d.as_slice()).collect();
    let cpp = CppBackend::open_images(&images).expect("C++ loads");
    cpp.set_thread_num(1);
    let rust = RustBackend::open_images(&images).expect("Rust loads");
    let first = Scope {
        find_first: true,
        ..Default::default()
    };
    let owners = [DEMO.class, MULTIDEX.class];
    let mut b = FlatBufferBuilder::new();
    let any: Vec<_> = owners.iter().map(|n| named(&mut b, n)).collect();
    let args = ClassMatcherArgs {
        any_of: Some(b.create_vector(&any)),
        ..Default::default()
    };
    let m = class(&mut b, args);
    let classes = find_class(&mut b, &first, Some(m));
    let mut b = FlatBufferBuilder::new();
    let any: Vec<_> = owners
        .iter()
        .map(|n| {
            let declaring_class = Some(named(&mut b, n));
            method(
                &mut b,
                MethodMatcherArgs {
                    declaring_class,
                    ..Default::default()
                },
            )
        })
        .collect();
    let args = MethodMatcherArgs {
        any_of: Some(b.create_vector(&any)),
        ..Default::default()
    };
    let m = method(&mut b, args);
    let methods = find_method(&mut b, &first, Some(m));
    let mut b = FlatBufferBuilder::new();
    let any: Vec<_> = owners
        .iter()
        .map(|n| {
            let declaring_class = Some(named(&mut b, n));
            field(
                &mut b,
                FieldMatcherArgs {
                    declaring_class,
                    ..Default::default()
                },
            )
        })
        .collect();
    let args = FieldMatcherArgs {
        any_of: Some(b.create_vector(&any)),
        ..Default::default()
    };
    let m = field(&mut b, args);
    let fields = find_field(&mut b, &first, Some(m));
    for (op, bytes) in [classes, methods, fields] {
        let want = cpp.try_query(op, &bytes).expect("C++ query");
        let want_id = row_ids(op, &want);
        println!("across dex files: {} -> {want_id:?}", op.name());
        // What makes the query meaningful, in terms of the result rows.
        assert_eq!(want_id.len(), 1);
        assert!(want_id[0].0 == 0 && want_id[0].1 >= 1000, "{want_id:?}");
        let full = cpp
            .try_query(op, &without_find_first(op, &bytes))
            .expect("C++ query");
        assert!(row_ids(op, &full).iter().any(|id| id.0 > 0 && id.1 < 1000));
        for (exec, times) in [
            (
                Some(Arc::new(Reversed) as Arc<dyn Executor + Send + Sync>),
                1,
            ),
            (Some(Arc::new(ScopedExecutor::new(8))), 200),
            // The engine's own pool.
            (None, 200),
        ] {
            rust.kit().set_test_executor(exec);
            for _ in 0..times {
                assert_same(op, &bytes, &want, &rust.query(op, &bytes));
            }
        }
    }
}
