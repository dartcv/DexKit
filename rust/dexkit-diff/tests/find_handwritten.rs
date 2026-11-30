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
//! same single result.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use dexkit_core::index::encode_id;
use dexkit_core::schema::*;
use dexkit_diff::{assert_same, demo_apk, multidex_apk, Backend, CppBackend, Op, RustBackend};
use flatbuffers::{FlatBufferBuilder, ForwardsUOffset, Vector, WIPOffset};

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
}

impl Tally {
    fn add(&mut self, key: &str, rows: usize) {
        let e = self.counts.entry(key.to_owned()).or_default();
        e.0 += 1;
        e.1 += rows;
        e.2 += usize::from(rows > 0);
    }
    fn report(&self) {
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
        rust.set_thread_num(rust_threads);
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
                    check_find_first(&cpp, cpp_threads, q, &c, &r, tally);
                } else {
                    assert_same(q.op, &q.bytes, &c, &r);
                }
                tally.add(&key, rows(q.op, &c));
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

/// `find_first`: Rust picks the first match in result order, which is what C++ picks on one
/// thread, so there the results must be the same. On N threads C++ picks whichever task
/// requests the early exit first, which is a match but not always the first one: Rust must
/// still return the first row of the full C++ result, and C++ some row of it.
fn check_find_first(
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
    let full_query = without_find_first(q.op, &q.bytes);
    let full = cpp.try_query(q.op, &full_query).expect("C++ full query");
    let full_rows = row_ids(q.op, &full);
    let (rust_row, cpp_row) = (row_ids(q.op, r), row_ids(q.op, c));
    assert_eq!(
        rust_row,
        full_rows.first().copied().into_iter().collect::<Vec<_>>(),
        "{}: Rust find_first is not the first match",
        q.label
    );
    assert!(
        cpp_row.iter().all(|row| full_rows.contains(row)),
        "{}: C++ find_first {cpp_row:?} is not a match",
        q.label
    );
    if cpp_row != rust_row {
        tally.find_first_diverged.push(q.label.clone());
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
        let corpus = generated_corpus(names, &samples(&RustBackend::open(&path)));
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
fn composite_corpus(n: &'static Names) -> Corpus {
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
        diff_corpus(apk, &path, |_| composite_corpus(names), &mut tally);
    }
    tally.report();
}
