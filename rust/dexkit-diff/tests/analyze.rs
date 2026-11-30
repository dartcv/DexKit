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

//! Query analysis parity: the init flags (`need_flags`) and declared classes the Rust analysis
//! of a `Find*` / `BatchFind*` query yields must equal those of the C++ prologue
//! (`Analyze` + `HasComposite` in `Core/dexkit/analyze.cpp`, the fixed `kUsingString` of the
//! batch queries). The queries are hand-written after the README examples (`KtReadMeTest.kt`,
//! `JavaReadMeTest.java`) and cover every branch of the analysis.

use dexkit_core::analyze::{
    analyze_batch_class, analyze_batch_method, analyze_find_class, analyze_find_field,
    analyze_find_method, AnalyzeRet,
};
use dexkit_core::flags::*;
use dexkit_core::schema::*;
use dexkit_diff::{cpp_analyze, Op};
use flatbuffers::{FlatBufferBuilder, UnionWIPOffset, WIPOffset};

type B<'a> = FlatBufferBuilder<'a>;

fn sm<'a>(
    b: &mut B<'a>,
    v: &str,
    match_type: StringMatchType,
    ignore_case: bool,
) -> WIPOffset<StringMatcher<'a>> {
    let value = b.create_string(v);
    StringMatcher::create(
        b,
        &StringMatcherArgs {
            value: Some(value),
            match_type,
            ignore_case,
        },
    )
}

fn eq<'a>(b: &mut B<'a>, v: &str) -> WIPOffset<StringMatcher<'a>> {
    sm(b, v, StringMatchType::Equal, false)
}

fn class_args<'a>() -> ClassMatcherArgs<'a> {
    ClassMatcherArgs::default()
}

fn class<'a>(b: &mut B<'a>, args: ClassMatcherArgs<'a>) -> WIPOffset<ClassMatcher<'a>> {
    ClassMatcher::create(b, &args)
}

fn named<'a>(b: &mut B<'a>, name: &str) -> WIPOffset<ClassMatcher<'a>> {
    let class_name = Some(eq(b, name));
    class(
        b,
        ClassMatcherArgs {
            class_name,
            ..class_args()
        },
    )
}

fn method<'a>(b: &mut B<'a>, args: MethodMatcherArgs<'a>) -> WIPOffset<MethodMatcher<'a>> {
    MethodMatcher::create(b, &args)
}

fn field<'a>(b: &mut B<'a>, args: FieldMatcherArgs<'a>) -> WIPOffset<FieldMatcher<'a>> {
    FieldMatcher::create(b, &args)
}

fn methods<'a>(
    b: &mut B<'a>,
    ms: &[WIPOffset<MethodMatcher<'a>>],
) -> WIPOffset<MethodsMatcher<'a>> {
    let methods = Some(b.create_vector(ms));
    MethodsMatcher::create(
        b,
        &MethodsMatcherArgs {
            methods,
            ..Default::default()
        },
    )
}

fn fields<'a>(b: &mut B<'a>, fs: &[WIPOffset<FieldMatcher<'a>>]) -> WIPOffset<FieldsMatcher<'a>> {
    let fields = Some(b.create_vector(fs));
    FieldsMatcher::create(
        b,
        &FieldsMatcherArgs {
            fields,
            ..Default::default()
        },
    )
}

fn annotations<'a>(
    b: &mut B<'a>,
    xs: &[WIPOffset<AnnotationMatcher<'a>>],
) -> WIPOffset<AnnotationsMatcher<'a>> {
    let annotations = Some(b.create_vector(xs));
    AnnotationsMatcher::create(
        b,
        &AnnotationsMatcherArgs {
            annotations,
            ..Default::default()
        },
    )
}

fn element<'a>(
    b: &mut B<'a>,
    name: &str,
    value_type: AnnotationEncodeValueMatcher,
    value: WIPOffset<UnionWIPOffset>,
) -> WIPOffset<AnnotationElementMatcher<'a>> {
    let name = Some(eq(b, name));
    AnnotationElementMatcher::create(
        b,
        &AnnotationElementMatcherArgs {
            name,
            value_type,
            value: Some(value),
        },
    )
}

fn annotation<'a>(
    b: &mut B<'a>,
    type_name: &str,
    policy: RetentionPolicyType,
    elements: &[WIPOffset<AnnotationElementMatcher<'a>>],
) -> WIPOffset<AnnotationMatcher<'a>> {
    let type_ = Some(named(b, type_name));
    let elements = if elements.is_empty() {
        None
    } else {
        let elements = Some(b.create_vector(elements));
        Some(AnnotationElementsMatcher::create(
            b,
            &AnnotationElementsMatcherArgs {
                elements,
                ..Default::default()
            },
        ))
    };
    AnnotationMatcher::create(
        b,
        &AnnotationMatcherArgs {
            type_,
            policy,
            elements,
            ..Default::default()
        },
    )
}

fn as_element<T>(offset: WIPOffset<T>) -> WIPOffset<UnionVectorElement<'static>> {
    WIPOffset::new(offset.value())
}

fn array<'a>(
    b: &mut B<'a>,
    values: &[(AnnotationEncodeValueMatcher, WIPOffset<UnionWIPOffset>)],
) -> WIPOffset<AnnotationEncodeArrayMatcher<'a>> {
    let types: Vec<u8> = values.iter().map(|(t, _)| t.0).collect();
    let elems: Vec<_> = values.iter().map(|(_, v)| as_element(*v)).collect();
    let values_type = Some(b.create_vector(&types));
    let values = Some(b.create_vector(&elems));
    AnnotationEncodeArrayMatcher::create(
        b,
        &AnnotationEncodeArrayMatcherArgs {
            values_type,
            values,
            ..Default::default()
        },
    )
}

fn strings<'a>(
    b: &mut B<'a>,
    xs: &[&str],
) -> WIPOffset<flatbuffers::Vector<'a, flatbuffers::ForwardsUOffset<StringMatcher<'a>>>> {
    let ms: Vec<_> = xs
        .iter()
        .map(|s| sm(b, s, StringMatchType::Contains, false))
        .collect();
    b.create_vector(&ms)
}

fn find_class<'a>(b: &mut B<'a>, matcher: Option<WIPOffset<ClassMatcher<'a>>>) -> (Op, Vec<u8>) {
    let search_packages = Some({
        let p = b.create_string("org.luckypray.dexkit.demo");
        b.create_vector(&[p])
    });
    let root = FindClass::create(
        b,
        &FindClassArgs {
            search_packages,
            matcher,
            ..Default::default()
        },
    );
    b.finish(root, None);
    (Op::FindClass, b.finished_data().to_vec())
}

fn find_method<'a>(b: &mut B<'a>, matcher: Option<WIPOffset<MethodMatcher<'a>>>) -> (Op, Vec<u8>) {
    let root = FindMethod::create(
        b,
        &FindMethodArgs {
            matcher,
            ..Default::default()
        },
    );
    b.finish(root, None);
    (Op::FindMethod, b.finished_data().to_vec())
}

fn find_field<'a>(b: &mut B<'a>, matcher: Option<WIPOffset<FieldMatcher<'a>>>) -> (Op, Vec<u8>) {
    let root = FindField::create(
        b,
        &FindFieldArgs {
            matcher,
            ..Default::default()
        },
    );
    b.finish(root, None);
    (Op::FindField, b.finished_data().to_vec())
}

fn using_numbers<'a>(
    b: &mut B<'a>,
) -> (
    WIPOffset<flatbuffers::Vector<'a, u8>>,
    WIPOffset<flatbuffers::Vector<'a, flatbuffers::ForwardsUOffset<UnionVectorElement<'a>>>>,
) {
    let d = EncodeValueDouble::create(b, &EncodeValueDoubleArgs { value: 0.01 });
    let i = EncodeValueInt::create(b, &EncodeValueIntArgs { value: 114514 });
    let types = b.create_vector(&[Number::EncodeValueDouble.0, Number::EncodeValueInt.0]);
    let values = b.create_vector(&[as_element(d), as_element(i)]);
    (types, values)
}

/// A value matcher, as the two fields of a union.
type Value = (AnnotationEncodeValueMatcher, WIPOffset<UnionWIPOffset>);

/// `FindClass` for the classes annotated with the method value, or with what `wrap` makes of it.
fn class_with_method_value<'a>(
    b: &mut B<'a>,
    value: MethodMatcherArgs<'a>,
    wrap: &dyn Fn(&mut B<'a>, Value) -> Value,
) -> (Op, Vec<u8>) {
    let value = method(b, value).as_union_value();
    let (ty, value) = wrap(b, (AnnotationEncodeValueMatcher::MethodMatcher, value));
    let el = element(b, "m", ty, value);
    let a = annotation(b, "a.WithMethod", RetentionPolicyType::Any, &[el]);
    let anns = Some(annotations(b, &[a]));
    let c = class(
        b,
        ClassMatcherArgs {
            annotations: anns,
            ..class_args()
        },
    );
    find_class(b, Some(c))
}

/// Every query of the corpus, as `(label, op, buffer)`.
fn corpus() -> Vec<(&'static str, Op, Vec<u8>)> {
    let mut out = Vec::new();
    let mut add = |label: &'static str, build: &dyn Fn(&mut B<'_>) -> (Op, Vec<u8>)| {
        let mut b = FlatBufferBuilder::new();
        let (op, bytes) = build(&mut b);
        out.push((label, op, bytes));
    };

    add("readme find class", &|b| {
        let tag = Some(eq(b, "TAG"));
        let string_type = Some(named(b, "java.lang.String"));
        let f1 = field(
            b,
            FieldMatcherArgs {
                field_name: tag,
                type_class: string_type,
                ..Default::default()
            },
        );
        let tv = Some(named(b, "android.widget.TextView"));
        let f2 = field(
            b,
            FieldMatcherArgs {
                type_class: tv,
                ..Default::default()
            },
        );
        let fs = Some(fields(b, &[f1, f2]));
        let on_create = Some(eq(b, "onCreate"));
        let void = Some(named(b, "void"));
        let bundle = Some(named(b, "android.os.Bundle"));
        let p = ParameterMatcher::create(
            b,
            &ParameterMatcherArgs {
                parameter_type: bundle,
                ..Default::default()
            },
        );
        let ps = Some({
            let parameters = Some(b.create_vector(&[p]));
            ParametersMatcher::create(
                b,
                &ParametersMatcherArgs {
                    parameters,
                    ..Default::default()
                },
            )
        });
        let us = Some(strings(b, &["onCreate"]));
        let m1 = method(
            b,
            MethodMatcherArgs {
                method_name: on_create,
                return_type: void,
                parameters: ps,
                using_strings: us,
                ..Default::default()
            },
        );
        let (nt, nv) = using_numbers(b);
        let m2 = method(
            b,
            MethodMatcherArgs {
                using_numbers_type: Some(nt),
                using_numbers: Some(nv),
                ..Default::default()
            },
        );
        let int = Some(named(b, "int"));
        let dice = Some(strings(b, &["getRandomDice: "]));
        let inner = method(
            b,
            MethodMatcherArgs {
                return_type: int,
                using_strings: dice,
                ..Default::default()
            },
        );
        let inv = Some(methods(b, &[inner]));
        let m3 = method(
            b,
            MethodMatcherArgs {
                invoking_methods: inv,
                ..Default::default()
            },
        );
        let ms = Some(methods(b, &[m1, m2, m3]));
        let play = sm(b, "/play", StringMatchType::Equal, false);
        let el = element(
            b,
            "path",
            AnnotationEncodeValueMatcher::StringMatcher,
            play.as_union_value(),
        );
        let router = annotation(
            b,
            "org.luckypray.dexkit.demo.annotations.Router",
            RetentionPolicyType::Any,
            &[el],
        );
        let anns = Some(annotations(b, &[router]));
        let us = Some(strings(b, &["PlayActivity", "onClick", "onCreate"]));
        let m = class(
            b,
            ClassMatcherArgs {
                fields: fs,
                methods: ms,
                annotations: anns,
                using_strings: us,
                ..class_args()
            },
        );
        find_class(b, Some(m))
    });
    add("class name equal", &|b| {
        let m = named(b, "org.luckypray.dexkit.demo.PlayActivity");
        find_class(b, Some(m))
    });
    add("class name ignore case", &|b| {
        let name = Some(sm(
            b,
            "org.luckypray.dexkit.demo.PlayActivity",
            StringMatchType::Equal,
            true,
        ));
        let m = class(
            b,
            ClassMatcherArgs {
                class_name: name,
                ..class_args()
            },
        );
        find_class(b, Some(m))
    });
    add("class name contains", &|b| {
        let name = Some(sm(b, "PlayActivity", StringMatchType::Contains, false));
        let m = class(
            b,
            ClassMatcherArgs {
                class_name: name,
                ..class_args()
            },
        );
        find_class(b, Some(m))
    });
    add("super and interfaces", &|b| {
        let name = Some(eq(b, "a.Outer"));
        let sup = Some(named(b, "android.app.Activity"));
        let i1 = named(b, "android.view.View$OnClickListener");
        let ifs = Some({
            let interfaces = Some(b.create_vector(&[i1]));
            InterfacesMatcher::create(
                b,
                &InterfacesMatcherArgs {
                    interfaces,
                    ..Default::default()
                },
            )
        });
        let m = class(
            b,
            ClassMatcherArgs {
                class_name: name,
                super_class: sup,
                interfaces: ifs,
                ..class_args()
            },
        );
        find_class(b, Some(m))
    });
    add("super of super is too deep", &|b| {
        let top = Some(named(b, "a.Top"));
        let mid_name = Some(eq(b, "a.Mid"));
        let mid = Some(class(
            b,
            ClassMatcherArgs {
                class_name: mid_name,
                super_class: top,
                ..class_args()
            },
        ));
        let name = Some(eq(b, "a.Leaf"));
        let m = class(
            b,
            ClassMatcherArgs {
                class_name: name,
                super_class: mid,
                ..class_args()
            },
        );
        find_class(b, Some(m))
    });
    add("any of is composite", &|b| {
        let a = named(b, "a.A");
        let c = named(b, "a.B");
        let any_of = Some(b.create_vector(&[a, c]));
        let m = class(
            b,
            ClassMatcherArgs {
                any_of,
                ..class_args()
            },
        );
        find_class(b, Some(m))
    });
    add("class methods with callers", &|b| {
        let decl = Some(named(b, "a.Caller"));
        let caller = method(
            b,
            MethodMatcherArgs {
                declaring_class: decl,
                ..Default::default()
            },
        );
        let callers = Some(methods(b, &[caller]));
        let m1 = method(
            b,
            MethodMatcherArgs {
                method_callers: callers,
                ..Default::default()
            },
        );
        let ms = Some(methods(b, &[m1]));
        let m = class(
            b,
            ClassMatcherArgs {
                methods: ms,
                ..class_args()
            },
        );
        find_class(b, Some(m))
    });
    add("class annotation target and policy", &|b| {
        let types = Some(b.create_vector(&[TargetElementType::Method]));
        let targets = Some(TargetElementTypesMatcher::create(
            b,
            &TargetElementTypesMatcherArgs {
                types,
                ..Default::default()
            },
        ));
        let a = AnnotationMatcher::create(
            b,
            &AnnotationMatcherArgs {
                target_element_types: targets,
                ..Default::default()
            },
        );
        let anns = Some(annotations(b, &[a]));
        let m = class(
            b,
            ClassMatcherArgs {
                annotations: anns,
                ..class_args()
            },
        );
        find_class(b, Some(m))
    });
    add("interface with all of is composite", &|b| {
        let x = named(b, "a.X");
        let all_of = Some(b.create_vector(&[x]));
        let i = class(
            b,
            ClassMatcherArgs {
                all_of,
                ..class_args()
            },
        );
        let ifs = Some({
            let interfaces = Some(b.create_vector(&[i]));
            InterfacesMatcher::create(
                b,
                &InterfacesMatcherArgs {
                    interfaces,
                    ..Default::default()
                },
            )
        });
        let name = Some(eq(b, "a.Impl"));
        let m = class(
            b,
            ClassMatcherArgs {
                class_name: name,
                interfaces: ifs,
                ..class_args()
            },
        );
        find_class(b, Some(m))
    });
    add("no class matcher", &|b| find_class(b, None));
    add("method strings and opcodes", &|b| {
        let decl = Some(named(b, "org.luckypray.dexkit.demo.MainActivity"));
        let us = Some(strings(b, &["onClick"]));
        let ops = Some({
            let op_codes = Some(b.create_vector(&[0x12i16, 0x71]));
            OpCodesMatcher::create(
                b,
                &OpCodesMatcherArgs {
                    op_codes,
                    ..Default::default()
                },
            )
        });
        let m = method(
            b,
            MethodMatcherArgs {
                declaring_class: decl,
                using_strings: us,
                op_codes: ops,
                ..Default::default()
            },
        );
        find_method(b, Some(m))
    });
    add("method using fields", &|b| {
        let ty = Some(named(b, "android.widget.TextView"));
        let decl = Some(named(b, "a.Holder"));
        let f = field(
            b,
            FieldMatcherArgs {
                type_class: ty,
                declaring_class: decl,
                ..Default::default()
            },
        );
        let uf = UsingFieldMatcher::create(
            b,
            &UsingFieldMatcherArgs {
                field: Some(f),
                using_type: UsingType::Get,
            },
        );
        let ufs = Some(b.create_vector(&[uf]));
        let m = method(
            b,
            MethodMatcherArgs {
                using_fields: ufs,
                ..Default::default()
            },
        );
        find_method(b, Some(m))
    });
    add("method invoking", &|b| {
        let decl = Some(named(b, "a.Callee"));
        let callee = method(
            b,
            MethodMatcherArgs {
                declaring_class: decl,
                ..Default::default()
            },
        );
        let inv = Some(methods(b, &[callee]));
        let own = Some(named(b, "a.Self"));
        let m = method(
            b,
            MethodMatcherArgs {
                declaring_class: own,
                invoking_methods: inv,
                ..Default::default()
            },
        );
        find_method(b, Some(m))
    });
    add("method callers drop declared classes", &|b| {
        let decl = Some(named(b, "a.Caller"));
        let caller = method(
            b,
            MethodMatcherArgs {
                declaring_class: decl,
                ..Default::default()
            },
        );
        let callers = Some(methods(b, &[caller]));
        let m = method(
            b,
            MethodMatcherArgs {
                method_callers: callers,
                ..Default::default()
            },
        );
        find_method(b, Some(m))
    });
    add("method parameter annotations", &|b| {
        let a = annotation(
            b,
            "androidx.annotation.NonNull",
            RetentionPolicyType::Any,
            &[],
        );
        let anns = Some(annotations(b, &[a]));
        let ty = Some(named(b, "android.os.Bundle"));
        let p = ParameterMatcher::create(
            b,
            &ParameterMatcherArgs {
                annotations: anns,
                parameter_type: ty,
            },
        );
        let ps = Some({
            let parameters = Some(b.create_vector(&[p]));
            ParametersMatcher::create(
                b,
                &ParametersMatcherArgs {
                    parameters,
                    ..Default::default()
                },
            )
        });
        let ret = Some(named(b, "void"));
        let m = method(
            b,
            MethodMatcherArgs {
                parameters: ps,
                return_type: ret,
                ..Default::default()
            },
        );
        find_method(b, Some(m))
    });
    add("method annotation class value and policy", &|b| {
        let cls = named(b, "org.luckypray.dexkit.demo.PlayActivity");
        let el = element(
            b,
            "value",
            AnnotationEncodeValueMatcher::ClassMatcher,
            cls.as_union_value(),
        );
        let a = annotation(b, "a.Route", RetentionPolicyType::Runtime, &[el]);
        let anns = Some(annotations(b, &[a]));
        let m = method(
            b,
            MethodMatcherArgs {
                annotations: anns,
                ..Default::default()
            },
        );
        find_method(b, Some(m))
    });
    add("method annotation array values", &|b| {
        let c = named(b, "a.InArray");
        let get = {
            let decl = Some(named(b, "a.Reader"));
            let r = method(
                b,
                MethodMatcherArgs {
                    declaring_class: decl,
                    ..Default::default()
                },
            );
            Some(methods(b, &[r]))
        };
        let fname = Some(eq(b, "f"));
        let f = field(
            b,
            FieldMatcherArgs {
                field_name: fname,
                get_methods: get,
                ..Default::default()
            },
        );
        let mdecl = Some(named(b, "a.InMethodValue"));
        let mv = method(
            b,
            MethodMatcherArgs {
                declaring_class: mdecl,
                ..Default::default()
            },
        );
        let s = eq(b, "str");
        let inner_cls = named(b, "a.Nested");
        let nested = array(
            b,
            &[(
                AnnotationEncodeValueMatcher::ClassMatcher,
                inner_cls.as_union_value(),
            )],
        );
        let inner_ann = annotation(b, "a.Inner", RetentionPolicyType::Class, &[]);
        let arr = array(
            b,
            &[
                (
                    AnnotationEncodeValueMatcher::ClassMatcher,
                    c.as_union_value(),
                ),
                (
                    AnnotationEncodeValueMatcher::FieldMatcher,
                    f.as_union_value(),
                ),
                (
                    AnnotationEncodeValueMatcher::MethodMatcher,
                    mv.as_union_value(),
                ),
                (
                    AnnotationEncodeValueMatcher::StringMatcher,
                    s.as_union_value(),
                ),
                (
                    AnnotationEncodeValueMatcher::AnnotationEncodeArrayMatcher,
                    nested.as_union_value(),
                ),
                (
                    AnnotationEncodeValueMatcher::AnnotationMatcher,
                    inner_ann.as_union_value(),
                ),
            ],
        );
        let el = element(
            b,
            "values",
            AnnotationEncodeValueMatcher::AnnotationEncodeArrayMatcher,
            arr.as_union_value(),
        );
        let a = annotation(b, "a.Arr", RetentionPolicyType::Any, &[el]);
        let anns = Some(annotations(b, &[a]));
        let m = method(
            b,
            MethodMatcherArgs {
                annotations: anns,
                ..Default::default()
            },
        );
        find_method(b, Some(m))
    });
    add("method element method value is composite only", &|b| {
        let any = {
            let x = named(b, "a.X");
            let y = named(b, "a.Y");
            Some(b.create_vector(&[x, y]))
        };
        let decl = Some(class(
            b,
            ClassMatcherArgs {
                any_of: any,
                ..class_args()
            },
        ));
        let mv = method(
            b,
            MethodMatcherArgs {
                declaring_class: decl,
                ..Default::default()
            },
        );
        let el = element(
            b,
            "m",
            AnnotationEncodeValueMatcher::MethodMatcher,
            mv.as_union_value(),
        );
        let a = annotation(b, "a.WithMethod", RetentionPolicyType::Any, &[el]);
        let anns = Some(annotations(b, &[a]));
        let own = Some(named(b, "a.Own"));
        let m = method(
            b,
            MethodMatcherArgs {
                declaring_class: own,
                annotations: anns,
                ..Default::default()
            },
        );
        find_method(b, Some(m))
    });
    add("method value of an element", &|b| {
        let us = Some(strings(b, &["x"]));
        let decl = Some(named(b, "a.NotDeclared"));
        let op_codes = Some(OpCodesMatcher::create(b, &Default::default()));
        let mv = MethodMatcherArgs {
            declaring_class: decl,
            using_strings: us,
            op_codes,
            ..Default::default()
        };
        class_with_method_value(b, mv, &|_, v| v)
    });
    add("method value of an array", &|b| {
        let decl = Some(named(b, "a.NotDeclared"));
        let f = field(
            b,
            FieldMatcherArgs {
                declaring_class: decl,
                ..Default::default()
            },
        );
        let uf = UsingFieldMatcher::create(
            b,
            &UsingFieldMatcherArgs {
                field: Some(f),
                ..Default::default()
            },
        );
        let using_fields = Some(b.create_vector(&[uf]));
        let mv = MethodMatcherArgs {
            using_fields,
            ..Default::default()
        };
        class_with_method_value(b, mv, &|b, (ty, v)| {
            let a = array(b, &[(ty, v)]);
            (
                AnnotationEncodeValueMatcher::AnnotationEncodeArrayMatcher,
                a.as_union_value(),
            )
        })
    });
    add("method value of a nested annotation", &|b| {
        let anns = Some(annotations(b, &[]));
        let p = ParameterMatcher::create(
            b,
            &ParameterMatcherArgs {
                annotations: anns,
                ..Default::default()
            },
        );
        let parameters = Some(b.create_vector(&[p]));
        let parameters = Some(ParametersMatcher::create(
            b,
            &ParametersMatcherArgs {
                parameters,
                ..Default::default()
            },
        ));
        let mv = MethodMatcherArgs {
            parameters,
            ..Default::default()
        };
        class_with_method_value(b, mv, &|b, (ty, v)| {
            let el = element(b, "m", ty, v);
            let a = annotation(b, "a.Inner", RetentionPolicyType::Any, &[el]);
            (
                AnnotationEncodeValueMatcher::AnnotationMatcher,
                a.as_union_value(),
            )
        })
    });
    add("method value by name", &|b| {
        let method_name = Some(eq(b, "m"));
        let decl = Some(named(b, "a.NotDeclared"));
        let mv = MethodMatcherArgs {
            method_name,
            declaring_class: decl,
            ..Default::default()
        };
        class_with_method_value(b, mv, &|_, v| v)
    });
    add("method none of is composite", &|b| {
        let us = Some(strings(b, &["x"]));
        let inner = method(
            b,
            MethodMatcherArgs {
                using_strings: us,
                ..Default::default()
            },
        );
        let none_of = Some(b.create_vector(&[inner]));
        let decl = Some(named(b, "a.D"));
        let m = method(
            b,
            MethodMatcherArgs {
                declaring_class: decl,
                none_of,
                ..Default::default()
            },
        );
        find_method(b, Some(m))
    });
    add("method using numbers only", &|b| {
        let (nt, nv) = using_numbers(b);
        let m = method(
            b,
            MethodMatcherArgs {
                using_numbers_type: Some(nt),
                using_numbers: Some(nv),
                ..Default::default()
            },
        );
        find_method(b, Some(m))
    });
    add("field get methods", &|b| {
        let decl = Some(named(b, "a.Getter"));
        let g = method(
            b,
            MethodMatcherArgs {
                declaring_class: decl,
                ..Default::default()
            },
        );
        let gm = Some(methods(b, &[g]));
        let ty = Some(named(b, "int"));
        let m = field(
            b,
            FieldMatcherArgs {
                get_methods: gm,
                type_class: ty,
                ..Default::default()
            },
        );
        find_field(b, Some(m))
    });
    add("field put methods and annotations", &|b| {
        let us = Some(strings(b, &["put"]));
        let p = method(
            b,
            MethodMatcherArgs {
                using_strings: us,
                ..Default::default()
            },
        );
        let pm = Some(methods(b, &[p]));
        let a = annotation(b, "a.FieldAnn", RetentionPolicyType::Source, &[]);
        let anns = Some(annotations(b, &[a]));
        let decl = Some(named(b, "a.Owner"));
        let ty = Some(named(b, "a.Type"));
        let m = field(
            b,
            FieldMatcherArgs {
                put_methods: pm,
                annotations: anns,
                declaring_class: decl,
                type_class: ty,
                ..Default::default()
            },
        );
        find_field(b, Some(m))
    });
    add("field all of is composite", &|b| {
        let decl = Some(named(b, "a.Owner"));
        let inner = field(
            b,
            FieldMatcherArgs {
                declaring_class: decl,
                ..Default::default()
            },
        );
        let all_of = Some(b.create_vector(&[inner]));
        let m = field(
            b,
            FieldMatcherArgs {
                all_of,
                ..Default::default()
            },
        );
        find_field(b, Some(m))
    });
    add("batch class", &|b| {
        let key = Some(b.create_string("k"));
        let us = Some(strings(b, &["a", "b"]));
        let bm = BatchUsingStringsMatcher::create(
            b,
            &BatchUsingStringsMatcherArgs {
                union_key: key,
                using_strings: us,
            },
        );
        let matchers = Some(b.create_vector(&[bm]));
        let root = BatchFindClassUsingStrings::create(
            b,
            &BatchFindClassUsingStringsArgs {
                matchers,
                ..Default::default()
            },
        );
        b.finish(root, None);
        (Op::BatchFindClassUsingStrings, b.finished_data().to_vec())
    });
    add("batch method", &|b| {
        let key = Some(b.create_string("k"));
        let us = Some(strings(b, &["c"]));
        let bm = BatchUsingStringsMatcher::create(
            b,
            &BatchUsingStringsMatcherArgs {
                union_key: key,
                using_strings: us,
            },
        );
        let matchers = Some(b.create_vector(&[bm]));
        let root = BatchFindMethodUsingStrings::create(
            b,
            &BatchFindMethodUsingStringsArgs {
                matchers,
                ..Default::default()
            },
        );
        b.finish(root, None);
        (Op::BatchFindMethodUsingStrings, b.finished_data().to_vec())
    });
    out
}

/// The Rust analysis of a query buffer of `op`.
fn rust_analyze(op: Op, bytes: &[u8]) -> AnalyzeRet {
    let ret = match op {
        Op::FindClass => analyze_find_class(&flatbuffers::root::<FindClass>(bytes).unwrap()),
        Op::FindMethod => analyze_find_method(&flatbuffers::root::<FindMethod>(bytes).unwrap()),
        Op::FindField => analyze_find_field(&flatbuffers::root::<FindField>(bytes).unwrap()),
        Op::BatchFindClassUsingStrings => Ok(analyze_batch_class(
            &flatbuffers::root::<BatchFindClassUsingStrings>(bytes).unwrap(),
        )),
        Op::BatchFindMethodUsingStrings => Ok(analyze_batch_method(
            &flatbuffers::root::<BatchFindMethodUsingStrings>(bytes).unwrap(),
        )),
        _ => unreachable!("{op:?} is not a query"),
    };
    ret.unwrap_or_else(|e| panic!("{}: {e}", op.name()))
}

/// The queries with a method matcher as an annotation value, and the flags Rust needs for it.
/// C++ needs none there (ruling R40). Their declared classes are those of C++, like all others.
const METHOD_VALUES: &[(&str, u32)] = &[
    (
        "method value of an element",
        K_CALLER_METHOD | K_METHOD_INVOKING | K_OP_SEQUENCE | K_USING_STRING,
    ),
    (
        "method value of an array",
        K_CALLER_METHOD | K_METHOD_INVOKING | K_METHOD_USING_FIELD | K_FIELD_IDENTITY,
    ),
    (
        "method value of a nested annotation",
        K_CALLER_METHOD | K_METHOD_INVOKING | K_PARAM_ANNOTATION,
    ),
    // Of these, the referring row says all they need.
    ("method value by name", 0),
    ("method element method value is composite only", 0),
];

#[test]
fn analyze_flags_match_cpp() {
    let corpus = corpus();
    assert!(corpus.len() >= 20, "only {} queries", corpus.len());
    let mut all_flags = 0;
    let mut declaring = 0;
    let mut method_values = 0;
    for (label, op, bytes) in &corpus {
        let (cpp_flags, cpp_declared) =
            cpp_analyze(*op, bytes).unwrap_or_else(|| panic!("{label}: C++ rejected the query"));
        let rust = rust_analyze(*op, bytes);
        let rust_declared: Vec<Vec<u8>> = rust
            .declare_class
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        println!(
            "analyze[{label}]: need_flags={:#06x} declared={:?}",
            rust.need_flags, rust.declare_class
        );
        // Ruling R40: only a query with a method value may need more than C++ says, and exactly
        // what is listed.
        let more = METHOD_VALUES.iter().find(|(l, _)| l == label);
        let more = more.map_or(0, |(_, flags)| {
            method_values += 1;
            *flags
        });
        assert_eq!(cpp_flags & more, 0, "{label}: C++ needs them too");
        assert_eq!(rust.need_flags, cpp_flags | more, "{label}: need_flags");
        assert_eq!(rust_declared, cpp_declared, "{label}: declare_class");
        all_flags |= cpp_flags;
        declaring += usize::from(!cpp_declared.is_empty());
    }
    assert_eq!(method_values, METHOD_VALUES.len(), "every listed query ran");
    // Not vacuous: every analysis flag is produced by some query, and some declare classes.
    let expected = K_CLASS_ANNOTATION
        | K_FIELD_ANNOTATION
        | K_METHOD_ANNOTATION
        | K_PARAM_ANNOTATION
        | K_USING_STRING
        | K_METHOD_INVOKING
        | K_CALLER_METHOD
        | K_METHOD_USING_FIELD
        | K_RW_FIELD_METHOD
        | K_OP_SEQUENCE
        | K_FIELD_IDENTITY;
    assert_eq!(all_flags, expected, "flags covered: {all_flags:#x}");
    assert!(declaring >= 5, "only {declaring} queries declare classes");
}

/// Ruling R33: an unknown tag on the single union `AnnotationElementMatcher.value` passes both
/// verifiers. C++ then skips the element; Rust rejects the query.
#[test]
fn unknown_element_tag_cpp_skips_rust_rejects() {
    let mut b = FlatBufferBuilder::new();
    let int = EncodeValueInt::create(&mut b, &EncodeValueIntArgs { value: 1 });
    let el = element(
        &mut b,
        "x",
        AnnotationEncodeValueMatcher(99),
        int.as_union_value(),
    );
    let a = annotation(&mut b, "a.Unknown", RetentionPolicyType::Any, &[el]);
    let anns = Some(annotations(&mut b, &[a]));
    let m = method(
        &mut b,
        MethodMatcherArgs {
            annotations: anns,
            ..Default::default()
        },
    );
    let (op, bytes) = find_method(&mut b, Some(m));
    let (flags, declared) = cpp_analyze(op, &bytes).expect("C++ verifies an unknown union tag");
    assert_eq!(flags, K_METHOD_ANNOTATION);
    assert_eq!(declared, [b"a.Unknown".to_vec()]);
    let q = flatbuffers::root::<FindMethod>(&bytes).expect("Rust verifies it too");
    match analyze_find_method(&q) {
        Err(dexkit_core::analyze::AnalyzeError::UnknownTag(e)) => assert_eq!(e.tag, 99),
        other => panic!("{other:?}"),
    }
}
