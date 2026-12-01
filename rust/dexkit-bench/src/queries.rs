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

//! What the cases ask, from what an APK contains: all choices are by position in the dex files, so
//! the same APK always gives the same bytes. Nothing but the base tables and the forward tables
//! of a few dex files is built for it, and it runs in a process of its own.

use std::path::Path;
use std::sync::Arc;

use dexkit_core::flags::{K_METHOD_INVOKING, K_METHOD_USING_FIELD};
use dexkit_core::index::{decode_field_use, encode_id, NumberLiteral};
use dexkit_core::schema::{MatchType, OpCodeMatchType, StringMatchType};
use dexkit_core::{DexItem, DexKit};
use dexkit_diff::gen::sample::java_name;
use dexkit_diff::gen::spec::{
    Class, Field, Group, List, Method, Num, Ops, Param, Params, Root, Scope, Spec, Str,
};
use dexkit_diff::Op;

pub const CASES: &[&str] = &[
    "init_path",
    "init_full_cache",
    "find_class_by_name",
    "find_class_using_strings",
    "find_method_invokes",
    "find_method_using_numbers",
    "find_method_op_seq",
    "find_field_get_put",
    "batch_class_100",
    "batch_method_100",
    "call_methods_all",
    "invoke_methods_all",
];

/// Queries of a find case.
const QUERIES: usize = 8;
/// Groups of a batch query.
const GROUPS: usize = 100;
/// Methods and fields that `init_full_cache` is checked with.
const CHECKS: usize = 200;
/// Opcodes of a sequence.
const OPS: usize = 6;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Work {
    /// Open an engine.
    Open,
    /// Build every table; the methods and fields whose getters are compared afterwards.
    FullCache { methods: Vec<i64>, fields: Vec<i64> },
    /// Ask these queries.
    Queries(Vec<(Op, Vec<u8>)>),
    /// Ask a getter about these ids.
    Ids(Op, Vec<i64>),
}

impl Work {
    /// Whether it runs on an engine with every table built.
    pub fn is_warm(&self) -> bool {
        matches!(self, Work::Queries(_) | Work::Ids(..))
    }

    /// How many questions an iteration asks.
    pub fn len(&self) -> usize {
        match self {
            Work::Open | Work::FullCache { .. } => 1,
            Work::Queries(queries) => queries.len(),
            Work::Ids(_, ids) => ids.len(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub name: &'static str,
    pub work: Work,
}

impl Case {
    /// Identifies what is asked.
    pub fn hash(&self) -> u64 {
        dexkit_diff::backend::fnv1a64(&encode(std::slice::from_ref(self)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovered {
    pub dex_count: u64,
    pub dex_bytes: u64,
    pub cases: Vec<Case>,
}

/// The cases of these names.
pub fn discover(apk: &Path, names: &[&'static str]) -> Result<Discovered, String> {
    let facts = Facts::open(apk)?;
    let file_size = |item: &Arc<DexItem>| u64::from(item.dex().header().file_size);
    Ok(Discovered {
        dex_count: facts.items.len() as u64,
        dex_bytes: facts.items.iter().map(file_size).sum(),
        cases: names
            .iter()
            .map(|&name| {
                let work = facts.work(name).map_err(|e| format!("{name}: {e}"))?;
                Ok(Case { name, work })
            })
            .collect::<Result<_, String>>()?,
    })
}

/// A class, method or field: the index of its dex file and its index there.
type Ref = (u16, u32);

struct Facts {
    kit: DexKit,
    items: Vec<Arc<DexItem>>,
    /// Those that a dex file defines, in dex order.
    classes: Vec<Ref>,
    methods: Vec<Ref>,
}

/// `count` different things that `choose` makes of items of `all`, evenly spread: from evenly
/// spaced positions on, of the next item that gives one that is not chosen yet.
fn spread<T: Copy, R: PartialEq>(
    all: &[T],
    count: usize,
    what: &str,
    mut choose: impl FnMut(T) -> Option<R>,
) -> Result<Vec<R>, String> {
    let mut taken = std::collections::HashSet::new();
    let mut chosen = vec![];
    for k in 0..count {
        let start = (2 * k + 1) * all.len() / (2 * count);
        let found = (0..all.len())
            .map(|i| (start + i) % all.len())
            .filter(|at| !taken.contains(at))
            .find_map(|at| Some((at, choose(all[at])?)).filter(|(_, x)| !chosen.contains(x)));
        let Some((at, x)) = found else {
            return Err(format!("this APK has {k} {what}, {count} are needed"));
        };
        taken.insert(at);
        chosen.push(x);
    }
    Ok(chosen)
}

fn printable(text: &[u8], len: std::ops::RangeInclusive<usize>) -> Option<String> {
    let graphic = text.iter().all(|b| b.is_ascii_graphic() || *b == b' ');
    (graphic && len.contains(&text.len())).then(|| String::from_utf8_lossy(text).into_owned())
}

fn equal(text: &str) -> Str {
    Str::new(text, StringMatchType::Equal)
}

fn named(class: &str) -> Class {
    Class {
        name: Some(equal(class)),
        ..Default::default()
    }
}

fn containing(method: Method) -> Option<List<Method>> {
    Some(List {
        items: Some(vec![method]),
        match_type: MatchType::Contains,
        count: None,
    })
}

fn query(root: Root) -> (Op, Vec<u8>) {
    let spec = Spec {
        scope: Scope::default(),
        root,
        force_defaults: false,
        warm: false,
    };
    (spec.op(), spec.encode().0)
}

impl Facts {
    fn open(apk: &Path) -> Result<Facts, String> {
        let kit = DexKit::open(apk, 0).map_err(|e| format!("the Rust core: {e}"))?;
        let items = kit.dex_items();
        let (mut classes, mut methods) = (vec![], vec![]);
        for (dex, item) in (0u16..).zip(&items) {
            for t in item.class_def_types() {
                classes.push((dex, t));
                methods.extend(item.class_method_ids(t).iter().map(|&m| (dex, m)));
            }
        }
        if methods.is_empty() {
            return Err("this APK has no methods".to_owned());
        }
        Ok(Facts {
            kit,
            items,
            classes,
            methods,
        })
    }

    fn item(&self, (dex, _): Ref) -> &DexItem {
        &self.items[usize::from(dex)]
    }

    fn id(&self, at: Ref) -> i64 {
        encode_id(self.item(at).id(), at.1)
    }

    fn work(&self, name: &str) -> Result<Work, String> {
        let all = || self.methods.iter().map(|&m| self.id(m)).collect();
        Ok(match name {
            "init_path" => Work::Open,
            "init_full_cache" => Work::FullCache {
                methods: {
                    let count = CHECKS.min(self.methods.len());
                    spread(&self.methods, count, "methods", |m| Some(self.id(m)))?
                },
                fields: self.fields_to_check()?,
            },
            "find_class_by_name" => Work::Queries(self.class_names()?),
            "find_class_using_strings" => Work::Queries(self.class_strings()?),
            "find_method_invokes" => Work::Queries(self.invokes()?),
            "find_method_using_numbers" => Work::Queries(self.numbers()?),
            "find_method_op_seq" => Work::Queries(self.op_seqs()?),
            "find_field_get_put" => Work::Queries(self.get_put()?),
            "batch_class_100" => {
                let groups = spread(&self.classes, GROUPS, "classes with strings", |c| {
                    self.strings_of_class(c)
                })?;
                Work::Queries(vec![query(Root::BatchClass(self.groups(groups)))])
            }
            "batch_method_100" => {
                let groups = spread(&self.methods, GROUPS, "methods with strings", |m| {
                    self.strings_of([m])
                })?;
                Work::Queries(vec![query(Root::BatchMethod(self.groups(groups)))])
            }
            "call_methods_all" => Work::Ids(Op::GetCallMethods, all()),
            "invoke_methods_all" => Work::Ids(Op::GetInvokeMethods, all()),
            _ => unreachable!("a case of CASES"),
        })
    }

    fn fields_to_check(&self) -> Result<Vec<i64>, String> {
        let fields: Vec<Ref> = self
            .classes
            .iter()
            .flat_map(|&(dex, t)| {
                let ids = self.item((dex, t)).class_field_ids(t);
                ids.iter().map(move |f| (dex, f)).collect::<Vec<_>>()
            })
            .collect();
        let count = CHECKS.min(fields.len());
        spread(&fields, count, "fields", |f| Some(self.id(f)))
    }

    // ---- names ---------------------------------------------------------------------------------

    /// The Java name of a type of a dex file.
    fn type_name(&self, dex: u16, t: u32) -> Option<String> {
        let item = self.item((dex, t));
        printable(item.type_name(t), 1..=usize::MAX).and_then(|d| java_name(d.as_bytes()))
    }

    /// A matcher for the name and the declaring class of a method.
    fn method(&self, (dex, m): Ref) -> Option<Method> {
        let item = self.item((dex, m));
        let method = item.dex().method(m);
        let name = printable(item.string(method.name_idx), 1..=usize::MAX)?;
        let class = self.type_name(dex, u32::from(method.class_idx))?;
        Some(Method {
            name: Some(equal(&name)),
            declaring: Some(Box::new(named(&class))),
            ..Default::default()
        })
    }

    /// A matcher for exactly this method, like `MethodMatcher(descriptor)` in Kotlin.
    fn exact_method(&self, (dex, m): Ref) -> Option<Method> {
        let item = self.item((dex, m));
        let file = item.dex();
        let proto_idx = u32::from(file.method(m).proto_idx);
        let params = item.proto_parameters(proto_idx);
        let params = params.iter().map(|t| {
            Some(Param {
                ty: Some(named(&self.type_name(dex, u32::from(t))?)),
                annotations: None,
            })
        });
        let ret = self.type_name(dex, file.proto(proto_idx).return_type_idx)?;
        Some(Method {
            ret: Some(Box::new(named(&ret))),
            params: Some(Params {
                items: Some(params.collect::<Option<_>>()?),
                count: None,
            }),
            ..self.method((dex, m))?
        })
    }

    // ---- cases ---------------------------------------------------------------------------------

    /// Exact names, then simple names anywhere, packages and endings; then again without case.
    fn class_names(&self) -> Result<Vec<(Op, Vec<u8>)>, String> {
        let what = "classes with a package and a name of three letters";
        let names = spread(&self.classes, QUERIES, what, |(dex, t)| {
            let name = self.type_name(dex, t)?;
            let (_, simple) = name.rsplit_once('.')?;
            (simple.len() >= 3).then_some(name)
        })?;
        let query_of = |(i, name): (usize, &String)| {
            let dot = name.rfind('.').expect("it has a package");
            let mut text = match i % 4 {
                0 => equal(name),
                1 => Str::new(&name[dot + 1..], StringMatchType::Contains),
                2 => Str::new(&name[..=dot], StringMatchType::StartWith),
                _ => Str::new(&name[dot..], StringMatchType::EndWith),
            };
            text.ignore_case = i >= 4;
            query(Root::Class(Some(Class {
                name: Some(text),
                ..Default::default()
            })))
        };
        Ok(names.iter().enumerate().map(query_of).collect())
    }

    /// Up to two strings of these methods.
    fn strings_of(&self, methods: impl IntoIterator<Item = Ref>) -> Option<Vec<String>> {
        let mut strings: Vec<String> = vec![];
        for (dex, m) in methods {
            let item = self.item((dex, m));
            for s in item.method_using_string_ids(m) {
                if let Some(text) = printable(item.string(s), 4..=64) {
                    if !strings.contains(&text) {
                        strings.push(text);
                    }
                    if strings.len() == 2 {
                        return Some(strings);
                    }
                }
            }
        }
        (!strings.is_empty()).then_some(strings)
    }

    fn strings_of_class(&self, (dex, t): Ref) -> Option<Vec<String>> {
        let methods = self.item((dex, t)).class_method_ids(t);
        self.strings_of(methods.iter().map(|&m| (dex, m)))
    }

    /// A group per item: every third one matches whole strings, the others parts of them.
    fn groups(&self, items: Vec<Vec<String>>) -> Vec<Group> {
        let group = |(i, strings): (usize, Vec<String>)| Group {
            key: format!("group{i:03}"),
            strings: texts(i % 3 == 2, &strings),
        };
        items.into_iter().enumerate().map(group).collect()
    }

    /// Every second query matches whole strings, the others parts of them.
    fn class_strings(&self) -> Result<Vec<(Op, Vec<u8>)>, String> {
        let found = spread(&self.classes, QUERIES, "classes with strings", |c| {
            self.strings_of_class(c)
        })?;
        let query_of = |(i, strings): (usize, &Vec<String>)| {
            query(Root::Class(Some(Class {
                strings: Some(texts(i % 2 == 1, strings)),
                ..Default::default()
            })))
        };
        Ok(found.iter().enumerate().map(query_of).collect())
    }

    /// Methods that invoke a certain method, which the APK defines.
    fn invokes(&self) -> Result<Vec<(Op, Vec<u8>)>, String> {
        let what = "methods that invoke a method of the APK";
        spread(&self.methods, QUERIES, what, |(dex, m)| {
            let item = self.item((dex, m));
            item.method_code(m)?;
            item.ensure_init(K_METHOD_INVOKING);
            let table = item.method_invokings().expect("built");
            let target = table.get(m as usize).iter().find_map(|&target| {
                let target = u32::from(target);
                let class = u32::from(item.dex().method(target).class_idx);
                self.kit.class_decl(item.type_name(class))?;
                self.exact_method((dex, target))
            })?;
            Some(query(Root::Method(Some(Method {
                invokes: containing(target),
                ..Default::default()
            }))))
        })
    }

    /// Methods with up to two certain numbers, none of them a small one.
    fn numbers(&self) -> Result<Vec<(Op, Vec<u8>)>, String> {
        let what = "methods with numbers above 100";
        spread(&self.methods, QUERIES, what, |(dex, m)| {
            let item = self.item((dex, m));
            item.method_code(m)?;
            let numbers = item
                .method_using_number_list(m)
                .into_iter()
                .filter_map(|number| match number.value {
                    NumberLiteral::Byte(_) => None,
                    NumberLiteral::Short(x) => (x.unsigned_abs() > 100).then_some(Num::Short(x)),
                    NumberLiteral::Int(x) => (x.unsigned_abs() > 100).then_some(Num::Int(x)),
                    NumberLiteral::Long(x) => (x.unsigned_abs() > 100).then_some(Num::Long(x)),
                });
            let numbers: Vec<Num> = numbers.take(2).collect();
            (!numbers.is_empty()).then(|| {
                query(Root::Method(Some(Method {
                    numbers: Some(numbers),
                    ..Default::default()
                })))
            })
        })
    }

    /// Six opcodes of the middle, the start, the end, and all opcodes of a method.
    fn op_seqs(&self) -> Result<Vec<(Op, Vec<u8>)>, String> {
        let found = spread(
            &self.methods,
            QUERIES,
            "methods with 12 opcodes",
            |(dex, m)| {
                let item = self.item((dex, m));
                item.method_code(m)?;
                let ops = item.method_op_codes(m);
                (ops.len() >= 2 * OPS).then(|| ops.into_iter().map(i16::from).collect::<Vec<i16>>())
            },
        )?;
        let query_of = |(i, ops): (usize, &Vec<i16>)| {
            let middle = ops.len() / 2 - OPS / 2;
            let (ops, ty) = match i % 4 {
                0 => (&ops[middle..middle + OPS], OpCodeMatchType::Contains),
                1 => (&ops[..OPS], OpCodeMatchType::StartWith),
                2 => (&ops[ops.len() - OPS..], OpCodeMatchType::EndWith),
                _ => (&ops[..], OpCodeMatchType::Equal),
            };
            query(Root::Method(Some(Method {
                ops: Some(Ops {
                    ops: Some(ops.to_vec()),
                    ty,
                    count: None,
                }),
                ..Default::default()
            })))
        };
        Ok(found.iter().enumerate().map(query_of).collect())
    }

    /// Fields that a certain method reads and a certain method writes, both of the field's class.
    fn get_put(&self) -> Result<Vec<(Op, Vec<u8>)>, String> {
        let what = "classes with a field that they read and write";
        spread(&self.classes, QUERIES, what, |(dex, t)| {
            let item = self.item((dex, t));
            let fields = item.class_field_ids(t);
            fields.iter().next()?;
            item.ensure_init(K_METHOD_USING_FIELD);
            let table = item.method_using_fields().expect("built");
            let methods = item.class_method_ids(t);
            let user = |field: u32, read: bool| {
                let uses = |&&m: &&u32| {
                    let row = table.get(m as usize);
                    row.iter().any(|&u| decode_field_use(u) == (field, read))
                };
                methods
                    .iter()
                    .find(uses)
                    .and_then(|&m| self.method((dex, m)))
            };
            let (getter, putter) = fields
                .iter()
                .find_map(|f| Some((user(f, true)?, user(f, false)?)))?;
            Some(query(Root::Field(Some(Field {
                gets: containing(getter),
                puts: containing(putter),
                ..Default::default()
            }))))
        })
    }
}

fn texts(whole: bool, strings: &[String]) -> Vec<Str> {
    let ty = match whole {
        true => StringMatchType::Equal,
        false => StringMatchType::Contains,
    };
    strings.iter().map(|s| Str::new(s, ty)).collect()
}

// ---- pipes -------------------------------------------------------------------------------------

fn put(out: &mut Vec<u8>, n: u64) {
    out.extend(n.to_le_bytes());
}

fn put_ids(out: &mut Vec<u8>, ids: &[i64]) {
    put(out, ids.len() as u64);
    out.extend(ids.iter().flat_map(|id| id.to_le_bytes()));
}

/// Cases as bytes, for the pipe to a child process.
pub fn encode(cases: &[Case]) -> Vec<u8> {
    let mut out = vec![];
    put(&mut out, cases.len() as u64);
    for case in cases {
        let index = CASES.iter().position(|&name| name == case.name);
        put(&mut out, index.expect("a case of CASES") as u64);
        match &case.work {
            Work::Open => put(&mut out, 0),
            Work::FullCache { methods, fields } => {
                put(&mut out, 1);
                put_ids(&mut out, methods);
                put_ids(&mut out, fields);
            }
            Work::Queries(queries) => {
                put(&mut out, 2);
                put(&mut out, queries.len() as u64);
                for (op, bytes) in queries {
                    put(&mut out, op.kind() as u64);
                    put(&mut out, bytes.len() as u64);
                    out.extend(bytes);
                }
            }
            Work::Ids(op, ids) => {
                put(&mut out, 3);
                put(&mut out, op.kind() as u64);
                put_ids(&mut out, ids);
            }
        }
    }
    out
}

pub fn decode(bytes: &[u8]) -> Result<Vec<Case>, String> {
    let mut reader = Reader(bytes);
    let cases = reader.cases().ok_or("bad bytes in a pipe")?;
    match reader.0.is_empty() {
        true => Ok(cases),
        false => Err("too many bytes in a pipe".to_owned()),
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: u64) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(usize::try_from(n).ok()?)?;
        self.0 = tail;
        Some(head)
    }

    fn u64(&mut self) -> Option<u64> {
        let bytes = self.take(8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }

    fn op(&mut self) -> Option<Op> {
        let kind = self.u64()?;
        Op::ALL.iter().copied().find(|op| op.kind() as u64 == kind)
    }

    fn ids(&mut self) -> Option<Vec<i64>> {
        let n = self.u64()?;
        let bytes = self.take(n.checked_mul(8)?)?;
        let ids = bytes.as_chunks::<8>().0.iter();
        Some(ids.map(|id| i64::from_le_bytes(*id)).collect())
    }

    fn cases(&mut self) -> Option<Vec<Case>> {
        let n = self.u64()?;
        (0..n).map(|_| self.case()).collect()
    }

    fn case(&mut self) -> Option<Case> {
        let name = CASES.get(usize::try_from(self.u64()?).ok()?)?;
        let work = match self.u64()? {
            0 => Work::Open,
            1 => Work::FullCache {
                methods: self.ids()?,
                fields: self.ids()?,
            },
            2 => {
                let n = self.u64()?;
                let queries = (0..n).map(|_| {
                    let op = self.op()?;
                    let len = self.u64()?;
                    Some((op, self.take(len)?.to_vec()))
                });
                Work::Queries(queries.collect::<Option<_>>()?)
            }
            3 => Work::Ids(self.op()?, self.ids()?),
            _ => return None,
        };
        Some(Case { name, work })
    }
}

/// [`Discovered`] as bytes, for the pipe from a child process.
pub fn encode_discovered(found: &Discovered) -> Vec<u8> {
    let mut out = vec![];
    put(&mut out, found.dex_count);
    put(&mut out, found.dex_bytes);
    out.extend(encode(&found.cases));
    out
}

pub fn decode_discovered(bytes: &[u8]) -> Result<Discovered, String> {
    let mut reader = Reader(bytes);
    let counts = reader.u64().zip(reader.u64());
    let (dex_count, dex_bytes) = counts.ok_or("bad bytes in a pipe")?;
    Ok(Discovered {
        dex_count,
        dex_bytes,
        cases: decode(reader.0)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_are_deterministic_and_survive_the_pipe() {
        let apk = dexkit_diff::demo_apk();
        if !apk.is_file() {
            println!("no demo.apk, nothing checked");
            return;
        }
        let found = discover(&apk, CASES).unwrap();
        assert_eq!(found, discover(&apk, CASES).unwrap());
        let names: Vec<&str> = found.cases.iter().map(|case| case.name).collect();
        assert_eq!(names, CASES);
        assert_eq!(
            decode_discovered(&encode_discovered(&found)),
            Ok(found.clone())
        );
        // A case does not depend on which others are asked.
        for case in &found.cases {
            let alone = discover(&apk, &[case.name]).unwrap();
            assert_eq!(alone.cases, std::slice::from_ref(case));
            if let Work::Queries(queries) = &case.work {
                let distinct: std::collections::HashSet<_> = queries.iter().collect();
                assert_eq!(distinct.len(), queries.len(), "{}", case.name);
                assert!(
                    queries.len() == QUERIES || queries.len() == 1,
                    "{}",
                    case.name
                );
            }
        }
    }

    #[test]
    fn a_cut_pipe_is_an_error() {
        let bytes = encode(&[Case {
            name: "call_methods_all",
            work: Work::Ids(Op::GetCallMethods, vec![1, 2]),
        }]);
        assert!(decode(&bytes).is_ok());
        for len in 0..bytes.len() {
            assert!(decode(&bytes[..len]).is_err(), "{len}");
        }
    }

    #[test]
    fn an_apk_with_too_little_to_ask_about_fails() {
        // Three dex files with a few classes: nowhere near 100 of them have strings.
        let error = discover(&dexkit_diff::multidex_apk(), &["batch_class_100"]).unwrap_err();
        assert!(error.contains("100 are needed"), "{error}");
        assert!(discover(Path::new("no such file"), CASES).is_err());
    }

    #[test]
    fn spread_takes_distinct_items_from_everywhere() {
        let all: Vec<u32> = (0..100).collect();
        assert_eq!(spread(&all, 4, "", Some), Ok(vec![12, 37, 62, 87]));
        // From there on, the next ones that qualify.
        let late = |x: u32| (x >= 98).then_some(x);
        assert_eq!(spread(&all, 2, "", late), Ok(vec![98, 99]));
        assert!(spread(&all, 3, "late ones", late).is_err());
        assert!(spread(&[], 1, "any", |x: u32| Some(x)).is_err());
    }
}
