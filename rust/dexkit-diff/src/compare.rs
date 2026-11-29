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

//! Structural comparison of two backends' results.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::backend::{InputKind, Op};
use crate::normalize::{decode, Value};

/// Operations whose result order is not deterministic in the C++ core, each with the exact
/// paths of the row lists that may be reordered. A path is the dotted chain of table field
/// names from the result root (`classes`, or `items.classes` for the per-key list inside a
/// batch result); lists are entered transparently. Only the lists named here are compared as
/// multisets; every other list, nested ones included, stays ordered. Filled from the
/// determinism check of the compatibility suite.
pub const UNORDERED_OPS: &[(Op, &[&str])] = &[];

/// Where two results first differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    /// The path to the first differing value, e.g. `classes[123].super_class`.
    pub path: String,
    /// The two differing values, rendered briefly.
    pub cpp: String,
    pub rust: String,
    /// The outermost list element on the path (the differing result row), as
    /// `(path, C++ row, Rust row)`; `None` when the difference is not inside a list. When a
    /// list is longer on one side, the missing side shows `null`.
    pub row: Option<(String, Value, Value)>,
}

impl Mismatch {
    fn summary(&self) -> String {
        let path = if self.path.is_empty() {
            "<root>"
        } else {
            &self.path
        };
        format!(
            "results differ at {path}: C++ {} vs Rust {}",
            self.cpp, self.rust
        )
    }
}

/// Compares two decoded results of `op`; `None` when they are the same.
pub fn find_mismatch(op: Op, cpp: &Value, rust: &Value) -> Option<Mismatch> {
    find_mismatch_with(UNORDERED_OPS, op, cpp, rust)
}

fn find_mismatch_with(
    unordered: &[(Op, &[&str])],
    op: Op,
    cpp: &Value,
    rust: &Value,
) -> Option<Mismatch> {
    let paths: &[&str] = unordered
        .iter()
        .find(|(o, _)| *o == op)
        .map_or(&[], |(_, paths)| paths);
    let (cpp, rust) = (canonical(cpp, paths, ""), canonical(rust, paths, ""));
    let found = first_diff(&cpp, &rust, "");
    // The oracle must never call two different trees the same (or the other way round).
    debug_assert_eq!(
        found.is_none(),
        cpp == rust,
        "first_diff disagrees with == on:\n{cpp}\nvs\n{rust}"
    );
    found
}

/// Compares two decoded results; `None` when they are the same.
pub fn diff(op: Op, cpp: &Value, rust: &Value) -> Option<String> {
    find_mismatch(op, cpp, rust).map(|m| m.summary())
}

/// Sorts the lists whose path is in `paths`, so that equal multisets compare equal. `at` is the
/// path of `value`.
fn canonical(value: &Value, paths: &[&str], at: &str) -> Value {
    match value {
        Value::Table(fields) => Value::Table(
            fields
                .iter()
                .map(|(name, v)| {
                    let child = if at.is_empty() {
                        name.clone()
                    } else {
                        format!("{at}.{name}")
                    };
                    (name.clone(), canonical(v, paths, &child))
                })
                .collect(),
        ),
        Value::List(items) => {
            let mut items: Vec<Value> = items.iter().map(|v| canonical(v, paths, at)).collect();
            // Only lists of rows (tables) are ever reordered.
            if paths.contains(&at) && items.iter().all(|v| matches!(v, Value::Table(_))) {
                items.sort();
            }
            Value::List(items)
        }
        other => other.clone(),
    }
}

fn brief(value: &Value) -> String {
    match value {
        Value::Scalar(s) => format!("{s:?}"),
        Value::Null => "null".to_owned(),
        Value::List(items) => format!("a list of {}", items.len()),
        Value::Table(_) => "a table".to_owned(),
    }
}

/// The first difference between two trees, in document order. Returns `None` exactly when the
/// trees are equal: differing key sets and differing list lengths are differences, an explicit
/// `Null` is not a missing key, and a trailing `Null` is not a missing element.
fn first_diff(cpp: &Value, rust: &Value, at: &str) -> Option<Mismatch> {
    let mismatch = |path: &str, cpp: String, rust: String| Mismatch {
        path: path.to_owned(),
        cpp,
        rust,
        row: None,
    };
    match (cpp, rust) {
        (Value::Table(a), Value::Table(b)) => {
            let mut names: Vec<&String> = a.keys().chain(b.keys()).collect();
            names.sort();
            names.dedup();
            names.into_iter().find_map(|name| {
                let child = if at.is_empty() {
                    name.clone()
                } else {
                    format!("{at}.{name}")
                };
                match (a.get(name), b.get(name)) {
                    (Some(x), Some(y)) => first_diff(x, y, &child),
                    (x, y) => Some(mismatch(
                        &child,
                        x.map_or("no such key".to_owned(), brief),
                        y.map_or("no such key".to_owned(), brief),
                    )),
                }
            })
        }
        (Value::List(a), Value::List(b)) => {
            let common = a.len().min(b.len());
            for i in 0..common {
                let element = format!("{at}[{i}]");
                if let Some(mut found) = first_diff(&a[i], &b[i], &element) {
                    // Each enclosing list overwrites this, so the outermost row wins.
                    found.row = Some((element, a[i].clone(), b[i].clone()));
                    return Some(found);
                }
            }
            (a.len() != b.len()).then(|| {
                let mut found = mismatch(
                    at,
                    format!("a list of {}", a.len()),
                    format!("a list of {}", b.len()),
                );
                // Show the first extra element, with `null` for the side that has none.
                found.row = Some((
                    format!("{at}[{common}]"),
                    a.get(common).cloned().unwrap_or(Value::Null),
                    b.get(common).cloned().unwrap_or(Value::Null),
                ));
                found
            })
        }
        (a, b) if a == b => None,
        (a, b) => Some(mismatch(at, brief(a), brief(b))),
    }
}

/// Keeps a failure message readable: at most `limit` characters.
fn clip(text: String, limit: usize) -> String {
    match text.char_indices().nth(limit) {
        Some((end, _)) => format!(
            "{}\n... ({} more characters)",
            &text[..end],
            text.len() - end
        ),
        None => text,
    }
}

/// Asserts that the C++ and Rust results of `op` on `query` are the same. On a mismatch it
/// panics with the first differing path, the query, and the differing result row of each side
/// (not the whole results, which can be megabytes).
#[track_caller]
pub fn assert_same(op: Op, query: &[u8], cpp: &[u8], rust: &[u8]) {
    let cpp_value = decode(op, cpp);
    let rust_value = decode(op, rust);
    let (cpp_value, rust_value) = match (cpp_value, rust_value) {
        (Ok(c), Ok(r)) => (c, r),
        (c, r) => panic!(
            "{}: a result could not be decoded\nquery:\n{}\nC++:  {}\nRust: {}",
            op.name(),
            render_query(op, query),
            c.map(|v| clip(v.pretty(), 2000))
                .unwrap_or_else(|e| format!("error: {e}")),
            r.map(|v| clip(v.pretty(), 2000))
                .unwrap_or_else(|e| format!("error: {e}")),
        ),
    };
    if let Some(found) = find_mismatch(op, &cpp_value, &rust_value) {
        let (label, cpp_shown, rust_shown) = match &found.row {
            Some((path, c, r)) => (format!("row {path}"), c.pretty(), r.pretty()),
            None => ("result".to_owned(), cpp_value.pretty(), rust_value.pretty()),
        };
        panic!(
            "{}: {}\nquery:\n{}\n--- C++ ({label}) ---\n{}\n--- Rust ({label}) ---\n{}",
            op.name(),
            found.summary(),
            render_query(op, query),
            clip(cpp_shown, 4000),
            clip(rust_shown, 4000),
        );
    }
}

/// Renders a query for a failure message: JSON through `flatc` for FlatBuffers queries (hex
/// when `flatc` is unavailable or fails), and the decoded input for descriptors and ids.
pub fn render_query(op: Op, query: &[u8]) -> String {
    match op.input_kind() {
        InputKind::Query(root) => {
            query_json(root, query).unwrap_or_else(|why| format!("{} (no JSON: {why})", hex(query)))
        }
        InputKind::Descriptor => format!("{:?}", String::from_utf8_lossy(query)),
        InputKind::Ids | InputKind::Id => {
            let ids: Vec<i64> = query
                .chunks(8)
                .map(|c| i64::from_le_bytes(c.try_into().unwrap_or([0; 8])))
                .collect();
            format!("{ids:?}")
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn schema_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema")
}

fn query_json(root: &str, query: &[u8]) -> Result<String, String> {
    let flatc = schema_dir().join("flatc");
    if !flatc.is_file() {
        return Err("schema/flatc is missing".to_owned());
    }
    let dir = std::env::temp_dir().join(format!(
        "dexkit-diff-{}-{:x}",
        std::process::id(),
        // Distinct per call within a process, so concurrent test threads do not collide.
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let result = run_flatc(&flatc, &dir, root, query);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn run_flatc(flatc: &Path, dir: &Path, root: &str, query: &[u8]) -> Result<String, String> {
    let input = dir.join("query.bin");
    std::fs::write(&input, query).map_err(|e| e.to_string())?;
    let schema = schema_dir().join("fbs/querys.fbs");
    let output = Command::new(flatc)
        .args(["--json", "--strict-json", "--raw-binary", "--root-type"])
        .arg(format!("dexkit.schema.{root}"))
        .arg("-o")
        .arg(dir)
        .arg("-I")
        .arg(schema_dir().join("fbs"))
        .arg(&schema)
        .arg("--")
        .arg(&input)
        .output()
        .map_err(|e| format!("cannot run flatc: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "flatc failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    std::fs::read_to_string(dir.join("query.json")).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn row(id: &str) -> Value {
        Value::Table(BTreeMap::from([(
            "id".to_owned(),
            Value::Scalar(id.to_owned()),
        )]))
    }

    fn holder(rows: Vec<Value>) -> Value {
        Value::Table(BTreeMap::from([("classes".to_owned(), Value::List(rows))]))
    }

    fn list(items: Vec<Value>) -> Value {
        Value::List(items)
    }

    fn table<const N: usize>(fields: [(&str, Value); N]) -> Value {
        Value::Table(
            fields
                .into_iter()
                .map(|(name, v)| (name.to_owned(), v))
                .collect(),
        )
    }

    fn scalar(s: &str) -> Value {
        Value::Scalar(s.to_owned())
    }

    #[test]
    fn lists_are_ordered_unless_the_op_is_unordered() {
        let a = holder(vec![row("1"), row("2")]);
        let b = holder(vec![row("2"), row("1")]);
        assert!(diff(Op::FindClass, &a, &b).is_some());
        let unordered: &[(Op, &[&str])] = &[(Op::FindClass, &["classes"])];
        assert!(find_mismatch_with(unordered, Op::FindClass, &a, &b).is_none());
        // Only the listed op is affected.
        assert!(find_mismatch_with(unordered, Op::FindField, &a, &b).is_some());
        // Lists of scalars are never reordered, even at a listed path.
        let (x, y) = (
            table([("classes", list(vec![scalar("1"), scalar("2")]))]),
            table([("classes", list(vec![scalar("2"), scalar("1")]))]),
        );
        assert!(find_mismatch_with(unordered, Op::FindClass, &x, &y).is_some());
    }

    #[test]
    fn unordered_op_still_detects_nested_order_swap() {
        let unordered: &[(Op, &[&str])] = &[
            (Op::GetParameterAnnotations, &["annotations_array"]),
            (Op::BatchFindClassUsingStrings, &["items", "items.classes"]),
        ];
        let annotation = |name: &str| table([("type_descriptor", scalar(name))]);
        let value = |n: &str| table([("type", scalar("array")), ("value", scalar(n))]);
        let method_row = |id: &str, annotations: Vec<Value>, values: Vec<Value>| {
            table([
                ("id", scalar(id)),
                (
                    "annotations_array",
                    list(vec![table([("annotations", list(annotations))])]),
                ),
                ("values", list(values)),
            ])
        };
        let op = Op::GetParameterAnnotations;
        let a = table([(
            "annotations_array",
            list(vec![
                table([("annotations", list(vec![annotation("A"), annotation("B")]))]),
                table([("annotations", list(vec![annotation("C")]))]),
            ]),
        )]);
        // The listed top-level rows may be swapped...
        let rows_swapped = table([(
            "annotations_array",
            list(vec![
                table([("annotations", list(vec![annotation("C")]))]),
                table([("annotations", list(vec![annotation("A"), annotation("B")]))]),
            ]),
        )]);
        assert!(find_mismatch_with(unordered, op, &a, &rows_swapped).is_none());
        // ...but a swap one level down is a real difference.
        let nested_swapped = table([(
            "annotations_array",
            list(vec![
                table([("annotations", list(vec![annotation("B"), annotation("A")]))]),
                table([("annotations", list(vec![annotation("C")]))]),
            ]),
        )]);
        let found = find_mismatch_with(unordered, op, &a, &nested_swapped).expect("must differ");
        assert!(
            found.path.starts_with("annotations_array["),
            "{}",
            found.path
        );
        assert!(found.path.contains(".annotations["), "{}", found.path);

        // The same for encode-array `values` below top-level rows.
        let op = Op::BatchFindClassUsingStrings;
        let item = |key: &str, classes: Vec<Value>| {
            table([("union_key", scalar(key)), ("classes", list(classes))])
        };
        let class = |id: &str, values: Vec<Value>| method_row(id, vec![annotation("X")], values);
        let a = table([(
            "items",
            list(vec![
                item(
                    "k1",
                    vec![class("1", vec![value("a"), value("b")]), class("2", vec![])],
                ),
                item("k2", vec![class("3", vec![])]),
            ]),
        )]);
        // Items, and the classes inside each item, may be reordered.
        let reordered = table([(
            "items",
            list(vec![
                item("k2", vec![class("3", vec![])]),
                item(
                    "k1",
                    vec![class("2", vec![]), class("1", vec![value("a"), value("b")])],
                ),
            ]),
        )]);
        assert!(find_mismatch_with(unordered, op, &a, &reordered).is_none());
        // Swapped encode-array `values` are not.
        let values_swapped = table([(
            "items",
            list(vec![
                item(
                    "k1",
                    vec![class("1", vec![value("b"), value("a")]), class("2", vec![])],
                ),
                item("k2", vec![class("3", vec![])]),
            ]),
        )]);
        let found = find_mismatch_with(unordered, op, &a, &values_swapped).expect("must differ");
        assert!(found.path.contains(".values["), "{}", found.path);
        // `annotations_array` is not listed for this op, so it stays ordered as well.
        let two = |first: &str, second: &str| {
            table([(
                "items",
                list(vec![item(
                    "k",
                    vec![table([
                        ("id", scalar("1")),
                        (
                            "annotations_array",
                            list(vec![
                                table([("annotations", list(vec![annotation(first)]))]),
                                table([("annotations", list(vec![annotation(second)]))]),
                            ]),
                        ),
                    ])],
                )]),
            )])
        };
        assert!(find_mismatch_with(unordered, op, &two("A", "B"), &two("B", "A")).is_some());
    }

    #[test]
    fn mismatch_names_the_first_differing_path_and_row() {
        let rows = |supers: [&str; 3]| {
            table([(
                "classes",
                list(
                    supers
                        .iter()
                        .enumerate()
                        .map(|(i, s)| {
                            table([("id", scalar(&i.to_string())), ("super_class", scalar(s))])
                        })
                        .collect(),
                ),
            )])
        };
        let found = find_mismatch(
            Op::FindClass,
            &rows(["1", "5", "7"]),
            &rows(["1", "6", "8"]),
        )
        .expect("must differ");
        assert_eq!(found.path, "classes[1].super_class");
        assert_eq!(
            (found.cpp.as_str(), found.rust.as_str()),
            ("\"5\"", "\"6\"")
        );
        let (path, cpp_row, _) = found.row.expect("a row");
        assert_eq!(path, "classes[1]");
        assert!(cpp_row.pretty().contains("\"5\""));
        assert!(diff(
            Op::FindClass,
            &rows(["1", "5", "7"]),
            &rows(["1", "5", "7"])
        )
        .is_none());

        // A list that is longer on one side.
        let short = table([("classes", list(vec![table([("id", scalar("0"))])]))]);
        let long = table([(
            "classes",
            list(vec![
                table([("id", scalar("0"))]),
                table([("id", scalar("1"))]),
            ]),
        )]);
        let found = find_mismatch(Op::FindClass, &short, &long).expect("must differ");
        assert_eq!(found.path, "classes");
        assert_eq!(
            (found.cpp.as_str(), found.rust.as_str()),
            ("a list of 1", "a list of 2")
        );
        let (row, cpp_row, rust_row) = found.row.expect("the first extra element");
        assert_eq!(row, "classes[1]");
        assert_eq!(cpp_row, Value::Null);
        assert!(rust_row.pretty().contains("\"1\""));
    }

    #[test]
    fn mismatch_panic_names_the_query_and_both_trees() {
        // A MethodMeta-free, decodable pair: two non-null scalar lists that differ.
        let encode = |codes: &[u32]| {
            let mut bytes = (codes.len() as u32).to_le_bytes().to_vec();
            for c in codes {
                bytes.extend(c.to_le_bytes());
            }
            bytes
        };
        let result = std::panic::catch_unwind(|| {
            assert_same(
                Op::GetMethodOpCodes,
                &1i64.to_le_bytes(),
                &encode(&[1, 2]),
                &encode(&[1, 3]),
            )
        });
        let message = *result.unwrap_err().downcast::<String>().unwrap();
        assert!(message.contains("GetMethodOpCodes"), "{message}");
        assert!(message.contains("results differ at [1]"), "{message}");
        assert!(message.contains("C++"), "{message}");
        assert!(message.contains("Rust"), "{message}");
        assert!(message.contains("\"3\""), "{message}");
    }

    #[test]
    fn same_results_pass() {
        let bytes = [1, 0, 0, 0, 7, 0, 0, 0];
        assert_same(Op::GetMethodOpCodes, &1i64.to_le_bytes(), &bytes, &bytes);
    }

    #[test]
    fn query_json_falls_back_to_hex_without_panicking() {
        // Not a valid FindClass buffer: flatc rejects it (or is missing); either way no panic.
        let rendered = render_query(Op::FindClass, &[1, 2, 3, 4]);
        assert!(!rendered.is_empty());
    }

    #[test]
    fn trailing_null_list_element_is_a_mismatch() {
        let short = table([("items", list(vec![scalar("x")]))]);
        let padded = table([("items", list(vec![scalar("x"), Value::Null]))]);
        for (a, b) in [(&short, &padded), (&padded, &short)] {
            let found = find_mismatch(Op::FindClass, a, b).expect("must differ");
            assert_eq!(found.path, "items");
            assert_ne!(found.cpp, found.rust);
        }
        // Also at the root, and for an empty list against a list holding only a null.
        assert!(find_mismatch(Op::FindClass, &list(vec![]), &list(vec![Value::Null])).is_some());
        assert!(find_mismatch(Op::GetMethodUsingStrings, &short, &short).is_none());
    }

    #[test]
    fn missing_key_vs_null_is_a_mismatch() {
        let missing = table([("id", scalar("1"))]);
        let explicit = table([("id", scalar("1")), ("source_file", Value::Null)]);
        for (a, b) in [(&missing, &explicit), (&explicit, &missing)] {
            let found = find_mismatch(Op::GetClassData, a, b).expect("must differ");
            assert_eq!(found.path, "source_file");
            assert!(
                found.cpp == "no such key" || found.rust == "no such key",
                "{found:?}"
            );
        }
        // A key present on both sides with Null is the same.
        assert!(find_mismatch(Op::GetClassData, &explicit, &explicit).is_none());
    }

    /// A tiny deterministic generator (xorshift64*), so the property test needs no dependency.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    fn random_value(rng: &mut Rng, depth: u32) -> Value {
        match rng.below(if depth == 0 { 3 } else { 6 }) {
            0 => Value::Null,
            1 | 2 => Value::Scalar(["0", "1", "a"][rng.below(3) as usize].to_owned()),
            3 | 4 => Value::List(
                (0..rng.below(4))
                    .map(|_| random_value(rng, depth - 1))
                    .collect(),
            ),
            _ => Value::Table(
                (0..rng.below(4))
                    .map(|_| {
                        (
                            ["classes", "id", "items"][rng.below(3) as usize].to_owned(),
                            random_value(rng, depth - 1),
                        )
                    })
                    .collect(),
            ),
        }
    }

    /// A copy of `value` with one small change somewhere (or none).
    fn mutate(rng: &mut Rng, value: &Value) -> Value {
        match value {
            Value::List(items) => {
                let mut items = items.clone();
                match rng.below(5) {
                    0 => items.push(Value::Null),
                    1 if !items.is_empty() => {
                        items.pop();
                    }
                    2 if !items.is_empty() => {
                        let i = rng.below(items.len() as u64) as usize;
                        items[i] = mutate(rng, &items[i]);
                    }
                    3 if items.len() > 1 => items.swap(0, 1),
                    _ => {}
                }
                Value::List(items)
            }
            Value::Table(fields) => {
                let mut fields = fields.clone();
                match rng.below(5) {
                    0 => {
                        fields.insert("extra".to_owned(), Value::Null);
                    }
                    1 if !fields.is_empty() => {
                        let key = fields.keys().next().unwrap().clone();
                        fields.remove(&key);
                    }
                    2 if !fields.is_empty() => {
                        let key = fields.keys().nth(rng.below(fields.len() as u64) as usize);
                        let key = key.unwrap().clone();
                        let changed = mutate(rng, &fields[&key]);
                        fields.insert(key, changed);
                    }
                    _ => {}
                }
                Value::Table(fields)
            }
            Value::Scalar(_) if rng.below(2) == 0 => Value::Null,
            other => other.clone(),
        }
    }

    #[test]
    fn find_mismatch_agrees_with_equality_on_random_trees() {
        let unordered: &[(Op, &[&str])] = &[(Op::FindClass, &["classes", "items"])];
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let (mut equal, mut different) = (0, 0);
        for _ in 0..20_000 {
            let a = random_value(&mut rng, 3);
            let b = if rng.below(4) == 0 {
                random_value(&mut rng, 3)
            } else {
                mutate(&mut rng, &a)
            };
            // Ordered comparison: no mismatch exactly when the trees are equal.
            let found = find_mismatch_with(&[], Op::FindClass, &a, &b);
            assert_eq!(found.is_none(), a == b, "{a:?}\nvs\n{b:?}");
            // Path-restricted comparison: no mismatch exactly when the canonical forms are.
            let found = find_mismatch_with(unordered, Op::FindClass, &a, &b);
            let (ca, cb) = (
                canonical(&a, &["classes", "items"], ""),
                canonical(&b, &["classes", "items"], ""),
            );
            assert_eq!(found.is_none(), ca == cb, "{a:?}\nvs\n{b:?}");
            if a == b {
                equal += 1;
            } else {
                different += 1;
            }
        }
        // The generator exercises both outcomes.
        assert!(equal > 1000 && different > 1000, "{equal} / {different}");
    }
}
