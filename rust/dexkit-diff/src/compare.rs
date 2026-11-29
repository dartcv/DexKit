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

/// Operations whose result order is not deterministic in the C++ core. For these, every list of
/// tables (result rows) is compared as a multiset; lists of scalars stay ordered. Filled from the
/// determinism check of the compatibility suite.
pub const UNORDERED_OPS: &[Op] = &[];

/// Compares two decoded results; `None` when they are the same.
pub fn diff(op: Op, cpp: &Value, rust: &Value) -> Option<String> {
    if UNORDERED_OPS.contains(&op) {
        let (cpp, rust) = (canonical(cpp), canonical(rust));
        (cpp != rust).then(|| "results differ (lists of tables compared as multisets)".to_owned())
    } else {
        (cpp != rust).then(|| "results differ".to_owned())
    }
}

/// Sorts every list of tables, recursively, so that equal multisets compare equal.
fn canonical(value: &Value) -> Value {
    match value {
        Value::Table(fields) => Value::Table(
            fields
                .iter()
                .map(|(name, v)| (name.clone(), canonical(v)))
                .collect(),
        ),
        Value::List(items) => {
            let mut items: Vec<Value> = items.iter().map(canonical).collect();
            if items.iter().all(|v| matches!(v, Value::Table(_))) {
                items.sort();
            }
            Value::List(items)
        }
        other => other.clone(),
    }
}

/// Asserts that the C++ and Rust results of `op` on `query` are the same, panicking with the
/// query and both decoded trees otherwise.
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
            c.map(|v| v.pretty())
                .unwrap_or_else(|e| format!("error: {e}")),
            r.map(|v| v.pretty())
                .unwrap_or_else(|e| format!("error: {e}")),
        ),
    };
    if let Some(why) = diff(op, &cpp_value, &rust_value) {
        panic!(
            "{}: {why}\nquery:\n{}\n--- C++ ---\n{}\n--- Rust ---\n{}",
            op.name(),
            render_query(op, query),
            cpp_value.pretty(),
            rust_value.pretty(),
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

    #[test]
    fn lists_are_ordered_unless_the_op_is_unordered() {
        let a = holder(vec![row("1"), row("2")]);
        let b = holder(vec![row("2"), row("1")]);
        assert!(diff(Op::FindClass, &a, &b).is_some());
        assert_eq!(canonical(&a), canonical(&b));
        assert_ne!(
            canonical(&Value::List(vec![
                Value::Scalar("1".into()),
                Value::Scalar("2".into())
            ])),
            canonical(&Value::List(vec![
                Value::Scalar("2".into()),
                Value::Scalar("1".into())
            ])),
        );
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
        assert!(message.contains("[1]"), "{message}");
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
}
