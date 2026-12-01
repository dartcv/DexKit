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

//! Row counts and hashes of results, computed straight from the result bytes: a result of a large
//! APK can be too large to decode it, and the two cores lay out equal results differently.

use dexkit_diff::Op;

/// FNV-1a, 64 bit, fed piece by piece.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hash(pub u64);

impl Hash {
    pub fn new() -> Hash {
        Hash(0xcbf2_9ce4_8422_2325)
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
        }
    }

    pub fn number(&mut self, n: u64) {
        self.bytes(&n.to_le_bytes());
    }

    /// Bytes of which another piece may follow.
    pub fn block(&mut self, bytes: &[u8]) {
        self.number(bytes.len() as u64);
        self.bytes(bytes);
    }
}

#[derive(Clone, Copy)]
enum Kind {
    U32,
    Str,
    I32s,
}
use Kind::*;

/// The fields of `ClassMeta`, `MethodMeta` and `FieldMeta`, as `schema/fbs/results.fbs` has them.
const CLASS: &[Kind] = &[U32, U32, Str, U32, U32, Str, U32, I32s, I32s, I32s];
const METHOD: &[Kind] = &[U32, U32, U32, U32, U32, Str, U32, I32s];
const FIELD: &[Kind] = &[U32, U32, U32, U32, U32, Str, U32];

/// Adds a result of `op` to `hash`. Returns its rows; for a batch, the rows of the group with the
/// fewest as well.
pub fn digest(op: Op, result: &[u8], hash: &mut Hash) -> Result<(u64, u64), String> {
    let buf = Buffer(result);
    let found = match op {
        Op::FindClass => buf.holder(CLASS, hash),
        Op::FindField => buf.holder(FIELD, hash),
        Op::FindMethod
        | Op::GetCallMethods
        | Op::GetInvokeMethods
        | Op::FieldGetMethods
        | Op::FieldPutMethods => buf.holder(METHOD, hash),
        Op::BatchFindClassUsingStrings => buf.batch(CLASS, hash),
        Op::BatchFindMethodUsingStrings => buf.batch(METHOD, hash),
        _ => return Err(format!("{}: no digest", op.name())),
    };
    found.ok_or_else(|| format!("{}: malformed result", op.name()))
}

/// A FlatBuffers buffer, read with bounds checks. `None` is out of bounds.
struct Buffer<'a>(&'a [u8]);

impl<'a> Buffer<'a> {
    fn slice(&self, at: usize, len: usize) -> Option<&'a [u8]> {
        self.0.get(at..at.checked_add(len)?)
    }

    fn u32(&self, at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.slice(at, 4)?.try_into().ok()?))
    }

    fn u16(&self, at: usize) -> Option<usize> {
        let bytes = self.slice(at, 2)?.try_into().ok()?;
        Some(usize::from(u16::from_le_bytes(bytes)))
    }

    /// What the offset at `at` points to.
    fn follow(&self, at: usize) -> Option<usize> {
        at.checked_add(self.u32(at)? as usize)
    }

    /// Where field `i` of the table at `table` is; `Some(None)` if it is not there.
    fn field(&self, table: usize, i: usize) -> Option<Option<usize>> {
        let offset = self.u32(table)? as i32;
        let vtable = usize::try_from(table as i64 - i64::from(offset)).ok()?;
        let entry = 4 + 2 * i;
        if entry + 2 > self.u16(vtable)? {
            return Some(None);
        }
        let at = self.u16(vtable + entry)?;
        Some((at != 0).then_some(table + at))
    }

    /// The elements of the vector in field `i`, as `(position, count)`.
    fn vector(&self, table: usize, i: usize) -> Option<(usize, usize)> {
        match self.field(table, i)? {
            None => Some((0, 0)),
            Some(at) => {
                let at = self.follow(at)?;
                Some((at + 4, self.u32(at)? as usize))
            }
        }
    }

    fn row(&self, table: usize, fields: &[Kind], hash: &mut Hash) -> Option<()> {
        for (i, kind) in fields.iter().enumerate() {
            match kind {
                U32 => {
                    let at = self.field(table, i)?;
                    hash.number(match at {
                        Some(at) => u64::from(self.u32(at)?),
                        None => 0,
                    });
                }
                // An absent one is like an empty one, as in `dexkit_diff::normalize` for vectors.
                Str => {
                    let (at, len) = self.vector(table, i)?;
                    hash.block(self.slice(at, len)?);
                }
                I32s => {
                    let (at, len) = self.vector(table, i)?;
                    hash.block(self.slice(at, len.checked_mul(4)?)?);
                }
            }
        }
        Some(())
    }

    /// The tables in field `i`.
    fn tables(
        &self,
        table: usize,
        i: usize,
        mut each: impl FnMut(usize) -> Option<()>,
    ) -> Option<usize> {
        let (at, len) = self.vector(table, i)?;
        for k in 0..len {
            each(self.follow(at + 4 * k)?)?;
        }
        Some(len)
    }

    fn holder(&self, fields: &[Kind], hash: &mut Hash) -> Option<(u64, u64)> {
        let rows = self.tables(self.follow(0)?, 0, |row| self.row(row, fields, hash))?;
        hash.number(rows as u64);
        Some((rows as u64, rows as u64))
    }

    fn batch(&self, fields: &[Kind], hash: &mut Hash) -> Option<(u64, u64)> {
        let (mut total, mut fewest) = (0, u64::MAX);
        let groups = self.tables(self.follow(0)?, 0, |group| {
            let (at, len) = self.vector(group, 0)?;
            hash.block(self.slice(at, len)?);
            let rows = self.tables(group, 1, |row| self.row(row, fields, hash))? as u64;
            hash.number(rows);
            total += rows;
            fewest = fewest.min(rows);
            Some(())
        })?;
        hash.number(groups as u64);
        Some((total, if groups == 0 { 0 } else { fewest }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dexkit_diff::gen::spec::{Class, Group, Root, Scope, Spec, Str};
    use dexkit_diff::{multidex_apk, Backend, CppBackend, RustBackend};

    fn ask(root: Root) -> (Op, Vec<u8>) {
        let spec = Spec {
            scope: Scope::default(),
            root,
            force_defaults: false,
            warm: false,
        };
        (spec.op(), spec.encode().0)
    }

    fn of(op: Op, result: &[u8]) -> (Hash, (u64, u64)) {
        let mut hash = Hash::new();
        let rows = digest(op, result, &mut hash).unwrap();
        (hash, rows)
    }

    /// Both cores, and the decoder of `dexkit-diff`, see the same; a changed result differs.
    #[test]
    fn digests_are_about_the_rows() {
        let (cpp, rust) = (
            CppBackend::open(multidex_apk()),
            RustBackend::open(multidex_apk()),
        );
        let contains = |text: &str| Str::new(text, dexkit_core::schema::StringMatchType::Contains);
        let class = Class {
            name: Some(contains("")),
            ..Default::default()
        };
        let group = |key: &str, text: &str| Group {
            key: key.to_owned(),
            strings: vec![contains(text)],
        };
        let queries = [
            ask(Root::Class(Some(class))),
            ask(Root::Class(None)),
            ask(Root::Method(None)),
            ask(Root::Field(None)),
            ask(Root::BatchClass(vec![
                group("a", "e"),
                group("b", "no such text"),
            ])),
            ask(Root::BatchMethod(vec![group("a", "e")])),
        ];
        for (op, query) in queries {
            let (a, b) = (cpp.query(op, &query), rust.query(op, &query));
            let (hash, (rows, fewest)) = of(op, &a);
            assert_eq!((hash, (rows, fewest)), of(op, &b), "{op:?}");
            let decoded = format!("{:?}", dexkit_diff::normalize::decode(op, &b).unwrap());
            let shown = decoded.matches("\"dex_descriptor\"").count() as u64;
            assert_eq!(rows, shown, "{op:?}");
            assert!(rows > 0 && fewest <= rows, "{op:?}");
            // Change a letter of a descriptor.
            let mut other = b.clone();
            let at = other.windows(2).position(|w| w == b";\0" || w == b"->");
            let at = at.expect("a descriptor");
            other[at] ^= 1;
            assert_ne!(hash, of(op, &other).0, "{op:?}");
            // A cut result is an error, not a panic.
            for len in 0..a.len().min(200) {
                assert!(digest(op, &a[..len], &mut Hash::new()).is_err());
            }
        }
        let two = [group("a", "e"), group("b", "no such text")];
        let (op, query) = ask(Root::BatchClass(two.to_vec()));
        assert_eq!(of(op, &rust.query(op, &query)).1 .1, 0);
    }
}
