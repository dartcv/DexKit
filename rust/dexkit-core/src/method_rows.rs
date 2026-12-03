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

//! Results of many methods: the `MethodMetaArrayHolder` of the find queries and the method list
//! getters.
//!
//! [`MethodRows`] writes the buffer front to back in one go, where a `FlatBufferBuilder` moves
//! what it has whenever it grows, builds the vtable of every row to find that it has it, and
//! copies descriptors and parameter lists that were put together elsewhere. Readers cannot tell
//! the difference: the layout is
//!
//! ```text
//! root offset | vtable of the holder | holder | the vector of rows | vtable of a row | rows
//! ```
//!
//! with a row being its table, its descriptor and its parameter types. All fields are written,
//! also those that have the default value.

use crate::dex_item::DexItem;
use crate::dexkit::Dexes;
use crate::results::{java_method_modifiers, method_origin};

/// What a FlatBuffer may hold: 2 GiB.
const MAX_BYTES: usize = i32::MAX as usize;
/// `VT_METHODS` of a `MethodMetaArrayHolder`: the only field, right after the vtable offset.
const HOLDER_VTABLE: [u16; 3] = [6, 8, 4];
/// Fields of a `MethodMeta`, in the order of the schema.
const FIELDS: usize = 8;
/// A `MethodMeta`: the vtable offset and its fields, of four bytes each.
const ROW_BYTES: usize = 4 + 4 * FIELDS;
/// Where the first element of the vector of rows is: after the root offset, the vtable of the
/// holder (padded), the holder and the length.
const ROWS_AT: usize = 4 + 8 + 8 + 4;

/// A `MethodMetaArrayHolder` being written.
pub(crate) struct MethodRows {
    buf: Vec<u8>,
    /// Rows there is space for.
    space: usize,
    /// Rows written.
    len: usize,
    /// The vtable all rows share.
    vtable: usize,
}

/// A row in the buffer.
#[derive(Clone, Copy)]
pub(crate) struct Row {
    /// Where its table begins.
    at: u32,
}

fn put(buf: &mut Vec<u8>, n: u32) {
    buf.extend_from_slice(&n.to_le_bytes());
}

fn set(buf: &mut [u8], at: usize, n: u32) {
    buf[at..at + 4].copy_from_slice(&n.to_le_bytes());
}

/// What [`MethodRows::new`] reserves for `space` rows whose vector of offsets takes `vector`
/// bytes: about 128 bytes a row, and the buffer grows if a row takes more. Where that would be
/// more than a buffer may hold, or would wrap (on 32-bit targets from 2^25 rows), only the part
/// before the rows; the buffer then grows as the rows come, and fails like a `FlatBufferBuilder`
/// once it passes 2 GiB.
fn reserved(space: usize, vector: usize) -> usize {
    let head = ROWS_AT + vector + 4 + 2 * FIELDS;
    space
        .checked_mul(128)
        .and_then(|rows| rows.checked_add(head))
        .filter(|&n| n <= MAX_BYTES)
        .unwrap_or(head)
}

impl MethodRows {
    /// For up to `space` rows.
    pub(crate) fn new(space: usize) -> Self {
        let vector = space.checked_mul(4).filter(|&n| n < MAX_BYTES);
        let vector = vector.expect("cannot grow buffer beyond 2 gigabytes");
        let mut buf = Vec::with_capacity(reserved(space, vector));
        put(&mut buf, 12);
        for n in HOLDER_VTABLE {
            buf.extend_from_slice(&n.to_le_bytes());
        }
        buf.extend_from_slice(&[0; 2]);
        // The holder: its vtable is 8 bytes before, its vector right behind.
        put(&mut buf, 8);
        put(&mut buf, 4);
        // The number of rows, set at the end, and the rows.
        buf.resize(ROWS_AT + vector, 0);
        let vtable = buf.len();
        for n in [4 + 2 * FIELDS, ROW_BYTES] {
            buf.extend_from_slice(&(n as u16).to_le_bytes());
        }
        for field in 0..FIELDS {
            buf.extend_from_slice(&((4 + 4 * field) as u16).to_le_bytes());
        }
        MethodRows {
            buf,
            space,
            len: 0,
            vtable,
        }
    }

    /// Adds a row, if there is space for it. `false`: there is none.
    fn begin_row(&mut self) -> Option<Row> {
        if self.len == self.space {
            debug_assert!(false, "more rows than announced");
            return None;
        }
        let at = self.buf.len();
        assert!(at <= MAX_BYTES, "cannot grow buffer beyond 2 gigabytes");
        set(
            &mut self.buf,
            ROWS_AT + 4 * self.len,
            (at - (ROWS_AT + 4 * self.len)) as u32,
        );
        self.len += 1;
        Some(Row { at: at as u32 })
    }

    /// The table of the row at `at`, with the descriptor right behind it; the offset of the
    /// parameter types is set later.
    fn put_table(&mut self, at: usize, fields: [u32; 5], return_type: u32) {
        let [id, dex_id, class_id, modifiers, access_flags] = fields;
        let words = [
            (at - self.vtable) as u32,
            id,
            dex_id,
            class_id,
            modifiers,
            access_flags,
            // From this field to the end of the table.
            12,
            return_type,
            0,
        ];
        let mut table = [0; ROW_BYTES];
        for (bytes, word) in table.as_chunks_mut().0.iter_mut().zip(words) {
            *bytes = word.to_le_bytes();
        }
        self.buf.extend_from_slice(&table);
    }

    /// Ends the descriptor that began at `at` and aligns what follows.
    fn end_string(&mut self, at: usize) {
        let len = self.buf.len() - at - 4;
        set(&mut self.buf, at, len as u32);
        // The terminating zero, and up to three more to a multiple of four.
        let zeros = 4 - len % 4;
        self.buf.extend_from_slice(&[0; 4][..zeros]);
    }

    /// The vector of `count` parameter types, the last field of the table at `at`.
    fn put_types(&mut self, at: usize, count: usize, types: impl Iterator<Item = u32>) {
        let field = at + ROW_BYTES - 4;
        let offset = self.buf.len() - field;
        set(&mut self.buf, field, offset as u32);
        put(&mut self.buf, count as u32);
        for t in types {
            put(&mut self.buf, t);
        }
    }

    /// `MethodBean::CreateMethodMeta` of `GetMethodBean(method_idx)`, see
    /// [`method_meta`](crate::results::method_meta).
    pub(crate) fn push(&mut self, dexes: &Dexes, item: &DexItem, method_idx: u32) -> Option<Row> {
        let (item, idx) = method_origin(dexes, item, method_idx);
        self.push_here(item, idx)
    }

    /// `GetMethodBean` without the cross-dex redirect.
    fn push_here(&mut self, item: &DexItem, idx: u32) -> Option<Row> {
        let dex = item.dex();
        let parts = dex.try_method(idx).and_then(|method| {
            let proto = dex.try_proto(u32::from(method.proto_idx))?;
            Some((method, proto))
        });
        let Some((method, proto)) = parts else {
            return self.push_default();
        };
        let row = self.begin_row()?;
        let at = row.at as usize;
        let flags = item.method_access_flags(idx);
        let fields = [
            idx,
            u32::from(item.id()),
            u32::from(method.class_idx),
            java_method_modifiers(flags),
            flags,
        ];
        self.put_table(at, fields, proto.return_type_idx);
        let descriptor = self.buf.len();
        put(&mut self.buf, 0);
        let types = item.proto_parameters(u32::from(method.proto_idx));
        item.put_method_descriptor(&mut self.buf, &method, &proto, types);
        self.end_string(descriptor);
        self.put_types(at, types.len(), types.iter().map(u32::from));
        Some(row)
    }

    /// The `MethodMeta` of an id that is not in the dex (`MethodBean` defaults).
    pub(crate) fn push_default(&mut self) -> Option<Row> {
        let row = self.begin_row()?;
        let at = row.at as usize;
        self.put_table(at, [u32::MAX, u32::MAX, u32::MAX, 0, 0], u32::MAX);
        let descriptor = self.buf.len();
        put(&mut self.buf, 0);
        self.end_string(descriptor);
        self.put_types(at, 0, std::iter::empty());
        Some(row)
    }

    /// The descriptor of a row.
    pub(crate) fn descriptor(&self, row: Row) -> &[u8] {
        let at = row.at as usize + ROW_BYTES;
        let len = u32::from_le_bytes([
            self.buf[at],
            self.buf[at + 1],
            self.buf[at + 2],
            self.buf[at + 3],
        ]);
        &self.buf[at + 4..at + 4 + len as usize]
    }

    /// Takes the last row back.
    pub(crate) fn pop(&mut self, row: Row) {
        self.buf.truncate(row.at as usize);
        self.len -= 1;
    }

    /// The finished buffer.
    pub(crate) fn finish(mut self) -> Vec<u8> {
        assert!(
            self.buf.len() <= MAX_BYTES,
            "cannot grow buffer beyond 2 gigabytes"
        );
        set(&mut self.buf, ROWS_AT - 4, self.len as u32);
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dexkit::DexKit;
    use crate::results::{default_method_meta, method_meta};
    use crate::schema::{MethodMetaArrayHolder, MethodMetaArrayHolderArgs};
    use crate::xref::K_CROSS_REF_AGGREGATE_FLAGS;
    use flatbuffers::{root, FlatBufferBuilder};
    use std::path::PathBuf;

    /// What [`MethodRows`] replaces; `None` is an id that is not in the dex.
    fn built(dexes: &Dexes, rows: &[(u16, Option<u32>)]) -> Vec<u8> {
        let mut b = FlatBufferBuilder::new();
        let metas: Vec<_> = rows
            .iter()
            .map(|&(dex, idx)| match idx {
                Some(idx) => method_meta(&mut b, dexes, dexes.dex_item(dex).unwrap(), idx),
                None => default_method_meta(&mut b),
            })
            .collect();
        let methods = Some(b.create_vector(&metas));
        let holder = MethodMetaArrayHolder::create(&mut b, &MethodMetaArrayHolderArgs { methods });
        b.finish(holder, None);
        b.finished_data().to_vec()
    }

    #[test]
    fn reserves_no_more_than_a_buffer_may_hold() {
        let head = |space: usize| ROWS_AT + 4 * space + 4 + 2 * FIELDS;
        assert_eq!(reserved(10, 4 * 10), head(10) + 1280);
        // 2^25 rows: 128 * 2^25 is 2^32, which wraps to 0 on 32-bit targets.
        let space = 1 << 25;
        assert_eq!(reserved(space, 4 * space), head(space));
        // The largest vector `new` accepts.
        let space = MAX_BYTES / 4 - 1;
        assert_eq!(reserved(space, 4 * space), head(space));
        // A product that wraps on every target.
        assert_eq!(reserved(usize::MAX / 64, 0), head(0));
    }

    #[test]
    fn reads_like_what_a_builder_makes() {
        for apk in [
            "../../dexkit/apk/demo.apk",
            "../dexkit-diff/fixtures/multidex/multidex.apk",
        ] {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(apk);
            let kit = DexKit::open(&path, 0).expect("opens");
            let guard = kit.enter_query(K_CROSS_REF_AGGREGATE_FLAGS);
            let dexes = guard.dexes();
            let mut wanted = vec![(0, None)];
            for item in dexes.items() {
                let count = item.dex().method_count() as u32;
                // One idx too many, which is not in the dex.
                wanted.extend((0..=count).map(|idx| (item.id(), Some(idx))));
            }
            // Space for more rows than there are, and rows that are taken back.
            for (space, drop_every) in [(wanted.len(), 0), (wanted.len() + 9, 0), (9_999, 7)] {
                let mut rows = MethodRows::new(space.max(wanted.len()));
                let mut kept = vec![];
                for (i, &(dex, idx)) in wanted.iter().enumerate() {
                    let row = match idx {
                        Some(idx) => rows.push(dexes, dexes.dex_item(dex).unwrap(), idx),
                        None => rows.push_default(),
                    };
                    let row = row.expect("there is space");
                    if drop_every != 0 && i % drop_every == 0 {
                        rows.pop(row);
                    } else {
                        kept.push((dex, idx));
                    }
                }
                let got = rows.finish();
                let want = built(dexes, &kept);
                // The verifier also checks alignment, which depends on where the buffer is.
                let got = root::<MethodMetaArrayHolder>(&got).expect("verifies");
                let want = root::<MethodMetaArrayHolder>(&want).expect("verifies");
                assert_eq!(format!("{got:?}"), format!("{want:?}"));
                assert_eq!(got.methods().unwrap().len(), kept.len());
            }
            let empty = MethodRows::new(0).finish();
            let empty = root::<MethodMetaArrayHolder>(&empty).expect("verifies");
            assert!(empty.methods().unwrap().is_empty());
        }
    }
}
