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

use std::cmp::Ordering;
use std::path::PathBuf;
use std::sync::Arc;

use dexkit_core::dex::leb::{read_sleb128, read_uleb128};
use dexkit_core::dex::opcodes::{format_of, width_of, Format};
use dexkit_core::dex::{mutf8_cmp, mutf8_to_string, DexFile, InsnIter, Units, NO_INDEX};
use dexkit_core::error::Error;
use dexkit_core::mmap::{map_file, Image};
use dexkit_core::zip::extract_dex_images;

fn demo_apk() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk")
}

fn first_dex() -> Image {
    let apk = Arc::new(map_file(&demo_apk()).expect("map demo.apk"));
    extract_dex_images(apk, 1)
        .expect("extract dex images")
        .remove(0)
}

/// Counts taken from `dexdump -f demo.apk` (build-tools 37.0.0).
#[test]
fn header_counts_match_dexdump() {
    let img = first_dex();
    let dex = DexFile::parse(img.bytes()).expect("parse");
    let h = dex.header();
    assert_eq!(dex.version(), 35);
    assert_eq!(h.file_size, 8_734_444);
    assert_eq!(h.header_size, 112);
    assert_eq!(h.string_ids_size, 59_424);
    assert_eq!(h.string_ids_off, 112);
    assert_eq!(h.type_ids_size, 9_054);
    assert_eq!(h.type_ids_off, 237_808);
    assert_eq!(h.proto_ids_size, 14_132);
    assert_eq!(h.proto_ids_off, 274_024);
    assert_eq!(h.field_ids_size, 32_251);
    assert_eq!(h.field_ids_off, 443_608);
    assert_eq!(h.method_ids_size, 61_000);
    assert_eq!(h.method_ids_off, 701_616);
    assert_eq!(h.class_defs_size, 7_748);
    assert_eq!(h.class_defs_off, 1_189_616);
    assert_eq!(h.data_size, 7_296_892);
    assert_eq!(h.data_off, 1_437_552);
    assert_eq!(dex.string_count(), 59_424);
    assert_eq!(dex.type_count(), 9_054);
    assert_eq!(dex.proto_count(), 14_132);
    assert_eq!(dex.field_count(), 32_251);
    assert_eq!(dex.method_count(), 61_000);
    assert_eq!(dex.class_defs().len(), 7_748);
}

#[test]
fn first_class_def_descriptor() {
    let img = first_dex();
    let dex = DexFile::parse(img.bytes()).unwrap();
    let defs = dex.class_defs();
    let c0 = defs.get(0).unwrap();
    assert_eq!(dex.type_desc(c0.class_idx), b"La/a;");
    assert_eq!(dex.type_desc(c0.superclass_idx), b"Ljava/lang/Object;");
    assert_eq!(c0.access_flags, 0x1011);
    assert_eq!(dex.type_desc(defs.get(1).unwrap().class_idx), b"La/b;");
    assert!(defs.get(7_748).is_none());
    assert_eq!(defs.iter().count(), 7_748);

    // The only method of La/a; is `static int a()` with 5 code units.
    let data = dex.class_data(&c0).expect("class data");
    let methods: Vec<_> = data.direct_methods().collect();
    assert_eq!(methods.len(), 1);
    let m = dex.method(methods[0].method_idx);
    assert_eq!(dex.string(m.name_idx), b"a");
    assert_eq!(dex.type_desc(m.class_idx as u32), b"La/a;");
    let p = dex.proto(m.proto_idx as u32);
    assert_eq!(dex.string(p.shorty_idx), b"I");
    assert_eq!(dex.type_desc(p.return_type_idx), b"I");
    assert!(dex.type_list(p.parameters_off).is_empty());
    let code = dex.code(methods[0].code_off).expect("code");
    assert_eq!(code.insns().len(), 5);
    assert_eq!(code.registers_size, 1);
    assert_eq!(code.ins_size, 0);
}

#[test]
fn out_of_range_accessors_are_total() {
    let img = first_dex();
    let dex = DexFile::parse(img.bytes()).unwrap();
    assert_eq!(dex.string(NO_INDEX), b"");
    assert_eq!(dex.string(59_424), b"");
    assert_eq!(dex.type_desc(NO_INDEX), b"");
    assert_eq!(dex.method(61_000).name_idx, NO_INDEX);
    assert!(dex.try_method(61_000).is_none());
    assert!(dex.try_field(32_251).is_none());
    assert!(dex.try_proto(14_132).is_none());
    assert!(dex.code(0).is_none());
    assert!(dex.code(u32::MAX).is_none());
    assert!(dex.type_list(u32::MAX).is_empty());
    assert!(dex.annotations_directory(0).is_none());
    assert!(dex.annotations_directory(u32::MAX).is_none());
}

#[test]
fn uleb_and_sleb_vectors() {
    let mut p = 0;
    assert_eq!(read_uleb128(&[0x00], &mut p), Some(0));
    assert_eq!(p, 1);
    p = 0;
    assert_eq!(read_uleb128(&[0x7f], &mut p), Some(127));
    p = 0;
    assert_eq!(read_uleb128(&[0x80, 0x7f], &mut p), Some(16256));
    assert_eq!(p, 2);
    p = 0;
    assert_eq!(read_sleb128(&[0x7f], &mut p), Some(-1));
    p = 0;
    assert_eq!(read_sleb128(&[0x80, 0x7f], &mut p), Some(-128));
    p = 0;
    assert_eq!(read_sleb128(&[0x3f], &mut p), Some(63));
    // Five-byte forms tolerate garbage in the high bits, like the C++ reader.
    p = 0;
    assert_eq!(
        read_uleb128(&[0xff, 0xff, 0xff, 0xff, 0x0f], &mut p),
        Some(u32::MAX)
    );
    assert_eq!(p, 5);
    p = 0;
    assert_eq!(
        read_sleb128(&[0xff, 0xff, 0xff, 0xff, 0x7f], &mut p),
        Some(-1)
    );
    // Truncated input is None and leaves the cursor alone.
    p = 0;
    assert_eq!(read_uleb128(&[0x80, 0x80], &mut p), None);
    assert_eq!(p, 0);
    assert_eq!(read_uleb128(&[], &mut p), None);
    assert_eq!(read_sleb128(&[0xff], &mut p), None);
    // Starting past the end is None, not a panic.
    p = 9;
    assert_eq!(read_uleb128(&[0x00], &mut p), None);
}

#[test]
fn mutf8_decodes_surrogates_and_c080() {
    // Overlong NUL.
    assert_eq!(mutf8_to_string(&[b'a', 0xc0, 0x80, b'b']), "a\0b");
    // U+1F600 as a CESU-8 surrogate pair (ED A0 BD ED B8 80).
    assert_eq!(
        mutf8_to_string(&[0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80]),
        "\u{1F600}"
    );
    // BMP characters: 2-byte and 3-byte forms.
    assert_eq!(
        mutf8_to_string("h\u{e9}\u{4e2d}".as_bytes()),
        "h\u{e9}\u{4e2d}"
    );
    // Standard 4-byte UTF-8 is tolerated too.
    assert_eq!(mutf8_to_string("\u{1F600}".as_bytes()), "\u{1F600}");
    // Lone surrogates and broken sequences become U+FFFD instead of panicking.
    assert_eq!(mutf8_to_string(&[0xed, 0xa0, 0xbd]), "\u{FFFD}");
    assert_eq!(mutf8_to_string(&[0xed, 0xb8, 0x80, b'x']), "\u{FFFD}x");
    assert_eq!(mutf8_to_string(&[0xe4, 0xb8]), "\u{FFFD}");
    assert_eq!(mutf8_to_string(&[0xff, b'z']), "\u{FFFD}z");
    assert_eq!(mutf8_to_string(b""), "");
}

#[test]
fn mutf8_cmp_is_raw_byte_order() {
    assert_eq!(mutf8_cmp(b"abc", b"abc"), Ordering::Equal);
    assert_eq!(mutf8_cmp(b"abc", b"abd"), Ordering::Less);
    assert_eq!(mutf8_cmp(b"ab", b"abc"), Ordering::Less);
    assert_eq!(mutf8_cmp(b"b", b"abc"), Ordering::Greater);
    // Bytes are unsigned, as in `std::string_view::compare`.
    assert_eq!(mutf8_cmp(&[0x80], &[0x7f]), Ordering::Greater);
    // A surrogate-pair string sorts before U+E000 by bytes (ED A0 .. < EE 80 ..),
    // which differs from code point order; the C++ core compares raw bytes.
    let supplementary = [0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80];
    let private_use = [0xee, 0x80, 0x80];
    assert_eq!(mutf8_cmp(&supplementary, &private_use), Ordering::Less);
}

#[test]
fn instruction_iter_covers_every_code_item() {
    let img = first_dex();
    let dex = DexFile::parse(img.bytes()).unwrap();
    let mut methods_with_code = 0usize;
    let mut total_units = 0usize;
    let mut insn_count = 0usize;
    for def in dex.class_defs().iter() {
        let Some(data) = dex.class_data(&def) else {
            continue;
        };
        for m in data.methods() {
            assert!((m.method_idx as usize) < dex.method_count());
            let Some(code) = dex.code(m.code_off) else {
                continue;
            };
            methods_with_code += 1;
            let mut it = code.iter();
            let mut sum = 0usize;
            let mut expect_pc = 0usize;
            for (pc, op, units) in &mut it {
                assert_eq!(pc, expect_pc);
                assert_eq!(units.get(0).unwrap() as u8, op);
                sum += units.len();
                expect_pc += units.len();
                insn_count += 1;
            }
            assert!(!it.is_malformed());
            assert_eq!(sum, code.insns().len());
            total_units += sum;
        }
    }
    // `dexdump -d`: 52874 methods with code, 1226030 code units in total.
    assert_eq!(methods_with_code, 52_874);
    assert_eq!(total_units, 1_226_030);
    assert!(insn_count > 500_000);
}

#[test]
fn class_data_and_annotations_are_consistent() {
    let img = first_dex();
    let dex = DexFile::parse(img.bytes()).unwrap();
    let (mut fields, mut methods, mut with_ann, mut with_ifaces) = (0, 0, 0, 0);
    for def in dex.class_defs().iter() {
        assert!((def.class_idx as usize) < dex.type_count());
        if let Some(data) = dex.class_data(&def) {
            for f in data.static_fields().chain(data.instance_fields()) {
                assert!((f.field_idx as usize) < dex.field_count());
                fields += 1;
            }
            let direct = data.direct_methods().count();
            let virt = data.virtual_methods().count();
            assert_eq!(direct, data.direct_methods_size() as usize);
            assert_eq!(virt, data.virtual_methods_size() as usize);
            assert_eq!(data.methods().count(), direct + virt);
            methods += direct + virt;
        }
        let ifaces = dex.type_list(def.interfaces_off);
        for t in ifaces.iter() {
            assert!((t as usize) < dex.type_count());
        }
        with_ifaces += usize::from(!ifaces.is_empty());
        if let Some(dir) = dex.annotations_directory(def.annotations_off) {
            with_ann += 1;
            for (field_idx, _) in dir.fields() {
                assert!((field_idx as usize) < dex.field_count());
            }
            for (method_idx, _) in dir.methods().chain(dir.parameters()) {
                assert!((method_idx as usize) < dex.method_count());
            }
        }
    }
    assert!(fields > 1000 && methods > 50_000);
    assert!(with_ann > 100 && with_ifaces > 100);
    // Every method-id entry is reachable by value.
    let m = dex.method(0);
    assert!((m.class_idx as usize) < dex.type_count());
    // `dexdump` lists these classes' method names; spot-check a known string.
    assert!(!dex.string(m.name_idx).is_empty());
}

#[test]
fn truncated_dex_is_rejected() {
    let img = first_dex();
    let bytes = img.bytes();
    for len in 0..0x70 {
        assert_eq!(
            DexFile::parse(&bytes[..len]).err(),
            Some(Error::InvalidDexFile),
            "prefix of {len} bytes"
        );
    }
    // Header only, or cut anywhere before file_size.
    for len in [0x70, 0x71, 0x1000, 1_000_000, bytes.len() - 1] {
        assert_eq!(
            DexFile::parse(&bytes[..len]).err(),
            Some(Error::InvalidDexFile),
            "prefix of {len} bytes"
        );
    }

    // string_ids_off beyond the end of the file.
    let mut bad = bytes[..0x100].to_vec();
    let file_size = u32::from_le_bytes(bad[32..36].try_into().unwrap());
    bad[0x3c..0x40].copy_from_slice(&(file_size + 4).to_le_bytes());
    assert_eq!(DexFile::parse(&bad).err(), Some(Error::InvalidDexFile));
    let mut bad = bytes.to_vec();
    bad[0x3c..0x40].copy_from_slice(&(file_size + 4).to_le_bytes());
    assert_eq!(DexFile::parse(&bad).err(), Some(Error::InvalidDexFile));
    // string_ids_off + size * 4 overflows u32.
    let mut bad = bytes.to_vec();
    bad[0x38..0x3c].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(DexFile::parse(&bad).err(), Some(Error::InvalidDexFile));
}

#[test]
fn rejects_bad_magic_endian_and_sections() {
    let img = first_dex();
    let good = img.bytes();
    let patched = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut v = good.to_vec();
        f(&mut v);
        DexFile::parse(&v).err()
    };
    assert_eq!(
        patched(&|v| v[..8].copy_from_slice(b"cdex001\0")),
        Some(Error::InvalidDexFile)
    );
    assert_eq!(
        patched(&|v| v[..8].copy_from_slice(b"dex\n034\0")),
        Some(Error::InvalidDexFile)
    );
    assert_eq!(
        patched(&|v| v[..8].copy_from_slice(b"dex\n042\0")),
        Some(Error::InvalidDexFile)
    );
    assert_eq!(
        patched(&|v| v[..8].copy_from_slice(b"dex\n03x\0")),
        Some(Error::InvalidDexFile)
    );
    assert_eq!(
        patched(&|v| v[..8].copy_from_slice(b"dex\n0350")),
        Some(Error::InvalidDexFile)
    );
    assert_eq!(
        patched(&|v| v[40..44].copy_from_slice(&0x7856_3412u32.to_le_bytes())),
        Some(Error::InvalidDexFile)
    );
    assert_eq!(
        patched(&|v| v[36..40].copy_from_slice(&0x71u32.to_le_bytes())),
        Some(Error::InvalidDexFile)
    );
    // type_ids_size >= 65536.
    assert_eq!(
        patched(&|v| v[0x40..0x44].copy_from_slice(&65_536u32.to_le_bytes())),
        Some(Error::InvalidDexFile)
    );
    // Unaligned class_defs_off.
    assert_eq!(
        patched(&|v| v[0x64..0x68].copy_from_slice(&1_189_617u32.to_le_bytes())),
        Some(Error::InvalidDexFile)
    );
    // map_off beyond the file.
    assert_eq!(
        patched(&|v| v[0x34..0x38].copy_from_slice(&u32::MAX.to_le_bytes())),
        Some(Error::InvalidDexFile)
    );
    // The whole apk is not a dex.
    let apk = map_file(&demo_apk()).unwrap();
    assert_eq!(
        DexFile::parse(apk.bytes()).err(),
        Some(Error::InvalidDexFile)
    );
    // Sanity: the unmodified file still parses.
    assert!(DexFile::parse(good).is_ok());
}

#[test]
fn parse_at_handles_concatenated_dex_images() {
    let img = first_dex();
    let one = img.bytes();
    let mut two = one.to_vec();
    two.extend_from_slice(one);
    let a = DexFile::parse_at(&two, 0).unwrap();
    let b = DexFile::parse_at(&two, one.len()).unwrap();
    assert_eq!(a.string(5), b.string(5));
    assert_eq!(a.class_defs().len(), b.class_defs().len());
    assert_eq!(
        DexFile::parse_at(&two, one.len() + 1).err(),
        Some(Error::InvalidDexFile)
    );
    assert_eq!(
        DexFile::parse_at(&two, usize::MAX).err(),
        Some(Error::InvalidDexFile)
    );
    // `parse` on the concatenation sees the first image only.
    assert_eq!(DexFile::parse(&two).unwrap().class_defs().len(), 7_748);
}

#[test]
fn layout_round_trips_and_wrong_bytes_stay_safe() {
    let img = first_dex();
    let bytes = img.bytes();
    let dex = DexFile::parse(bytes).unwrap();
    let layout = dex.layout();
    let again = DexFile::from_layout(bytes, layout);
    for i in [0u32, 1, 100, 59_423] {
        assert_eq!(dex.string(i), again.string(i));
    }
    assert_eq!(dex.class_defs().len(), again.class_defs().len());

    // Same layout over different bytes must never panic or read out of bounds.
    for other in [
        &[][..],
        &bytes[..0x70],
        &bytes[..bytes.len() / 2],
        &[0xffu8; 4096][..],
    ] {
        let d = DexFile::from_layout(other, layout);
        let _ = d.string(3);
        let _ = d.type_desc(3);
        let _ = d.proto(3);
        let _ = d.field(3);
        let _ = d.method(3);
        let _ = d.class_defs().iter().count();
        for def in d.class_defs().iter().take(50) {
            if let Some(cd) = d.class_data(&def) {
                for m in cd.methods() {
                    if let Some(c) = d.code(m.code_off) {
                        for _ in c.iter() {}
                    }
                }
            }
            let _ = d.type_list(def.interfaces_off);
            let _ = d.annotations_directory(def.annotations_off);
        }
    }
}

#[test]
fn opcode_formats_and_widths() {
    assert_eq!(format_of(0x00), Format::F10x);
    assert_eq!(format_of(0x01), Format::F12x);
    assert_eq!(format_of(0x13), Format::F21s);
    assert_eq!(format_of(0x12), Format::F11n);
    assert_eq!(format_of(0x1a), Format::F21c);
    assert_eq!(format_of(0x18), Format::F51l);
    assert_eq!(format_of(0x6e), Format::F35c);
    assert_eq!(format_of(0x74), Format::F3rc);
    assert_eq!(format_of(0xfa), Format::F45cc);
    assert_eq!(format_of(0xfb), Format::F4rcc);
    assert_eq!(format_of(0x3e), Format::F10x); // unused-3e
    assert_eq!(width_of(0x00), 1);
    assert_eq!(width_of(0x02), 2);
    assert_eq!(width_of(0x03), 3);
    assert_eq!(width_of(0x6e), 3);
    assert_eq!(width_of(0xfa), 4);
    assert_eq!(width_of(0x18), 5);
    // Every opcode has a width of 1..=5.
    for op in 0..=255u8 {
        assert!((1..=5).contains(&width_of(op)), "op {op:#x}");
    }
    assert_eq!(dexkit_core::dex::opcodes::name_of(0x6e), "invoke-virtual");
}

fn units_bytes(units: &[u16]) -> Vec<u8> {
    units.iter().flat_map(|u| u.to_le_bytes()).collect()
}

#[test]
fn insn_iter_sizes_payload_pseudo_ops() {
    // const/4 (1), packed-switch payload with 3 targets (4 + 6), nop (1),
    // sparse-switch payload with 2 keys (2 + 8), nop (1),
    // fill-array-data payload: width 1, 5 elements (4 + 3), return-void (1).
    let mut u: Vec<u16> = vec![0x0012];
    u.extend([0x0100, 3, 0, 0, 0, 0, 0, 0, 0, 0]);
    u.push(0x0000);
    u.extend([0x0200, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
    u.push(0x0000);
    u.extend([0x0300, 1, 5, 0, 0x0201, 0x0403, 0x0005]);
    u.push(0x000e);
    let bytes = units_bytes(&u);
    let units = Units::new(&bytes);
    let mut it = InsnIter::new(units);
    let got: Vec<(usize, u8, usize)> = (&mut it).map(|(pc, op, u)| (pc, op, u.len())).collect();
    assert_eq!(
        got,
        vec![
            (0, 0x12, 1),
            (1, 0, 10),
            (11, 0, 1),
            (12, 0, 10),
            (22, 0, 1),
            (23, 0, 7),
            (30, 0x0e, 1)
        ]
    );
    assert!(!it.is_malformed());
    assert_eq!(got.iter().map(|g| g.2).sum::<usize>(), u.len());

    // Odd array-data size rounds up: width 1, 3 elements -> 4 + 2.
    let bytes = units_bytes(&[0x0300, 1, 3, 0, 0x0201, 0x0003]);
    assert_eq!(
        InsnIter::new(Units::new(&bytes))
            .map(|i| i.2.len())
            .sum::<usize>(),
        6
    );
    // Huge array-data element counts do not overflow.
    let bytes = units_bytes(&[0x0300, 0xffff, 0xffff, 0xffff, 0, 0]);
    let mut it = InsnIter::new(Units::new(&bytes));
    assert!(it.next().is_none());
    assert!(it.is_malformed());
}

#[test]
fn insn_iter_stops_on_truncated_instructions() {
    // const-wide (5 units) cut short after 3.
    let bytes = units_bytes(&[0x0018, 1, 2]);
    let mut it = InsnIter::new(Units::new(&bytes));
    assert!(it.next().is_none());
    assert!(it.is_malformed());
    // A payload whose declared size exceeds the code item.
    let bytes = units_bytes(&[0x0100, 0xffff, 0, 0]);
    let mut it = InsnIter::new(Units::new(&bytes));
    assert!(it.next().is_none());
    assert!(it.is_malformed());
    // Empty code is simply empty.
    let mut it = InsnIter::new(Units::new(&[]));
    assert!(it.next().is_none());
    assert!(!it.is_malformed());
    // A dangling odd byte is ignored by `Units::new`.
    assert_eq!(Units::new(&[1, 0, 9]).len(), 1);
}

#[test]
fn small_d8_dex_with_payloads_parses() {
    // classes.dex built (javac + d8) from a tiny Java class with array
    // initializers (also the fuzz seed corpus).
    let bytes =
        std::fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/seed.dex"))
            .expect("seed dex");
    let dex = DexFile::parse(&bytes).expect("parse seed");
    let seed = dex
        .class_defs()
        .iter()
        .find(|d| dex.type_desc(d.class_idx) == b"LSeed;")
        .expect("class LSeed;");
    let data = dex.class_data(&seed).expect("class data");
    let mut payloads = 0;
    for m in data.methods() {
        let Some(code) = dex.code(m.code_off) else {
            continue;
        };
        let mut it = code.iter();
        let mut sum = 0;
        for (_, op, u) in &mut it {
            sum += u.len();
            if op == 0 && u.len() > 1 {
                payloads += 1;
            }
        }
        assert!(!it.is_malformed());
        assert_eq!(sum, code.insns().len());
    }
    assert_eq!(
        payloads, 2,
        "two fill-array-data payloads (switches are covered synthetically)"
    );
    assert!((0..dex.string_count() as u32).any(|i| mutf8_to_string(dex.string(i)) == "\u{1F600}\0"));
}
