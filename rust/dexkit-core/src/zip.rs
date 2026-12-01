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

//! Read-only zip reader ported from `zip_archive.h`: EOCD scan, ZIP64 EOCD,
//! central directory and local header offsets, all bounds-checked.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use flate2::{Decompress, FlushDecompress, Status};

use crate::error::{Error, Result};
use crate::mmap::Image;

const SIG_LOCAL_FILE: u32 = 0x04034B50;
const SIG_CFR: u32 = 0x02014B50;
const SIG_EOCD: u32 = 0x06054B50;
const SIG_ZIP64_LOC: u32 = 0x07064B50;
const SIG_ZIP64_EOCD: u32 = 0x06064B50;

const LFH_LEN: usize = 30;
const CFR_LEN: usize = 46;
const EOCD_LEN: usize = 22;
const ZIP64_LOC_LEN: usize = 20;
const ZIP64_EOCD_LEN: usize = 56;

const SIG_DATA_DESC: u32 = 0x08074B50;

const COMP_STORE: u16 = 0;
const COMP_DEFLATE: u16 = 8;
const FLAG_ENCRYPTED: u16 = 1;
const FLAG_HAS_DATA_DESC: u16 = 0x0008;
/// A deflate stream cannot expand by more than this factor.
const MAX_DEFLATE_RATIO: u64 = 1032;
/// Largest buffer reserved up front for an inflated entry.
const MAX_PREALLOC: usize = 64 << 20;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

#[derive(Clone, Copy)]
struct EntryMeta<'a> {
    name: &'a [u8],
    method: u16,
    flags: u16,
    comp_size: u64,
    uncomp_size: u64,
    data_offset: u64,
    zip64: bool,
}

/// A parsed zip file borrowing its bytes.
pub struct ZipArchive<'a> {
    bytes: &'a [u8],
    entries: Vec<EntryMeta<'a>>,
    /// Name to index of the last entry with that name (like the C++ map).
    index: HashMap<&'a [u8], usize>,
}

/// One central-directory entry. Cheap to copy; independent of the archive borrow.
#[derive(Clone, Copy)]
pub struct ZipEntry<'a> {
    bytes: &'a [u8],
    meta: EntryMeta<'a>,
}

impl<'a> ZipArchive<'a> {
    /// Open an archive like the C++ `ZipArchive::Open`: trust the central
    /// directory when it yields entries, otherwise recover entries by
    /// scanning local file headers. Fails with `OpenZipFileFailed` when
    /// neither yields any entry.
    pub fn open(bytes: &'a [u8]) -> Result<Self> {
        let mut archive = ZipArchive {
            bytes,
            entries: Vec::new(),
            index: HashMap::new(),
        };
        // A failed central-directory parse keeps the entries read before the
        // failure, and the local scan then merges into them (C++ does too).
        if archive.parse_from_central() || archive.scan_from_local() {
            Ok(archive)
        } else {
            Err(Error::OpenZipFileFailed)
        }
    }

    fn push_entry(&mut self, meta: EntryMeta<'a>) {
        self.index.insert(meta.name, self.entries.len());
        self.entries.push(meta);
    }

    fn parse_from_central(&mut self) -> bool {
        let bytes = self.bytes;
        let Some(eocd) = find_eocd(bytes) else {
            return false;
        };
        let (Some(cd_off32), Some(cd_len32), Some(on_disk), Some(total)) = (
            u32_at(bytes, eocd + 16),
            u32_at(bytes, eocd + 12),
            u16_at(bytes, eocd + 8),
            u16_at(bytes, eocd + 10),
        ) else {
            return false;
        };
        let (mut cd_off, mut cd_len) = (u64::from(cd_off32), u64::from(cd_len32));
        let is_zip64 = cd_off32 == 0xFFFF_FFFF
            || cd_len32 == 0xFFFF_FFFF
            || total == 0xFFFF
            || on_disk == 0xFFFF;
        if is_zip64 {
            let z64 = eocd
                .checked_sub(ZIP64_LOC_LEN)
                .filter(|&loc| u32_at(bytes, loc) == Some(SIG_ZIP64_LOC))
                .and_then(|loc| u64_at(bytes, loc + 8))
                .and_then(|off| usize::try_from(off).ok())
                .filter(|&off| {
                    off.checked_add(ZIP64_EOCD_LEN)
                        .is_some_and(|e| e <= bytes.len())
                })
                .filter(|&off| u32_at(bytes, off) == Some(SIG_ZIP64_EOCD));
            let Some(z64) = z64 else { return false };
            let (Some(len), Some(off)) = (u64_at(bytes, z64 + 40), u64_at(bytes, z64 + 48)) else {
                return false;
            };
            cd_len = len;
            cd_off = off;
        }
        self.parse_central_directory(cd_off, cd_len)
    }

    fn parse_central_directory(&mut self, cd_off: u64, cd_len: u64) -> bool {
        let bytes = self.bytes;
        let Some(cd_end) = cd_off
            .checked_add(cd_len)
            .filter(|&e| e <= bytes.len() as u64)
        else {
            return false;
        };
        let (mut p, end) = (cd_off as usize, cd_end as usize);
        self.entries.clear();
        self.index.clear();
        while p.checked_add(CFR_LEN).is_some_and(|e| e <= end) {
            if u32_at(bytes, p) != Some(SIG_CFR) {
                break;
            }
            // All reads below are inside `p..p + CFR_LEN`, which is in bounds.
            let (Some(name_len), Some(extra_len), Some(cmt_len)) = (
                u16_at(bytes, p + 28),
                u16_at(bytes, p + 30),
                u16_at(bytes, p + 32),
            ) else {
                return false;
            };
            let (name_len, extra_len, cmt_len) = (
                usize::from(name_len),
                usize::from(extra_len),
                usize::from(cmt_len),
            );
            let hdr_total = CFR_LEN + name_len + extra_len + cmt_len;
            if p.checked_add(hdr_total).is_none_or(|e| e > end) {
                return false;
            }
            let name = &bytes[p + CFR_LEN..p + CFR_LEN + name_len];
            let extra = &bytes[p + CFR_LEN + name_len..p + CFR_LEN + name_len + extra_len];
            let (Some(comp32), Some(uncomp32), Some(lfh32), Some(flags), Some(method)) = (
                u32_at(bytes, p + 20),
                u32_at(bytes, p + 24),
                u32_at(bytes, p + 42),
                u16_at(bytes, p + 8),
                u16_at(bytes, p + 10),
            ) else {
                return false;
            };
            let mut comp_size = u64::from(comp32);
            let mut uncomp_size = u64::from(uncomp32);
            let mut lfh_offset = u64::from(lfh32);
            let mut zip64 = false;

            let mut ex = 0usize;
            while ex + 4 <= extra.len() {
                let (Some(tag), Some(xlen)) = (u16_at(extra, ex), u16_at(extra, ex + 2)) else {
                    break;
                };
                let xlen = usize::from(xlen);
                ex += 4;
                if ex + xlen > extra.len() {
                    break;
                }
                if tag == 0x0001 {
                    let field = &extra[ex..ex + xlen];
                    let mut q = 0usize;
                    if uncomp32 == 0xFFFF_FFFF && q + 8 <= field.len() {
                        uncomp_size = u64_at(field, q).unwrap_or(uncomp_size);
                        q += 8;
                        zip64 = true;
                    }
                    if comp32 == 0xFFFF_FFFF && q + 8 <= field.len() {
                        comp_size = u64_at(field, q).unwrap_or(comp_size);
                        q += 8;
                        zip64 = true;
                    }
                    if lfh32 == 0xFFFF_FFFF && q + 8 <= field.len() {
                        lfh_offset = u64_at(field, q).unwrap_or(lfh_offset);
                        zip64 = true;
                    }
                }
                ex += xlen;
            }

            let Some(lfh) = usize::try_from(lfh_offset)
                .ok()
                .filter(|&l| l.checked_add(LFH_LEN).is_some_and(|e| e <= bytes.len()))
            else {
                return false;
            };
            if u32_at(bytes, lfh) != Some(SIG_LOCAL_FILE) {
                return false;
            }
            let (Some(lname), Some(lextra)) = (u16_at(bytes, lfh + 26), u16_at(bytes, lfh + 28))
            else {
                return false;
            };
            let Some(data_offset) = lfh
                .checked_add(LFH_LEN + usize::from(lname) + usize::from(lextra))
                .filter(|&d| d <= bytes.len())
            else {
                return false;
            };

            self.push_entry(EntryMeta {
                name,
                method,
                flags,
                comp_size,
                uncomp_size,
                data_offset: data_offset as u64,
                zip64,
            });
            p += hdr_total;
        }
        !self.entries.is_empty()
    }

    /// Recover entries by walking local file headers (port of `scan_from_local`).
    fn scan_from_local(&mut self) -> bool {
        let bytes = self.bytes;
        let mut off = 0usize;
        while off.checked_add(LFH_LEN).is_some_and(|e| e <= bytes.len()) {
            if u32_at(bytes, off) != Some(SIG_LOCAL_FILE) {
                break;
            }
            let (Some(flags), Some(method), Some(comp32), Some(uncomp32), Some(nlen), Some(elen)) = (
                u16_at(bytes, off + 6),
                u16_at(bytes, off + 8),
                u32_at(bytes, off + 18),
                u32_at(bytes, off + 22),
                u16_at(bytes, off + 26),
                u16_at(bytes, off + 28),
            ) else {
                break;
            };
            // Android does not support encrypted entries.
            if flags & FLAG_ENCRYPTED != 0 {
                return false;
            }
            let (nlen, elen) = (usize::from(nlen), usize::from(elen));
            let name_start = off + LFH_LEN;
            let data_off = name_start + nlen + elen;
            if data_off > bytes.len() {
                return false;
            }
            let mut e = EntryMeta {
                name: &bytes[name_start..name_start + nlen],
                method,
                flags,
                comp_size: u64::from(comp32),
                uncomp_size: u64::from(uncomp32),
                data_offset: data_off as u64,
                zip64: false,
            };
            parse_lfh_extra(
                &bytes[name_start + nlen..data_off],
                comp32,
                uncomp32,
                &mut e,
            );

            let need_dd = flags & FLAG_HAS_DATA_DESC != 0 || e.comp_size == 0 || e.uncomp_size == 0;
            let advance = if need_dd {
                match self.parse_data_descriptor_after(data_off, &mut e) {
                    Some(advance) => advance,
                    None => break,
                }
            } else {
                e.comp_size
            };

            match self.index.get(e.name) {
                Some(&i) => {
                    let tgt = &mut self.entries[i];
                    if need_dd {
                        tgt.comp_size = e.comp_size;
                        tgt.uncomp_size = e.uncomp_size;
                        tgt.zip64 |= e.zip64;
                    }
                    tgt.data_offset = e.data_offset;
                    tgt.flags = e.flags;
                    tgt.method = e.method;
                }
                None => self.push_entry(e),
            }

            match u64::try_from(data_off)
                .ok()
                .and_then(|d| d.checked_add(advance))
                .and_then(|o| usize::try_from(o).ok())
            {
                Some(next) => off = next,
                None => break,
            }
        }
        !self.entries.is_empty()
    }

    /// Port of `parse_data_descriptor_after`: find the next header after the
    /// entry data and validate the descriptor in front of it. Returns the
    /// number of bytes (data plus descriptor) to advance. When no descriptor
    /// validates, C++ returns `!entries.empty()` with advance 0.
    fn parse_data_descriptor_after(&self, data_off: usize, e: &mut EntryMeta<'a>) -> Option<u64> {
        if e.method != COMP_STORE && e.method != COMP_DEFLATE {
            return None;
        }
        let bytes = self.bytes;
        let dd_body: usize = if e.zip64 { 4 + 8 + 8 } else { 4 + 4 + 4 };
        let is_next_header = |p: usize| {
            matches!(
                u32_at(bytes, p),
                Some(SIG_LOCAL_FILE | SIG_CFR | SIG_EOCD | SIG_ZIP64_LOC)
            )
        };
        let validate = |next: usize, e: &mut EntryMeta<'a>| -> Option<u64> {
            if next < data_off || next - data_off < dd_body {
                return None;
            }
            let mut dd_start = next - dd_body;
            let mut with_sig = false;
            if dd_start >= data_off + 4 && u32_at(bytes, dd_start - 4) == Some(SIG_DATA_DESC) {
                with_sig = true;
                dd_start -= 4;
            }
            let mut q = dd_start + if with_sig { 4 } else { 0 };
            let crc_end = q + 4;
            let _crc = u32_at(bytes, q)?;
            q = crc_end;
            let (comp, uncomp) = if e.zip64 {
                (u64_at(bytes, q)?, u64_at(bytes, q + 8)?)
            } else {
                (
                    u64::from(u32_at(bytes, q)?),
                    u64::from(u32_at(bytes, q + 4)?),
                )
            };
            let data_len = (dd_start - data_off) as u64;
            if e.method == COMP_STORE {
                if !(comp == uncomp && comp == data_len) {
                    return None;
                }
            } else if comp != data_len {
                return None;
            }
            e.comp_size = comp;
            e.uncomp_size = uncomp;
            Some(data_len + (dd_body + if with_sig { 4 } else { 0 }) as u64)
        };
        let mut scan = data_off;
        while scan.checked_add(4).is_some_and(|e| e <= bytes.len()) {
            if is_next_header(scan) {
                if let Some(advance) = validate(scan, e) {
                    return Some(advance);
                }
            }
            scan += 1;
        }
        // C++ reports success (without advancing) when other entries exist.
        (!self.entries.is_empty()).then_some(0)
    }

    /// All entries in central-directory order.
    pub fn entries(&self) -> impl Iterator<Item = ZipEntry<'a>> + '_ {
        let bytes = self.bytes;
        self.entries
            .iter()
            .map(move |&meta| ZipEntry { bytes, meta })
    }

    /// Find an entry by exact name; with duplicate names the last one wins.
    pub fn find(&self, name: &str) -> Option<ZipEntry<'a>> {
        let &i = self.index.get(name.as_bytes())?;
        Some(ZipEntry {
            bytes: self.bytes,
            meta: self.entries[i],
        })
    }
}

/// Port of `parse_lfh_extra`: ZIP64 sizes in the local header extra field.
fn parse_lfh_extra(extra: &[u8], comp32: u32, uncomp32: u32, e: &mut EntryMeta<'_>) {
    let mut ex = 0usize;
    loop {
        if extra.len() - ex < 4 {
            break;
        }
        let (Some(tag), Some(xlen)) = (u16_at(extra, ex), u16_at(extra, ex + 2)) else {
            break;
        };
        let xlen = usize::from(xlen);
        ex += 4;
        if xlen > extra.len() - ex {
            break;
        }
        if tag == 0x0001 {
            let field = &extra[ex..ex + xlen];
            let mut q = 0usize;
            if uncomp32 == 0xFFFF_FFFF && q + 8 <= field.len() {
                e.uncomp_size = u64_at(field, q).unwrap_or(e.uncomp_size);
                q += 8;
                e.zip64 = true;
            }
            if comp32 == 0xFFFF_FFFF && q + 8 <= field.len() {
                e.comp_size = u64_at(field, q).unwrap_or(e.comp_size);
                e.zip64 = true;
            }
        }
        ex += xlen;
        if ex == extra.len() {
            break;
        }
    }
}

/// Locate the EOCD record: scan backwards from the end of the file (comment
/// at most 0xFFFF bytes) for the signature whose comment length reaches EOF.
fn find_eocd(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < EOCD_LEN {
        return None;
    }
    let max_back = bytes.len().min(EOCD_LEN + 0xFFFF) - EOCD_LEN;
    (0..=max_back).find_map(|back| {
        let at = bytes.len() - EOCD_LEN - back;
        if u32_at(bytes, at)? != SIG_EOCD {
            return None;
        }
        let cmt_len = usize::from(u16_at(bytes, at + 20)?);
        (at + EOCD_LEN + cmt_len == bytes.len()).then_some(at)
    })
}

impl<'a> ZipEntry<'a> {
    pub fn name_bytes(&self) -> &'a [u8] {
        self.meta.name
    }

    pub fn name(&self) -> Cow<'a, str> {
        String::from_utf8_lossy(self.meta.name)
    }

    pub fn compressed_size(&self) -> u64 {
        self.meta.comp_size
    }

    pub fn uncompressed_size(&self) -> u64 {
        self.meta.uncomp_size
    }

    fn compressed_range(&self) -> Option<(usize, usize)> {
        let start = usize::try_from(self.meta.data_offset).ok()?;
        let len = usize::try_from(self.meta.comp_size).ok()?;
        (start <= self.bytes.len() && len <= self.bytes.len() - start).then_some((start, len))
    }

    /// The entry contents: borrowed for stored entries, inflated for deflated
    /// ones. Encrypted entries, unknown methods and size mismatches fail with
    /// `OpenZipFileFailed`.
    pub fn read(&self) -> Result<Cow<'a, [u8]>> {
        self.read_inner().ok_or(Error::OpenZipFileFailed)
    }

    fn read_inner(&self) -> Option<Cow<'a, [u8]>> {
        let m = &self.meta;
        if m.flags & FLAG_ENCRYPTED != 0 {
            return None;
        }
        let (start, len) = self.compressed_range()?;
        let data = &self.bytes[start..start + len];
        match m.method {
            COMP_STORE => (m.uncomp_size == m.comp_size).then_some(Cow::Borrowed(data)),
            COMP_DEFLATE => {
                if m.uncomp_size > (len as u64).saturating_mul(MAX_DEFLATE_RATIO) {
                    return None;
                }
                inflate(data, usize::try_from(m.uncomp_size).ok()?).map(Cow::Owned)
            }
            _ => None,
        }
    }

    /// Byte range of the stored data inside the archive, when the entry is
    /// stored (uncompressed) and in bounds.
    fn stored_range(&self) -> Option<(usize, usize)> {
        let m = &self.meta;
        if m.method != COMP_STORE || m.flags & FLAG_ENCRYPTED != 0 || m.uncomp_size != m.comp_size {
            return None;
        }
        self.compressed_range()
    }
}

/// The deflate stream at the start of `data`, if it ends and is of `want` bytes.
///
/// It is written to its place at once. A reader would hand it out in pieces, and keep the last
/// 32 KiB of every piece to copy from.
fn inflate(data: &[u8], want: usize) -> Option<Vec<u8>> {
    // `want` comes from the archive; never preallocate more than a bounded amount and let the
    // buffer grow with real output. One byte more than expected detects streams that are longer
    // than advertised.
    let limit = want.checked_add(1)?;
    let mut out = Vec::with_capacity(limit.min(MAX_PREALLOC));
    let mut dec = Decompress::new(false);
    loop {
        let read = usize::try_from(dec.total_in()).ok()?;
        let written = out.len();
        let status = dec.decompress_vec(data.get(read..)?, &mut out, FlushDecompress::None);
        if status.ok()? == Status::StreamEnd {
            return (out.len() == want).then_some(out);
        }
        if out.len() > want {
            return None;
        }
        if out.len() == out.capacity() {
            out.reserve_exact((limit - out.len()).min(out.len().max(MAX_PREALLOC)));
        } else if dec.total_in() == read as u64 && out.len() == written {
            // There is space for output and nothing comes: the stream is cut off.
            return None;
        }
    }
}

/// Alignment of the dex header; extracted dex images satisfy it.
const DEX_ALIGN: usize = 4;

fn dex_entry_name(idx: usize) -> String {
    if idx == 1 {
        "classes.dex".to_string()
    } else {
        format!("classes{idx}.dex")
    }
}

fn extract_one(img: &Arc<Image>, entry: &ZipEntry<'_>) -> Option<Image> {
    if entry.meta.uncomp_size == 0 {
        return None;
    }
    if let Some((start, len)) = entry.stored_range() {
        let ptr = img.bytes().as_ptr() as usize + start;
        if ptr.is_multiple_of(DEX_ALIGN) {
            return Image::slice_of(Arc::clone(img), start, len);
        }
    }
    let data = entry.read().ok()?;
    Some(Image::Owned(data.into_owned()))
}

/// Extract `classes.dex`, `classes2.dex`, ... in index order, stopping at the
/// first missing index (like `DexKit::AddZip`). Entries that cannot be
/// extracted (empty, encrypted, corrupt) are left out. In C++ such an entry
/// leaves a null slot in `images`, and `ParseLogicalDexOffsets(null)` yields no
/// dex items, so it consumes no dex id: dex ids come from `dex_items`, not from
/// the image index. Compacting the returned Vec therefore gives the same dex
/// ids as C++. `unzip_threads == 0` selects the available parallelism.
pub fn extract_dex_images(img: Arc<Image>, unzip_threads: usize) -> Result<Vec<Image>> {
    let archive = ZipArchive::open(img.bytes())?;
    let mut entries = Vec::new();
    for idx in 1.. {
        match archive.find(&dex_entry_name(idx)) {
            Some(e) => entries.push(e),
            None => break,
        }
    }
    let threads = if unzip_threads == 0 {
        std::thread::available_parallelism().map_or(1, |n| n.get())
    } else {
        unzip_threads
    }
    .min(entries.len())
    .max(1);

    let next = AtomicUsize::new(0);
    let mut results: Vec<Option<Image>> = Vec::new();
    results.resize_with(entries.len(), || None);
    let work = || {
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(entry) = entries.get(i) else { break };
            done.push((i, extract_one(&img, entry)));
        }
        done
    };
    std::thread::scope(|s| {
        // A failed spawn only reduces parallelism; the calling thread works too.
        let handles: Vec<_> = (1..threads)
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(s, work).ok())
            .collect();
        for (i, image) in work() {
            results[i] = image;
        }
        for h in handles {
            // A panicked worker loses its results, which count as skipped entries.
            if let Ok(done) = h.join() {
                for (i, image) in done {
                    results[i] = image;
                }
            }
        }
    });
    Ok(results.into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::DeflateDecoder;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::{Read, Write};

    /// What a reader makes of a stream, which must be of `want` bytes.
    fn read_whole(data: &[u8], want: usize) -> Option<Vec<u8>> {
        let mut out = vec![];
        let mut reader = DeflateDecoder::new(data).take(want as u64 + 1);
        reader.read_to_end(&mut out).ok()?;
        (out.len() == want).then_some(out)
    }

    /// Streams that are cut off, go on behind their end, are damaged or have another length.
    #[test]
    fn inflates_what_a_reader_inflates() {
        let text: Vec<u8> = (0..3000u32)
            .flat_map(|i| (i * i % 251).to_le_bytes())
            .collect();
        for level in [
            Compression::none(),
            Compression::fast(),
            Compression::best(),
        ] {
            let mut encoder = DeflateEncoder::new(vec![], level);
            encoder.write_all(&text).unwrap();
            let whole = encoder.finish().unwrap();
            assert_eq!(inflate(&whole, text.len()).as_deref(), Some(&text[..]));
            let mut accepted = 0;
            let mut check = |data: &[u8], want: usize| {
                let got = inflate(data, want);
                accepted += usize::from(got.is_some());
                assert!(got == read_whole(data, want), "{} of {want}", data.len());
            };
            for want in [0, 1, text.len() - 1, text.len(), text.len() + 1] {
                check(&whole, want);
                check(&[&whole[..], b"more"].concat(), want);
                check(&[], want);
            }
            let step = whole.len() / 300 + 1;
            for cut in (0..whole.len()).step_by(step).chain([whole.len() - 1]) {
                check(&whole[..cut], text.len());
                let mut damaged = whole.clone();
                damaged[cut] ^= 0x10;
                check(&damaged, text.len());
            }
            assert!(accepted >= 2);
        }
    }
}
