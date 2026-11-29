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
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use flate2::read::DeflateDecoder;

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

const COMP_STORE: u16 = 0;
const COMP_DEFLATE: u16 = 8;
const FLAG_ENCRYPTED: u16 = 1;
/// A deflate stream cannot expand by more than this factor.
const MAX_DEFLATE_RATIO: u64 = 1032;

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
    /// Parse the central directory. Fails with `OpenZipFileFailed` when no
    /// valid, non-empty central directory is found.
    pub fn open(bytes: &'a [u8]) -> Result<Self> {
        Self::parse(bytes).ok_or(Error::OpenZipFileFailed)
    }

    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let eocd = find_eocd(bytes)?;
        let mut cd_off = u64::from(u32_at(bytes, eocd + 16)?);
        let mut cd_len = u64::from(u32_at(bytes, eocd + 12)?);
        let entries_on_disk = u16_at(bytes, eocd + 8)?;
        let entries_total = u16_at(bytes, eocd + 10)?;
        let is_zip64 = cd_off == 0xFFFF_FFFF
            || cd_len == 0xFFFF_FFFF
            || entries_total == 0xFFFF
            || entries_on_disk == 0xFFFF;
        if is_zip64 {
            let loc = eocd.checked_sub(ZIP64_LOC_LEN)?;
            if u32_at(bytes, loc)? != SIG_ZIP64_LOC {
                return None;
            }
            let z64 = usize::try_from(u64_at(bytes, loc + 8)?).ok()?;
            z64.checked_add(ZIP64_EOCD_LEN)
                .filter(|&e| e <= bytes.len())?;
            if u32_at(bytes, z64)? != SIG_ZIP64_EOCD {
                return None;
            }
            cd_len = u64_at(bytes, z64 + 40)?;
            cd_off = u64_at(bytes, z64 + 48)?;
        }
        Self::parse_central_directory(bytes, cd_off, cd_len)
    }

    fn parse_central_directory(bytes: &'a [u8], cd_off: u64, cd_len: u64) -> Option<Self> {
        let cd_end = cd_off
            .checked_add(cd_len)
            .filter(|&e| e <= bytes.len() as u64)?;
        let (mut p, end) = (cd_off as usize, cd_end as usize);
        let mut entries = Vec::new();
        let mut index = HashMap::new();
        while p.checked_add(CFR_LEN).is_some_and(|e| e <= end) {
            if u32_at(bytes, p)? != SIG_CFR {
                break;
            }
            let name_len = usize::from(u16_at(bytes, p + 28)?);
            let extra_len = usize::from(u16_at(bytes, p + 30)?);
            let cmt_len = usize::from(u16_at(bytes, p + 32)?);
            let hdr_total = CFR_LEN + name_len + extra_len + cmt_len;
            if p.checked_add(hdr_total)? > end {
                return None;
            }
            let name = bytes.get(p + CFR_LEN..p + CFR_LEN + name_len)?;
            let extra = bytes.get(p + CFR_LEN + name_len..p + CFR_LEN + name_len + extra_len)?;
            let comp32 = u32_at(bytes, p + 20)?;
            let uncomp32 = u32_at(bytes, p + 24)?;
            let lfh32 = u32_at(bytes, p + 42)?;
            let mut comp_size = u64::from(comp32);
            let mut uncomp_size = u64::from(uncomp32);
            let mut lfh_offset = u64::from(lfh32);

            let mut ex = 0usize;
            while ex + 4 <= extra.len() {
                let tag = u16_at(extra, ex)?;
                let xlen = usize::from(u16_at(extra, ex + 2)?);
                ex += 4;
                if ex + xlen > extra.len() {
                    break;
                }
                if tag == 0x0001 {
                    let field = &extra[ex..ex + xlen];
                    let mut q = 0usize;
                    if uncomp32 == 0xFFFF_FFFF && q + 8 <= field.len() {
                        uncomp_size = u64_at(field, q)?;
                        q += 8;
                    }
                    if comp32 == 0xFFFF_FFFF && q + 8 <= field.len() {
                        comp_size = u64_at(field, q)?;
                        q += 8;
                    }
                    if lfh32 == 0xFFFF_FFFF && q + 8 <= field.len() {
                        lfh_offset = u64_at(field, q)?;
                    }
                }
                ex += xlen;
            }

            let lfh = usize::try_from(lfh_offset).ok()?;
            if lfh.checked_add(LFH_LEN)? > bytes.len() || u32_at(bytes, lfh)? != SIG_LOCAL_FILE {
                return None;
            }
            let lname = usize::from(u16_at(bytes, lfh + 26)?);
            let lextra = usize::from(u16_at(bytes, lfh + 28)?);
            let data_offset = lfh.checked_add(LFH_LEN + lname + lextra)?;
            if data_offset > bytes.len() {
                return None;
            }

            index.insert(name, entries.len());
            entries.push(EntryMeta {
                name,
                method: u16_at(bytes, p + 10)?,
                flags: u16_at(bytes, p + 8)?,
                comp_size,
                uncomp_size,
                data_offset: data_offset as u64,
            });
            p += hdr_total;
        }
        if entries.is_empty() {
            return None;
        }
        Some(ZipArchive {
            bytes,
            entries,
            index,
        })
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
                let want = usize::try_from(m.uncomp_size).ok()?;
                let mut out = Vec::with_capacity(want);
                // Read one byte past the expected size to detect streams that
                // are longer than advertised.
                let mut dec = DeflateDecoder::new(data).take(want as u64 + 1);
                dec.read_to_end(&mut out).ok()?;
                (out.len() == want).then_some(Cow::Owned(out))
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
/// extracted (empty, encrypted, corrupt) are skipped, as the C++ core leaves
/// them out. `unzip_threads == 0` selects the available parallelism.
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
        let handles: Vec<_> = (1..threads).map(|_| s.spawn(work)).collect();
        for (i, image) in work() {
            results[i] = image;
        }
        for h in handles {
            for (i, image) in h.join().expect("unzip worker panicked") {
                results[i] = image;
            }
        }
    });
    Ok(results.into_iter().flatten().collect())
}
