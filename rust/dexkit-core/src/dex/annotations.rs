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

//! `annotations_directory_item`, `annotation_set_item`,
//! `annotation_set_ref_list` and `annotation_item`.
//!
//! The directory only bounds-checks its three arrays when created. The sets
//! behind it are validated, annotations included, when they are produced:
//! [`AnnotationsDirectory::class_set`] and the iterators of
//! `fields`/`methods`/`parameters` yield `Result`, and an `Err` means the file
//! is malformed (slicer would abort or read garbage). A set that has been
//! produced can be iterated without further failure.
//!
//! Offset 0 means "no set" and reads as the empty set, as the C++ core's
//! `ExtractAnnotationSet(0) == nullptr` does. Offsets of sets and ref lists
//! must be 4-aligned (slicer `SLICER_CHECK_EQ(offset % 4, 0)`).

use super::encoded::EncodedAnnotation;
use super::header::u32_at;
use crate::error::{Error, Result};

fn invalid<T>() -> Result<T> {
    Err(Error::InvalidDexFile)
}

/// An `annotations_directory_item`. The three arrays were bounds-checked when
/// it was created.
#[derive(Debug, Clone, Copy)]
pub struct AnnotationsDirectory<'a> {
    /// The whole dex view; offsets stored in the directory index into it.
    data: &'a [u8],
    pub class_annotations_off: u32,
    fields: &'a [u8],
    methods: &'a [u8],
    parameters: &'a [u8],
}

impl<'a> AnnotationsDirectory<'a> {
    pub(crate) fn parse(data: &'a [u8], off: usize) -> Option<Self> {
        let class_annotations_off = u32_at(data, off)?;
        let fields_size = u32_at(data, off.checked_add(4)?)? as usize;
        let methods_size = u32_at(data, off.checked_add(8)?)? as usize;
        let parameters_size = u32_at(data, off.checked_add(12)?)? as usize;
        let mut pos = off.checked_add(16)?;
        let mut take = |count: usize| -> Option<&'a [u8]> {
            let end = pos.checked_add(count.checked_mul(8)?)?;
            let s = data.get(pos..end)?;
            pos = end;
            Some(s)
        };
        let fields = take(fields_size)?;
        let methods = take(methods_size)?;
        let parameters = take(parameters_size)?;
        Some(AnnotationsDirectory {
            data,
            class_annotations_off,
            fields,
            methods,
            parameters,
        })
    }

    /// The class annotations; empty when `class_annotations_off` is 0.
    pub fn class_set(&self) -> Result<AnnotationSet<'a>> {
        AnnotationSet::parse(self.data, self.class_annotations_off)
    }

    /// `(field_idx, annotations)` for each annotated field.
    pub fn fields(&self) -> SetPairs<'a> {
        SetPairs {
            data: self.data,
            pairs: self.fields,
        }
    }

    /// `(method_idx, annotations)` for each annotated method.
    pub fn methods(&self) -> SetPairs<'a> {
        SetPairs {
            data: self.data,
            pairs: self.methods,
        }
    }

    /// `(method_idx, per-parameter annotations)` for each method with
    /// annotated parameters.
    pub fn parameters(&self) -> ParameterSets<'a> {
        ParameterSets {
            data: self.data,
            pairs: self.parameters,
        }
    }
}

/// Split the first `(u32, u32)` pair off an array of 8-byte entries.
fn next_pair(pairs: &mut &[u8]) -> Option<(u32, u32)> {
    let pair = (u32_at(pairs, 0)?, u32_at(pairs, 4)?);
    *pairs = &pairs[8..];
    Some(pair)
}

/// Iterator over `(idx, AnnotationSet)` of a directory's field or method array.
#[derive(Debug, Clone)]
pub struct SetPairs<'a> {
    data: &'a [u8],
    pairs: &'a [u8],
}

impl<'a> SetPairs<'a> {
    /// The raw `(idx, annotations_off)` pairs, without parsing the sets.
    pub fn raw(&self) -> impl Iterator<Item = (u32, u32)> + 'a {
        let mut pairs = self.pairs;
        std::iter::from_fn(move || next_pair(&mut pairs))
    }
}

impl<'a> Iterator for SetPairs<'a> {
    type Item = Result<(u32, AnnotationSet<'a>)>;

    fn next(&mut self) -> Option<Self::Item> {
        let (idx, off) = next_pair(&mut self.pairs)?;
        Some(AnnotationSet::parse(self.data, off).map(|set| (idx, set)))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.pairs.len() / 8;
        (n, Some(n))
    }
}

impl ExactSizeIterator for SetPairs<'_> {}

/// Iterator over `(method_idx, AnnotationSetRefList)` of a directory.
#[derive(Debug, Clone)]
pub struct ParameterSets<'a> {
    data: &'a [u8],
    pairs: &'a [u8],
}

impl<'a> ParameterSets<'a> {
    /// The raw `(method_idx, annotations_off)` pairs, without parsing the
    /// ref lists.
    pub fn raw(&self) -> impl Iterator<Item = (u32, u32)> + 'a {
        let mut pairs = self.pairs;
        std::iter::from_fn(move || next_pair(&mut pairs))
    }
}

impl<'a> Iterator for ParameterSets<'a> {
    type Item = Result<(u32, AnnotationSetRefList<'a>)>;

    fn next(&mut self) -> Option<Self::Item> {
        let (idx, off) = next_pair(&mut self.pairs)?;
        Some(AnnotationSetRefList::parse(self.data, off).map(|list| (idx, list)))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.pairs.len() / 8;
        (n, Some(n))
    }
}

impl ExactSizeIterator for ParameterSets<'_> {}

/// An `annotation_set_item` whose annotations have all been validated.
#[derive(Debug, Clone, Copy)]
pub struct AnnotationSet<'a> {
    data: &'a [u8],
    /// The `u32` offsets of the `annotation_item`s.
    entries: &'a [u8],
}

/// Decode the `annotation_item` at `off`: `u1 visibility` + encoded annotation.
fn annotation_item(data: &[u8], off: u32) -> Result<(u8, EncodedAnnotation<'_>)> {
    if off == 0 {
        return invalid();
    }
    let at = off as usize;
    let Some(&visibility) = data.get(at) else {
        return invalid();
    };
    let mut pos = at + 1;
    Ok((visibility, EncodedAnnotation::parse(data, &mut pos)?))
}

impl<'a> AnnotationSet<'a> {
    pub(crate) fn parse(data: &'a [u8], off: u32) -> Result<Self> {
        if off == 0 {
            return Ok(AnnotationSet { data, entries: &[] });
        }
        if !off.is_multiple_of(4) {
            return invalid();
        }
        let at = off as usize;
        let entries = (|| {
            let size = u32_at(data, at)? as usize;
            let start = at.checked_add(4)?;
            data.get(start..start.checked_add(size.checked_mul(4)?)?)
        })();
        let Some(entries) = entries else {
            return invalid();
        };
        let set = AnnotationSet { data, entries };
        for entry in set.entry_offsets() {
            annotation_item(data, entry)?;
        }
        Ok(set)
    }

    fn entry_offsets(&self) -> impl Iterator<Item = u32> + 'a {
        (0..self.entries.len() / 4).map(|i| u32_at(self.entries, i * 4).unwrap_or(0))
    }

    /// Number of annotations.
    pub fn len(&self) -> usize {
        self.entries.len() / 4
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `(visibility, annotation)` in set order. `visibility` is the raw
    /// byte (0 build, 1 runtime, 2 system).
    pub fn iter(&self) -> AnnotationSetIter<'a> {
        AnnotationSetIter {
            data: self.data,
            entries: self.entries,
        }
    }
}

impl<'a> IntoIterator for AnnotationSet<'a> {
    type Item = (u8, EncodedAnnotation<'a>);
    type IntoIter = AnnotationSetIter<'a>;
    fn into_iter(self) -> AnnotationSetIter<'a> {
        self.iter()
    }
}

/// Iterator over the annotations of an [`AnnotationSet`].
#[derive(Debug, Clone)]
pub struct AnnotationSetIter<'a> {
    data: &'a [u8],
    entries: &'a [u8],
}

impl<'a> Iterator for AnnotationSetIter<'a> {
    type Item = (u8, EncodedAnnotation<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        let off = u32_at(self.entries, 0)?;
        self.entries = &self.entries[4..];
        // Validated when the set was parsed; ends the iteration if not.
        match annotation_item(self.data, off) {
            Ok(item) => Some(item),
            Err(_) => {
                self.entries = &[];
                None
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.entries.len() / 4))
    }
}

/// An `annotation_set_ref_list`: one (possibly empty) set per parameter.
#[derive(Debug, Clone, Copy)]
pub struct AnnotationSetRefList<'a> {
    data: &'a [u8],
    /// The `u32` offsets of the `annotation_set_item`s (0 = none).
    entries: &'a [u8],
}

impl<'a> AnnotationSetRefList<'a> {
    pub(crate) fn parse(data: &'a [u8], off: u32) -> Result<Self> {
        if off == 0 || !off.is_multiple_of(4) {
            return invalid();
        }
        let at = off as usize;
        let entries = (|| {
            let size = u32_at(data, at)? as usize;
            let start = at.checked_add(4)?;
            data.get(start..start.checked_add(size.checked_mul(4)?)?)
        })();
        match entries {
            Some(entries) => Ok(AnnotationSetRefList { data, entries }),
            None => invalid(),
        }
    }

    /// Number of parameters.
    pub fn len(&self) -> usize {
        self.entries.len() / 4
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The raw `annotation_set_item` offset of each parameter (0 = none).
    pub fn set_offsets(&self) -> impl Iterator<Item = u32> + 'a {
        let entries = self.entries;
        (0..entries.len() / 4).map(move |i| u32_at(entries, i * 4).unwrap_or(0))
    }

    /// The set of each parameter, in order. Parameters without annotations
    /// give the empty set; positions are significant.
    pub fn iter(&self) -> RefListIter<'a> {
        RefListIter {
            data: self.data,
            entries: self.entries,
        }
    }
}

/// Iterator over the per-parameter sets of an [`AnnotationSetRefList`].
#[derive(Debug, Clone)]
pub struct RefListIter<'a> {
    data: &'a [u8],
    entries: &'a [u8],
}

impl<'a> Iterator for RefListIter<'a> {
    type Item = Result<AnnotationSet<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        let off = u32_at(self.entries, 0)?;
        self.entries = &self.entries[4..];
        Some(AnnotationSet::parse(self.data, off))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.entries.len() / 4;
        (n, Some(n))
    }
}

impl ExactSizeIterator for RefListIter<'_> {}
