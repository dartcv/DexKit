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

//! Allocation-free member views: `MemberIdRange` (`member_id_range.h`) and
//! the descriptor views of `member_descriptor_view.h`.

/// A contiguous interval of a raw dex id table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemberIdRange {
    begin: u32,
    end: u32,
}

impl MemberIdRange {
    /// `begin..end`; empty when `end < begin` (C++ only debug-checks it).
    pub fn new(begin: u32, end: u32) -> Self {
        MemberIdRange {
            begin,
            end: end.max(begin),
        }
    }

    pub fn len(&self) -> usize {
        (self.end - self.begin) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.begin == self.end
    }

    /// The `index`-th id of the range.
    pub fn get(&self, index: usize) -> Option<u32> {
        (index < self.len()).then(|| self.begin + index as u32)
    }

    pub fn iter(&self) -> std::ops::Range<u32> {
        self.begin..self.end
    }
}

impl IntoIterator for MemberIdRange {
    type Item = u32;
    type IntoIter = std::ops::Range<u32>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// `MethodDescriptorView`: the parts of `Lcls;->name(params)ret`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodDescriptorView<'a> {
    pub declaring_type: &'a [u8],
    pub name: &'a [u8],
    pub parameters: &'a [u8],
    pub return_type: &'a [u8],
    pub parameter_count: usize,
}

/// `FieldDescriptorView`: the parts of `Lcls;->name:type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldDescriptorView<'a> {
    pub declaring_type: &'a [u8],
    pub name: &'a [u8],
    pub ty: &'a [u8],
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let tail = hay.get(from..)?;
    tail.windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// `ConsumeDescriptorType`: strips one type descriptor off `remaining`.
fn consume_descriptor_type(remaining: &mut &[u8], allow_void: bool) -> bool {
    let r = *remaining;
    if r.is_empty() {
        return false;
    }
    let mut pos = r.iter().take_while(|&&c| c == b'[').count();
    if pos == r.len() {
        return false;
    }
    let ty = r[pos];
    pos += 1;
    if ty == b'L' {
        match find(r, b";", pos) {
            Some(end) if end != pos => pos = end + 1,
            _ => return false,
        }
    } else if !b"ZBSCIJFD".contains(&ty) && !(ty == b'V' && allow_void && pos == 1) {
        return false;
    }
    *remaining = &r[pos..];
    true
}

/// `ParseMethodDescriptorView`.
pub fn parse_method_descriptor(text: &[u8]) -> Option<MethodDescriptorView<'_>> {
    let arrow = find(text, b"->", 0)?;
    let open = find(text, b"(", arrow + 2)?;
    let close = find(text, b")", open + 1)?;
    let mut view = MethodDescriptorView {
        declaring_type: &text[..arrow],
        name: &text[arrow + 2..open],
        parameters: &text[open + 1..close],
        return_type: &text[close + 1..],
        parameter_count: 0,
    };
    let mut params = view.parameters;
    while !params.is_empty() {
        if !consume_descriptor_type(&mut params, false) {
            return None;
        }
        view.parameter_count += 1;
    }
    let mut ret = view.return_type;
    if !consume_descriptor_type(&mut ret, true) || !ret.is_empty() {
        return None;
    }
    Some(view)
}

/// `ParseFieldDescriptorView`.
pub fn parse_field_descriptor(text: &[u8]) -> Option<FieldDescriptorView<'_>> {
    let arrow = find(text, b"->", 0)?;
    let colon = find(text, b":", arrow + 2)?;
    let view = FieldDescriptorView {
        declaring_type: &text[..arrow],
        name: &text[arrow + 2..colon],
        ty: &text[colon + 1..],
    };
    let mut ty = view.ty;
    if !consume_descriptor_type(&mut ty, false) || !ty.is_empty() {
        return None;
    }
    Some(view)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_id_range() {
        let r = MemberIdRange::new(3, 6);
        assert_eq!(r.len(), 3);
        assert_eq!(r.get(2), Some(5));
        assert_eq!(r.get(3), None);
        assert_eq!(r.into_iter().collect::<Vec<_>>(), vec![3, 4, 5]);
        assert!(MemberIdRange::new(5, 2).is_empty());
    }

    #[test]
    fn method_descriptors() {
        let v = parse_method_descriptor(b"La/B;->run([ILjava/lang/String;J)V").unwrap();
        assert_eq!(v.declaring_type, b"La/B;");
        assert_eq!(v.name, b"run");
        assert_eq!(v.parameters, b"[ILjava/lang/String;J");
        assert_eq!(v.return_type, b"V");
        assert_eq!(v.parameter_count, 3);
        assert!(parse_method_descriptor(b"La/B;->run(V)V").is_none());
        assert!(parse_method_descriptor(b"La/B;->run()[V").is_none());
        assert!(parse_method_descriptor(b"La/B;->run(L;)V").is_none());
        assert!(parse_method_descriptor(b"La/B;->run()VV").is_none());
        assert!(parse_method_descriptor(b"La/B;run()V").is_none());
    }

    #[test]
    fn field_descriptors() {
        let v = parse_field_descriptor(b"La/B;->x:[[J").unwrap();
        assert_eq!(
            (v.declaring_type, v.name, v.ty),
            (&b"La/B;"[..], &b"x"[..], &b"[[J"[..])
        );
        assert!(parse_field_descriptor(b"La/B;->x:V").is_none());
        assert!(parse_field_descriptor(b"La/B;->x:II").is_none());
        assert!(parse_field_descriptor(b"La/B;->x").is_none());
    }
}
