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

//! One dex inside a loaded image, with its indexes (`DexItem` in
//! `Core/dexkit/dex_item.{h,cpp}`).
//!
//! The base tables of `InitBaseCache` are built when the item is created.
//! Every other table belongs to an init flag (`flags::K_*`) and is built on
//! demand by [`DexItem::ensure_init`], a port of `InitCache` behind the
//! `BeginInitCache` / `FinishInitCache` / `WaitInitCache` protocol. A built
//! table is published through a `OnceLock`, so reads take no lock.
//!
//! Tables keep the C++ layouts: plain vectors indexed by type, method or
//! field idx, and compact row indexes for per-method lists. Where C++ keeps
//! a pointer into the dex (code items, type lists, annotation sets) the
//! table keeps the offset; 0 means none, as a null pointer does in C++.
//!
//! Malformed input never panics. Where the C++ core would read or write out
//! of bounds (only `DEXKIT_CHECK`ed in debug builds), the offending entry is
//! skipped instead (ruling R27).

#[cfg(test)]
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

use hashbrown::HashMap;
use parking_lot::Mutex;

use crate::dex::code::{each_insn, Operand, Units};
use crate::dex::header::u32_at;
use crate::dex::opcodes::{format_of, Format};
use crate::dex::{ClassDef, CodeItem, DexFile, DexLayout, MethodId, ProtoId, NO_INDEX};
use crate::error::Result;
use crate::flags::*;
use crate::gate::FlagGate;
use crate::index::{
    encode_field_use, ClassDefIndex, CompactIdIndex, CompactMethodIndex, DescTable, EncodeNumber,
    FieldUse, InvokeOperandId, MemberIdRange, NumberLiteral,
};
use crate::mmap::Image;
use crate::schema::{RetentionPolicyType, TargetElementType};
use crate::string_match::StringTest;

mod strings;
pub use strings::InvertedStrings;

/// A string's bytes inside the dex view (a `string_view` in C++).
#[derive(Debug, Clone, Copy, Default)]
struct StrSpan {
    off: u32,
    len: u32,
}

/// The tables of `InitBaseCache`.
#[derive(Default)]
struct Base {
    /// `strings`: every string_id's MUTF-8 bytes, by string idx.
    strings: Vec<StrSpan>,
    /// `type_names`: descriptor by type idx.
    type_names: Vec<StrSpan>,
    /// `type_name_array_count`: leading `[` of each descriptor.
    type_name_array_count: Vec<u8>,
    /// `type_ids_map`: descriptor -> type idx.
    type_ids_map: DescTable<u32>,
    empty_string_id: u32,
    annotation_target_class_id: u32,
    annotation_retention_class_id: u32,
    /// `target_element_map`: field idx of an `ElementType` constant.
    target_element_map: HashMap<u32, TargetElementType>,
    /// `retention_map`: field idx of a `RetentionPolicy` constant.
    retention_map: HashMap<u32, RetentionPolicyType>,
    /// `proto_type_list`: `parameters_off` by proto idx.
    proto_type_list: Vec<u32>,
    /// `field_id_offsets`: field ids of type `t` are
    /// `field_id_offsets[t]..field_id_offsets[t + 1]`.
    field_id_offsets: Vec<u32>,
    /// `type_def_flag`: type is defined by a class_def of this dex.
    type_def_flag: Vec<bool>,
    /// `type_def_idx`: its class_def position.
    type_def_idx: Vec<ClassDefIndex>,
    /// `class_source_files`: source file string idx (`NO_INDEX` if none).
    class_source_files: Vec<u32>,
    class_access_flags: Vec<u32>,
    /// `class_method_ids`: defined methods by type, sorted within a row.
    class_method_ids: CompactIdIndex<u32>,
    method_access_flags: Vec<u32>,
    field_access_flags: Vec<u32>,
    /// `method_codes`: `code_off` by method idx (0 if none).
    method_codes: Vec<u32>,
}

/// The tables of `InitCache`, one per init flag.
#[derive(Default)]
struct Lazy {
    /// kOpSequence: `method_opcode_seq`.
    method_opcode_seq: OnceLock<CompactIdIndex<u8>>,
    /// kMethodInvoking: `method_invoking_ids`.
    method_invoking_ids: OnceLock<CompactIdIndex<InvokeOperandId>>,
    /// kCallerMethod: local counts of `method_caller_ids`.
    method_caller_counts: OnceLock<CompactMethodIndex>,
    /// kUsingString: `method_using_string_ids`.
    method_using_string_ids: OnceLock<CompactIdIndex<u32>>,
    /// `inverted_strings` behind its `std::call_once`; `None` when the C++ index would stay
    /// not ready (sizes beyond 32 bits).
    inverted_strings: OnceLock<Option<InvertedStrings>>,
    /// kMethodUsingField: `method_using_field_ids`.
    method_using_field_ids: OnceLock<CompactIdIndex<FieldUse>>,
    /// kRwFieldMethod: local counts of `field_get_method_ids`.
    field_get_counts: OnceLock<CompactMethodIndex>,
    /// kRwFieldMethod: local counts of `field_put_method_ids`.
    field_put_counts: OnceLock<CompactMethodIndex>,
    /// kUsingNumber: `method_using_numbers`.
    method_using_numbers: OnceLock<CompactIdIndex<EncodeNumber>>,
    /// kClassAnnotation: annotation set offset by type idx.
    class_annotations: OnceLock<Vec<u32>>,
    /// kFieldAnnotation: annotation set offset by field idx.
    field_annotations: OnceLock<Vec<u32>>,
    /// kMethodAnnotation: annotation set offset by method idx.
    method_annotations: OnceLock<Vec<u32>>,
    /// kParamAnnotation: per-parameter set offsets by method idx; 0 keeps
    /// the position of a parameter without annotations.
    method_parameter_annotations: OnceLock<CompactIdIndex<u32>>,
}

/// `PendingAggregate{Method,Field}WorkItem`: a row of this dex bound to its definition in
/// another dex, whose local edges the aggregation moves to that definition's row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AggregateWork {
    /// The bound method or field idx of this dex.
    pub source: u32,
    pub target_dex: u16,
    /// The definition's idx in `target_dex`.
    pub target: u32,
}

/// `method_cross_info` or `field_cross_info`: the definition in another dex of each member of
/// this one, if it is bound to one.
#[derive(Debug, Clone)]
pub(crate) struct Bindings {
    /// The dex and, from bit 16 on, the idx plus 1; 0 if unbound, so that a new table is memory
    /// as it comes from the system. An idx is below `u32::MAX`: a dex view has at most 4 GiB,
    /// and an id takes 8 bytes.
    all: Vec<u64>,
}

impl Bindings {
    pub(crate) fn new(members: usize) -> Self {
        Bindings {
            all: vec![0; members],
        }
    }

    /// Binds `member`, if there is one.
    pub(crate) fn set(&mut self, member: u32, dex: u16, idx: u32) {
        if let Some(slot) = self.all.get_mut(member as usize) {
            *slot = (u64::from(idx) + 1) << 16 | u64::from(dex);
        }
    }

    /// `(dex_id, idx)` of the definition.
    #[inline]
    pub(crate) fn get(&self, member: u32) -> Option<(u16, u32)> {
        match self.all.get(member as usize) {
            None | Some(0) => None,
            Some(&b) => Some((b as u16, ((b >> 16) - 1) as u32)),
        }
    }
}

/// What `PutCrossRef` computes for one member kind: the binding of every member id
/// (`*_cross_info`) and the pending work items.
pub(crate) type CrossBindings = (Bindings, Vec<AggregateWork>);

/// The cross-dex tables: the bindings of `PutCrossRef` and the aggregated reverse rows of
/// `BuildCrossRefAggregates`, built by `DexKit` (see `xref`).
#[derive(Default)]
struct Cross {
    /// `dex_cross_flag` and its claims (`K_CALLER_METHOD`, `K_FIELD_IDENTITY`).
    gate: FlagGate,
    /// K_CALLER_METHOD: `method_cross_info`, the definition of each method of a type another
    /// dex defines.
    method_cross_info: OnceLock<Bindings>,
    /// K_FIELD_IDENTITY: `field_cross_info`.
    field_cross_info: OnceLock<Bindings>,
    /// `pending_aggregate_method_work_items`, consumed by the caller aggregation.
    pending_method_work: Mutex<Vec<AggregateWork>>,
    /// `pending_aggregate_field_work_items`, consumed by the field aggregation.
    pending_field_work: Mutex<Vec<AggregateWork>>,
    /// Aggregated `method_caller_ids`.
    method_caller_ids: OnceLock<CompactMethodIndex>,
    /// Aggregated `field_get_method_ids`.
    field_get_method_ids: OnceLock<CompactMethodIndex>,
    /// Aggregated `field_put_method_ids`.
    field_put_method_ids: OnceLock<CompactMethodIndex>,
}

/// One logical dex of a loaded image (`DexItem` in the C++ core). Several
/// items can share one image when it holds concatenated dex files or a v41
/// container.
///
/// The item owns its image through an `Arc` and keeps only the validated
/// [`DexLayout`], so there is no self-reference: [`DexItem::dex`] re-borrows
/// the bytes on every call.
pub struct DexItem {
    id: u16,
    image: Arc<Image>,
    layout: DexLayout,
    base: Base,
    lazy: Lazy,
    /// `dex_flag` and its claims (`init_cache_inflight_flags`, `init_cache_state_cv`).
    init_gate: FlagGate,
    cross: Cross,
    /// Table builds per flag bit, to prove each table is built once.
    #[cfg(test)]
    builds: [AtomicU32; 32],
}

impl std::fmt::Debug for DexItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DexItem")
            .field("id", &self.id)
            .field("image_len", &self.image.len())
            .field("layout", &self.layout)
            .field("dex_flag", &self.ready_flags())
            .finish()
    }
}

/// `PushEncodeNumber`: the literal operand of `op`, if it has one. Narrow
/// constants sign-extend; high16 constants fill the low bits with zero.
#[inline]
fn encode_number(op: u8, insn: Units<'_>) -> Option<EncodeNumber> {
    const OP_CONST_16: u8 = 0x13;
    const OP_CONST: u8 = 0x14;
    const OP_CONST_HIGH16: u8 = 0x15;
    let value = match format_of(op) {
        // const/4
        Format::F11n => {
            let v = i32::from(insn.get(0)? >> 12);
            NumberLiteral::Int(if v & 0x8 != 0 { v - 16 } else { v })
        }
        // const/16, const-wide/16
        Format::F21s => {
            let v = insn.get(1)? as i16;
            if op == OP_CONST_16 {
                NumberLiteral::Int(i32::from(v))
            } else {
                NumberLiteral::Long(i64::from(v))
            }
        }
        // const/high16, const-wide/high16
        Format::F21h => {
            let v = insn.get(1)?;
            if op == OP_CONST_HIGH16 {
                NumberLiteral::Int((u32::from(v) << 16) as i32)
            } else {
                NumberLiteral::Long((u64::from(v) << 48) as i64)
            }
        }
        // const, const-wide/32
        Format::F31i => {
            let v = insn.get_u32(1)? as i32;
            if op == OP_CONST {
                NumberLiteral::Int(v)
            } else {
                NumberLiteral::Long(i64::from(v))
            }
        }
        // const-wide
        Format::F51l => {
            let lo = u64::from(insn.get_u32(1)?);
            let hi = u64::from(insn.get_u32(3)?);
            NumberLiteral::Long((hi << 32 | lo) as i64)
        }
        // binop/lit16
        Format::F22s => NumberLiteral::Short(insn.get(1)? as i16),
        // binop/lit8
        Format::F22b => NumberLiteral::Byte((insn.get(1)? >> 8) as i8),
        _ => return None,
    };
    Some(EncodeNumber { op, value })
}

impl DexItem {
    /// Validates the dex whose header sits at `header_off` inside `image`
    /// and builds its base tables (`InitBaseCache`). Fails with
    /// `InvalidDexFile` where the C++ constructor would abort.
    ///
    /// The declared classes are registered by `DexKit`
    /// (`PutDeclaredClass`), which knows every dex.
    pub fn new(id: u16, image: Arc<Image>, header_off: usize) -> Result<Self> {
        let dex = DexFile::parse_at(image.bytes(), header_off)?;
        let layout = dex.layout();
        let base = Base::build(&dex);
        Ok(DexItem {
            id,
            image,
            layout,
            base,
            lazy: Lazy::default(),
            init_gate: FlagGate::default(),
            cross: Cross::default(),
            #[cfg(test)]
            builds: Default::default(),
        })
    }

    /// Position of this dex among all dex files of its `DexKit`.
    pub fn id(&self) -> u16 {
        self.id
    }

    /// The image this dex lives in.
    pub fn image(&self) -> &Arc<Image> {
        &self.image
    }

    /// Offset of this dex's header inside its image.
    pub fn header_offset(&self) -> usize {
        self.layout.header_offset()
    }

    /// The parsed dex, borrowing this item's image.
    #[inline]
    pub fn dex(&self) -> DexFile<'_> {
        DexFile::from_layout(self.image.bytes(), self.layout)
    }

    // ---- init flags ------------------------------------------------------

    /// Init flags whose tables are built (`dex_flag`).
    pub fn ready_flags(&self) -> u32 {
        self.init_gate.ready()
    }

    /// `NeedInitCache`: whether some of `flags` is not built yet.
    pub fn need_init(&self, flags: u32) -> bool {
        self.ready_flags() & flags != flags
    }

    /// Builds the tables of `flags` that are missing; returns once all of
    /// them are published. Concurrent callers build each table once: the
    /// first claims the missing flags, the others wait for it.
    ///
    /// `flags` is normalized (`NormalizeInitFlags`) and `K_FIELD_IDENTITY`
    /// dropped, like the cache phase of `DexKit::InitDexCache`; cross-dex
    /// aggregation is `DexKit`'s job.
    pub fn ensure_init(&self, flags: u32) {
        let flags = normalize_init_flags(flags) & !K_FIELD_IDENTITY;
        if !self.need_init(flags) {
            return;
        }
        // `BeginInitCache` / `InitCache` / `FinishInitCache` / `WaitInitCache`.
        let claim = self.init_gate.begin(flags);
        if claim.flags() != 0 {
            let claimed = claim.flags();
            self.init_cache(claimed);
            claim.finish();
            // `InitDexCache` builds the inverted string index right after the claimed
            // flags are published.
            if claimed & K_USING_STRING != 0 {
                self.ensure_inverted_strings();
            }
        }
        self.init_gate.wait(flags);
    }

    #[cfg(test)]
    fn builds_of(&self, flag: u32) -> u32 {
        self.builds[flag.trailing_zeros() as usize].load(Ordering::SeqCst)
    }

    // ---- base tables -----------------------------------------------------

    #[inline]
    fn span(&self, s: StrSpan) -> &[u8] {
        let start = s.off as usize;
        self.data()
            .get(start..start + s.len as usize)
            .unwrap_or(&[])
    }

    /// MUTF-8 bytes of string `idx`; empty when out of range.
    #[inline]
    pub fn string(&self, idx: u32) -> &[u8] {
        self.base
            .strings
            .get(idx as usize)
            .map_or(&[], |&s| self.span(s))
    }

    /// Appends the descriptor `Lcls;->name(params)ret` of a method of this dex with prototype
    /// `proto` and `parameters` (`GetMethodDescriptor`).
    pub(crate) fn put_method_descriptor(
        &self,
        out: &mut Vec<u8>,
        method: &MethodId,
        proto: &ProtoId,
        parameters: Units<'_>,
    ) {
        out.extend_from_slice(self.type_name(u32::from(method.class_idx)));
        out.extend_from_slice(b"->");
        out.extend_from_slice(self.string(method.name_idx));
        out.push(b'(');
        for t in parameters.iter() {
            out.extend_from_slice(self.type_name(u32::from(t)));
        }
        out.push(b')');
        out.extend_from_slice(self.type_name(proto.return_type_idx));
    }

    /// Number of prototypes.
    #[inline]
    pub(crate) fn proto_count(&self) -> usize {
        self.base.proto_type_list.len()
    }

    /// Number of type ids.
    pub fn type_count(&self) -> usize {
        self.base.type_names.len()
    }

    /// Descriptor of type `idx`; empty when out of range.
    #[inline]
    pub fn type_name(&self, idx: u32) -> &[u8] {
        self.base
            .type_names
            .get(idx as usize)
            .map_or(&[], |&s| self.span(s))
    }

    /// Leading `[` count of type `idx` (`type_name_array_count`). Like C++,
    /// 0xFF when the descriptor is all `[` or empty, and wrapped past 255.
    pub fn type_name_array_count(&self, idx: u32) -> u8 {
        self.base
            .type_name_array_count
            .get(idx as usize)
            .copied()
            .unwrap_or(0)
    }

    /// The type idx of `desc` in this dex (`type_ids_map`).
    #[inline]
    pub fn type_idx(&self, desc: &[u8]) -> Option<u32> {
        self.base.type_ids_map.get(desc, |t| self.type_name(t))
    }

    /// Whether a class_def of this dex defines type `idx` (`type_def_flag`).
    #[inline]
    pub fn is_type_defined(&self, idx: u32) -> bool {
        self.base
            .type_def_flag
            .get(idx as usize)
            .copied()
            .unwrap_or(false)
    }

    /// Position of the class_def defining type `idx` (`type_def_idx`).
    pub fn class_def_idx(&self, idx: u32) -> Option<ClassDefIndex> {
        self.is_type_defined(idx)
            .then(|| self.base.type_def_idx[idx as usize])
    }

    /// The class_def defining type `idx`.
    pub fn class_def(&self, idx: u32) -> Option<ClassDef> {
        self.dex()
            .class_defs()
            .get(usize::from(self.class_def_idx(idx)?))
    }

    /// Type idx of every class_def, in class_def order (out-of-range types
    /// skipped). The order `PutDeclaredClass` registers them in.
    pub fn class_def_types(&self) -> impl Iterator<Item = u32> + '_ {
        let types = self.type_count();
        self.dex()
            .class_defs()
            .iter()
            .map(|def| def.class_idx)
            .filter(move |&t| (t as usize) < types)
    }

    /// `empty_string_id`: 0 if string 0 is empty, else `NO_INDEX`.
    pub fn empty_string_id(&self) -> u32 {
        self.base.empty_string_id
    }

    /// Type idx of `Ljava/lang/annotation/Target;`, or `NO_INDEX`.
    pub fn annotation_target_class_id(&self) -> u32 {
        self.base.annotation_target_class_id
    }

    /// Type idx of `Ljava/lang/annotation/Retention;`, or `NO_INDEX`.
    pub fn annotation_retention_class_id(&self) -> u32 {
        self.base.annotation_retention_class_id
    }

    /// The `ElementType` constant field `field_idx` stands for.
    pub fn target_element(&self, field_idx: u32) -> Option<TargetElementType> {
        self.base.target_element_map.get(&field_idx).copied()
    }

    /// The `RetentionPolicy` constant field `field_idx` stands for.
    pub fn retention_policy(&self, field_idx: u32) -> Option<RetentionPolicyType> {
        self.base.retention_map.get(&field_idx).copied()
    }

    /// `parameters_off` of proto `idx` (`proto_type_list`); 0 if none.
    pub fn proto_parameters_off(&self, idx: u32) -> u32 {
        self.base
            .proto_type_list
            .get(idx as usize)
            .copied()
            .unwrap_or(0)
    }

    /// Parameter type idxs of proto `idx`.
    pub fn proto_parameters(&self, idx: u32) -> Units<'_> {
        self.dex().type_list(self.proto_parameters_off(idx))
    }

    /// `GetFieldIds`: field ids whose declaring type is `idx`.
    pub fn field_ids(&self, idx: u32) -> MemberIdRange {
        let o = &self.base.field_id_offsets;
        let t = idx as usize;
        match (o.get(t), o.get(t.wrapping_add(1))) {
            (Some(&b), Some(&e)) => MemberIdRange::new(b, e),
            _ => MemberIdRange::default(),
        }
    }

    /// `GetClassFieldIds`: [`DexItem::field_ids`] of a type defined here.
    pub fn class_field_ids(&self, idx: u32) -> MemberIdRange {
        if self.is_type_defined(idx) {
            self.field_ids(idx)
        } else {
            MemberIdRange::default()
        }
    }

    /// `GetInterfaceTypeIds`: interfaces of a type defined here.
    pub fn interface_type_ids(&self, idx: u32) -> Units<'_> {
        match self.class_def(idx) {
            Some(def) => self.dex().type_list(def.interfaces_off),
            None => Units::default(),
        }
    }

    /// Source file of type `idx` (`class_source_files`); empty if none.
    pub fn class_source_file(&self, idx: u32) -> &[u8] {
        let s = self
            .base
            .class_source_files
            .get(idx as usize)
            .copied()
            .unwrap_or(NO_INDEX);
        self.string(s)
    }

    /// class_def access flags of type `idx`; 0 if not defined here.
    pub fn class_access_flags(&self, idx: u32) -> u32 {
        self.base
            .class_access_flags
            .get(idx as usize)
            .copied()
            .unwrap_or(0)
    }

    /// Methods defined by type `idx`, ascending (`class_method_ids`).
    #[inline]
    pub fn class_method_ids(&self, idx: u32) -> &[u32] {
        self.base.class_method_ids.get(idx as usize)
    }

    /// Access flags of method `idx` from its class data; 0 if none.
    pub fn method_access_flags(&self, idx: u32) -> u32 {
        self.base
            .method_access_flags
            .get(idx as usize)
            .copied()
            .unwrap_or(0)
    }

    /// Access flags of field `idx` from its class data; 0 if none.
    pub fn field_access_flags(&self, idx: u32) -> u32 {
        self.base
            .field_access_flags
            .get(idx as usize)
            .copied()
            .unwrap_or(0)
    }

    /// `code_off` of method `idx` (`method_codes`); 0 if none.
    pub fn method_code_off(&self, idx: u32) -> u32 {
        self.base
            .method_codes
            .get(idx as usize)
            .copied()
            .unwrap_or(0)
    }

    /// Whether the name of method `idx` passes `test`; a test that accepts every name is not
    /// asked whether there is such a method.
    #[inline]
    pub(crate) fn method_name_matches(&self, idx: u32, test: &StringTest<'_>) -> bool {
        test.is_any()
            || self
                .method_id(idx)
                .is_some_and(|m| test.matches(self.string(m.name_idx)))
    }

    /// `method_ids[idx]`.
    #[inline]
    pub(crate) fn method_id(&self, idx: u32) -> Option<MethodId> {
        self.layout.method(self.data(), idx)
    }

    /// The dex view: what [`DexItem::dex`] makes a `DexFile` of.
    #[inline]
    fn data(&self) -> &[u8] {
        self.layout.view(self.image.bytes())
    }

    /// The code of method `idx`, if it has one that fits the file.
    #[inline]
    pub fn method_code(&self, idx: u32) -> Option<CodeItem<'_>> {
        self.dex().code(self.method_code_off(idx))
    }

    // ---- flag tables (None until the flag is built) ------------------------

    /// kOpSequence: opcodes of each method.
    pub fn method_op_seqs(&self) -> Option<&CompactIdIndex<u8>> {
        self.lazy.method_opcode_seq.get()
    }

    /// kMethodInvoking: method operands of each method's `invoke-*`.
    pub fn method_invokings(&self) -> Option<&CompactIdIndex<InvokeOperandId>> {
        self.lazy.method_invoking_ids.get()
    }

    /// kCallerMethod: local caller counts per invoked method, in the count
    /// phase. Cross-dex aggregation (Task 12) lays out the final rows.
    pub fn method_caller_counts(&self) -> Option<&CompactMethodIndex> {
        self.lazy.method_caller_counts.get()
    }

    /// kUsingString: string idxs of each method's `const-string*`.
    pub fn method_using_strings(&self) -> Option<&CompactIdIndex<u32>> {
        self.lazy.method_using_string_ids.get()
    }

    /// kMethodUsingField: field uses (see `index::decode_field_use`).
    pub fn method_using_fields(&self) -> Option<&CompactIdIndex<FieldUse>> {
        self.lazy.method_using_field_ids.get()
    }

    /// kRwFieldMethod: local reader counts per field, in the count phase.
    pub fn field_get_counts(&self) -> Option<&CompactMethodIndex> {
        self.lazy.field_get_counts.get()
    }

    /// kRwFieldMethod: local writer counts per field, in the count phase.
    pub fn field_put_counts(&self) -> Option<&CompactMethodIndex> {
        self.lazy.field_put_counts.get()
    }

    /// kUsingNumber: numeric literals of each method.
    pub fn method_using_numbers(&self) -> Option<&CompactIdIndex<EncodeNumber>> {
        self.lazy.method_using_numbers.get()
    }

    /// kClassAnnotation: annotation set offset by type idx (0 = none).
    pub fn class_annotations(&self) -> Option<&[u32]> {
        self.lazy.class_annotations.get().map(Vec::as_slice)
    }

    /// kFieldAnnotation: annotation set offset by field idx (0 = none).
    pub fn field_annotations(&self) -> Option<&[u32]> {
        self.lazy.field_annotations.get().map(Vec::as_slice)
    }

    /// kMethodAnnotation: annotation set offset by method idx (0 = none).
    pub fn method_annotations(&self) -> Option<&[u32]> {
        self.lazy.method_annotations.get().map(Vec::as_slice)
    }

    /// kParamAnnotation: per-parameter annotation set offsets by method idx.
    pub fn method_parameter_annotations(&self) -> Option<&CompactIdIndex<u32>> {
        self.lazy.method_parameter_annotations.get()
    }

    // ---- cross-dex tables (built by `DexKit`, see `xref`) ---------------------

    /// `dex_cross_flag` and its claims.
    pub(crate) fn cross_gate(&self) -> &FlagGate {
        &self.cross.gate
    }

    /// Cross-ref flags whose bindings are built (`dex_cross_flag`).
    pub fn cross_ready_flags(&self) -> u32 {
        self.cross.gate.ready()
    }

    /// `method_cross_info`, once built.
    pub(crate) fn method_bindings(&self) -> Option<&Bindings> {
        self.cross.method_cross_info.get()
    }

    /// `field_cross_info`, once built.
    pub(crate) fn field_bindings(&self) -> Option<&Bindings> {
        self.cross.field_cross_info.get()
    }

    /// `method_cross_info[idx]`: `(dex_id, method_idx)` of the definition of method `idx`, a
    /// method of a type another dex defines. `None` until the `K_CALLER_METHOD` bindings are
    /// built, for a method of a type defined here, and for one the binding did not match.
    #[inline]
    pub fn method_cross_info(&self, idx: u32) -> Option<(u16, u32)> {
        self.cross.method_cross_info.get()?.get(idx)
    }

    /// `field_cross_info[idx]`, like [`DexItem::method_cross_info`] for the
    /// `K_FIELD_IDENTITY` bindings.
    #[inline]
    pub fn field_cross_info(&self, idx: u32) -> Option<(u16, u32)> {
        self.cross.field_cross_info.get()?.get(idx)
    }

    /// Publishes what `PutCrossRef` computed for this dex.
    pub(crate) fn publish_cross_ref(
        &self,
        methods: Option<CrossBindings>,
        fields: Option<CrossBindings>,
    ) {
        if let Some((info, work)) = methods {
            self.cross.pending_method_work.lock().extend(work);
            let _ = self.cross.method_cross_info.set(info);
        }
        if let Some((info, work)) = fields {
            self.cross.pending_field_work.lock().extend(work);
            let _ = self.cross.field_cross_info.set(info);
        }
    }

    /// The pending caller (`fields == false`) or field work items, in push order.
    pub(crate) fn pending_work(&self, fields: bool) -> Vec<AggregateWork> {
        if fields {
            self.cross.pending_field_work.lock().clone()
        } else {
            self.cross.pending_method_work.lock().clone()
        }
    }

    /// Publishes the aggregated caller rows and drops the consumed work items.
    pub(crate) fn publish_callers(&self, callers: CompactMethodIndex) {
        let _ = self.cross.method_caller_ids.set(callers);
        std::mem::take(&mut *self.cross.pending_method_work.lock());
    }

    /// Publishes the aggregated field reader / writer rows and drops the consumed work items.
    pub(crate) fn publish_field_rw(&self, get: CompactMethodIndex, put: CompactMethodIndex) {
        let _ = self.cross.field_get_method_ids.set(get);
        let _ = self.cross.field_put_method_ids.set(put);
        std::mem::take(&mut *self.cross.pending_field_work.lock());
    }

    /// Aggregated `method_caller_ids`: every `(dex, method)` invoking each method of this dex.
    pub fn method_callers(&self) -> Option<&CompactMethodIndex> {
        self.cross.method_caller_ids.get()
    }

    /// Aggregated `field_get_method_ids`: every `(dex, method)` reading each field.
    pub fn field_get_methods(&self) -> Option<&CompactMethodIndex> {
        self.cross.field_get_method_ids.get()
    }

    /// Aggregated `field_put_method_ids`: every `(dex, method)` writing each field.
    pub fn field_put_methods(&self) -> Option<&CompactMethodIndex> {
        self.cross.field_put_method_ids.get()
    }

    // ---- per-method getters (table when built, else read the code) ----------

    /// `type_def_idx[idx]` as C++ reads it: 0 for a type this dex does not
    /// define. `None` only when `idx` is not a type of this dex.
    pub(crate) fn raw_class_def_idx(&self, idx: u32) -> Option<ClassDefIndex> {
        self.base.type_def_idx.get(idx as usize).copied()
    }

    /// `GetMethodOpCodes`: the opcode of every instruction of method `idx`
    /// (kOpSequence table when built, else `GetOpSeqFromCode`).
    pub fn method_op_codes(&self, idx: u32) -> Vec<u8> {
        if let Some(table) = self.method_op_seqs() {
            return table.get(idx as usize).to_vec();
        }
        self.method_code(idx)
            .map(|code| code.iter().map(|(_, op, _)| op).collect())
            .unwrap_or_default()
    }

    /// `GetUsingStrings`, as string idxs: the operands of the `const-string*`
    /// instructions of method `idx` (kUsingString table when built, else
    /// `GetUsingStringsFromCode`).
    pub fn method_using_string_ids(&self, idx: u32) -> Vec<u32> {
        if let Some(table) = self.method_using_strings() {
            return table.get(idx as usize).to_vec();
        }
        let Some(code) = self.method_code(idx) else {
            return Vec::new();
        };
        code.iter()
            .filter_map(|(_, op, insn)| match op {
                0x1a => insn.get(1).map(u32::from),
                0x1b => insn.get_u32(1),
                _ => None,
            })
            .collect()
    }

    /// `GetUsingNumbers`: the numeric literals of method `idx` (kUsingNumber
    /// table when built, else `ParseUsingNumbersFromCode`).
    pub fn method_using_number_list(&self, idx: u32) -> Vec<EncodeNumber> {
        if let Some(table) = self.method_using_numbers() {
            return table.get(idx as usize).to_vec();
        }
        self.method_code(idx)
            .map(|code| {
                code.iter()
                    .filter_map(|(_, op, insn)| encode_number(op, insn))
                    .collect()
            })
            .unwrap_or_default()
    }

    // ---- InitCache ---------------------------------------------------------

    /// The offset of a valid annotation set, else 0 (`ExtractAnnotationSet`
    /// returns null for 0; a malformed set is dropped instead of aborting).
    fn checked_set(&self, dex: &DexFile<'_>, off: u32) -> u32 {
        if off != 0 && dex.annotation_set(off).is_ok() {
            off
        } else {
            0
        }
    }

    /// `InitCache`: builds and publishes the tables of `flags`.
    fn init_cache(&self, flags: u32) {
        #[cfg(test)]
        for (bit, count) in self.builds.iter().enumerate() {
            if flags & (1 << bit) != 0 {
                count.fetch_add(1, Ordering::SeqCst);
            }
        }
        let dex = self.dex();
        let method_count = dex.method_count();
        let need_op_seq = flags & K_OP_SEQUENCE != 0;
        let need_using_string = flags & K_USING_STRING != 0;
        let need_using_field = flags & K_METHOD_USING_FIELD != 0;
        let need_invoking = flags & K_METHOD_INVOKING != 0;
        let need_caller = flags & K_CALLER_METHOD != 0;
        let need_rw_field = flags & K_RW_FIELD_METHOD != 0;
        let need_using_number = flags & K_USING_NUMBER != 0;

        let mut op_seq = need_op_seq.then(|| CompactIdIndex::with_rows(method_count));
        let mut invoking = need_invoking.then(|| CompactIdIndex::with_rows(method_count));
        let mut using_string = need_using_string.then(|| CompactIdIndex::with_rows(method_count));
        let mut using_field = need_using_field.then(|| CompactIdIndex::with_rows(method_count));
        let mut using_number = need_using_number.then(|| CompactIdIndex::with_rows(method_count));
        let mut callers = need_caller.then(|| CompactMethodIndex::begin_counts(method_count));
        let mut caller_edges = 0u64;
        // C++ counts callers at the invoke while building the forward rows,
        // and otherwise from the published rows. Without either (C++ would
        // read an unbuilt index) count at the invoke too.
        let count_at_invoke =
            need_caller && (need_invoking || self.lazy.method_invoking_ids.get().is_none());

        let need_foreach_method = need_op_seq
            || need_invoking
            || need_using_string
            || need_using_field
            || need_rw_field
            || need_using_number
            || count_at_invoke;
        if need_foreach_method {
            // Every method id gets a row, so empty rows have boundaries too.
            for m in 0..method_count as u32 {
                let mut op_row = op_seq.as_mut().map(|i| i.begin_row(m));
                let mut str_row = using_string.as_mut().map(|i| i.begin_row(m));
                let mut inv_row = invoking.as_mut().map(|i| i.begin_row(m));
                let mut fld_row = using_field.as_mut().map(|i| i.begin_row(m));
                let mut num_row = using_number.as_mut().map(|i| i.begin_row(m));
                if let Some(code) = self.method_code(m) {
                    each_insn(code.insns(), |op, operand, insn| {
                        if let Some(r) = op_row.as_deref_mut() {
                            r.push(op);
                        }
                        match operand {
                            Operand::None => {}
                            Operand::String | Operand::StringJumbo => {
                                let idx = match operand {
                                    Operand::String => insn.get(1).map(u32::from),
                                    _ => insn.get_u32(1),
                                };
                                if let (Some(r), Some(idx)) = (str_row.as_deref_mut(), idx) {
                                    r.push(idx);
                                }
                            }
                            Operand::FieldGet | Operand::FieldPut => {
                                if let (Some(r), Some(f)) = (fld_row.as_deref_mut(), insn.get(1)) {
                                    r.push(encode_field_use(f, operand == Operand::FieldGet));
                                }
                            }
                            Operand::Invoke => {
                                let Some(target) = insn.get(1) else {
                                    return;
                                };
                                if let Some(r) = inv_row.as_deref_mut() {
                                    r.push(target);
                                }
                                if count_at_invoke {
                                    if let Some(c) = callers.as_mut() {
                                        caller_edges += u64::from(c.count(u32::from(target)));
                                    }
                                }
                            }
                            Operand::Number => {
                                if let Some(r) = num_row.as_deref_mut() {
                                    if let Some(number) = encode_number(op, insn) {
                                        r.push(number);
                                    }
                                }
                            }
                        }
                    });
                }
                if let Some(i) = op_seq.as_mut() {
                    i.end_row(m);
                }
                if let Some(i) = invoking.as_mut() {
                    i.end_row(m);
                }
                if let Some(i) = using_string.as_mut() {
                    i.end_row(m);
                }
                if let Some(i) = using_field.as_mut() {
                    i.end_row(m);
                }
                if let Some(i) = using_number.as_mut() {
                    i.end_row(m);
                }
            }
        }

        if let Some(mut c) = callers {
            if !count_at_invoke {
                // Late caller construction reads the published forward rows.
                if let Some(inv) = self.lazy.method_invoking_ids.get() {
                    for t in self.class_def_types() {
                        for &m in self.class_method_ids(t) {
                            for &target in inv.get(m as usize) {
                                caller_edges += u64::from(c.count(u32::from(target)));
                            }
                        }
                    }
                }
            }
            c.finish_counts(caller_edges);
            let _ = self.lazy.method_caller_counts.set(c);
        }

        if need_rw_field {
            let field_count = dex.field_count();
            let mut get = CompactMethodIndex::begin_counts(field_count);
            let mut put = CompactMethodIndex::begin_counts(field_count);
            let (mut get_edges, mut put_edges) = (0u64, 0u64);
            if let Some(uses) = using_field
                .as_ref()
                .or_else(|| self.lazy.method_using_field_ids.get())
            {
                for t in self.class_def_types() {
                    for &m in self.class_method_ids(t) {
                        for &u in uses.get(m as usize) {
                            let (field, getter) = crate::index::decode_field_use(u);
                            if getter {
                                get_edges += u64::from(get.count(field));
                            } else {
                                put_edges += u64::from(put.count(field));
                            }
                        }
                    }
                }
            }
            get.finish_counts(get_edges);
            put.finish_counts(put_edges);
            let _ = self.lazy.field_get_counts.set(get);
            let _ = self.lazy.field_put_counts.set(put);
        }

        if let Some(i) = op_seq {
            let _ = self.lazy.method_opcode_seq.set(i);
        }
        if let Some(i) = invoking {
            let _ = self.lazy.method_invoking_ids.set(i);
        }
        if let Some(i) = using_string {
            let _ = self.lazy.method_using_string_ids.set(i);
        }
        if let Some(i) = using_field {
            let _ = self.lazy.method_using_field_ids.set(i);
        }
        if let Some(i) = using_number {
            let _ = self.lazy.method_using_numbers.set(i);
        }

        self.init_annotations(&dex, flags);
    }

    /// The annotation part of `InitCache`.
    fn init_annotations(&self, dex: &DexFile<'_>, flags: u32) {
        let need_class = flags & K_CLASS_ANNOTATION != 0;
        let need_field = flags & K_FIELD_ANNOTATION != 0;
        let need_method = flags & K_METHOD_ANNOTATION != 0;
        let need_param = flags & K_PARAM_ANNOTATION != 0;
        if !(need_class || need_field || need_method || need_param) {
            return;
        }
        let method_count = dex.method_count();
        let mut class_sets = need_class.then(|| vec![0u32; dex.type_count()]);
        let mut field_sets = need_field.then(|| vec![0u32; dex.field_count()]);
        let mut method_sets = need_method.then(|| vec![0u32; method_count]);
        // `StageRowSource`: the ref list offset of each method, last wins.
        let mut param_sources = need_param.then(|| vec![0u32; method_count]);
        let mut param_count = 0usize;

        for def in dex.class_defs() {
            if def.annotations_off == 0 {
                continue;
            }
            let Some(dir) = dex.annotations_directory(def.annotations_off) else {
                continue;
            };
            if let Some(slot) = class_sets
                .as_mut()
                .and_then(|v| v.get_mut(def.class_idx as usize))
            {
                *slot = self.checked_set(dex, dir.class_annotations_off);
            }
            if let Some(v) = field_sets.as_mut() {
                for (field, off) in dir.fields().raw() {
                    if let Some(slot) = v.get_mut(field as usize) {
                        *slot = self.checked_set(dex, off);
                    }
                }
            }
            if let Some(v) = method_sets.as_mut() {
                for (method, off) in dir.methods().raw() {
                    if let Some(slot) = v.get_mut(method as usize) {
                        *slot = self.checked_set(dex, off);
                    }
                }
            }
            if let Some(v) = param_sources.as_mut() {
                for (method, off) in dir.parameters().raw() {
                    let Some(slot) = v.get_mut(method as usize) else {
                        continue;
                    };
                    // Staged as is, like `StageRowSource`; a source that does
                    // not parse as a ref list gives an empty row below.
                    *slot = off;
                    if off != 0 {
                        let len = u32_at(dex.bytes(), off as usize).unwrap_or(0);
                        param_count = param_count.saturating_add(len as usize);
                    }
                }
            }
        }

        if let Some(v) = class_sets {
            let _ = self.lazy.class_annotations.set(v);
        }
        if let Some(v) = field_sets {
            let _ = self.lazy.field_annotations.set(v);
        }
        if let Some(v) = method_sets {
            let _ = self.lazy.method_annotations.set(v);
        }
        if let Some(sources) = param_sources {
            let mut index = CompactIdIndex::with_rows(method_count);
            index.reserve_values(param_count.min(dex.bytes().len() / 4));
            for (m, &source) in sources.iter().enumerate() {
                let m = m as u32;
                let row = index.begin_row(m);
                if source != 0 {
                    if let Ok(list) = crate::dex::AnnotationSetRefList::parse(dex.bytes(), source) {
                        row.extend(list.set_offsets().map(|off| self.checked_set(dex, off)));
                    }
                }
                index.end_row(m);
            }
            let _ = self.lazy.method_parameter_annotations.set(index);
        }
    }
}

impl Base {
    /// `InitBaseCache`, minus `PutDeclaredClass` (done by `DexKit`).
    fn build(dex: &DexFile<'_>) -> Base {
        let data = dex.bytes();
        let h = *dex.header();
        let mut b = Base {
            empty_string_id: NO_INDEX,
            annotation_target_class_id: NO_INDEX,
            annotation_retention_class_id: NO_INDEX,
            ..Base::default()
        };

        // strings
        let base_ptr = data.as_ptr() as usize;
        b.strings = (0..h.string_ids_size)
            .map(|i| {
                dex.try_string(i)
                    .and_then(|s| {
                        Some(StrSpan {
                            off: u32::try_from(s.as_ptr() as usize - base_ptr).ok()?,
                            len: u32::try_from(s.len()).ok()?,
                        })
                    })
                    .unwrap_or_default()
            })
            .collect();
        if b.strings.first().is_some_and(|s| s.len == 0) {
            b.empty_string_id = 0;
        }
        let string = |idx: u32| -> &[u8] {
            b.strings.get(idx as usize).map_or(&[], |s| {
                let start = s.off as usize;
                data.get(start..start + s.len as usize).unwrap_or(&[])
            })
        };

        // type names
        let type_count = h.type_ids_size as usize;
        let mut type_names = Vec::with_capacity(type_count);
        let mut array_counts = Vec::with_capacity(type_count);
        for t in 0..type_count {
            let desc_idx = u32_at(data, h.type_ids_off as usize + t * 4).unwrap_or(NO_INDEX);
            let span = b
                .strings
                .get(desc_idx as usize)
                .copied()
                .unwrap_or_default();
            let name = string(desc_idx);
            // `find_first_not_of('[')` narrowed to u8; npos becomes 0xFF.
            let count = match name.iter().position(|&c| c != b'[') {
                Some(n) => n as u8,
                None => u8::MAX,
            };
            type_names.push(span);
            array_counts.push(count);
        }
        let type_name = |t: u32| -> &[u8] {
            type_names.get(t as usize).map_or(&[], |s: &StrSpan| {
                let start = s.off as usize;
                data.get(start..start + s.len as usize).unwrap_or(&[])
            })
        };
        let mut type_ids_map = DescTable::with_capacity(type_count);
        for t in 0..type_count as u32 {
            type_ids_map.insert_last(type_name(t), t, type_name);
        }
        let lookup = |desc: &[u8]| type_ids_map.get(desc, type_name).unwrap_or(NO_INDEX);
        let element_type_idx = lookup(b"Ljava/lang/annotation/ElementType;");
        b.annotation_target_class_id = lookup(b"Ljava/lang/annotation/Target;");
        let retention_policy_type_idx = lookup(b"Ljava/lang/annotation/RetentionPolicy;");
        b.annotation_retention_class_id = lookup(b"Ljava/lang/annotation/Retention;");

        // protos
        b.proto_type_list = (0..h.proto_ids_size)
            .map(|p| dex.try_proto(p).map_or(0, |p| p.parameters_off))
            .collect();

        // field ranges and annotation enum constants
        let field_count = h.field_ids_size;
        let mut offsets = vec![0u32; type_count + 1];
        let mut next = 0usize;
        for f in 0..field_count {
            let Some(field) = dex.try_field(f) else {
                continue;
            };
            let class_idx = usize::from(field.class_idx);
            while next <= class_idx && next < offsets.len() {
                offsets[next] = f;
                next += 1;
            }
            let class_idx = u32::from(field.class_idx);
            if class_idx == element_type_idx {
                let t = match string(field.name_idx) {
                    b"TYPE" => Some(TargetElementType::Type),
                    b"FIELD" => Some(TargetElementType::Field),
                    b"METHOD" => Some(TargetElementType::Method),
                    b"PARAMETER" => Some(TargetElementType::Parameter),
                    b"CONSTRUCTOR" => Some(TargetElementType::Constructor),
                    b"LOCAL_VARIABLE" => Some(TargetElementType::LocalVariable),
                    b"ANNOTATION_TYPE" => Some(TargetElementType::AnnotationType),
                    b"PACKAGE" => Some(TargetElementType::Package),
                    b"TYPE_PARAMETER" => Some(TargetElementType::TypeParameter),
                    b"TYPE_USE" => Some(TargetElementType::TypeUse),
                    _ => None,
                };
                if let Some(t) = t {
                    b.target_element_map.insert(f, t);
                }
            } else if class_idx == retention_policy_type_idx {
                let r = match string(field.name_idx) {
                    b"SOURCE" => Some(RetentionPolicyType::Source),
                    b"CLASS" => Some(RetentionPolicyType::Class),
                    b"RUNTIME" => Some(RetentionPolicyType::Runtime),
                    _ => None,
                };
                if let Some(r) = r {
                    b.retention_map.insert(f, r);
                }
            }
        }
        for o in offsets.iter_mut().skip(next) {
            *o = field_count;
        }
        b.field_id_offsets = offsets;

        // class defs
        let method_count = h.method_ids_size as usize;
        b.type_def_flag = vec![false; type_count];
        b.type_def_idx = vec![0; type_count];
        b.class_source_files = vec![NO_INDEX; type_count];
        b.class_access_flags = vec![0; type_count];
        b.method_access_flags = vec![0; method_count];
        b.method_codes = vec![0; method_count];
        b.field_access_flags = vec![0; field_count as usize];
        let class_defs = dex.class_defs();
        let mut defined_methods = 0usize;
        for (def_idx, def) in class_defs.iter().enumerate() {
            let t = def.class_idx as usize;
            // C++ aborts on a class_def position past u16 (`CheckedIndexCast`).
            let (Some(_), Ok(def_idx)) = (b.type_def_flag.get(t), ClassDefIndex::try_from(def_idx))
            else {
                continue;
            };
            if def.source_file_idx != NO_INDEX {
                b.class_source_files[t] = def.source_file_idx;
            }
            b.type_def_flag[t] = true;
            b.type_def_idx[t] = def_idx;
            b.class_access_flags[t] = def.access_flags;
            if let Some(cd) = dex.class_data(&def) {
                defined_methods = defined_methods
                    .saturating_add(cd.direct_methods_size() as usize)
                    .saturating_add(cd.virtual_methods_size() as usize);
            }
        }

        let mut class_methods = CompactIdIndex::with_rows(type_count);
        // `ClassData::parse` bounds the sizes by the remaining bytes.
        class_methods.reserve_values(defined_methods.min(data.len() / 2));
        // ClassDefs follow dependency order, not type-ID order. Visit every
        // type so adjacent offsets delimit empty rows too.
        for t in 0..type_count as u32 {
            let row = class_methods.begin_row(t);
            let row_begin = row.len();
            let def = b.type_def_flag[t as usize]
                .then(|| class_defs.get(usize::from(b.type_def_idx[t as usize])))
                .flatten();
            if let Some(cd) = def.and_then(|def| dex.class_data(&def)) {
                for f in cd.static_fields().chain(cd.instance_fields()) {
                    if let Some(slot) = b.field_access_flags.get_mut(f.field_idx as usize) {
                        *slot = f.access_flags;
                    }
                }
                for m in cd.methods() {
                    let i = m.method_idx as usize;
                    if i >= method_count {
                        continue;
                    }
                    b.method_access_flags[i] = m.access_flags;
                    if m.code_off != 0 {
                        b.method_codes[i] = m.code_off;
                    }
                    row.push(m.method_idx);
                }
                // Direct and virtual lists are each sorted; keep the
                // combined method-id order.
                row[row_begin..].sort_unstable();
            }
            class_methods.end_row(t);
        }
        b.class_method_ids = class_methods;
        b.type_names = type_names;
        b.type_name_array_count = array_counts;
        b.type_ids_map = type_ids_map;
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DexKit;
    use std::path::PathBuf;
    use std::sync::Barrier;

    fn demo_apk() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dexkit/apk/demo.apk")
    }

    #[test]
    fn concurrent_ensure_init_builds_once() {
        let kit = DexKit::open(&demo_apk(), 0).expect("open demo.apk");
        let items = kit.dex_items();
        assert!(!items.is_empty());
        for item in &items {
            let barrier = Barrier::new(8);
            std::thread::scope(|s| {
                for _ in 0..8 {
                    s.spawn(|| {
                        barrier.wait();
                        item.ensure_init(K_USING_STRING);
                        assert!(item.method_using_strings().is_some());
                    });
                }
            });
            assert_eq!(item.builds_of(K_USING_STRING), 1, "dex {}", item.id());
            // Ready flags are never rebuilt.
            item.ensure_init(K_USING_STRING);
            assert_eq!(item.builds_of(K_USING_STRING), 1);
        }
    }

    #[test]
    fn overlapping_requests_build_each_flag_once() {
        let kit = DexKit::open(&demo_apk(), 0).expect("open demo.apk");
        let item = kit.dex_item(0).unwrap();
        let requests = [
            K_USING_STRING | K_OP_SEQUENCE,
            K_OP_SEQUENCE | K_METHOD_INVOKING | K_CALLER_METHOD,
            K_RW_FIELD_METHOD,
            K_USING_STRING | K_CLASS_ANNOTATION | K_PARAM_ANNOTATION,
        ];
        let barrier = Barrier::new(16);
        std::thread::scope(|s| {
            for i in 0..16 {
                let (item, barrier) = (&item, &barrier);
                s.spawn(move || {
                    barrier.wait();
                    item.ensure_init(requests[i % requests.len()]);
                });
            }
        });
        for flag in [
            K_USING_STRING,
            K_OP_SEQUENCE,
            K_METHOD_INVOKING,
            K_CALLER_METHOD,
            K_RW_FIELD_METHOD,
            K_METHOD_USING_FIELD,
            K_CLASS_ANNOTATION,
            K_PARAM_ANNOTATION,
        ] {
            assert_eq!(item.builds_of(flag), 1, "flag {flag:#x}");
            assert!(!item.need_init(flag));
        }
        assert_eq!(item.builds_of(K_USING_NUMBER), 0);
    }

    /// A binding to method or field 0 of dex 0 is a binding: an unbound slot is 0, so the idx
    /// is stored plus 1.
    #[test]
    fn a_binding_to_member_0_of_dex_0_is_kept() {
        let mut bindings = Bindings::new(4);
        bindings.set(1, 0, 0);
        bindings.set(2, u16::MAX, u32::MAX - 1);
        bindings.set(3, 1, 0);
        // Out of range: ignored.
        bindings.set(4, 0, 0);
        let all: Vec<_> = (0..5).map(|m| bindings.get(m)).collect();
        assert_eq!(
            all,
            [
                None,
                Some((0, 0)),
                Some((u16::MAX, u32::MAX - 1)),
                Some((1, 0)),
                None
            ]
        );
    }

    /// `ensure_init` publishes `K_USING_STRING` before it builds the inverted string index, as
    /// `InitDexCache` does. If that build panics, the flag stays published and a retry does not
    /// build the index: whatever reads the index builds it when it is missing, and the query
    /// plans, which only look whether it is there, take their way without it.
    #[test]
    fn a_missing_inverted_index_is_built_by_its_readers() {
        use crate::index::inverted_string::Route;
        use crate::schema::{
            MethodMatcher, MethodMatcherArgs, StringMatchType, StringMatcher, StringMatcherArgs,
        };

        let kit = DexKit::open(&demo_apk(), 0).expect("open demo.apk");
        let item = kit.dex_item(0).unwrap();
        // What a panic in `ensure_inverted_strings` leaves behind: the table, and no index.
        let claim = item.init_gate.begin(K_USING_STRING);
        item.init_cache(claim.flags());
        claim.finish();
        item.ensure_init(K_USING_STRING);
        assert!(item.inverted_strings().is_none());

        let forward = item.method_using_strings().expect("built");
        let (method, text) = (0..item.dex().method_count())
            .find_map(|m| {
                let text = std::str::from_utf8(item.string(*forward.get(m).first()?)).ok()?;
                (!text.is_empty()).then(|| (m, text.to_owned()))
            })
            .expect("a method that uses a string");
        let mut b = flatbuffers::FlatBufferBuilder::new();
        let value = Some(b.create_string(&text));
        let string = StringMatcher::create(
            &mut b,
            &StringMatcherArgs {
                value,
                match_type: StringMatchType::Equal,
                ignore_case: false,
            },
        );
        let using_strings = Some(b.create_vector(&[string]));
        let matcher = MethodMatcher::create(
            &mut b,
            &MethodMatcherArgs {
                using_strings,
                ..Default::default()
            },
        );
        b.finish(matcher, None);
        let matcher = flatbuffers::root::<MethodMatcher>(b.finished_data()).unwrap();
        let using = matcher.using_strings().unwrap();

        let plan = item.plan_root_string_candidates(Some(using), false);
        assert_eq!((plan.route, plan.index_ready), (Route::Range, false));
        let hits = item.build_root_string_candidates(using, false, &plan);
        assert!(hits.expect("the index is built").has(method));
        assert!(item.inverted_strings().is_some());
    }

    #[test]
    fn caller_counts_match_with_and_without_prebuilt_invoking_rows() {
        let kit = DexKit::open(&demo_apk(), 0).expect("open demo.apk");
        let joint = kit.dex_item(0).unwrap();
        joint.ensure_init(K_METHOD_INVOKING | K_CALLER_METHOD);
        let kit2 = DexKit::open(&demo_apk(), 0).expect("open demo.apk");
        let late = kit2.dex_item(0).unwrap();
        late.ensure_init(K_METHOD_INVOKING);
        late.ensure_init(K_CALLER_METHOD);
        let (a, b) = (
            joint.method_caller_counts().unwrap(),
            late.method_caller_counts().unwrap(),
        );
        assert_eq!(a.edges(), b.edges());
        assert_eq!(
            a.edges(),
            joint.method_invokings().unwrap().value_count() as u64
        );
        for m in 0..joint.dex().method_count() as u32 {
            assert_eq!(a.local_count(m), b.local_count(m));
        }
    }
}
