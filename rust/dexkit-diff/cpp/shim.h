// DexKit - An high-performance runtime parsing library for dex
// implemented in C++.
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

// C ABI between the Rust differential harness and the C++ core.
//
// Result conventions for dk_query():
//   * FlatBuffers results: the finished buffer, byte for byte as the JNI bridge returns it.
//   * GetParameterNames:   u32le count, then per element u32le length (0xFFFFFFFF = null) + bytes.
//   * GetMethodOpCodes:    u32le count, then count * u32le (the JNI bridge returns an IntArray).
//   * GetMethodUsingStrings: u32le count, then per element u32le length + bytes.
// A return value of DK_NULL means the JNI bridge would have returned a null array.

#ifndef DEXKIT_DIFF_SHIM_H
#define DEXKIT_DIFF_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Numbered in the declaration order of the query/getter `external fun`s in DexKitBridge.kt.
enum dk_kind {
    DK_BATCH_FIND_CLASS_USING_STRINGS = 0,
    DK_BATCH_FIND_METHOD_USING_STRINGS,
    DK_FIND_CLASS,
    DK_FIND_METHOD,
    DK_FIND_FIELD,
    DK_GET_CLASS_DATA,
    DK_GET_METHOD_DATA,
    DK_GET_FIELD_DATA,
    DK_GET_CLASS_BY_IDS,
    DK_GET_METHOD_BY_IDS,
    DK_GET_FIELD_BY_IDS,
    DK_GET_CLASS_ANNOTATIONS,
    DK_GET_FIELD_ANNOTATIONS,
    DK_GET_METHOD_ANNOTATIONS,
    DK_GET_PARAMETER_NAMES,
    DK_GET_PARAMETER_ANNOTATIONS,
    DK_GET_METHOD_OP_CODES,
    DK_GET_CALL_METHODS,
    DK_GET_INVOKE_METHODS,
    DK_GET_METHOD_USING_STRINGS,
    DK_GET_METHOD_USING_NUMBERS,
    DK_GET_METHOD_USING_FIELDS,
    DK_FIELD_GET_METHODS,
    DK_FIELD_PUT_METHODS,
    DK_KIND_COUNT
};

enum dk_status {
    DK_OK = 0,
    DK_NULL = 1,           // the JNI bridge returns null
    DK_BAD_KIND = -1,
    DK_BAD_INPUT = -2,     // malformed id / descriptor input
    DK_UNVERIFIED = -3,    // query buffer rejected by the C++ FlatBuffers verifier
    DK_EXCEPTION = -4,     // the C++ core threw
};

typedef struct dk_buf {
    uint8_t *data;
    size_t len;
} dk_buf;

// Opens an APK / dex file; returns NULL on failure.
void *dk_create_path(const char *path);
// Like dk_create_path, and stores the dexkit::Error code (1..) of a failed load in `*error`
// (-1 when the core threw). `error` may be NULL.
void *dk_open_path(const char *path, int *error);
// Loads in-memory dex images the way nativeInitDexKitByBytesArray does: one copied image per
// entry, then DexKit::AddImage(vector). NULL on failure, with the dexkit::Error code in `*error`
// (-1 when the core threw). `error` may be NULL.
void *dk_open_bytes(const uint8_t *const *images, const size_t *lens, size_t count, int *error);
void dk_release(void *dk);
int dk_dex_num(void *dk);

// What a loaded dex shows about itself: its id, the length of its image and an FNV-1a 64 hash of
// the image bytes (identifying the image it lives in), the offset and file size of its header
// and the sizes of its id sections.
typedef struct dk_dex_info {
    uint32_t dex_id;
    size_t image_len;
    uint64_t image_hash;
    size_t header_off;
    uint32_t file_size;
    uint32_t string_count;
    uint32_t type_count;
    uint32_t proto_count;
    uint32_t field_count;
    uint32_t method_count;
    uint32_t class_def_count;
} dk_dex_info;
// Returns 0 and fills `out`, or 1 when `index >= dk_dex_num(dk)`.
int dk_dex_info_at(void *dk, int index, dk_dex_info *out);

// Exports every loaded image into `dir` (DexKit::ExportDexFile). Returns 0 on success, the
// dexkit::Error code on failure and -1 when the core threw.
int dk_export(void *dk, const char *dir);

// The FlatBuffers queries are verified by the C++ verifier before they run, and rejected with
// DK_UNVERIFIED when they fail it. The JNI bridge does not verify (it trusts the Kotlin
// builder); the harness does, so that a malformed query cannot crash the oracle. The harness
// only feeds valid queries, so results are unaffected.
//
// `input` is, by kind: a FlatBuffers query (Find*/BatchFind*), a UTF-8 descriptor (Get*Data),
// little-endian i64 ids (Get*ByIds, any count) or exactly one little-endian i64 (the rest).
int dk_query(void *dk, int kind, const uint8_t *input, size_t len, dk_buf *out);
void dk_free(dk_buf *buf);

// Sets the number of worker threads of the query scheduler; `num` must be > 0 (the JNI bridge
// rejects 0 and negatives before it gets here).
void dk_set_thread_num(void *dk, int num);

// DexKit::InitFullCache. Returns 0, the dexkit::Error code of a failure, or -1 when the core threw.
int dk_init_full_cache(void *dk);

// Thread number set on the engine, and the workers of its shared query pool (0 until a query
// created one).
void dk_threads(void *dk, uint32_t *thread_num, uint32_t *pool_threads);

// ---- benchmark (dexkit-bench) ---------------------------------------------------------------

// Like dk_open_path, with `threads` as the thread number of the engine and of the loading itself.
void *dk_open_path_on(const char *path, int threads, int *error);

// The result of dk_run: the finished buffer inside its builder, and the builder that owns it.
typedef struct dk_result {
    void *owner;
    const uint8_t *data;
    size_t len;
} dk_result;

// Runs an operation as the JNI bridge does and nothing else: `input` is neither copied nor
// verified, and the result stays in its builder until dk_result_free. `input` must be aligned to 8
// and, for a Find*/BatchFind* kind, a buffer that dk_verify accepts. Other kinds are
// GetCallMethods and GetInvokeMethods, with one id. Returns DK_OK and fills `out`, or the status
// of the failure (DK_NULL for a null result).
int dk_run(void *dk, int kind, const uint8_t *input, size_t len, dk_result *out);
void dk_result_free(dk_result *result);

// Whether every table is built (nothing is left for InitFullCache). No query may be running.
int dk_is_warm(void *dk);

// Runs the C++ FlatBuffers verifier for the query root of `kind` (Find*/BatchFind* only).
// Returns 1 when the buffer verifies, 0 when it does not, DK_BAD_KIND for any other kind.
int dk_verify(int kind, const uint8_t *input, size_t len);

// Runs the query analysis of the Find*/BatchFind* entry points (`Analyze` + `HasComposite`, or
// the fixed kUsingString of the batch queries) on a query buffer of `kind`. Returns the init
// flags the query enters with, or UINT32_MAX for a bad kind or a buffer that does not verify.
// When `declared` is not NULL it receives the declared classes as a u32 count followed by
// length-prefixed strings; free it with dk_free.
uint32_t dk_analyze(int kind, const uint8_t *input, size_t len, dk_buf *declared);

// ---- string matching and string indexes (Task 13) -------------------------------------------
//
// Direct entry points into the C++ string machinery, so the Rust ports can be diffed without
// running a whole query.

// `DexItem::IsStringMatched(hay, matcher)` with `matcher` a finished `StringMatcher` root
// buffer. Returns 1 / 0, or DK_BAD_INPUT when the buffer fails the C++ verifier.
int dk_string_match(const uint8_t *hay, size_t len, const uint8_t *matcher, size_t matcher_len);

// dk_string_match of one matcher against `count` strings: `out[i]` is 1 or 0. Returns DK_OK, or
// DK_BAD_INPUT when the matcher fails the C++ verifier.
int dk_string_match_many(const uint8_t *const *strings, const size_t *lens, size_t count,
                         const uint8_t *matcher, size_t matcher_len, uint8_t *out);

// `string_pool::FindIds` over `count` strings (which must follow the DEX ordering contract).
// Fills `out` with begin, end and `valid`.
void dk_find_ids(const uint8_t *const *strings, const size_t *lens, size_t count,
                 const uint8_t *ascii, size_t ascii_len, int prefix, size_t out[3]);

// `inverted_string::Index::Build` over the forward rows `offsets[m]..offsets[m + 1]` of `ids`
// (`methods + 1` offsets). NULL when the C++ index reports `!Ready()`.
void *dk_inverted_build(size_t strings, size_t methods, const uint32_t *offsets, const uint32_t *ids);
// `VisitRange(begin, end)`: copies the visited methods, in visiting order, to `out` (at most
// `cap`) and returns how many were visited.
size_t dk_inverted_visit(void *index, size_t begin, size_t end, uint32_t *out, size_t cap);
size_t dk_inverted_count(void *index, size_t begin, size_t end);
// `EachString`: the indexed string ids in increasing order, like dk_inverted_visit.
size_t dk_inverted_strings(void *index, uint32_t *out, size_t cap);
void dk_inverted_free(void *index);

// `trie::PackageTrie`.
void *dk_trie_new(void);
void dk_trie_insert(void *trie, const uint8_t *word, size_t len, int is_white, int ignore_case);
int dk_trie_search(void *trie, const uint8_t *word, size_t len, int ignore_case);
void dk_trie_free(void *trie);

// `acdat::Builder` + `ParseText` over `count` keywords with their ignore-case flags. Hits are
// written as (begin, end, keyword index) u32 triples to `out` (at most `cap` triples) in the
// order ParseText reports them; the return value is the number of hits.
void *dk_ac_new(const uint8_t *const *keywords, const size_t *lens, const uint8_t *ignore, size_t count);
size_t dk_ac_parse(void *ac, const uint8_t *text, size_t len, uint32_t *out, size_t cap);
void dk_ac_free(void *ac);

// `DexItem::BuildStringCandidateGroups` of dex `dex_index`, after `InitDexCache(kUsingString)`.
// Keyword `i` is `keywords[i]` with `ignore[i]` and the `StringMatchType` value `types[i]`
// (distinct byte strings, no SimilarRegex). Group `g` is the key `keys[g]` and the keywords
// `group_keywords[group_offsets[g]..group_offsets[g + 1]]`. `out` receives a u32le `ok` flag
// and, when it is 1, per group in key order a u32le count followed by the u32le entity ids in
// increasing order. Returns DK_OK, DK_BAD_INPUT for a bad dex index or DK_EXCEPTION.
int dk_build_candidates(void *dk, int dex_index, const uint8_t *const *keywords, const size_t *lens,
                        const uint8_t *ignore, const uint8_t *types, size_t keyword_count,
                        const uint8_t *const *keys, const size_t *key_lens,
                        const uint32_t *group_offsets, const uint32_t *group_keywords,
                        size_t group_count, int classes, dk_buf *out);

// `InitDexCache(flags)`.
int dk_init_cache(void *dk, uint32_t flags);

// `DexItem::IsAnnotationsMatched` of dex `dex_index` on the class (kind 0, by type idx), field
// (1) or method (2) annotation sets `idxs`, against `matcher()->annotations()` of the
// `FindClass` query `query`, under one query context. `out[i]` is 1 for a match.
int dk_match_annotations(void *dk, int dex_index, int kind, const uint32_t *idxs, size_t count,
                         const uint8_t *query, size_t len, uint8_t *out);

// `DexItem::IsClassMatched` / `IsFieldMatched` / `IsMethodMatched` of dex `dex_index` on the
// type / field / method idxs `idxs`, against `matcher()` of the `FindClass` / `FindField` /
// `FindMethod` query `query`, under one query context. `out[i]` is 1 for a match. The tables
// the matchers read must have been built with `dk_init_cache`.
int dk_match_class(void *dk, int dex_index, const uint32_t *idxs, size_t count,
                   const uint8_t *query, size_t len, uint8_t *out);
int dk_match_field(void *dk, int dex_index, const uint32_t *idxs, size_t count,
                   const uint8_t *query, size_t len, uint8_t *out);
int dk_match_method(void *dk, int dex_index, const uint32_t *idxs, size_t count,
                    const uint8_t *query, size_t len, uint8_t *out);

#ifdef __cplusplus
}
#endif

#endif
