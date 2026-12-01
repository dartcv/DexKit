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

// The shim reads a DexItem's header and section counts, which the core keeps private. Only access
// is relaxed, never layout, and only in this translation unit.
// Every standard header the core pulls in is included first, because libstdc++ does not survive
// the macro.
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>
#define private public
#include "shim.h"

#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

#include "dexkit.h"
#include "analyze.h"
#include "inverted_string_index.h"
#include "package_trie.h"
#include "string_pool_lookup.h"

namespace {

using Builder = std::unique_ptr<flatbuffers::FlatBufferBuilder>;

// An aligned private copy: the JNI bridge reads queries out of a Java-owned array, so the
// buffer a query is read from is at least word aligned there as well.
std::vector<uint8_t> Copy(const uint8_t *data, size_t len) {
    return std::vector<uint8_t>(data, data + len);
}

template<typename T>
bool VerifyRoot(const std::vector<uint8_t> &buf) {
    flatbuffers::Verifier verifier(buf.data(), buf.size());
    return verifier.VerifyBuffer<T>(nullptr);
}

bool IsQueryKind(int kind) {
    return kind >= DK_BATCH_FIND_CLASS_USING_STRINGS && kind <= DK_FIND_FIELD;
}

bool VerifyQuery(int kind, const std::vector<uint8_t> &buf) {
    using namespace dexkit::schema;
    switch (kind) {
        case DK_BATCH_FIND_CLASS_USING_STRINGS: return VerifyRoot<BatchFindClassUsingStrings>(buf);
        case DK_BATCH_FIND_METHOD_USING_STRINGS: return VerifyRoot<BatchFindMethodUsingStrings>(buf);
        case DK_FIND_CLASS: return VerifyRoot<FindClass>(buf);
        case DK_FIND_METHOD: return VerifyRoot<FindMethod>(buf);
        case DK_FIND_FIELD: return VerifyRoot<FindField>(buf);
        default: return false;
    }
}

int Emit(const uint8_t *data, size_t len, dk_buf *out) {
    auto *mem = static_cast<uint8_t *>(std::malloc(len == 0 ? 1 : len));
    if (mem == nullptr) {
        return DK_EXCEPTION;
    }
    if (len != 0) {
        std::memcpy(mem, data, len);
    }
    out->data = mem;
    out->len = len;
    return DK_OK;
}

int EmitBuilder(Builder &builder, dk_buf *out) {
    if (builder == nullptr) {
        return DK_NULL;
    }
    return Emit(builder->GetBufferPointer(), builder->GetSize(), out);
}

void PutU32(std::vector<uint8_t> &dst, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        dst.push_back(static_cast<uint8_t>(value >> (8 * i)));
    }
}

void PutBytes(std::vector<uint8_t> &dst, std::string_view bytes) {
    PutU32(dst, static_cast<uint32_t>(bytes.size()));
    dst.insert(dst.end(), bytes.begin(), bytes.end());
}

int64_t ReadI64(const uint8_t *data) {
    int64_t value;
    std::memcpy(&value, data, sizeof(value));
    return value;
}

int Dispatch(dexkit::DexKit &dk, int kind, const uint8_t *input, size_t len, dk_buf *out) {
    using namespace dexkit::schema;

    if (IsQueryKind(kind)) {
        auto buf = Copy(input, len);
        if (!VerifyQuery(kind, buf)) {
            return DK_UNVERIFIED;
        }
        Builder result;
        switch (kind) {
            case DK_BATCH_FIND_CLASS_USING_STRINGS:
                result = dk.BatchFindClassUsingStrings(flatbuffers::GetRoot<BatchFindClassUsingStrings>(buf.data()));
                break;
            case DK_BATCH_FIND_METHOD_USING_STRINGS:
                result = dk.BatchFindMethodUsingStrings(flatbuffers::GetRoot<BatchFindMethodUsingStrings>(buf.data()));
                break;
            case DK_FIND_CLASS:
                result = dk.FindClass(flatbuffers::GetRoot<FindClass>(buf.data()));
                break;
            case DK_FIND_METHOD:
                result = dk.FindMethod(flatbuffers::GetRoot<FindMethod>(buf.data()));
                break;
            default:
                result = dk.FindField(flatbuffers::GetRoot<FindField>(buf.data()));
                break;
        }
        return EmitBuilder(result, out);
    }

    if (kind >= DK_GET_CLASS_DATA && kind <= DK_GET_FIELD_DATA) {
        // The JNI bridge passes a NUL-terminated modified-UTF-8 string.
        std::string descriptor(reinterpret_cast<const char *>(input), len);
        Builder result;
        if (kind == DK_GET_CLASS_DATA) {
            result = dk.GetClassData(descriptor.c_str());
        } else if (kind == DK_GET_METHOD_DATA) {
            result = dk.GetMethodData(descriptor.c_str());
        } else {
            result = dk.GetFieldData(descriptor.c_str());
        }
        return EmitBuilder(result, out);
    }

    if (kind >= DK_GET_CLASS_BY_IDS && kind <= DK_GET_FIELD_BY_IDS) {
        if (len % sizeof(int64_t) != 0) {
            return DK_BAD_INPUT;
        }
        std::vector<int64_t> ids(len / sizeof(int64_t));
        if (len != 0) {
            std::memcpy(ids.data(), input, len);
        }
        Builder result;
        if (kind == DK_GET_CLASS_BY_IDS) {
            result = dk.GetClassByIds(ids);
        } else if (kind == DK_GET_METHOD_BY_IDS) {
            result = dk.GetMethodByIds(ids);
        } else {
            result = dk.GetFieldByIds(ids);
        }
        return EmitBuilder(result, out);
    }

    if (kind < 0 || kind >= DK_KIND_COUNT) {
        return DK_BAD_KIND;
    }
    // Everything left takes exactly one encoded id.
    if (len != sizeof(int64_t)) {
        return DK_BAD_INPUT;
    }
    const int64_t id = ReadI64(input);
    Builder result;
    switch (kind) {
        case DK_GET_CLASS_ANNOTATIONS: result = dk.GetClassAnnotations(id); break;
        case DK_GET_FIELD_ANNOTATIONS: result = dk.GetFieldAnnotations(id); break;
        case DK_GET_METHOD_ANNOTATIONS: result = dk.GetMethodAnnotations(id); break;
        case DK_GET_PARAMETER_ANNOTATIONS: result = dk.GetParameterAnnotations(id); break;
        case DK_GET_CALL_METHODS: result = dk.GetCallMethods(id); break;
        case DK_GET_INVOKE_METHODS: result = dk.GetInvokeMethods(id); break;
        case DK_GET_METHOD_USING_NUMBERS: result = dk.GetUsingNumbers(id); break;
        case DK_GET_METHOD_USING_FIELDS: result = dk.GetUsingFields(id); break;
        case DK_FIELD_GET_METHODS: result = dk.FieldGetMethods(id); break;
        case DK_FIELD_PUT_METHODS: result = dk.FieldPutMethods(id); break;
        case DK_GET_PARAMETER_NAMES: {
            auto names = dk.GetParameterNames(id);
            if (!names.has_value()) {
                return DK_NULL;
            }
            std::vector<uint8_t> bytes;
            PutU32(bytes, static_cast<uint32_t>(names->size()));
            for (const auto &name: *names) {
                if (name.has_value()) {
                    PutBytes(bytes, *name);
                } else {
                    PutU32(bytes, 0xFFFFFFFFu);
                }
            }
            return Emit(bytes.data(), bytes.size(), out);
        }
        case DK_GET_METHOD_OP_CODES: {
            auto codes = dk.GetMethodOpCodes(id);
            std::vector<uint8_t> bytes;
            PutU32(bytes, static_cast<uint32_t>(codes.size()));
            for (uint8_t code: codes) {
                PutU32(bytes, code);
            }
            return Emit(bytes.data(), bytes.size(), out);
        }
        case DK_GET_METHOD_USING_STRINGS: {
            auto strings = dk.GetUsingStrings(id);
            std::vector<uint8_t> bytes;
            PutU32(bytes, static_cast<uint32_t>(strings.size()));
            for (const auto &s: strings) {
                PutBytes(bytes, s);
            }
            return Emit(bytes.data(), bytes.size(), out);
        }
        default:
            return DK_BAD_KIND;
    }
    return EmitBuilder(result, out);
}

} // namespace

namespace {

// The body of dk_match_class / dk_match_field / dk_match_method: verify the `Root` query, then
// run `match(item, idx, root->matcher())` for every idx under one query context (the matcher
// caches of GetMatcherCache live in it).
template<typename Root, typename Size, typename Match>
int MatchMembers(void *dk, int dex_index, const uint32_t *idxs, size_t count, const uint8_t *query,
                 size_t len, uint8_t *out, Size size, Match match) {
    try {
        auto *kit = static_cast<dexkit::DexKit *>(dk);
        if (dex_index < 0 || dex_index >= kit->GetDexNum()) return DK_BAD_INPUT;
        auto buf = Copy(query, len);
        if (!VerifyRoot<Root>(buf)) return DK_UNVERIFIED;
        auto *root = flatbuffers::GetRoot<Root>(buf.data());
        auto *item = kit->GetDexItem(static_cast<uint16_t>(dex_index));
        dexkit::QueryContext context(dexkit::QueryKind::FindClass);
        dexkit::QueryContext::ScopedBinding binding(context);
        const auto n = size(item);
        for (size_t i = 0; i < count; ++i) {
            if (idxs[i] >= n) return DK_BAD_INPUT;
            out[i] = match(item, idxs[i], root->matcher()) ? 1 : 0;
        }
        return DK_OK;
    } catch (...) {
        return DK_EXCEPTION;
    }
}

} // namespace

extern "C" {

void *dk_open_path(const char *path, int *error) {
    if (error) *error = 0;
    try {
        auto dk = std::make_unique<dexkit::DexKit>();
        auto ret = dk->AddDexPath(path);
        if (ret != dexkit::Error::SUCCESS) {
            if (error) *error = static_cast<int>(ret);
            return nullptr;
        }
        return dk.release();
    } catch (...) {
        if (error) *error = -1;
        return nullptr;
    }
}

void *dk_open_bytes(const uint8_t *const *images, const size_t *lens, size_t count, int *error) {
    if (error) *error = 0;
    try {
        auto dk = std::make_unique<dexkit::DexKit>();
        std::vector<std::unique_ptr<dexkit::MemMap>> maps;
        for (size_t i = 0; i < count; ++i) {
            maps.emplace_back(std::make_unique<dexkit::MemMap>(images[i], lens[i]));
        }
        auto ret = dk->AddImage(std::move(maps));
        if (ret != dexkit::Error::SUCCESS) {
            if (error) *error = static_cast<int>(ret);
            return nullptr;
        }
        return dk.release();
    } catch (...) {
        if (error) *error = -1;
        return nullptr;
    }
}

int dk_dex_info_at(void *dk, int index, dk_dex_info *out) {
    auto *kit = static_cast<dexkit::DexKit *>(dk);
    if (index < 0 || index >= kit->GetDexNum()) {
        return 1;
    }
    auto *item = kit->GetDexItem(static_cast<uint16_t>(index));
    auto *image = item->GetImage();
    out->dex_id = item->GetDexId();
    out->image_len = image->len();
    uint64_t hash = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < image->len(); ++i) {
        hash = (hash ^ image->data()[i]) * 0x100000001b3ULL;
    }
    out->image_hash = hash;
    const auto &reader = item->reader;
    out->header_off = reinterpret_cast<const uint8_t *>(reader.header_) - image->data();
    out->file_size = reader.header_->file_size;
    out->string_count = reader.StringIds().size();
    out->type_count = reader.TypeIds().size();
    out->proto_count = reader.ProtoIds().size();
    out->field_count = reader.FieldIds().size();
    out->method_count = reader.MethodIds().size();
    out->class_def_count = reader.ClassDefs().size();
    return 0;
}

void *dk_create_path(const char *path) {
    return dk_open_path(path, nullptr);
}

int dk_export(void *dk, const char *dir) {
    try {
        return static_cast<int>(static_cast<dexkit::DexKit *>(dk)->ExportDexFile(dir));
    } catch (...) {
        return -1;
    }
}

void dk_release(void *dk) {
    delete static_cast<dexkit::DexKit *>(dk);
}

int dk_dex_num(void *dk) {
    return static_cast<dexkit::DexKit *>(dk)->GetDexNum();
}

int dk_query(void *dk, int kind, const uint8_t *input, size_t len, dk_buf *out) {
    out->data = nullptr;
    out->len = 0;
    if (kind < 0 || kind >= DK_KIND_COUNT) {
        return DK_BAD_KIND;
    }
    try {
        return Dispatch(*static_cast<dexkit::DexKit *>(dk), kind, input, len, out);
    } catch (...) {
        return DK_EXCEPTION;
    }
}

void dk_set_thread_num(void *dk, int num) {
    try {
        static_cast<dexkit::DexKit *>(dk)->SetThreadNum(num);
    } catch (...) {
        // The C ABI has no error channel for this call; the exception must still not cross
        // the C boundary.
    }
}

int dk_init_full_cache(void *dk) {
    try {
        return static_cast<int>(static_cast<dexkit::DexKit *>(dk)->InitFullCache());
    } catch (...) {
        return -1;
    }
}

void dk_threads(void *dk, uint32_t *thread_num, uint32_t *pool_threads) {
    auto *kit = static_cast<dexkit::DexKit *>(dk);
    std::lock_guard lock(kit->query_executor_mutex);
    *thread_num = kit->_thread_num.load(std::memory_order_acquire);
    *pool_threads = kit->shared_query_pool_thread_num_;
}

void dk_free(dk_buf *buf) {
    std::free(buf->data);
    buf->data = nullptr;
    buf->len = 0;
}

void *dk_open_path_on(const char *path, int threads, int *error) {
    if (error) *error = 0;
    try {
        auto dk = std::make_unique<dexkit::DexKit>();
        dk->SetThreadNum(threads);
        auto ret = dk->AddDexPath(path, threads);
        if (ret != dexkit::Error::SUCCESS) {
            if (error) *error = static_cast<int>(ret);
            return nullptr;
        }
        return dk.release();
    } catch (...) {
        if (error) *error = -1;
        return nullptr;
    }
}

int dk_run(void *dk, int kind, const uint8_t *input, size_t len, dk_result *out) {
    using namespace dexkit::schema;
    *out = {nullptr, nullptr, 0};
    auto &kit = *static_cast<dexkit::DexKit *>(dk);
    try {
        Builder result;
        switch (kind) {
            case DK_BATCH_FIND_CLASS_USING_STRINGS:
                result = kit.BatchFindClassUsingStrings(flatbuffers::GetRoot<BatchFindClassUsingStrings>(input));
                break;
            case DK_BATCH_FIND_METHOD_USING_STRINGS:
                result = kit.BatchFindMethodUsingStrings(flatbuffers::GetRoot<BatchFindMethodUsingStrings>(input));
                break;
            case DK_FIND_CLASS:
                result = kit.FindClass(flatbuffers::GetRoot<FindClass>(input));
                break;
            case DK_FIND_METHOD:
                result = kit.FindMethod(flatbuffers::GetRoot<FindMethod>(input));
                break;
            case DK_FIND_FIELD:
                result = kit.FindField(flatbuffers::GetRoot<FindField>(input));
                break;
            case DK_GET_CALL_METHODS:
            case DK_GET_INVOKE_METHODS: {
                if (len != sizeof(int64_t)) return DK_BAD_INPUT;
                const int64_t id = ReadI64(input);
                result = kind == DK_GET_CALL_METHODS ? kit.GetCallMethods(id) : kit.GetInvokeMethods(id);
                break;
            }
            default:
                return DK_BAD_KIND;
        }
        if (result == nullptr) return DK_NULL;
        out->data = result->GetBufferPointer();
        out->len = result->GetSize();
        out->owner = result.release();
        return DK_OK;
    } catch (...) {
        return DK_EXCEPTION;
    }
}

void dk_result_free(dk_result *result) {
    delete static_cast<flatbuffers::FlatBufferBuilder *>(result->owner);
    *result = {nullptr, nullptr, 0};
}

int dk_is_warm(void *dk) {
    return static_cast<dexkit::DexKit *>(dk)->NeedWarmUp(UINT32_MAX) ? 0 : 1;
}

int dk_verify(int kind, const uint8_t *input, size_t len) {
    if (!IsQueryKind(kind)) {
        return DK_BAD_KIND;
    }
    try {
        return VerifyQuery(kind, Copy(input, len)) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

uint32_t dk_analyze(int kind, const uint8_t *input, size_t len, dk_buf *declared) {
    if (!IsQueryKind(kind)) {
        return UINT32_MAX;
    }
    try {
        auto buf = Copy(input, len);
        if (!VerifyQuery(kind, buf)) {
            return UINT32_MAX;
        }
        using namespace dexkit::schema;
        // The prologue of DexKit::FindClass / FindMethod / FindField / BatchFind*.
        dexkit::AnalyzeRet ret;
        bool composite = false;
        switch (kind) {
            case DK_FIND_CLASS: {
                auto matcher = flatbuffers::GetRoot<FindClass>(buf.data())->matcher();
                ret = dexkit::Analyze(matcher, 1);
                composite = dexkit::HasComposite(matcher);
                break;
            }
            case DK_FIND_METHOD: {
                auto matcher = flatbuffers::GetRoot<FindMethod>(buf.data())->matcher();
                ret = dexkit::Analyze(matcher, 1);
                composite = dexkit::HasComposite(matcher);
                break;
            }
            case DK_FIND_FIELD: {
                auto matcher = flatbuffers::GetRoot<FindField>(buf.data())->matcher();
                ret = dexkit::Analyze(matcher, 1);
                composite = dexkit::HasComposite(matcher);
                break;
            }
            default:
                ret.need_flags = dexkit::kUsingString;
                break;
        }
        if (composite) {
            ret.declare_class.clear();
        }
        if (declared != nullptr) {
            std::vector<uint8_t> out;
            PutU32(out, static_cast<uint32_t>(ret.declare_class.size()));
            for (auto name: ret.declare_class) {
                PutU32(out, static_cast<uint32_t>(name.size()));
                out.insert(out.end(), name.begin(), name.end());
            }
            if (Emit(out.data(), out.size(), declared) != DK_OK) {
                return UINT32_MAX;
            }
        }
        return ret.need_flags;
    } catch (...) {
        return UINT32_MAX;
    }
}

// ---- string matching and string indexes ---------------------------------------------------

int dk_string_match(const uint8_t *hay, size_t len, const uint8_t *matcher, size_t matcher_len) {
    try {
        auto buf = Copy(matcher, matcher_len);
        if (!VerifyRoot<dexkit::schema::StringMatcher>(buf)) return DK_BAD_INPUT;
        auto root = flatbuffers::GetRoot<dexkit::schema::StringMatcher>(buf.data());
        return dexkit::DexItem::IsStringMatched(
                std::string_view(reinterpret_cast<const char *>(hay), len), root) ? 1 : 0;
    } catch (...) {
        return DK_EXCEPTION;
    }
}

int dk_string_match_many(const uint8_t *const *strings, const size_t *lens, size_t count,
                         const uint8_t *matcher, size_t matcher_len, uint8_t *out) {
    try {
        auto buf = Copy(matcher, matcher_len);
        if (!VerifyRoot<dexkit::schema::StringMatcher>(buf)) return DK_BAD_INPUT;
        auto root = flatbuffers::GetRoot<dexkit::schema::StringMatcher>(buf.data());
        for (size_t i = 0; i < count; ++i) {
            out[i] = dexkit::DexItem::IsStringMatched(
                    std::string_view(reinterpret_cast<const char *>(strings[i]), lens[i]), root) ? 1 : 0;
        }
        return DK_OK;
    } catch (...) {
        return DK_EXCEPTION;
    }
}

namespace {

struct StringTable {
    const uint8_t *const *strings;
    const size_t *lens;
    size_t count;
    size_t size() const { return count; }
    std::string_view operator[](size_t i) const {
        return {reinterpret_cast<const char *>(strings[i]), lens[i]};
    }
};

struct Forward {
    const uint32_t *offsets;
    const uint32_t *ids;
    struct Row {
        const uint32_t *b, *e;
        const uint32_t *begin() const { return b; }
        const uint32_t *end() const { return e; }
    };
    Row operator[](size_t m) const { return {ids + offsets[m], ids + offsets[m + 1]}; }
};

struct AcHandle {
    using Trie = acdat::AhoCorasickDoubleArrayTrie<std::string_view>;
    std::vector<std::string> owned;
    std::unordered_map<const char *, uint32_t> index;
    Trie trie;
};

}  // namespace

void dk_find_ids(const uint8_t *const *strings, const size_t *lens, size_t count,
                 const uint8_t *ascii, size_t ascii_len, int prefix, size_t out[3]) {
    StringTable table{strings, lens, count};
    auto range = dexkit::string_pool::FindIds(
            table, std::string_view(reinterpret_cast<const char *>(ascii), ascii_len), prefix != 0);
    out[0] = range.begin;
    out[1] = range.end;
    out[2] = range.valid ? 1 : 0;
}

void *dk_inverted_build(size_t strings, size_t methods, const uint32_t *offsets, const uint32_t *ids) {
    auto index = std::make_unique<dexkit::inverted_string::Index>();
    if (!index->Build(strings, methods, Forward{offsets, ids}) || !index->Ready()) return nullptr;
    return index.release();
}

size_t dk_inverted_visit(void *index, size_t begin, size_t end, uint32_t *out, size_t cap) {
    size_t n = 0;
    static_cast<dexkit::inverted_string::Index *>(index)->VisitRange(begin, end, [&](uint32_t m) {
        if (n < cap) out[n] = m;
        ++n;
    });
    return n;
}

size_t dk_inverted_count(void *index, size_t begin, size_t end) {
    return static_cast<dexkit::inverted_string::Index *>(index)->CountRange(begin, end);
}

size_t dk_inverted_strings(void *index, uint32_t *out, size_t cap) {
    size_t n = 0;
    static_cast<dexkit::inverted_string::Index *>(index)->EachString([&](uint32_t id) {
        if (n < cap) out[n] = id;
        ++n;
    });
    return n;
}

void dk_inverted_free(void *index) {
    delete static_cast<dexkit::inverted_string::Index *>(index);
}

void *dk_trie_new(void) { return new trie::PackageTrie(); }

void dk_trie_insert(void *t, const uint8_t *word, size_t len, int is_white, int ignore_case) {
    static_cast<trie::PackageTrie *>(t)->insert(
            std::string_view(reinterpret_cast<const char *>(word), len), is_white != 0, ignore_case != 0);
}

int dk_trie_search(void *t, const uint8_t *word, size_t len, int ignore_case) {
    return static_cast<trie::PackageTrie *>(t)->search(
            std::string_view(reinterpret_cast<const char *>(word), len), ignore_case != 0);
}

void dk_trie_free(void *t) { delete static_cast<trie::PackageTrie *>(t); }

void *dk_ac_new(const uint8_t *const *keywords, const size_t *lens, const uint8_t *ignore, size_t count) {
    auto handle = std::make_unique<AcHandle>();
    handle->owned.reserve(count);
    std::vector<std::pair<std::string_view, bool>> input;
    input.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        handle->owned.emplace_back(reinterpret_cast<const char *>(keywords[i]), lens[i]);
        handle->index.emplace(handle->owned.back().data(), static_cast<uint32_t>(i));
        input.emplace_back(std::string_view(handle->owned.back()), ignore[i] != 0);
    }
    acdat::Builder<std::string_view>().Build(input, &handle->trie);
    return handle.release();
}

size_t dk_ac_parse(void *ac, const uint8_t *text, size_t len, uint32_t *out, size_t cap) {
    auto *handle = static_cast<AcHandle *>(ac);
    // A hit's value is a view of one of the owned keywords, so its address names the keyword.
    auto hits = handle->trie.ParseText(std::string_view(reinterpret_cast<const char *>(text), len));
    size_t n = 0;
    for (const auto &hit : hits) {
        auto found = handle->index.find(hit.value.data());
        uint32_t index = found == handle->index.end() ? UINT32_MAX : found->second;
        if (n < cap) {
            out[3 * n] = static_cast<uint32_t>(hit.begin);
            out[3 * n + 1] = static_cast<uint32_t>(hit.end);
            out[3 * n + 2] = index;
        }
        ++n;
    }
    return n;
}

void dk_ac_free(void *ac) { delete static_cast<AcHandle *>(ac); }

int dk_build_candidates(void *dk, int dex_index, const uint8_t *const *keywords, const size_t *lens,
                        const uint8_t *ignore, const uint8_t *types, size_t keyword_count,
                        const uint8_t *const *keys, const size_t *key_lens,
                        const uint32_t *group_offsets, const uint32_t *group_keywords,
                        size_t group_count, int classes, dk_buf *out) {
    try {
        auto *kit = static_cast<dexkit::DexKit *>(dk);
        if (dex_index < 0 || dex_index >= kit->GetDexNum()) return DK_BAD_INPUT;
        kit->InitDexCache(dexkit::kUsingString);
        auto *item = kit->GetDexItem(static_cast<uint16_t>(dex_index));
        std::vector<std::string> owned;
        owned.reserve(keyword_count + group_count);
        std::vector<std::pair<std::string_view, bool>> input;
        phmap::flat_hash_map<std::string_view, dexkit::schema::StringMatchType> match_types;
        for (size_t i = 0; i < keyword_count; ++i) {
            owned.emplace_back(reinterpret_cast<const char *>(keywords[i]), lens[i]);
            std::string_view word(owned.back());
            input.emplace_back(word, ignore[i] != 0);
            match_types[word] = static_cast<dexkit::schema::StringMatchType>(types[i]);
        }
        acdat::AhoCorasickDoubleArrayTrie<std::string_view> trie;
        acdat::Builder<std::string_view>().Build(input, &trie);
        std::map<std::string_view, std::set<std::string_view>> groups;
        for (size_t g = 0; g < group_count; ++g) {
            owned.emplace_back(reinterpret_cast<const char *>(keys[g]), key_lens[g]);
            auto &set = groups[std::string_view(owned.back())];
            for (uint32_t k = group_offsets[g]; k < group_offsets[g + 1]; ++k) {
                set.insert(std::string_view(owned[group_keywords[k]]));
            }
        }
        dexkit::DexItem::StringCandidateGroups result;
        std::vector<uint8_t> bytes;
        if (!item->BuildStringCandidateGroups(trie, groups, match_types, classes != 0, result)) {
            PutU32(bytes, 0);
        } else {
            PutU32(bytes, 1);
            for (const auto &[key, hits] : result) {
                std::vector<uint32_t> ids;
                hits.Each([&](uint32_t id) { ids.push_back(id); });
                PutU32(bytes, static_cast<uint32_t>(ids.size()));
                for (auto id : ids) PutU32(bytes, id);
            }
        }
        return Emit(bytes.data(), bytes.size(), out);
    } catch (...) {
        return DK_EXCEPTION;
    }
}

int dk_init_cache(void *dk, uint32_t flags) {
    try {
        static_cast<dexkit::DexKit *>(dk)->InitDexCache(flags);
        return DK_OK;
    } catch (...) {
        return DK_EXCEPTION;
    }
}

int dk_match_annotations(void *dk, int dex_index, int kind, const uint32_t *idxs, size_t count,
                         const uint8_t *query, size_t len, uint8_t *out) {
    try {
        auto *kit = static_cast<dexkit::DexKit *>(dk);
        if (dex_index < 0 || dex_index >= kit->GetDexNum()) return DK_BAD_INPUT;
        if (kind < 0 || kind > 2) return DK_BAD_KIND;
        auto buf = Copy(query, len);
        if (!VerifyRoot<dexkit::schema::FindClass>(buf)) return DK_UNVERIFIED;
        auto *root = flatbuffers::GetRoot<dexkit::schema::FindClass>(buf.data());
        auto *matcher = root->matcher() == nullptr ? nullptr : root->matcher()->annotations();
        auto *item = kit->GetDexItem(static_cast<uint16_t>(dex_index));
        const auto &sets = kind == 0 ? item->class_annotations
                         : kind == 1 ? item->field_annotations
                                     : item->method_annotations;
        // The matcher caches (GetMatcherCache) live in the current query context.
        dexkit::QueryContext context(dexkit::QueryKind::FindClass);
        dexkit::QueryContext::ScopedBinding binding(context);
        for (size_t i = 0; i < count; ++i) {
            if (idxs[i] >= sets.size()) return DK_BAD_INPUT;
            out[i] = item->IsAnnotationsMatched(sets[idxs[i]], matcher) ? 1 : 0;
        }
        return DK_OK;
    } catch (...) {
        return DK_EXCEPTION;
    }
}

int dk_match_class(void *dk, int dex_index, const uint32_t *idxs, size_t count,
                   const uint8_t *query, size_t len, uint8_t *out) {
    return MatchMembers<dexkit::schema::FindClass>(
            dk, dex_index, idxs, count, query, len, out,
            [](dexkit::DexItem *item) { return item->reader.TypeIds().size(); },
            [](dexkit::DexItem *item, uint32_t idx, const dexkit::schema::ClassMatcher *m) {
                return item->IsClassMatched(idx, m);
            });
}

int dk_match_field(void *dk, int dex_index, const uint32_t *idxs, size_t count,
                   const uint8_t *query, size_t len, uint8_t *out) {
    return MatchMembers<dexkit::schema::FindField>(
            dk, dex_index, idxs, count, query, len, out,
            [](dexkit::DexItem *item) { return item->reader.FieldIds().size(); },
            [](dexkit::DexItem *item, uint32_t idx, const dexkit::schema::FieldMatcher *m) {
                return item->IsFieldMatched(idx, m);
            });
}

int dk_match_method(void *dk, int dex_index, const uint32_t *idxs, size_t count,
                    const uint8_t *query, size_t len, uint8_t *out) {
    return MatchMembers<dexkit::schema::FindMethod>(
            dk, dex_index, idxs, count, query, len, out,
            [](dexkit::DexItem *item) { return item->reader.MethodIds().size(); },
            [](dexkit::DexItem *item, uint32_t idx, const dexkit::schema::MethodMatcher *m) {
                return item->IsMethodMatched(idx, m);
            });
}

} // extern "C"
