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

#include "shim.h"

#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

#include "dexkit.h"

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

void dk_free(dk_buf *buf) {
    std::free(buf->data);
    buf->data = nullptr;
    buf->len = 0;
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

} // extern "C"
