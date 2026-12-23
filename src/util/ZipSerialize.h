// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include "Exports.h"
#include "algorithm.h"
#include "log.h"

#include <cstdint>
#include <ctime>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace digidoc
{
/**
 * Saves files to ZIP file and extracts the ZIP file on demand. Uses ZLib to implement ZIP file operations.
 */
class ZipSerialize
{
    struct Reader;
    struct ReadImpl;
    struct WriteImpl;
    struct Writer;
public:
    static constexpr uint64_t MAX_ENTRY_SIZE = 1ULL*1024*1024*1024;
    static constexpr uint64_t MAX_TOTAL_SIZE = 2ULL*1024*1024*1024;
    static constexpr uint64_t MAX_DATA_SIZE = MAX_TOTAL_SIZE - 16ULL*1024*1024;

    struct Read {
        Read(std::unique_ptr<ReadImpl> impl, size_t size) noexcept;
        ~Read() noexcept;
        static constexpr size_t maxSize = 10UL*1024*1024;
        size_t operator ()(void *data, size_t size) const;
        template<ByteContainer T = std::string>
        T operator ()(size_t maxAlloc = maxSize) const
        {
            if(size > maxAlloc)
                THROW("ZIP entry uncompressed size %zu exceeds limit", size);
            T t(size, typename T::value_type{});
            t.resize(operator ()(t.data(), t.size()));
            char extra{};
            if(operator ()(&extra, 1) > 0)
                THROW("ZIP entry actual size exceeds uncompressed_size %zu", size);
            return t;
        }
        template<ByteContainer T>
        constexpr operator T() const { return operator()<T>(); }
        std::unique_ptr<ReadImpl> d;
        size_t size;
    };
    struct Write {
        explicit Write(std::unique_ptr<WriteImpl> &&impl) noexcept;
        ~Write() noexcept;
        void operator ()(const void *data, size_t size) const;
        template<ByteContainer T>
        constexpr void operator ()(const T &data) const
        {
            operator ()(data.data(), data.size());
        }
        std::unique_ptr<WriteImpl> d;
    };

    struct Properties {
        std::string comment;
        time_t time;
        unsigned long size;
    };

    static ZipSerialize create(std::string_view path);
    static ZipSerialize open(std::string_view path);
    ZipSerialize(ZipSerialize &&) noexcept;
    ~ZipSerialize() noexcept;
    void finish();

    std::vector<std::string_view> list() const;
    Write addFile(std::string_view containerPath, const Properties &prop, bool compress = true) const;
    std::string mimetype() const;
    Read read(std::string_view file) const;
    Properties properties(std::string_view file) const;
    uint64_t totalUncompressedSize() const noexcept;

private:
    ZipSerialize() noexcept;
    std::unique_ptr<Writer> writer;
    std::unique_ptr<Reader> reader;
};
}
