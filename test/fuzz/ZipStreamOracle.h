// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include <crypto/OpenSSLHelpers.h>
#include <openssl/evp.h>
#include <zlib.h>

#include <array>
#include <compare>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <vector>

namespace digidoc::test::stream
{
inline constexpr uint64_t MAX_OUTPUT = 64 * 1024 * 1024;
inline constexpr uint32_t LOCAL_HEADER = 0x04034b50;
inline constexpr uint32_t DATA_DESCRIPTOR = 0x08074b50;
inline constexpr uint32_t ZIP64_MARKER = 0xFFFFFFFF;

enum class Status { Complete, Invalid, Unsupported, LimitExceeded };

struct Entry
{
    std::string name;
    uint64_t size;
    std::array<unsigned char, 32> digest;
    auto operator<=>(const Entry &) const = default;
};

struct Result
{
    Status status;
    std::vector<Entry> entries;
};

class SHA256
{
public:
    SHA256()
    {
        if(!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1)
            THROW_OPENSSLEXCEPTION("Failed to initialize ZIP oracle digest");
    }

    void update(std::span<const uint8_t> bytes)
    {
        if(EVP_DigestUpdate(ctx.get(), bytes.data(), bytes.size()) != 1)
            THROW_OPENSSLEXCEPTION("Failed to update ZIP oracle digest");
    }

    std::array<unsigned char, 32> result()
    {
        std::array<unsigned char, 32> bytes{};
        unsigned int size = 0;
        if(EVP_DigestFinal_ex(ctx.get(), bytes.data(), &size) != 1 || size != bytes.size())
            THROW_OPENSSLEXCEPTION("Failed to finish ZIP oracle digest");
        return bytes;
    }

private:
    unique_free_d<EVP_MD_CTX_free> ctx {EVP_MD_CTX_new()};
};

inline uint64_t littleEndian(std::span<const uint8_t> bytes, size_t offset, size_t width)
{
    uint64_t value = 0;
    for(size_t i = 0; i < width; ++i)
        value |= uint64_t(bytes[offset + i]) << (8 * i);
    return value;
}

inline Result entries(std::span<const uint8_t> zip, uint64_t budget = MAX_OUTPUT)
{
    if(zip.size() > std::numeric_limits<uInt>::max())
        return {Status::LimitExceeded, {}};
    std::vector<Entry> result;
    size_t pos = 0;
    while(zip.size() - pos >= 30 && littleEndian(zip, pos, 4) == LOCAL_HEADER)
    {
        const auto flags = uint16_t(littleEndian(zip, pos + 6, 2));
        const auto method = uint16_t(littleEndian(zip, pos + 8, 2));
        const auto localCrc = uint32_t(littleEndian(zip, pos + 14, 4));
        uint64_t compressed = littleEndian(zip, pos + 18, 4);
        uint64_t uncompressed = littleEndian(zip, pos + 22, 4);
        const size_t nameSize = littleEndian(zip, pos + 26, 2);
        const size_t extraSize = littleEndian(zip, pos + 28, 2);
        if(flags & 1)
            return {Status::Unsupported, {}};
        if(nameSize + extraSize > zip.size() - pos - 30)
            return {Status::Invalid, {}};
        std::string name(reinterpret_cast<const char*>(zip.data() + pos + 30), nameSize);
        const size_t data = pos + 30 + nameSize + extraSize;
        bool zip64 = false;
        for(size_t x = pos + 30 + nameSize; data - x >= 4;)
        {
            const auto id = uint16_t(littleEndian(zip, x, 2));
            const size_t size = littleEndian(zip, x + 2, 2);
            if(size > data - x - 4)
                return {Status::Unsupported, {}};
            if(id == 1 && (compressed == ZIP64_MARKER || uncompressed == ZIP64_MARKER))
            {
                if(size < 16)
                    return {Status::Unsupported, {}};
                zip64 = true;
                if(uncompressed == ZIP64_MARKER) uncompressed = littleEndian(zip, x + 4, 8);
                if(compressed == ZIP64_MARKER) compressed = littleEndian(zip, x + 12, 8);
            }
            x += 4 + size;
        }
        const bool descriptor = flags & 8;
        uLong crc = crc32(0, nullptr, 0);
        uint64_t produced = 0;
        uint64_t consumed = 0;
        SHA256 digest;
        if(method == 0)
        {
            if(descriptor || compressed != uncompressed || compressed > zip.size() - data)
                return {Status::Invalid, {}};
            if(compressed > budget)
                return {Status::LimitExceeded, {}};
            auto bytes = zip.subspan(data, size_t(compressed));
            crc = crc32_z(crc, bytes.data(), bytes.size());
            digest.update(bytes);
            produced = consumed = compressed;
        }
        else if(method == Z_DEFLATED)
        {
            z_stream stream{};
            if(inflateInit2(&stream, -MAX_WBITS) != Z_OK)
                return {Status::Unsupported, {}};
            struct EndInflate
            {
                z_stream &stream;
                ~EndInflate() { inflateEnd(&stream); }
            } endInflate{stream};
            stream.next_in = const_cast<Bytef*>(zip.data() + data);
            stream.avail_in = uInt(zip.size() - data);
            std::array<uint8_t, 65536> buffer{};
            int status = Z_OK;
            while(status == Z_OK)
            {
                stream.next_out = buffer.data();
                stream.avail_out = uInt(buffer.size());
                status = inflate(&stream, Z_NO_FLUSH);
                const size_t count = buffer.size() - stream.avail_out;
                if(count > budget - produced)
                    return {Status::LimitExceeded, {}};
                produced += count;
                auto bytes = std::span(buffer).first(count);
                crc = crc32_z(crc, bytes.data(), bytes.size());
                digest.update(bytes);
                if(status == Z_OK && count == 0)
                    break;
            }
            consumed = (zip.size() - data) - stream.avail_in;
            if(status != Z_STREAM_END || (!descriptor && (consumed != compressed || produced != uncompressed)))
                return {Status::Invalid, {}};
        }
        else
            return {Status::Unsupported, {}};
        if(!descriptor && crc != localCrc)
            return {Status::Invalid, {}};
        pos = data + size_t(consumed);
        if(descriptor)
        {
            const size_t width = zip64 || produced > ZIP64_MARKER || consumed > ZIP64_MARKER ? 8 : 4;
            if(zip.size() - pos >= 4 && littleEndian(zip, pos, 4) == DATA_DESCRIPTOR)
                pos += 4;
            if(zip.size() - pos < 4 + 2 * width || littleEndian(zip, pos, 4) != crc ||
                littleEndian(zip, pos + 4, width) != consumed || littleEndian(zip, pos + 4 + width, width) != produced)
                return {Status::Invalid, {}};
            pos += 4 + 2 * width;
        }
        budget -= produced;
        result.push_back({std::move(name), produced, digest.result()});
    }
    return {Status::Complete, std::move(result)};
}
}
