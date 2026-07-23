// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include <boost/test/unit_test.hpp>
#include <util/File.h>
#include <util/ZipSerialize.h>
#include <zlib.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace digidoc::test
{
using namespace std;
inline void put(vector<uint8_t> &bytes, uint64_t value, size_t width)
{
    for(size_t i = 0; i < width; ++i)
        bytes.push_back(uint8_t(value >> (8 * i)));
}

inline vector<pair<string, string>> readEntries(const string &path)
{
    auto zip = ZipSerialize::open(path);
    vector<pair<string, string>> result;
    for(string_view name: zip.list())
        result.emplace_back(name, zip.read(name)());
    return result;
}

struct Entry
{
    string name, content;
    bool compressed = false, descriptor = false, wide = false, descriptorSignature = true;
};

struct Fixture
{
    Fixture(initializer_list<Entry> entries): Fixture(span<const Entry>(entries.begin(), entries.size())) {}
    explicit Fixture(span<const Entry> entries)
    {
        struct Central { Entry entry; vector<uint8_t> content; uint32_t crc; size_t offset; };
        vector<Central> directory;
        for(const auto &entry: entries)
        {
            vector<uint8_t> content(entry.content.begin(), entry.content.end());
            if(entry.compressed)
            {
                z_stream stream{};
                BOOST_REQUIRE_EQUAL(deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY), Z_OK);
                vector<uint8_t> encoded(compressBound(uLong(content.size())));
                stream.next_in = content.data();
                stream.avail_in = uInt(content.size());
                stream.next_out = encoded.data();
                stream.avail_out = uInt(encoded.size());
                const int status = deflate(&stream, Z_FINISH);
                encoded.resize(encoded.size() - stream.avail_out);
                deflateEnd(&stream);
                BOOST_REQUIRE_EQUAL(status, Z_STREAM_END);
                content = std::move(encoded);
            }
            const auto crc = uint32_t(crc32(0, reinterpret_cast<const Bytef*>(entry.content.data()), uInt(entry.content.size())));
            local.push_back(bytes.size());
            directory.push_back({entry, std::move(content), crc, bytes.size()});
            const auto &data = directory.back().content;
            put(bytes, 0x04034b50, 4);
            put(bytes, entry.wide ? 45 : 20, 2);
            put(bytes, entry.descriptor ? 8 : 0, 2);
            put(bytes, entry.compressed ? Z_DEFLATED : 0, 2);
            put(bytes, 0, 4); // DOS date and time
            put(bytes, entry.descriptor ? 0 : crc, 4);
            // A descriptor entry carries its ZIP64 sizes in the descriptor, not in the local header
            const bool localZip64 = entry.wide && !entry.descriptor;
            put(bytes, localZip64 ? 0xFFFFFFFF : (entry.descriptor ? 0 : data.size()), 4);
            put(bytes, localZip64 ? 0xFFFFFFFF : (entry.descriptor ? 0 : entry.content.size()), 4);
            put(bytes, entry.name.size(), 2);
            put(bytes, localZip64 ? 20 : 0, 2);
            bytes.insert(bytes.end(), entry.name.begin(), entry.name.end());
            if(localZip64)
            {
                put(bytes, 1, 2); put(bytes, 16, 2);
                put(bytes, entry.content.size(), 8);
                put(bytes, data.size(), 8);
            }
            payload.push_back(bytes.size());
            bytes.insert(bytes.end(), data.begin(), data.end());
            if(entry.descriptor)
            {
                if(entry.descriptorSignature) put(bytes, 0x08074b50, 4);
                put(bytes, crc, 4);
                put(bytes, data.size(), entry.wide ? 8 : 4);
                put(bytes, entry.content.size(), entry.wide ? 8 : 4);
            }
        }
        const size_t centralOffset = bytes.size();
        for(const auto &data: directory)
        {
            const auto &entry = data.entry;
            central.push_back(bytes.size());
            put(bytes, 0x02014b50, 4);
            put(bytes, entry.wide ? 45 : 20, 2); put(bytes, entry.wide ? 45 : 20, 2);
            put(bytes, entry.descriptor ? 8 : 0, 2);
            put(bytes, entry.compressed ? Z_DEFLATED : 0, 2);
            put(bytes, 0, 4);
            put(bytes, data.crc, 4);
            put(bytes, entry.wide ? 0xFFFFFFFF : data.content.size(), 4);
            put(bytes, entry.wide ? 0xFFFFFFFF : entry.content.size(), 4);
            put(bytes, entry.name.size(), 2);
            put(bytes, entry.wide ? 28 : 0, 2);
            put(bytes, 0, 2); put(bytes, 0, 2); put(bytes, 0, 2); put(bytes, 0, 4);
            put(bytes, entry.wide ? 0xFFFFFFFF : data.offset, 4);
            bytes.insert(bytes.end(), entry.name.begin(), entry.name.end());
            if(entry.wide)
            {
                put(bytes, 1, 2); put(bytes, 24, 2);
                put(bytes, entry.content.size(), 8); put(bytes, data.content.size(), 8); put(bytes, data.offset, 8);
            }
        }
        const size_t centralSize = bytes.size() - centralOffset;
        const bool wide = any_of(entries.begin(), entries.end(), [](const Entry &e) { return e.wide; });
        if(wide)
        {
            const size_t offset = bytes.size();
            put(bytes, 0x06064b50, 4); put(bytes, 44, 8); put(bytes, 45, 2); put(bytes, 45, 2);
            put(bytes, 0, 4); put(bytes, 0, 4); put(bytes, entries.size(), 8); put(bytes, entries.size(), 8);
            put(bytes, centralSize, 8); put(bytes, centralOffset, 8);
            put(bytes, 0x07064b50, 4); put(bytes, 0, 4); put(bytes, offset, 8); put(bytes, 1, 4);
        }
        end = bytes.size();
        put(bytes, 0x06054b50, 4); put(bytes, 0, 2); put(bytes, 0, 2);
        put(bytes, wide ? 0xFFFF : entries.size(), 2); put(bytes, wide ? 0xFFFF : entries.size(), 2);
        put(bytes, wide ? 0xFFFFFFFF : centralSize, 4); put(bytes, wide ? 0xFFFFFFFF : centralOffset, 4);
        put(bytes, 0, 2);
    }
    ~Fixture() { error_code ec; filesystem::remove(path, ec); }
    string save()
    {
        ofstream out(path, ios::binary | ios::trunc);
        out.write(reinterpret_cast<const char*>(bytes.data()), streamsize(bytes.size()));
        BOOST_REQUIRE(out.good());
        const auto name = path.u8string();
        return {reinterpret_cast<const char*>(name.data()), name.size()};
    }
    void patch(size_t at, uint64_t value, size_t width)
    {
        for(size_t i = 0; i < width; ++i)
            bytes.at(at + i) = uint8_t(value >> (8 * i));
    }
    void hideLocalFile(size_t index, string_view name = "hidden.txt", string_view content = "hidden")
    {
        Fixture hidden{{string(name), string(content)}};
        hidden.bytes.resize(hidden.central[0]);
        const size_t next = index + 1 == local.size() ? central[0] : local[index + 1];
        const size_t compressed = next - 16 - payload[index];
        vector<uint8_t> inserted = hidden.bytes;
        inserted.insert(inserted.end(), bytes.begin() + ptrdiff_t(next - 16), bytes.begin() + ptrdiff_t(next));
        bytes.insert(bytes.begin() + ptrdiff_t(next), inserted.begin(), inserted.end());
        const size_t added = inserted.size();
        for(size_t i = index + 1; i < local.size(); ++i) local[i] += added;
        for(size_t i = index + 1; i < payload.size(); ++i) payload[i] += added;
        for(auto &offset: central) offset += added;
        end += added;
        patch(central[index] + 20, compressed + added, 4);
        patch(next + added - 8, compressed + added, 4);
        for(size_t i = 0; i < local.size(); ++i) patch(central[i] + 42, local[i], 4);
        patch(end + 16, central[0], 4);
    }
    filesystem::path path = util::File::tempFileName();
    vector<uint8_t> bytes;
    vector<size_t> local, central, payload;
    size_t end;
};
}
