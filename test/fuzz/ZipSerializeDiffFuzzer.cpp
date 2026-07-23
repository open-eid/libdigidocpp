// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "ZipStreamOracle.h"

#include <util/File.h>
#include <util/ZipSerialize.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>

using namespace digidoc;
namespace stream = digidoc::test::stream;

namespace
{
struct TempFile
{
    std::filesystem::path path = util::File::tempFileName();
    ~TempFile()
    {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
};
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const TempFile temp;
    {
        std::ofstream out(temp.path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(data), std::streamsize(size));
        out.close();
        if(!out)
        {
            std::fputs("Failed to write the fuzz input to a temporary file\n", stderr);
            std::abort();
        }
    }
    std::vector<stream::Entry> indexed;
    try
    {
        auto zip = ZipSerialize::open(util::File::decodeName(temp.path));
        std::array<char, 65536> buffer{};
        uint64_t budget = stream::MAX_OUTPUT;
        for(std::string_view name: zip.list())
        {
            auto entry = zip.read(name);
            stream::SHA256 digest;
            uint64_t total = 0;
            while(size_t count = entry(buffer.data(), buffer.size()))
            {
                if(count > budget)
                    return 0; // The differential check is inconclusive above its output limit.
                budget -= count;
                total += count;
                digest.update({reinterpret_cast<const uint8_t*>(buffer.data()), count});
            }
            indexed.push_back({std::string(name), total, digest.result()});
        }
        auto streamed = stream::entries({data, size});
        if(streamed.status != stream::Status::Complete)
            return 0; // The model did not complete; this does not establish what Java would do.
        std::ranges::sort(indexed);
        std::ranges::sort(streamed.entries);
        if(indexed != streamed.entries)
            __builtin_trap();
    }
    catch(const OpenSSLException &e)
    {
        // A digest failure would otherwise disable the comparison silently.
        std::fprintf(stderr, "%s\n", e.msg().c_str());
        std::abort();
    }
    catch(const Exception &)
    {
        return 0;
    }
    return 0;
}
