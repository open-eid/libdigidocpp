// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include <Exception.h>
#include <util/File.h>
#include <util/ZipSerialize.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>

using namespace digidoc;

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
    // The reader opens archives by path.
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
    try
    {
        auto zip = ZipSerialize::open(util::File::decodeName(temp.path));
        std::array<char, 65536> buffer{};
        for(std::string_view name: zip.list())
        {
            // A corrupt entry must not keep the remaining entries from being read.
            try
            {
                zip.properties(name);
                // Stream in chunks: declared sizes must not drive allocations.
                auto entry = zip.read(name);
                while(entry(buffer.data(), buffer.size()) != 0) {}
            }
            catch(const Exception &) {}
        }
        zip.mimetype();
    }
    catch(const Exception &) {}
    return 0;
}
