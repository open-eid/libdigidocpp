// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include "json.hpp"
#include "util/File.h"
#include "util/ZipSerialize.h"
#include "util/log.h"

#include <array>
#include <set>

namespace digidoc
{
inline bool isSiVaCAdESSignature(std::string_view file)
{
    return file.starts_with("META-INF/") && util::File::directory(file) == "META-INF" &&
        util::File::fileName(file).contains("signature") && util::File::fileExtension(file, {"p7s"});
}

constexpr bool isSiVaDataFile(std::string_view file) noexcept
{
    return file != "mimetype" && !file.starts_with("META-INF/") && !file.ends_with('/');
}

constexpr bool isSiVaRootDataFile(std::string_view file) noexcept
{
    return isSiVaDataFile(file) && file.find_first_of("/\\") == std::string_view::npos;
}

inline std::set<std::string, std::less<>> requireSiVaSignatureScopes(const nlohmann::json &signature)
{
    const auto scopes = signature.find("signatureScopes");
    if(scopes == signature.end() || !scopes->is_array() || scopes->empty())
        THROW("SiVa did not report data file coverage for an ASiC signature");
    std::set<std::string, std::less<>> result;
    for(const auto &scope: *scopes)
    {
        const auto name = scope.find("name");
        if(name == scope.end() || !name->is_string() || name->get_ref<const std::string&>().empty())
            THROW("SiVa reported an ASiC signature scope without a valid data file name");
        if(const auto type = scope.find("scope"); type == scope.end() || *type != "ARCHIVED")
            result.insert(name->get<std::string>());
    }
    return result;
}

inline std::vector<std::string_view> uncoveredSiVaDataFiles(const std::vector<std::string_view> &files,
    const std::set<std::string, std::less<>> &covered)
{
    std::vector<std::string_view> result;
    for(std::string_view file: files)
    {
        if(isSiVaDataFile(file) && !covered.contains(file))
            result.push_back(file);
    }
    return result;
}

template<class Extract>
void extractSiVaDataFiles(const ZipSerialize &zip, const std::vector<std::string_view> &files,
    const std::set<std::string, std::less<>> &signedFiles, Extract extract)
{
    std::array<char, 10240> buffer{};
    for(std::string_view file: files)
    {
        if(signedFiles.contains(file) && isSiVaRootDataFile(file))
        {
            extract(file);
            continue;
        }
        auto read = zip.read(file);
        while(read(buffer.data(), buffer.size()) != 0) {}
    }
}
}
