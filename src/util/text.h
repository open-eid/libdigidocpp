/*
 * libdigidocpp
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 *
 */

#pragma once

#include "log.h"

#include <cstdint>
#include <optional>
#include <string_view>

namespace digidoc::util
{
struct XMLTextError
{
    enum class Reason
    {
        None,
        InvalidUTF8,
        InvalidXMLCharacter
    };

    constexpr explicit operator bool() const noexcept { return reason != Reason::None; }

    Reason reason {Reason::None};
    size_t offset {};
    uint32_t codePoint {};
};

constexpr std::optional<uint32_t> decodeUTF8(std::string_view text, size_t &offset) noexcept
{
    const auto lead = static_cast<uint8_t>(text[offset]);
    if(lead <= 0x7F)
    {
        ++offset;
        return lead;
    }
    uint32_t codePoint {};
    size_t length {};
    uint32_t minimum {};
    if(lead >= 0xC2 && lead <= 0xDF)
    {
        codePoint = lead & 0x1F;
        length = 2;
        minimum = 0x80;
    }
    else if(lead >= 0xE0 && lead <= 0xEF)
    {
        codePoint = lead & 0x0F;
        length = 3;
        minimum = 0x800;
    }
    else if(lead >= 0xF0 && lead <= 0xF4)
    {
        codePoint = lead & 0x07;
        length = 4;
        minimum = 0x10000;
    }
    else
        return {};

    if(length > text.size() - offset)
        return {};
    for(size_t i = 1; i < length; ++i)
    {
        const auto continuation = static_cast<uint8_t>(text[offset + i]);
        if((continuation & 0xC0) != 0x80)
            return {};
        codePoint = (codePoint << 6) | (continuation & 0x3F);
    }
    if(codePoint < minimum || codePoint > 0x10FFFF ||
       (codePoint >= 0xD800 && codePoint <= 0xDFFF))
        return {};
    offset += length;
    return codePoint;
}

constexpr bool isUTF8(std::string_view text) noexcept
{
    for(size_t offset = 0; offset < text.size();)
    {
        if(!decodeUTF8(text, offset))
            return false;
    }
    return true;
}

constexpr XMLTextError validateXMLText(std::string_view text) noexcept
{
    for(size_t offset = 0; offset < text.size();)
    {
        const size_t start = offset;
        const auto decoded = decodeUTF8(text, offset);
        if(!decoded)
            return {XMLTextError::Reason::InvalidUTF8, start};
        if(const uint32_t codePoint = *decoded;
           codePoint != 0x09 && codePoint != 0x0A && codePoint != 0x0D &&
           (codePoint < 0x20 || codePoint == 0xFFFE || codePoint == 0xFFFF))
            return {XMLTextError::Reason::InvalidXMLCharacter, start, codePoint};
    }
    return {};
}

inline void requireXMLText(std::string_view value, std::string_view field)
{
    const XMLTextError error = validateXMLText(value);
    if(!error)
        return;
    if(error.reason == XMLTextError::Reason::InvalidUTF8)
        THROW("Invalid UTF-8 at byte offset %zu in %.*s", error.offset, STR_VIEW_FMT(field));
    THROW("XML 1.0 character U+%04X at byte offset %zu is not allowed in %.*s",
        unsigned(error.codePoint), error.offset, STR_VIEW_FMT(field));
}

constexpr bool isMediaType(std::string_view value) noexcept
{
    auto token = [&value] {
        size_t length = 0;
        for(; length < value.size(); ++length)
        {
            if(const auto c = static_cast<uint8_t>(value[length]);
                c <= 0x20 || c >= 0x7F || std::string_view(R"(()<>@,;:\"/[]?=)").contains(char(c)))
                break;
        }
        value.remove_prefix(length);
        return length > 0;
    };
    auto skip = [&value](char c) {
        if(!value.starts_with(c))
            return false;
        value.remove_prefix(1);
        return true;
    };
    auto whitespace = [&value] {
        while(value.starts_with(' ') || value.starts_with('\t'))
            value.remove_prefix(1);
    };
    auto quoted = [&value, &skip] {
        skip('"');
        while(!value.empty())
        {
            auto c = static_cast<uint8_t>(value.front());
            value.remove_prefix(1);
            if(c == '"')
                return true;
            if(c == '\\')
            {
                if(value.empty())
                    return false;
                c = static_cast<uint8_t>(value.front());
                value.remove_prefix(1);
            }
            if(c != '\t' && (c < 0x20 || c >= 0x7F))
                return false;
        }
        return false;
    };
    if(!token() || !skip('/') || !token())
        return false;
    for(;;)
    {
        whitespace();
        if(value.empty())
            return true;
        if(!skip(';'))
            return false;
        whitespace();
        if(!token() || !skip('=') || !(value.starts_with('"') ? quoted() : token()))
            return false;
    }
}
}
