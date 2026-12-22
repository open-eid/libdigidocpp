// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include <algorithm>
#include <cctype>
#include <charconv>
#include <concepts>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>

namespace digidoc
{

template<typename T>
concept ByteType = std::same_as<T, char> || std::same_as<T, unsigned char> || std::same_as<T, std::byte>;

template<class C>
concept ByteContainer = ByteType<typename C::value_type>;

template<typename C, typename P>
[[nodiscard]]
constexpr bool all_of(const C &list, P pred)
{
    return std::all_of(list.begin(), list.end(), std::forward<P>(pred));
}

template<typename C, typename P>
[[nodiscard]]
constexpr bool any_of(const C &list, P pred)
{
    return std::any_of(list.begin(), list.end(), std::forward<P>(pred));
}

template<typename C, typename T>
[[nodiscard]]
constexpr bool contains(const C &list, T value)
{
    return std::find(list.begin(), list.end(), std::forward<T>(value)) != list.end();
}

template<typename C, typename P>
[[nodiscard]]
constexpr bool none_of(const C &list, P pred)
{
    return std::none_of(list.begin(), list.end(), std::forward<P>(pred));
}

inline auto to_lower(std::string str)
{
    std::transform(str.begin(), str.end(), str.begin(), ::tolower);
    return str;
}

inline constexpr std::string_view asciiWhitespace {" \n\r\f\t\v"};

template<typename T>
[[nodiscard]]
constexpr bool parseInteger(std::string_view text, T &value, int base)
{
    if(text.empty())
        return false;
    const auto *end = text.data() + text.size();
    const auto [ptr, ec] = std::from_chars(text.data(), end, value, base);
    return ec == std::errc{} && ptr == end;
}

[[nodiscard]]
constexpr auto trim_prefix(std::string_view src, std::string_view chars = asciiWhitespace)
{
    return src.substr(std::min(src.find_first_not_of(chars), src.size()));
}

[[nodiscard]]
constexpr auto trim_suffix(std::string_view src, std::string_view chars)
{
    const auto end = src.find_last_not_of(chars);
    return src.substr(0, end == std::string_view::npos ? 0 : end + 1);
}

[[nodiscard]]
constexpr auto trim(std::string_view src, std::string_view chars = asciiWhitespace)
{
    return trim_suffix(trim_prefix(src, chars), chars);
}

}
