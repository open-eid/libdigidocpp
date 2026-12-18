// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#define BOOST_TEST_MODULE "Utility tests for libdigidocpp"
#include "test.h"

#include <util/text.h>

#include <algorithm>
#include <array>

BOOST_AUTO_TEST_SUITE(TextSuite)
BOOST_AUTO_TEST_CASE(XMLTextValidation)
{
    const auto invalidCharacter = util::validateXMLText(string{"A\x1B" "B", 3});
    BOOST_REQUIRE(invalidCharacter);
    BOOST_CHECK(invalidCharacter.reason == util::XMLTextError::Reason::InvalidXMLCharacter);
    BOOST_CHECK_EQUAL(invalidCharacter.offset, 1U);
    BOOST_CHECK_EQUAL(invalidCharacter.codePoint, 0x1BU);

    for(unsigned char value = 0; value < 0x20; ++value)
    {
        const auto error = util::validateXMLText(string{char(value)});
        if(value == 0x09 || value == 0x0A || value == 0x0D)
            BOOST_CHECK(!error);
        else
            BOOST_CHECK(error.reason == util::XMLTextError::Reason::InvalidXMLCharacter);
    }

    const string invalidUTF8{"A\xED\xA0\x80" "B", 5}; // UTF-8 encoded surrogate U+D800
    const auto invalidEncoding = util::validateXMLText(invalidUTF8);
    BOOST_REQUIRE(invalidEncoding);
    BOOST_CHECK(invalidEncoding.reason == util::XMLTextError::Reason::InvalidUTF8);
    BOOST_CHECK_EQUAL(invalidEncoding.offset, 1U);

    const string legal = "\t\n\r\x7F"
        "\xED\x9F\xBF"       // U+D7FF
        "\xEE\x80\x80"       // U+E000
        "\xEF\xBF\xBD"       // U+FFFD
        "\xF0\x90\x80\x80" // U+10000
        "\xF4\x8F\xBF\xBF"; // U+10FFFF
    BOOST_CHECK(!util::validateXMLText(legal));

    for(string_view value: {
        string_view{"\0", 1},
        string_view{"\xC0\x80", 2},       // Overlong U+0000
        string_view{"\x80", 1},           // Isolated continuation byte
        string_view{"\xE2\x82", 2},       // Truncated sequence
        string_view{"\xF4\x90\x80\x80", 4}, // Above U+10FFFF
        string_view{"\xEF\xBF\xBE", 3},   // U+FFFE
        string_view{"\xEF\xBF\xBF", 3}    // U+FFFF
    })
        BOOST_CHECK(util::validateXMLText(value));
}

static constexpr array<string_view, 7> validMediaTypes {
    "application/pdf",
    "x-world/x-vrml",
    "text/plain; charset=UTF-8",
    "application/vnd.gov.sk.xmldatacontainer+xml; charset=UTF-8",
    R"(text/plain;charset="utf-8"; format=flowed)",
    R"(text/plain; name="a \"b\"; c")",
    "text/plain;\ta=b ",
};
static_assert(ranges::all_of(validMediaTypes, util::isMediaType));
static constexpr array<string_view, 17> invalidMediaTypes {
    "",
    "/",
    "pdf",
    "/pdf",
    "application/",
    " text/plain",
    "text /plain",
    "text/ plain",
    "application/pdf;",
    "application/pdf;charset",
    "application/pdf; =x",
    "application/pdf; a=",
    "text/plain; a=b c",
    "text/plain; a=b=c",
    R"(text/plain; a="b)",
    R"(text/plain; a="b\")",
    "t\xC3\xABxt/plain",
};
static_assert(ranges::none_of(invalidMediaTypes, util::isMediaType));

BOOST_AUTO_TEST_CASE(MediaTypeLongInput)
{
    string longSubtype = "application/";
    longSubtype.append(1024 * 1024, 'a');
    BOOST_CHECK(util::isMediaType(longSubtype));
    string manyParameters = "text/plain";
    for(size_t i = 0; i < 100000; ++i)
        manyParameters += ";a=b";
    BOOST_CHECK(util::isMediaType(manyParameters));
}
BOOST_AUTO_TEST_SUITE_END()
