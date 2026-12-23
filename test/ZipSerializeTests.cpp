// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#define BOOST_TEST_MODULE "ZIP reader consistency"
#include "test.h"
#include "ZipFixture.h"
#include "fuzz/ZipStreamOracle.h"

#include <Container.h>
#include <SiVaContainer_p.h>
#include <util/ZipSerialize.h>
#include <util/File.h>
#include <zlib.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <future>
#include <limits>
#include <type_traits>
#include <utility>

#ifndef _WIN32
#include <sys/stat.h>
#endif

using namespace digidoc;
using namespace std;

using namespace digidoc::test;

BOOST_AUTO_TEST_SUITE(ZipStreamOracleSuite)

BOOST_AUTO_TEST_CASE(readsStoredDeflatedAndDescriptors)
{
    for(bool compressed: {false, true})
        for(bool descriptor: {false, true})
            for(bool wide: {false, true})
                for(bool signature: {false, true})
                {
                    Fixture fixture{{"data.txt", "content", compressed, descriptor, wide, signature}};
                    auto result = stream::entries(fixture.bytes);
                    // Without a local ZIP64 marker a streaming reader expects 4-byte descriptor sizes
                    if(descriptor && (!compressed || wide))
                        BOOST_CHECK(result.status == stream::Status::Invalid);
                    else
                    {
                        BOOST_REQUIRE(result.status == stream::Status::Complete);
                        BOOST_REQUIRE_EQUAL(result.entries.size(), 1U);
                        BOOST_CHECK_EQUAL(result.entries[0].name, "data.txt");
                        BOOST_CHECK_EQUAL(result.entries[0].size, 7U);
                    }
                }
}

BOOST_AUTO_TEST_CASE(requiresLocalZip64MarkerForWideDescriptors)
{
    Fixture fixture{{"data.txt", "content", true, true, true}};
    BOOST_REQUIRE(stream::entries(fixture.bytes).status == stream::Status::Invalid);
    constexpr array<uint8_t, 20> zip64 {1, 0, 16};
    fixture.bytes.insert(fixture.bytes.begin() + 38, zip64.begin(), zip64.end());
    fixture.patch(18, 0xFFFFFFFF, 4);
    fixture.patch(22, 0xFFFFFFFF, 4);
    fixture.patch(28, zip64.size(), 2);
    BOOST_CHECK(stream::entries(fixture.bytes).status == stream::Status::Complete);
}

BOOST_AUTO_TEST_CASE(distinguishesLimitsUnsupportedAndInvalid)
{
    for(bool compressed: {false, true})
    {
        Fixture fixture{{"one", "abc", compressed}, {"two", "def", compressed}};
        BOOST_CHECK(stream::entries(fixture.bytes, 5).status == stream::Status::LimitExceeded);
        fixture.patch(8, 99, 2);
        BOOST_CHECK(stream::entries(fixture.bytes).status == stream::Status::Unsupported);
    }
    Fixture fixture{{"data", "content"}};
    fixture.bytes[fixture.payload[0]] ^= 1;
    BOOST_CHECK(stream::entries(fixture.bytes).status == stream::Status::Invalid);
}

BOOST_AUTO_TEST_CASE(distinguishesContentsWithTheSameCrc)
{
    constexpr string_view first = "plumless", second = "buckeroo";
    BOOST_REQUIRE_EQUAL(crc32_z(0, reinterpret_cast<const Bytef*>(first.data()), first.size()),
        crc32_z(0, reinterpret_cast<const Bytef*>(second.data()), second.size()));
    Fixture a{{"data", string(first)}}, b{{"data", string(second)}};
    const auto x = stream::entries(a.bytes), y = stream::entries(b.bytes);
    BOOST_REQUIRE(x.status == stream::Status::Complete && y.status == stream::Status::Complete);
    BOOST_REQUIRE_EQUAL(x.entries.size(), 1U);
    BOOST_REQUIRE_EQUAL(y.entries.size(), 1U);
    BOOST_CHECK(x.entries != y.entries);
}

BOOST_AUTO_TEST_SUITE_END()

static_assert(is_invocable_v<ZipSerialize::Write, vector<uint8_t>>);
static_assert(!is_invocable_v<ZipSerialize::Write, vector<uint32_t>>);
static_assert(!is_convertible_v<ZipSerialize::Read, vector<uint32_t>>);

BOOST_AUTO_TEST_CASE(byteBuffer)
{
    Fixture fixture{{"data", ""}};
    const auto path = fixture.save();
    const vector<std::byte> expected{std::byte{0}, std::byte{0xff}};
    auto writer = ZipSerialize::create(path);
    writer.addFile("data", {})(expected);
    writer.finish();
    const vector<std::byte> data = ZipSerialize::open(path).read("data");
    BOOST_CHECK(data == expected);
}

BOOST_AUTO_TEST_CASE(roundTripsWrittenStoredAndDeflatedEntries)
{
    for(bool compressed: {false, true})
    {
        Fixture fixture{{"data", ""}};
        const auto path = fixture.save();
        {
            auto writer = ZipSerialize::create(path);
            const ZipSerialize::Properties properties{"comment", time_t(946782246), 0};
            writer.addFile("data", properties, compressed)(string_view("content"));
            writer.addFile("empty", properties, compressed)(string_view());
            writer.finish();
        }
        auto reader = ZipSerialize::open(path);
        BOOST_CHECK_EQUAL(reader.read("data")(), "content");
        BOOST_CHECK_EQUAL(reader.read("empty")(), "");
        BOOST_CHECK_EQUAL(reader.properties("data").comment, "comment");
        BOOST_CHECK_EQUAL(reader.properties("data").time, time_t(946782246));
    }
}

BOOST_AUTO_TEST_CASE(writesExpectedRecordBytes)
{
    // Shared encode/decode mistakes survive a round trip, so compare with the independently built fixture.
    const string content(1000, 'x');
    const string_view comment = "comment";
    Fixture expected{{"stored.txt", "content"}, {"deflated.txt", content, true}};
    for(size_t i = 0; i < 2; ++i)
    {
        expected.patch(expected.local[i] + 6, 1 << 11, 2);
        expected.patch(expected.local[i] + 10, (3 << 11) | (4 << 5) | 3, 2);
        expected.patch(expected.local[i] + 12, (20 << 9) | (1 << 5) | 2, 2);
        expected.patch(expected.central[i] + 8, 1 << 11, 2);
        expected.patch(expected.central[i] + 12, (3 << 11) | (4 << 5) | 3, 2);
        expected.patch(expected.central[i] + 14, (20 << 9) | (1 << 5) | 2, 2);
    }
    expected.bytes.insert(expected.bytes.begin() + ptrdiff_t(expected.central[1]), comment.begin(), comment.end());
    expected.central[1] += comment.size();
    expected.end += comment.size();
    expected.patch(expected.central[0] + 32, comment.size(), 2);
    expected.patch(expected.end + 12, expected.end - expected.central[0], 4);
    const string appComment = appInfo();
    expected.patch(expected.end + 20, appComment.size(), 2);
    expected.bytes.insert(expected.bytes.end(), appComment.begin(), appComment.end());

    Fixture output{{"data", ""}};
    const auto path = output.save();
    {
        auto writer = ZipSerialize::create(path);
        writer.addFile("stored.txt", {string(comment), time_t(946782246), 0}, false)(string_view("content"));
        writer.addFile("deflated.txt", {{}, time_t(946782246), 0})(content);
        writer.finish();
    }
    ifstream file(output.path, ios::binary);
    const vector<uint8_t> written{istreambuf_iterator<char>(file), istreambuf_iterator<char>()};
    BOOST_CHECK_EQUAL_COLLECTIONS(written.begin(), written.end(), expected.bytes.begin(), expected.bytes.end());
}

BOOST_AUTO_TEST_CASE(interruptedWriteDoesNotLeaveReadableArchive)
{
    for(bool insideEntry: {false, true})
    {
        Fixture fixture{{"data", ""}};
        const auto path = fixture.save();
        BOOST_CHECK_THROW([&] {
            auto writer = ZipSerialize::create(path);
            writer.addFile("complete", {})(string_view("content"));
            if(!insideEntry)
                throw runtime_error("interrupted");
            auto entry = writer.addFile("partial", {});
            entry(string_view("first half"));
            throw runtime_error("interrupted");
        }(), runtime_error);
        BOOST_CHECK_THROW(ZipSerialize::open(path), Exception);
    }
}

BOOST_AUTO_TEST_CASE(clampsTimesOutsideZipDateRange)
{
    constexpr int64_t first = 315532800, last = 4354819198; // 1980-01-01 00:00:00 and 2107-12-31 23:59:58 UTC
    for(const auto &[time, expected]: {pair{int64_t(0), first}, pair{first, first}, pair{last, last}, pair{last + 2, last}, pair{int64_t(5680281600), last}})
    {
        if(!in_range<time_t>(time))
            continue;
        Fixture fixture{{"data", ""}};
        const auto path = fixture.save();
        auto writer = ZipSerialize::create(path);
        writer.addFile("data", {{}, time_t(time), 0});
        writer.finish();
        BOOST_CHECK_EQUAL(int64_t(ZipSerialize::open(path).properties("data").time), expected);
    }
}

BOOST_AUTO_TEST_CASE(entryWithInvalidTimeIsNotIndexed)
{
    if constexpr(sizeof(time_t) < sizeof(int64_t))
        return; // Every 32-bit time is convertible.
    Fixture fixture{{"data", ""}};
    const auto path = fixture.save();
    auto writer = ZipSerialize::create(path);
    writer.addFile("data", {})(string_view("content"));
    BOOST_CHECK_THROW(writer.addFile("invalid", {{}, numeric_limits<time_t>::max(), 0}), Exception);
    writer.finish();
    const auto entries = readEntries(path);
    BOOST_REQUIRE_EQUAL(entries.size(), 1U);
    BOOST_CHECK_EQUAL(entries[0].first, "data");
}

BOOST_AUTO_TEST_CASE(rejectsWritingEntryOver4GiB)
{
    for(bool compressed: {false, true})
        for(string_view written: {string_view(), string_view("content")})
        {
            Fixture fixture{{"data", ""}};
            auto writer = ZipSerialize::create(fixture.save());
            {
                auto entry = writer.addFile("data", {}, compressed);
                entry(written);
                // The size is rejected before the buffer is read.
                BOOST_CHECK_EXCEPTION(entry("", numeric_limits<uint32_t>::max() - written.size()), Exception, [](const Exception &e) {
                    return e.msg().find("entry 'data' exceeds 4 GiB") != string::npos;
                });
            }
            BOOST_CHECK_THROW(writer.finish(), Exception);
        }
}

#ifndef _WIN32
BOOST_AUTO_TEST_CASE(createdFileRespectsUmask)
{
    using filesystem::perms;
    Fixture fixture{{"data", ""}};
    const auto path = util::File::decodeName(fixture.path);
    filesystem::remove(fixture.path); // tempFileName() creates the file
    const auto previous = umask(002);
    ZipSerialize::create(path).finish();
    umask(previous);
    BOOST_CHECK(filesystem::status(fixture.path).permissions() == perms(0664));

    filesystem::permissions(fixture.path, perms::owner_write);
    BOOST_CHECK_NO_THROW(ZipSerialize::create(path).finish());
}
#endif

BOOST_AUTO_TEST_CASE(readsStoredDeflatedDescriptorsAndZip64)
{
    for(bool compressed: {false, true})
        for(bool descriptor: {false, true})
            for(bool wide: {false, true})
                for(bool signature: {false, true})
                {
                    const string content(150000, 'x');
                    Fixture fixture{{"data.txt", content, compressed, descriptor, wide, signature}, {"empty.txt", "", compressed}};
                    if(!compressed && descriptor)
                    {
                        BOOST_CHECK_EXCEPTION(ZipSerialize::open(fixture.save()), Exception, [](const Exception &e) {
                            return e.msg().contains("Stored ZIP entry with a data descriptor");
                        });
                        continue;
                    }
                    auto reader = ZipSerialize::open(fixture.save());
                    BOOST_CHECK_EQUAL(reader.read("data.txt").operator()<string>(content.size()), content);
                    BOOST_CHECK_EQUAL(reader.read("empty.txt")(), "");
                    auto stream = reader.read("data.txt");
                    BOOST_CHECK_EQUAL(stream(nullptr, 0), 0U);
                }
}

BOOST_AUTO_TEST_CASE(readsCentralDirectoryMetadata)
{
    Fixture fixture{{"data.txt", "content"}};
    fixture.patch(6, 1 << 11, 2);
    fixture.patch(fixture.central[0] + 8, 1 << 11, 2);
    fixture.patch(fixture.central[0] + 12, (3 << 11) | (4 << 5) | 3, 2);
    fixture.patch(fixture.central[0] + 14, (20 << 9) | (1 << 5) | 2, 2);
    const string_view comment = "comment";
    fixture.bytes.insert(fixture.bytes.begin() + ptrdiff_t(fixture.end), comment.begin(), comment.end());
    fixture.end += comment.size();
    fixture.patch(fixture.central[0] + 32, comment.size(), 2);
    fixture.patch(fixture.end + 12, fixture.end - fixture.central[0], 4);
    auto reader = ZipSerialize::open(fixture.save());
    const auto properties = reader.properties("data.txt");
    BOOST_CHECK_EQUAL(properties.comment, comment);
    BOOST_CHECK_EQUAL(properties.time, time_t(946782246)); // 2000-01-02 03:04:06 UTC.
    BOOST_CHECK_EQUAL(properties.size, 7U);
    BOOST_CHECK_EQUAL(reader.read("data.txt")(), "content");
}

BOOST_AUTO_TEST_CASE(readsSeparateEntriesConcurrently)
{
    const string first(512 * 1024, 'a'), second(512 * 1024, 'b');
    Fixture fixture{{"first.txt", first}, {"second.txt", second}};
    auto reader = ZipSerialize::open(fixture.save());
    const auto firstEntry = reader.read("first.txt");
    const auto secondEntry = reader.read("second.txt");
    auto firstRead = async(launch::async, [&firstEntry] { return firstEntry(); });
    const auto secondRead = secondEntry();
    BOOST_CHECK(firstRead.get() == first);
    BOOST_CHECK(secondRead == second);
}

BOOST_AUTO_TEST_CASE(rejectsLocalNameMismatchAndSwappedNames)
{
    Fixture fixture{{"good.txt", "signed"}, {"evil.txt", "other"}};
    fixture.bytes[30] = 'x';
    BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
    fixture.bytes[30] = 'g';
    for(size_t i = 0; i < 8; ++i)
        swap(fixture.bytes[fixture.central[0] + 46 + i], fixture.bytes[fixture.central[1] + 46 + i]);
    BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
}

BOOST_AUTO_TEST_CASE(rejectsUnindexedEntriesAndOverlaps)
{
    Fixture fixture{{"one.txt", "one"}, {"two.txt", "two"}};
    fixture.patch(fixture.central[1] + 42, fixture.local[0], 4);
    BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
    fixture.patch(fixture.central[1] + 42, fixture.local[1], 4);
    // Leave the first local entry physically present, but remove it from the index.
    const size_t removed = fixture.central[1] - fixture.central[0];
    fixture.bytes.erase(fixture.bytes.begin() + ptrdiff_t(fixture.central[0]), fixture.bytes.begin() + ptrdiff_t(fixture.central[1]));
    fixture.end -= removed;
    fixture.patch(fixture.end + 8, 1, 2); fixture.patch(fixture.end + 10, 1, 2);
    fixture.patch(fixture.end + 12, removed, 4);
    BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
}

BOOST_AUTO_TEST_CASE(rejectsHeaderFlagsSizesAndDescriptorMismatch)
{
    for(size_t field: {size_t(6), size_t(8), size_t(14), size_t(18), size_t(22)})
    {
        Fixture fixture{{"data", "content"}};
        fixture.bytes[field] ^= 1;
        BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
    }
    Fixture fixture{{"data", "content", true, true}};
    fixture.bytes[fixture.central[0] - 1] ^= 1;
    BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
}

BOOST_AUTO_TEST_CASE(rejectsCorruptAndTruncatedCompressedData)
{
    Fixture fixture{{"data", "content", true}};
    fixture.bytes[fixture.payload[0]] ^= 0xFF;
    auto corrupt = ZipSerialize::open(fixture.save()); // Opening must not inflate payloads.
    BOOST_CHECK_THROW(void(corrupt.read("data")()), Exception);
    Fixture shortened{{"data", "content", true}};
    // Make both headers agree on a compressed stream missing its last byte.
    const size_t last = shortened.central[0] - 1;
    shortened.bytes.erase(shortened.bytes.begin() + ptrdiff_t(last));
    --shortened.central[0]; --shortened.end;
    shortened.patch(18, last - shortened.payload[0], 4);
    shortened.patch(shortened.central[0] + 20, last - shortened.payload[0], 4);
    shortened.patch(shortened.end + 16, shortened.central[0], 4);
    auto truncated = ZipSerialize::open(shortened.save());
    BOOST_CHECK_THROW(void(truncated.read("data")()), Exception);
}

BOOST_AUTO_TEST_CASE(rejectsCompressedTrailingDataAndCRCDisagreement)
{
    Fixture fixture{{"data", "content", true}};
    fixture.bytes.insert(fixture.bytes.begin() + ptrdiff_t(fixture.central[0]), 0);
    ++fixture.central[0]; ++fixture.end;
    const size_t compressed = fixture.central[0] - fixture.payload[0];
    fixture.patch(18, compressed, 4); fixture.patch(fixture.central[0] + 20, compressed, 4);
    fixture.patch(fixture.end + 16, fixture.central[0], 4);
    auto trailing = ZipSerialize::open(fixture.save());
    BOOST_CHECK_THROW(void(trailing.read("data")()), Exception);
    Fixture crc{{"data", "content"}};
    crc.bytes[crc.payload[0]] ^= 1;
    auto corrupted = ZipSerialize::open(crc.save());
    BOOST_CHECK_THROW(void(corrupted.read("data")()), Exception);
}

BOOST_AUTO_TEST_CASE(acceptsWideDescriptorsWithoutLegacySizeMarkers)
{
    for(bool signature: {false, true})
    {
        Fixture fixture{{"data", "content", true, true, false, signature}};
        // Widen the descriptor's sizes to 8 bytes; no header has a ZIP64 extra field.
        const size_t sizes = fixture.central[0] - 8;
        const size_t compressed = sizes - (signature ? 8 : 4) - fixture.payload[0];
        fixture.bytes.erase(fixture.bytes.begin() + ptrdiff_t(sizes), fixture.bytes.begin() + ptrdiff_t(fixture.central[0]));
        vector<uint8_t> wide;
        put(wide, compressed, 8); put(wide, 7, 8);
        fixture.bytes.insert(fixture.bytes.begin() + ptrdiff_t(sizes), wide.begin(), wide.end());
        fixture.central[0] += 8; fixture.end += 8;
        fixture.patch(fixture.end + 16, fixture.central[0], 4);
        auto reader = ZipSerialize::open(fixture.save());
        BOOST_CHECK_EQUAL(reader.read("data")(), "content");
    }
}

BOOST_AUTO_TEST_CASE(readsBothLocalZip64SizesWithOneMarker)
{
    const string content(1024, 'x');
    for(bool compressedMarker: {false, true})
    {
        Fixture fixture{{"data", content, true, false, true}};
        const size_t compressed = fixture.central[0] - fixture.payload[0];
        const size_t explicitField = compressedMarker ? 22 : 18;
        const size_t explicitSize = compressedMarker ? content.size() : compressed;
        fixture.patch(explicitField, explicitSize, 4);
        {
            auto reader = ZipSerialize::open(fixture.save());
            BOOST_CHECK_EQUAL(reader.read("data")(), content);
        }

        // ZIP64 values must not hide a conflicting explicit 32-bit size.
        fixture.patch(explicitField, explicitSize + 1, 4);
        BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
        fixture.patch(explicitField, explicitSize, 4);

        // One marker still requires both 64-bit sizes inside the extra field.
        fixture.patch(30 + 4 + 2, 8, 2);
        BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
    }
}

BOOST_AUTO_TEST_CASE(limitsUncompressedEntrySize)
{
    const string name = "data";
    for(bool wide: {false, true})
        for(uint64_t size: {ZipSerialize::MAX_ENTRY_SIZE, ZipSerialize::MAX_ENTRY_SIZE + 1})
        {
            Fixture fixture{{name, "content", true, false, wide}};
            const size_t width = wide ? 8 : 4;
            fixture.patch(wide ? 30 + name.size() + 4 : 22, size, width);
            fixture.patch(fixture.central[0] + (wide ? 46 + name.size() + 4 : 24), size, width);
            if(size == ZipSerialize::MAX_ENTRY_SIZE)
                BOOST_CHECK_EQUAL(ZipSerialize::open(fixture.save()).properties(name).size, size);
            else
                BOOST_CHECK_EXCEPTION(ZipSerialize::open(fixture.save()), Exception, [](const Exception &e) {
                    return e.msg().contains("uncompressed size exceeds 1 GiB");
                });
        }
}

BOOST_AUTO_TEST_CASE(rejectsDuplicateNamesWhileOpening)
{
    Fixture fixture{{"same.txt", "one"}, {"same.txt", "two"}};
    BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
}

BOOST_AUTO_TEST_CASE(rejectsEmptyAndNulNamesWhileOpening)
{
    {
        Fixture fixture{{"", "data"}};
        BOOST_CHECK_EXCEPTION(ZipSerialize::open(fixture.save()), Exception,
            [](const Exception &e) { return e.msg().contains("ZIP entry name is empty"); });
    }
    const auto invalidName = [](const Exception &e) { return e.msg().contains("Invalid ZIP entry name"); };
    {
        // Native file APIs stop at the NUL, so the file written would not have the checked extension
        Fixture fixture{{"document.cmd\0.pdf"s, "data"}};
        BOOST_CHECK_EXCEPTION(ZipSerialize::open(fixture.save()), Exception, invalidName);
    }
    {
        // Distinct bytes, so the duplicate check alone would accept a C-string alias of the real entry
        Fixture fixture{{"META-INF/timestamp.tst\0x"s, "alias"}, {"META-INF/timestamp.tst", "real"}};
        BOOST_CHECK_EXCEPTION(ZipSerialize::open(fixture.save()), Exception, invalidName);
    }
}

BOOST_AUTO_TEST_CASE(checksCRCAtEndOfStreamingExtraction)
{
    const string content(150000, 'x');
    Fixture fixture{{"data", content}};
    fixture.bytes[fixture.payload[0] + content.size() - 1] ^= 1;
    auto reader = ZipSerialize::open(fixture.save());
    auto stream = reader.read("data");
    array<uint8_t, 4096> buffer{};
    BOOST_CHECK_EQUAL(stream(buffer.data(), buffer.size()), buffer.size());
    const auto drain = [&] { while(stream(buffer.data(), buffer.size()) != 0) {} };
    BOOST_CHECK_THROW(drain(), Exception);
}

BOOST_AUTO_TEST_CASE(verificationErrorsDoNotBecomeEndOfFile)
{
    const auto rejectsRepeatedReads = [](Fixture &fixture) {
        auto reader = ZipSerialize::open(fixture.save());
        auto stream = reader.read("data");
        array<uint8_t, 32> buffer{};
        BOOST_CHECK_THROW(stream(buffer.data(), buffer.size()), Exception);
        BOOST_CHECK_THROW(stream(buffer.data(), buffer.size()), Exception);
    };
    for(bool compressed: {false, true})
    {
        Fixture fixture{{"data", "content", compressed}};
        // The headers agree with each other, but not with the payload's CRC.
        fixture.patch(14, 0, 4);
        fixture.patch(fixture.central[0] + 16, 0, 4);
        rejectsRepeatedReads(fixture);
    }
    Fixture size{{"data", "content", true}};
    // The DEFLATE stream ends before the declared uncompressed size.
    size.patch(22, 8, 4);
    size.patch(size.central[0] + 24, 8, 4);
    rejectsRepeatedReads(size);
}

BOOST_AUTO_TEST_CASE(rejectsInvalidEndRecordsAndKeepsReadAliveAfterMove)
{
    Fixture fixture{{"data", "content"}};
    auto original = ZipSerialize::open(fixture.save());
    auto stream = original.read("data");
    ZipSerialize moved(std::move(original));
    BOOST_CHECK_EQUAL(stream(), "content");
    fixture.bytes.push_back(0);
    BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
}

BOOST_AUTO_TEST_CASE(boundsZip64ValuesByTheirOwnExtraField)
{
    // zlib 1.4 minizip fixes: adjacent bytes must not satisfy a short ZIP64 field.
    for(bool central: {false, true})
    {
        Fixture fixture{{"data", "content", false, false, true}};
        const size_t extra = central ? fixture.central[0] + 46 + 4 : 30 + 4;
        fixture.patch(extra + 2, 8, 2);
        BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
    }
}

BOOST_AUTO_TEST_CASE(rejectsTruncatedExtraFieldHeaders)
{
    for(bool central: {false, true})
        for(size_t size: {1U, 2U, 3U})
        {
            Fixture fixture{{"data", "content", false, false, true}};
            fixture.patch(central ? fixture.central[0] + 30 : 28, size, 2);
            BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
        }
}

BOOST_AUTO_TEST_CASE(requiresZip64LocatorImmediatelyBeforeEndRecord)
{
    Fixture fixture{{"data", "content", false, false, true}};
    // A backward scan could still find the locator, but it is no longer adjacent.
    fixture.bytes.insert(fixture.bytes.begin() + ptrdiff_t(fixture.end), 0);
    BOOST_CHECK_THROW(ZipSerialize::open(fixture.save()), Exception);
}

namespace
{
// Appends an extra field to the only entry of a fixture without ZIP64 end records.
void addExtraField(Fixture &fixture, bool central, uint16_t id, span<const uint8_t> data)
{
    vector<uint8_t> field;
    put(field, id, 2); put(field, data.size(), 2);
    field.insert(field.end(), data.begin(), data.end());
    const size_t header = central ? fixture.central[0] : fixture.local[0];
    const size_t nameLength = fixture.bytes[header + (central ? 28 : 26)];
    const size_t extraLength = fixture.bytes[header + (central ? 30 : 28)];
    const size_t at = header + (central ? 46 : 30) + nameLength + extraLength;
    fixture.bytes.insert(fixture.bytes.begin() + ptrdiff_t(at), field.begin(), field.end());
    fixture.patch(header + (central ? 30 : 28), extraLength + field.size(), 2);
    if(!central)
    {
        fixture.payload[0] += field.size();
        fixture.central[0] += field.size();
    }
    fixture.end += field.size();
    fixture.patch(fixture.end + 12, fixture.end - fixture.central[0], 4);
    fixture.patch(fixture.end + 16, fixture.central[0], 4);
}

auto hasMessage(string_view message)
{
    return [message](const Exception &e) { return e.msg().contains(message); };
}
}

BOOST_AUTO_TEST_CASE(rejectsZip64EndRecordWithExtensibleData)
{
    Fixture fixture{{"data", "content", false, false, true}};
    const size_t locator = fixture.end - 20;
    const size_t record = locator - 56;
    fixture.bytes.insert(fixture.bytes.begin() + ptrdiff_t(locator), 4, 0);
    fixture.end += 4;
    fixture.patch(record + 4, 48, 8);
    BOOST_CHECK_EXCEPTION(ZipSerialize::open(fixture.save()), Exception, hasMessage("Invalid ZIP64 end record"));
}

BOOST_AUTO_TEST_CASE(rejectsZip64ExtraFieldValuesWithoutMarkers)
{
    const auto invalidSize = hasMessage("Invalid ZIP64 extra field size");
    {
        // The central extra field still holds the offset, but its marker is gone.
        Fixture fixture{{"data", "content", false, false, true}};
        fixture.patch(fixture.central[0] + 42, 0, 4);
        BOOST_CHECK_EXCEPTION(ZipSerialize::open(fixture.save()), Exception, invalidSize);
    }
    {
        Fixture fixture{{"data", "content", false, false, true}};
        fixture.patch(fixture.central[0] + 20, 7, 4);
        fixture.patch(fixture.central[0] + 24, 7, 4);
        fixture.patch(fixture.central[0] + 42, 0, 4);
        BOOST_CHECK_EXCEPTION(ZipSerialize::open(fixture.save()), Exception, invalidSize);
    }
    {
        Fixture fixture{{"data", "content", false, false, true}};
        fixture.patch(18, 7, 4);
        fixture.patch(22, 7, 4);
        BOOST_CHECK_EXCEPTION(ZipSerialize::open(fixture.save()), Exception, invalidSize);
    }
}

BOOST_AUTO_TEST_CASE(rejectsZip64LocalSizesWithDataDescriptor)
{
    constexpr array<uint8_t, 16> sizes{};
    {
        Fixture fixture{{"data", "content", true, true}};
        addExtraField(fixture, false, 0x0001, sizes);
        fixture.patch(18, 0xFFFFFFFF, 4);
        fixture.patch(22, 0xFFFFFFFF, 4);
        BOOST_CHECK_EXCEPTION(ZipSerialize::open(fixture.save()), Exception,
            hasMessage("ZIP64 local header sizes with a data descriptor"));
    }
    {
        Fixture fixture{{"data", "content", true, true}};
        addExtraField(fixture, false, 0x0001, sizes);
        BOOST_CHECK_EXCEPTION(ZipSerialize::open(fixture.save()), Exception,
            hasMessage("Invalid ZIP64 extra field size"));
    }
}

BOOST_AUTO_TEST_CASE(rejectsUnicodePathExtraField)
{
    constexpr string_view name = "data.txt";
    vector<uint8_t> unicodePath;
    put(unicodePath, 1, 1);
    put(unicodePath, crc32(0, reinterpret_cast<const Bytef*>(name.data()), uInt(name.size())), 4);
    unicodePath.insert(unicodePath.end(), name.begin(), name.end());
    constexpr array<uint8_t, 5> timestamp{1, 0, 0, 0, 0};
    for(bool central: {false, true})
    {
        Fixture rejected{{string(name), "content"}};
        addExtraField(rejected, central, 0x7075, unicodePath);
        BOOST_CHECK_EXCEPTION(ZipSerialize::open(rejected.save()), Exception,
            hasMessage("Unsupported ZIP Unicode path extra field"));
        Fixture accepted{{string(name), "content"}};
        addExtraField(accepted, central, 0x5455, timestamp);
        BOOST_CHECK_EQUAL(ZipSerialize::open(accepted.save()).read(name)(), "content");
    }
}

BOOST_AUTO_TEST_CASE(checksEntryNameEncoding)
{
    constexpr uint16_t utf8 = 1 << 11;
    const auto open = [](string name, bool flag) {
        Fixture fixture{{std::move(name), "content"}};
        if(flag)
        {
            fixture.patch(6, utf8, 2);
            fixture.patch(fixture.central[0] + 8, utf8, 2);
        }
        return ZipSerialize::open(fixture.save()).list().size();
    };
    BOOST_CHECK_EQUAL(open("\xC3\xB5\xC3\xA4\xF0\x9F\x93\x84.txt", true), 1U);
    // Overlong, surrogate, above U+10FFFF, truncated and stray continuation bytes
    for(string_view name: {"\xC0\xAF.txt"sv, "\xE0\x80\xAF.txt"sv, "\xED\xA0\x80.txt"sv,
            "\xF4\x90\x80\x80.txt"sv, "\xE2\x82.txt"sv, "\x80.txt"sv, "\xF5\x80\x80\x80.txt"sv})
        BOOST_CHECK_EXCEPTION(open(string(name), true), Exception, hasMessage("ZIP entry name is not valid UTF-8"));
    BOOST_CHECK_EQUAL(open("plain.txt", false), 1U);
    for(string_view name: {"t\xE4pit\xE4ht.txt"sv, "\xC3\xB5\xC3\xA4.txt"sv})
        BOOST_CHECK_EXCEPTION(open(string(name), false), Exception,
            hasMessage("ZIP entry name is not ASCII and lacks the UTF-8 flag"));
}

BOOST_AUTO_TEST_CASE(handlesExactOutputBufferBoundary)
{
    // Older zlib can require another inflate call to report Z_STREAM_END here.
    // zlib 1.4 reports it immediately; both must validate the same content.
    const string content(65536, 'x');
    Fixture fixture{{"data", content, true}};
    auto reader = ZipSerialize::open(fixture.save());
    BOOST_CHECK_EQUAL(reader.read("data").operator()<string>(content.size()), content);
}

BOOST_AUTO_TEST_CASE(mimetypeCompatibility)
{
    constexpr string_view mimetype = "application/vnd.etsi.asic-e+zip";
    constexpr array<string_view, 4> prefixes {"", "\xEF\xBB\xBF", "\xFF\xFE", "\xFE\xFF"};
    for(bool compressed: {false, true})
    {
        for(string_view prefix: prefixes)
        {
            Fixture fixture{{"mimetype", string(prefix).append(mimetype), compressed}};
            auto zip = ZipSerialize::open(fixture.save());
            if(prefix.empty() || prefix == "\xEF\xBB\xBF")
                BOOST_CHECK_EQUAL(zip.mimetype(), mimetype);
            else
                BOOST_CHECK_EXCEPTION(zip.mimetype(), Exception, [](const Exception &e) {
                    return e.msg().contains("Mimetype file must be UTF-8 format");
                });
        }
    }
}

BOOST_AUTO_TEST_CASE(reportsWhyFileCannotBeOpenedOrCreated)
{
    const auto missing = util::File::tempFileName();
    error_code ec;
    filesystem::remove(missing, ec);
#ifdef _WIN32
    const auto reason = system_category().message(2); // ERROR_FILE_NOT_FOUND
    const auto missingDir = system_category().message(3); // ERROR_PATH_NOT_FOUND
#else
    const auto reason = generic_category().message(ENOENT);
    const auto &missingDir = reason;
#endif
    const auto missingPath = util::File::decodeName(missing);
    BOOST_CHECK_EXCEPTION(ZipSerialize::open(missingPath), Exception, [&](const Exception &e) {
        return e.msg() == "Failed to open ZIP file '" + missingPath + "': " + reason;
    });
    const auto created = util::File::decodeName(missing / "container.asice");
    BOOST_CHECK_EXCEPTION(ZipSerialize::create(created), Exception, [&](const Exception &e) {
        return e.msg() == "Failed to create ZIP file '" + created + "': " + missingDir;
    });
}

BOOST_AUTO_TEST_CASE(extractsOnlyReportedRootFilesForSiVa)
{
    Fixture fixture{{"mimetype", "application/vnd.etsi.asic-e+zip"}, {"document.txt", "signed", true, true},
        {"unsigned.txt", "unsigned"}, {"META-INF/signature.p7s", "signature", true}, {"META-INF/", "", true, true},
        {"nested/signed.txt", "nested", true, true}};
    auto reader = ZipSerialize::open(fixture.save());
    size_t extracted = 0;
    extractSiVaDataFiles(reader, reader.list(), {"mimetype", "document.txt", "nested/signed.txt"}, [&](string_view file) {
        ++extracted;
        BOOST_CHECK_EQUAL(file, "document.txt");
        BOOST_CHECK_EQUAL(reader.read(file)(), "signed");
    });
    BOOST_CHECK_EQUAL(extracted, 1U);
}

BOOST_AUTO_TEST_CASE(rejectsCorruptSkippedSiVaEntries)
{
    for(const char *name: {"unsigned.txt", "META-INF/signature.p7s", "META-INF/", "nested/signed.txt"})
        for(bool compressed: {false, true})
        {
            Fixture fixture{{"document.txt", "signed"}, {name, "", compressed}};
            // The local and central headers agree, but the empty entry has CRC 0.
            fixture.patch(fixture.local[1] + 14, 1, 4);
            fixture.patch(fixture.central[1] + 16, 1, 4);
            auto reader = ZipSerialize::open(fixture.save());
            BOOST_CHECK_THROW(extractSiVaDataFiles(reader, reader.list(), {"document.txt", "nested/signed.txt"},
                [&](string_view file) { BOOST_CHECK_EQUAL(reader.read(file)(), "signed"); }), Exception);
        }
}

BOOST_AUTO_TEST_CASE(rejectsLocalFilesHiddenInSkippedSiVaEntries)
{
    for(const char *name: {"META-INF/", "META-INF/extra.xml"})
    {
        Fixture fixture{{"mimetype", "application/vnd.etsi.asic-e+zip"},
            {"META-INF/signature.p7s", "signature"}, {name, "", true, true},
            {"document.txt", "replacement"}};
        fixture.hideLocalFile(2, "document.txt", "original");

        auto reader = ZipSerialize::open(fixture.save());
        BOOST_CHECK_EQUAL(reader.read("document.txt")(), "replacement");
        BOOST_CHECK_THROW(extractSiVaDataFiles(reader, reader.list(), {"document.txt"},
            [&](string_view file) { BOOST_CHECK_EQUAL(reader.read(file)(), "replacement"); }), Exception);
    }
}
