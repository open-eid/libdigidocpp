// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#if !defined(_WIN32) && !defined(_FILE_OFFSET_BITS)
#define _FILE_OFFSET_BITS 64
#endif

#include "ZipSerialize.h"

#include "Container.h"
#include "DateTime.h"
#include "log.h"
#include "File.h"
#include "text.h"

#include <zlib.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <span>
#include <system_error>
#include <type_traits>
#include <unordered_set>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using namespace digidoc;
using namespace std;

namespace
{
constexpr uint32_t SIG_LOCAL      = 0x04034b50;
constexpr uint32_t SIG_CENTRAL    = 0x02014b50;
constexpr uint32_t SIG_EOCD       = 0x06054b50;
constexpr uint32_t SIG_EOCD64     = 0x06064b50;
constexpr uint32_t SIG_LOCATOR64  = 0x07064b50;
constexpr uint32_t SIG_DESCRIPTOR = 0x08074b50;
constexpr uint16_t FLAG_DESCRIPTOR = 1 << 3;
constexpr uint16_t FLAG_UTF8 = 1 << 11;
// Bits 1 and 2 select DEFLATE compression options.
constexpr uint16_t SUPPORTED_FLAGS = (1 << 1) | (1 << 2) | FLAG_DESCRIPTOR | FLAG_UTF8;
constexpr uint16_t ZIP64_EXTRA = 0x0001;
constexpr uint16_t UNICODE_PATH_EXTRA = 0x7075;
constexpr uint16_t U16_MAX = numeric_limits<uint16_t>::max();
constexpr uint32_t U32_MAX = numeric_limits<uint32_t>::max();
constexpr size_t DESCRIPTOR_SIZE = 12;
constexpr size_t DESCRIPTOR64_SIZE = 20;
constexpr size_t MAX_ZIP_ENTRIES = 2000;

struct FileHandle
{
    explicit FileHandle(string_view path, bool create = false);
    ~FileHandle() noexcept { close(); }
    DISABLE_COPY(FileHandle);

    bool close() noexcept
    {
#ifdef _WIN32
        const HANDLE handle = exchange(value, INVALID_HANDLE_VALUE);
        return handle == INVALID_HANDLE_VALUE || CloseHandle(handle);
#else
        const int fd = exchange(value, -1);
        return fd < 0 || ::close(fd) == 0 || errno == EINTR;
#endif
    }
    void readAt(uint64_t offset, span<uint8_t> bytes) const;
    void writeAt(uint64_t offset, span<const uint8_t> bytes) const;

#ifdef _WIN32
    HANDLE value;
#else
    int value;
#endif
    uint64_t size = 0;
};

FileHandle::FileHandle(string_view path, bool create)
#ifdef _WIN32
    : value(CreateFileW(util::File::encodeName(path).c_str(), create ? GENERIC_WRITE | GENERIC_READ : GENERIC_READ,
        create ? FILE_SHARE_READ : FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        create ? CREATE_ALWAYS : OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr))
{
    if(value == INVALID_HANDLE_VALUE)
        THROW("Failed to %s ZIP file '%.*s': %s", create ? "create" : "open", STR_VIEW_FMT(path),
            system_category().message(int(GetLastError())).c_str());
#else
    : value(::open(util::File::encodeName(path).c_str(),
        (create ? O_WRONLY | O_CREAT | O_TRUNC : O_RDONLY) | O_CLOEXEC, 0666))
{
    if(value < 0)
        THROW("Failed to %s ZIP file '%.*s': %s", create ? "create" : "open", STR_VIEW_FMT(path),
            generic_category().message(errno).c_str());
#endif
    try {
#ifdef _WIN32
        LARGE_INTEGER status{};
        if(!GetFileSizeEx(value, &status) || status.QuadPart < 0)
            THROW("Failed to open ZIP file '%.*s'.", STR_VIEW_FMT(path));
        size = uint64_t(status.QuadPart);
#else
        struct stat status{};
        if(fstat(value, &status) != 0 || status.st_size < 0)
            THROW("Failed to open ZIP file '%.*s'.", STR_VIEW_FMT(path));
        size = uint64_t(status.st_size);
#endif
    } catch(...) {
        close();
        throw;
    }
}

void FileHandle::readAt(uint64_t offset, span<uint8_t> bytes) const
{
    if(offset > size || bytes.size() > size - offset)
        THROW("ZIP record is outside the container");
    while(!bytes.empty())
    {
        const auto request = min<size_t>(bytes.size(), 1U << 30);
#ifdef _WIN32
        OVERLAPPED position{
            .Offset = DWORD(offset),
            .OffsetHigh = DWORD(offset >> 32)
        };
        DWORD count = 0;
        if(!ReadFile(value, bytes.data(), DWORD(request), &count, &position) || count == 0)
            THROW("Failed to read ZIP container");
#else
        const auto count = ::pread(value, bytes.data(), request, off_t(offset));
        if(count < 0 && errno == EINTR)
            continue;
        if(count <= 0)
            THROW("Failed to read ZIP container");
#endif
        offset += uint64_t(count);
        bytes = bytes.subspan(size_t(count));
    }
}

void FileHandle::writeAt(uint64_t offset, span<const uint8_t> bytes) const
{
    while(!bytes.empty())
    {
        const auto request = min<size_t>(bytes.size(), 1U << 30);
#ifdef _WIN32
        OVERLAPPED position{
            .Offset = DWORD(offset),
            .OffsetHigh = DWORD(offset >> 32)
        };
        DWORD count = 0;
        if(!WriteFile(value, bytes.data(), DWORD(request), &count, &position) || count == 0)
            THROW("Failed to write to ZIP file.");
#else
        const auto count = ::pwrite(value, bytes.data(), request, off_t(offset));
        if(count < 0 && errno == EINTR)
            continue;
        if(count <= 0)
            THROW("Failed to write to ZIP file.");
#endif
        offset += uint64_t(count);
        bytes = bytes.subspan(size_t(count));
    }
}

void timeToDos(time_t t, uint16_t &dosDate, uint16_t &dosTime)
{
    tm g = util::date::gmtime(t);
    if(g.tm_year < 80) // ZIP epoch is 1980-01-01
    {
        dosDate = (1 << 5) | 1;
        dosTime = 0;
        return;
    }
    if(g.tm_year > 207) // The 7-bit year ends at 2107
    {
        dosDate = (127 << 9) | (12 << 5) | 31;
        dosTime = (23 << 11) | (59 << 5) | 29;
        return;
    }
    dosDate = uint16_t(((g.tm_year - 80) << 9) | ((g.tm_mon + 1) << 5) | g.tm_mday);
    dosTime = uint16_t((g.tm_hour << 11) | (g.tm_min << 5) | (g.tm_sec / 2));
}

time_t dosToTime(uint16_t dosDate, uint16_t dosTime)
{
    tm time {
        .tm_sec = (dosTime & 0x1F) * 2,
        .tm_min = (dosTime >> 5) & 0x3F,
        .tm_hour = (dosTime >> 11) & 0x1F,
        .tm_mday = dosDate & 0x1F,
        .tm_mon = ((dosDate >> 5) & 0x0F) - 1,
        .tm_year = ((dosDate >> 9) & 0x7F) + 80,
    };
    return util::date::mkgmtime(time);
}

[[noreturn]] void truncatedRecord()
{
    THROW("Truncated ZIP record");
}

template<class T>
constexpr void wr(span<uint8_t> &bytes, T value) noexcept
{
    static_assert(is_unsigned_v<T>, "record fields are written from fixed-width unsigned types");
    for(size_t i = 0; i < sizeof(T); ++i)
        bytes[i] = uint8_t(value >> (8 * i));
    bytes = bytes.subspan(sizeof(T));
}

// The proxy lets the destination type determine the field width.
struct FieldReader
{
    span<const uint8_t> &bytes;

    template<class T>
    constexpr operator T() const
    {
        static_assert(is_unsigned_v<T> && sizeof(T) <= sizeof(uint64_t), "ZIP fields must use unsigned integer types up to 64 bits");
        if(bytes.size() < sizeof(T))
            truncatedRecord();
        T value{};
        for(size_t i = 0; i < sizeof(T); ++i)
            value = T(value | (T(bytes[i]) << (8 * i)));
        bytes = bytes.subspan(sizeof(T));
        return value;
    }
};

constexpr FieldReader rd(span<const uint8_t> &bytes) noexcept { return {bytes}; }

void zip64Values(span<const uint8_t> extra, span<uint64_t*> fields, bool disk = false)
{
    bool found = false;
    while(!extra.empty())
    {
        const uint16_t id = rd(extra);
        const uint16_t size = rd(extra);
        if(size > extra.size())
            THROW("Truncated ZIP extra field");
        auto data = extra.first(size);
        // A second name that readers may use instead of the indexed one
        if(id == UNICODE_PATH_EXTRA)
            THROW("Unsupported ZIP Unicode path extra field");
        if(id == ZIP64_EXTRA)
        {
            if(found)
                THROW("Duplicate ZIP64 extra field");
            found = true;
            // APPNOTE 4.5.3: the field holds exactly the values marked in the header
            const size_t expected = fields.size() * sizeof(uint64_t) + (disk ? sizeof(uint32_t) : 0);
            if(expected == 0 || size != expected)
                THROW("Invalid ZIP64 extra field size");
            for(auto *field: fields)
                *field = rd(data);
            if(disk && uint32_t(rd(data)) != 0)
                THROW("Multi-disk ZIP containers are not supported");
        }
        extra = extra.subspan(size);
    }
    if((!fields.empty() || disk) && !found)
        THROW("ZIP64 extra field is missing");
}

struct CentralDirectoryEntry;

struct LocalFileHeader
{
    struct Sizes
    {
        uint64_t compressed{};
        uint64_t uncompressed{};
    };

    static constexpr size_t SIZE = 30;

    uint32_t signature = SIG_LOCAL;
    uint16_t versionNeeded = 20;
    uint16_t flags = FLAG_UTF8;
    uint16_t method{};
    uint16_t dosTime{};
    uint16_t dosDate{};
    uint32_t crc{};
    uint32_t compressed{};
    uint32_t uncompressed{};
    uint16_t nameLength{};
    uint16_t extraLength{};

    static uint64_t read(const FileHandle &file, const CentralDirectoryEntry &central, uint64_t end);

    constexpr array<uint8_t, SIZE> encode() const noexcept
    {
        array<uint8_t, SIZE> bytes{};
        span<uint8_t> p = bytes;
        wr(p, signature);
        wr(p, versionNeeded);
        wr(p, flags);
        wr(p, method);
        wr(p, dosTime);
        wr(p, dosDate);
        wr(p, crc);
        wr(p, compressed);
        wr(p, uncompressed);
        wr(p, nameLength);
        wr(p, extraLength);
        return bytes;
    }

    static constexpr LocalFileHeader decode(span<const uint8_t, SIZE> bytes)
    {
        span<const uint8_t> p = bytes;
        return {
            .signature = rd(p),
            .versionNeeded = rd(p),
            .flags = rd(p),
            .method = rd(p),
            .dosTime = rd(p),
            .dosDate = rd(p),
            .crc = rd(p),
            .compressed = rd(p),
            .uncompressed = rd(p),
            .nameLength = rd(p),
            .extraLength = rd(p),
        };
    }

    Sizes sizes(span<const uint8_t> extra) const
    {
        Sizes result{compressed, uncompressed};
        // A local ZIP64 extra field contains both sizes, even with only one marker.
        array<uint64_t*, 2> fields{&result.uncompressed, &result.compressed};
        const size_t required = uncompressed == U32_MAX || compressed == U32_MAX ? fields.size() : 0;
        zip64Values(extra, span(fields).first(required));
        return result;
    }
};

struct CentralDirectoryHeader
{
    static constexpr size_t SIZE = 46;

    uint32_t signature = SIG_CENTRAL;
    uint16_t versionMadeBy = 20;
    uint16_t versionNeeded = 20;
    uint16_t flags = FLAG_UTF8;
    uint16_t method{};
    uint16_t dosTime{};
    uint16_t dosDate{};
    uint32_t crc{};
    uint32_t compressed{};
    uint32_t uncompressed{};
    uint16_t nameLength{};
    uint16_t extraLength{};
    uint16_t commentLength{};
    uint16_t diskNumberStart{};
    uint16_t internalAttributes{};
    uint32_t externalAttributes{};
    uint32_t localHeaderOffset{};

    static CentralDirectoryHeader read(const FileHandle &file, uint64_t &offset, uint64_t end)
    {
        if(offset > end || SIZE > end - offset)
            THROW("Truncated ZIP central directory");
        array<uint8_t, SIZE> record{};
        file.readAt(offset, record);
        const auto header = decode(record);
        if(header.signature != SIG_CENTRAL)
            THROW("Invalid ZIP central directory entry");
        if(header.nameLength == 0)
            THROW("ZIP entry name is empty");
        if(header.fieldsSize() > end - offset - SIZE)
            THROW("Truncated ZIP central directory entry");
        offset += SIZE;
        return header;
    }

    constexpr array<uint8_t, SIZE> encode() const noexcept
    {
        array<uint8_t, SIZE> bytes{};
        span<uint8_t> p = bytes;
        wr(p, signature);
        wr(p, versionMadeBy);
        wr(p, versionNeeded);
        wr(p, flags);
        wr(p, method);
        wr(p, dosTime);
        wr(p, dosDate);
        wr(p, crc);
        wr(p, compressed);
        wr(p, uncompressed);
        wr(p, nameLength);
        wr(p, extraLength);
        wr(p, commentLength);
        wr(p, diskNumberStart);
        wr(p, internalAttributes);
        wr(p, externalAttributes);
        wr(p, localHeaderOffset);
        return bytes;
    }

    static constexpr CentralDirectoryHeader decode(span<const uint8_t, SIZE> bytes)
    {
        span<const uint8_t> p = bytes;
        return {
            .signature = rd(p),
            .versionMadeBy = rd(p),
            .versionNeeded = rd(p),
            .flags = rd(p),
            .method = rd(p),
            .dosTime = rd(p),
            .dosDate = rd(p),
            .crc = rd(p),
            .compressed = rd(p),
            .uncompressed = rd(p),
            .nameLength = rd(p),
            .extraLength = rd(p),
            .commentLength = rd(p),
            .diskNumberStart = rd(p),
            .internalAttributes = rd(p),
            .externalAttributes = rd(p),
            .localHeaderOffset = rd(p),
        };
    }

    constexpr size_t fieldsSize() const noexcept
    {
        return size_t(nameLength) + extraLength + commentLength;
    }
};

struct CentralDirectoryEntry
{
    string name;
    uint16_t flags{};
    uint16_t method{};
    uint16_t dosTime{};
    uint16_t dosDate{};
    uint32_t crc{};
    uint64_t compressed{};
    uint64_t uncompressed{};
    uint64_t localHeaderOffset{};
    uint64_t commentOffset{};
    uint16_t commentLength{};
    uint64_t dataOffset{};

    static CentralDirectoryEntry read(const FileHandle &file, uint64_t &offset, uint64_t end, vector<uint8_t> &data);
    void validateLocalHeader(const FileHandle &file, uint64_t end);
};

uint64_t LocalFileHeader::read(const FileHandle &file, const CentralDirectoryEntry &central, uint64_t end)
{
    const auto &name = central.name;
    const uint64_t offset = central.localHeaderOffset;
    if(offset > end || SIZE > end - offset)
        THROW("Overlapping ZIP entries");
    array<uint8_t, SIZE> record{};
    file.readAt(offset, record);
    const auto local = decode(record);
    if(local.signature != SIG_LOCAL || local.flags != central.flags ||
       local.method != central.method || local.nameLength != name.size())
        THROW("ZIP local header differs from central directory for '%s'", name.c_str());
    const bool descriptor = central.flags & FLAG_DESCRIPTOR;
    if(descriptor && (local.compressed == U32_MAX || local.uncompressed == U32_MAX))
        THROW("ZIP64 local header sizes with a data descriptor for '%s'", name.c_str());

    const uint64_t fieldsOffset = offset + SIZE;
    vector<uint8_t> data(name.size() + local.extraLength);
    if(data.size() > end - fieldsOffset)
        THROW("Overlapping ZIP entry header");
    file.readAt(fieldsOffset, data);
    if(!equal(name.begin(), name.end(), reinterpret_cast<const char*>(data.data())))
        THROW("ZIP local filename differs from central directory for '%s'", name.c_str());
    const auto resolvedSizes = local.sizes(span(data).subspan(name.size()));
    const auto differs = [descriptor](uint64_t value, uint64_t expected) {
        return value != expected && (!descriptor || value != 0);
    };
    if(differs(local.crc, central.crc) ||
       (local.compressed != U32_MAX && differs(local.compressed, central.compressed)) ||
       (local.uncompressed != U32_MAX && differs(local.uncompressed, central.uncompressed)) ||
       differs(resolvedSizes.compressed, central.compressed) ||
       differs(resolvedSizes.uncompressed, central.uncompressed))
        THROW("ZIP local sizes or CRC differ from central directory for '%s'", name.c_str());
    return fieldsOffset + data.size();
}

// Location of the central directory as stated by the end records.
struct CentralDirectory
{
    uint64_t count{};
    uint64_t size{};
    uint64_t offset{};
    uint64_t end{};

    static CentralDirectory read(const FileHandle &file);
    vector<CentralDirectoryEntry> readEntries(const FileHandle &file, uint64_t &uncompressedSize) const;
};

struct EndOfCentralDirectory
{
    static constexpr size_t SIZE = 22;

    uint32_t signature = SIG_EOCD;
    uint16_t diskNumber{};
    uint16_t centralDirectoryDisk{};
    uint16_t diskEntryCount{};
    uint16_t entryCount{};
    uint32_t centralDirectorySize{};
    uint32_t centralDirectoryOffset{};
    uint16_t commentLength{};

    constexpr array<uint8_t, SIZE> encode() const noexcept
    {
        array<uint8_t, SIZE> bytes{};
        span<uint8_t> p = bytes;
        wr(p, signature);
        wr(p, diskNumber);
        wr(p, centralDirectoryDisk);
        wr(p, diskEntryCount);
        wr(p, entryCount);
        wr(p, centralDirectorySize);
        wr(p, centralDirectoryOffset);
        wr(p, commentLength);
        return bytes;
    }

    static constexpr EndOfCentralDirectory decode(span<const uint8_t, SIZE> bytes)
    {
        span<const uint8_t> p = bytes;
        return {
            .signature = rd(p),
            .diskNumber = rd(p),
            .centralDirectoryDisk = rd(p),
            .diskEntryCount = rd(p),
            .entryCount = rd(p),
            .centralDirectorySize = rd(p),
            .centralDirectoryOffset = rd(p),
            .commentLength = rd(p),
        };
    }

    // The record must end the file, followed only by its own comment.
    static EndOfCentralDirectory find(span<const uint8_t> tail, size_t &pos)
    {
        for(size_t i = tail.size() - SIZE + 1; i-- > 0;)
        {
            auto bytes = tail.subspan(i).first<SIZE>();
            if(span<const uint8_t> signature = bytes; uint32_t(rd(signature)) != SIG_EOCD)
                continue;
            const auto record = decode(bytes);
            if(record.commentLength != tail.size() - i - SIZE)
                continue;
            if(record.diskNumber != 0 || record.centralDirectoryDisk != 0 || record.diskEntryCount != record.entryCount)
                THROW("Multi-disk ZIP containers are not supported");
            pos = i;
            return record;
        }
        THROW("ZIP end record is missing or has trailing data");
    }

    constexpr bool needsZip64() const noexcept
    {
        return entryCount == U16_MAX || centralDirectorySize == U32_MAX || centralDirectoryOffset == U32_MAX;
    }

    constexpr CentralDirectory directory(uint64_t offset) const noexcept
    {
        return {entryCount, centralDirectorySize, centralDirectoryOffset, offset};
    }
};

struct EndOfCentralDirectoryLocator64
{
    static constexpr size_t SIZE = 20;

    uint32_t signature = SIG_LOCATOR64;
    uint32_t diskNumber{};
    uint64_t endRecordOffset{};
    uint32_t totalDisks = 1;

    static constexpr EndOfCentralDirectoryLocator64 decode(span<const uint8_t, SIZE> bytes)
    {
        span<const uint8_t> p = bytes;
        return {
            .signature = rd(p),
            .diskNumber = rd(p),
            .endRecordOffset = rd(p),
            .totalDisks = rd(p),
        };
    }

    void validate() const
    {
        if(diskNumber != 0 || totalDisks != 1)
            THROW("Multi-disk ZIP containers are not supported");
    }
};

struct EndOfCentralDirectory64
{
    static constexpr size_t SIZE = 56;

    uint32_t signature = SIG_EOCD64;
    uint64_t recordSize = 44;
    uint16_t versionMadeBy = 45;
    uint16_t versionNeeded = 45;
    uint32_t diskNumber{};
    uint32_t centralDirectoryDisk{};
    uint64_t diskEntryCount{};
    uint64_t entryCount{};
    uint64_t centralDirectorySize{};
    uint64_t centralDirectoryOffset{};

    static CentralDirectory readDirectory(const FileHandle &file, const EndOfCentralDirectoryLocator64 &locator,
        const CentralDirectory &classic)
    {
        locator.validate();
        const uint64_t offset = locator.endRecordOffset;
        const uint64_t locatorOffset = classic.end - EndOfCentralDirectoryLocator64::SIZE;
        array<uint8_t, SIZE> bytes{};
        file.readAt(offset, bytes);
        const auto record = decode(bytes);
        // ZIP64 record length excludes its signature and 8-byte length field.
        constexpr size_t prefixSize = 12;
        if(record.signature != SIG_EOCD64 || record.recordSize != SIZE - prefixSize || offset > locatorOffset ||
           locatorOffset - offset < prefixSize || record.recordSize != locatorOffset - offset - prefixSize)
            THROW("Invalid ZIP64 end record");
        if(record.diskNumber != 0 || record.centralDirectoryDisk != 0 || record.diskEntryCount != record.entryCount)
            THROW("Multi-disk ZIP containers are not supported");
        if((classic.count != U16_MAX && classic.count != record.entryCount) ||
           (classic.size != U32_MAX && classic.size != record.centralDirectorySize) ||
           (classic.offset != U32_MAX && classic.offset != record.centralDirectoryOffset))
            THROW("ZIP end records disagree");
        return {record.entryCount, record.centralDirectorySize, record.centralDirectoryOffset, offset};
    }

    static constexpr EndOfCentralDirectory64 decode(span<const uint8_t, SIZE> bytes)
    {
        span<const uint8_t> p = bytes;
        return {
            .signature = rd(p),
            .recordSize = rd(p),
            .versionMadeBy = rd(p),
            .versionNeeded = rd(p),
            .diskNumber = rd(p),
            .centralDirectoryDisk = rd(p),
            .diskEntryCount = rd(p),
            .entryCount = rd(p),
            .centralDirectorySize = rd(p),
            .centralDirectoryOffset = rd(p),
        };
    }
};

struct DataDescriptor
{
    uint32_t signature = SIG_DESCRIPTOR;
    uint32_t crc{};
    uint64_t compressed{};
    uint64_t uncompressed{};

    static DataDescriptor decode(span<const uint8_t> bytes)
    {
        const size_t length = bytes.size();
        if(length != DESCRIPTOR_SIZE && length != DESCRIPTOR_SIZE + 4 &&
           length != DESCRIPTOR64_SIZE && length != DESCRIPTOR64_SIZE + 4)
            THROW("Invalid ZIP data descriptor bounds");
        // Record length distinguishes size width and signature presence,
        // even when legacy size fields do not contain ZIP64 markers.
        const bool wide = length >= DESCRIPTOR64_SIZE;
        const bool signature = length == DESCRIPTOR_SIZE + 4 || length == DESCRIPTOR64_SIZE + 4;
        return {
            .signature = signature ? uint32_t(rd(bytes)) : SIG_DESCRIPTOR,
            .crc = rd(bytes),
            .compressed = wide ? uint64_t(rd(bytes)) : uint32_t(rd(bytes)),
            .uncompressed = wide ? uint64_t(rd(bytes)) : uint32_t(rd(bytes)),
        };
    }

    static void read(const FileHandle &file, uint64_t offset, uint64_t end, const CentralDirectoryEntry &central)
    {
        array<uint8_t, DESCRIPTOR64_SIZE + 4> bytes{};
        if(end - offset > bytes.size())
            THROW("Invalid ZIP data descriptor bounds");
        auto data = span(bytes).first(size_t(end - offset));
        file.readAt(offset, data);
        if(const auto d = decode(data); d.signature != SIG_DESCRIPTOR || d.crc != central.crc ||
           d.compressed != central.compressed || d.uncompressed != central.uncompressed)
            THROW("ZIP data descriptor differs from central directory for '%s'", central.name.c_str());
    }
};

// Each record must end exactly where its SIZE says it does. Evaluating encode()
// at compile time rejects any write past the buffer, and the marker in the last
// field catches one missing from encode() or written at the wrong width.
static_assert(LocalFileHeader{.extraLength = 0xab00}.encode().back() == 0xab);
static_assert(CentralDirectoryHeader{.localHeaderOffset = 0xab000000}.encode().back() == 0xab);
static_assert(EndOfCentralDirectory{.commentLength = 0xab00}.encode().back() == 0xab);

// Finds the end record and, when present, the ZIP64 end record.
CentralDirectory CentralDirectory::read(const FileHandle &file)
{
    if(file.size < EndOfCentralDirectory::SIZE)
        THROW("ZIP end record is missing");
    vector<uint8_t> tail(size_t(min<uint64_t>(file.size, EndOfCentralDirectory::SIZE + U16_MAX)));
    const uint64_t tailOffset = file.size - tail.size();
    file.readAt(tailOffset, tail);
    size_t pos{};
    const auto end = EndOfCentralDirectory::find(tail, pos);
    auto directory = end.directory(tailOffset + pos);
    array<uint8_t, EndOfCentralDirectoryLocator64::SIZE> locatorBytes{};
    if(directory.end >= locatorBytes.size())
        file.readAt(directory.end - locatorBytes.size(), locatorBytes);
    if(const auto locator = EndOfCentralDirectoryLocator64::decode(locatorBytes); locator.signature == SIG_LOCATOR64)
        directory = EndOfCentralDirectory64::readDirectory(file, locator, directory);
    else if(end.needsZip64())
        THROW("ZIP64 end record is missing");
    if(directory.offset > directory.end || directory.size != directory.end - directory.offset ||
       directory.count == 0 || directory.count > directory.size / CentralDirectoryHeader::SIZE)
        THROW("Invalid ZIP central directory bounds or entry count");
    if(directory.count > MAX_ZIP_ENTRIES)
        THROW("ZIP container exceeds maximum entry count of %zu", MAX_ZIP_ENTRIES);
    return directory;
}

vector<CentralDirectoryEntry> CentralDirectory::readEntries(const FileHandle &file, uint64_t &uncompressedSize) const
{
    vector<CentralDirectoryEntry> entries;
    // Reserved up front so the borrowed names below stay valid.
    entries.reserve(count);
    unordered_set<string_view> names;
    names.reserve(count);
    uint64_t entryOffset = offset;
    uncompressedSize = 0;
    vector<uint8_t> data;
    for(uint64_t i = 0; i < count; ++i)
    {
        auto entry = CentralDirectoryEntry::read(file, entryOffset, end, data);
        if(entry.uncompressed > ZipSerialize::MAX_TOTAL_SIZE - uncompressedSize)
            THROW("ZIP decompression limit exceeded: total uncompressed size exceeds 2 GiB");
        uncompressedSize += entry.uncompressed;
        const auto &added = entries.emplace_back(std::move(entry));
        if(!names.insert(added.name).second)
            THROW("Found multiple references of file '%s' in zip container.", added.name.c_str());
    }
    if(entryOffset != end)
        THROW("ZIP central directory entry count does not match its size");
    vector<CentralDirectoryEntry*> physical;
    physical.reserve(entries.size());
    for(auto &entry: entries)
        physical.push_back(&entry);
    sort(physical.begin(), physical.end(), [](const CentralDirectoryEntry *a, const CentralDirectoryEntry *b) { return a->localHeaderOffset < b->localHeaderOffset; });
    if(physical.front()->localHeaderOffset != 0)
        THROW("ZIP contains data before its first indexed entry");
    for(auto it = physical.begin(); it != physical.end();)
    {
        auto *entry = *it++;
        entry->validateLocalHeader(file,
            it == physical.end() ? offset : (*it)->localHeaderOffset);
    }
    return entries;
}

CentralDirectoryEntry CentralDirectoryEntry::read(const FileHandle &file, uint64_t &offset, uint64_t end, vector<uint8_t> &data)
{
    const auto header = CentralDirectoryHeader::read(file, offset, end);
    data.resize(size_t(header.nameLength) + header.extraLength);
    file.readAt(offset, data);
    const auto *fields = reinterpret_cast<const char*>(data.data());
    CentralDirectoryEntry entry {
        .name = string(fields, header.nameLength),
        .flags = header.flags,
        .method = header.method,
        .dosTime = header.dosTime,
        .dosDate = header.dosDate,
        .crc = header.crc,
        .compressed = header.compressed,
        .uncompressed = header.uncompressed,
        .localHeaderOffset = header.localHeaderOffset,
        .commentOffset = offset + header.nameLength + header.extraLength,
        .commentLength = header.commentLength,
    };
    array<uint64_t*, 3> zip64{};
    size_t required = 0;
    if(header.uncompressed == U32_MAX) zip64[required++] = &entry.uncompressed;
    if(header.compressed == U32_MAX) zip64[required++] = &entry.compressed;
    if(header.localHeaderOffset == U32_MAX) zip64[required++] = &entry.localHeaderOffset;
    if(header.diskNumberStart != 0 && header.diskNumberStart != U16_MAX)
        THROW("Multi-disk ZIP containers are not supported");
    zip64Values(span<const uint8_t>(data).subspan(header.nameLength, header.extraLength),
        span(zip64).first(required), header.diskNumberStart == U16_MAX);
    const auto &name = entry.name;
    if(name.contains('\0'))
        THROW("Invalid ZIP entry name");
    if(entry.flags & ~SUPPORTED_FLAGS)
        THROW("Unsupported ZIP entry flags for '%s'", name.c_str());
    if(entry.method != 0 && entry.method != Z_DEFLATED)
        THROW("Unsupported ZIP compression method for '%s'", name.c_str());
    // A stored entry's end can only be found from the index, not by streaming local headers
    if(entry.method == 0 && (entry.flags & FLAG_DESCRIPTOR))
        THROW("Stored ZIP entry with a data descriptor for '%s'", name.c_str());
    if((entry.flags & FLAG_UTF8) && !util::isUTF8(name))
        THROW("ZIP entry name is not valid UTF-8");
    if(!(entry.flags & FLAG_UTF8) && ranges::any_of(name, [](unsigned char c) { return c > 0x7F; }))
        THROW("ZIP entry name is not ASCII and lacks the UTF-8 flag");
    if((entry.method == 0 && entry.compressed != entry.uncompressed) ||
       (name.back() == '/' && entry.uncompressed != 0))
        THROW("Invalid ZIP entry size for '%s'", name.c_str());
    static_assert(ZipSerialize::MAX_ENTRY_SIZE <= numeric_limits<size_t>::max() &&
        ZipSerialize::MAX_ENTRY_SIZE <= numeric_limits<unsigned long>::max());
    if(entry.uncompressed > ZipSerialize::MAX_ENTRY_SIZE)
        THROW("ZIP decompression limit exceeded for '%s': uncompressed size exceeds 1 GiB", name.c_str());
    offset += header.fieldsSize();
    return entry;
}

void CentralDirectoryEntry::validateLocalHeader(const FileHandle &file, uint64_t end)
{
    dataOffset = LocalFileHeader::read(file, *this, end);
    if(compressed > end - dataOffset)
        THROW("Overlapping ZIP entry data");
    const uint64_t pos = dataOffset + compressed;
    if(!(flags & FLAG_DESCRIPTOR))
    {
        if(pos != end)
            THROW("ZIP contains unindexed data between entries");
        return;
    }
    DataDescriptor::read(file, pos, end, *this);
}

}

struct ZipSerialize::Reader
{
    explicit Reader(string_view path)
        : file(path)
        , entries(CentralDirectory::read(file).readEntries(file, uncompressedSize))
    {}
    const CentralDirectoryEntry &find(string_view name) const
    {
        auto entry = find_if(entries.begin(), entries.end(), [name](const CentralDirectoryEntry &entry) { return entry.name == name; });
        if(entry == entries.end())
            THROW("Failed to locate '%.*s' inside ZIP container", STR_VIEW_FMT(name));
        return *entry;
    }

    FileHandle file;
    uint64_t uncompressedSize = 0;
    vector<CentralDirectoryEntry> entries;
};

struct ZipSerialize::ReadImpl
{
    ReadImpl(const Reader &source, const CentralDirectoryEntry &entry): source(source), entry(entry) {}
    ~ReadImpl() noexcept { if(stream.state) inflateEnd(&stream); }
    size_t read(void *data, size_t size);
    void verify() const
    {
        if(consumed - stream.avail_in != entry.compressed || produced != entry.uncompressed || crc != entry.crc)
            THROW("ZIP entry size, compression boundary or CRC mismatch for '%s'", entry.name.c_str());
    }
    const Reader &source;
    const CentralDirectoryEntry &entry;
    uint64_t consumed = 0, produced = 0;
    uint32_t crc = 0;
    bool finished = false;
    z_stream stream{};
    array<uint8_t, 65536> input{};
};

size_t ZipSerialize::ReadImpl::read(void *data, size_t size)
{
    if(size == 0 || finished)
        return 0;
    size_t result = 0;
    auto *output = static_cast<uint8_t*>(data);
    if(entry.method == 0)
    {
        while(result < size && consumed < entry.compressed)
        {
            const size_t count = size_t(min<uint64_t>(min<size_t>(size - result, input.size()), entry.compressed - consumed));
            source.file.readAt(entry.dataOffset + consumed, span(output + result, count));
            crc = uint32_t(crc32(crc, output + result, uInt(count)));
            result += count;
            consumed += count;
            produced += count;
        }
        if(consumed == entry.compressed)
        {
            verify();
            finished = true;
        }
        return result;
    }
    if(!stream.state && inflateInit2(&stream, -MAX_WBITS) != Z_OK)
        THROW("Failed to initialize ZIP decompression");
    while(result < size && !finished)
    {
        if(stream.avail_in == 0 && consumed < entry.compressed)
        {
            const size_t count = size_t(min<uint64_t>(input.size(), entry.compressed - consumed));
            source.file.readAt(entry.dataOffset + consumed, span(input).first(count));
            stream.next_in = input.data();
            stream.avail_in = uInt(count);
            consumed += count;
        }
        stream.next_out = output + result;
        const auto space = uInt(min<size_t>(size - result, input.size()));
        stream.avail_out = space;
        const auto before = stream.avail_in;
        const int status = inflate(&stream, Z_NO_FLUSH);
        const auto count = space - stream.avail_out;
        crc = uint32_t(crc32(crc, output + result, count));
        result += count;
        produced += count;
        if(produced > entry.uncompressed)
            THROW("ZIP entry actual size exceeds uncompressed_size for '%s'", entry.name.c_str());
        if(status == Z_STREAM_END)
        {
            verify();
            finished = true;
        }
        else if((status != Z_OK && status != Z_BUF_ERROR) || (count == 0 && before == stream.avail_in))
            THROW("Truncated or invalid compressed ZIP entry '%s'", entry.name.c_str());
    }
    return result;
}

struct ZipSerialize::Writer
{
    enum class State { Open, Entry, Failed, Finished };

    struct Entry {
        string name;
        string comment;
        CentralDirectoryHeader header;
    };

    explicit Writer(string_view path): file(path, true) {}

    FileHandle file;
    State state = State::Open;
    vector<Entry> entries;
    uint64_t writeOffset = 0;

    void append(const void *buf, size_t size)
    {
        if(size >= U32_MAX - writeOffset)
            THROW("ZIP64 is not supported: ZIP file exceeds 4 GiB.");
        file.writeAt(writeOffset, {static_cast<const uint8_t*>(buf), size});
        writeOffset += size;
    }
    template<ByteContainer T>
    void append(const T &data) { append(data.data(), data.size()); }
};

struct ZipSerialize::WriteImpl
{
    WriteImpl(Writer &z, Writer::Entry &e): zip(z), e(e) {}
    Writer &zip;
    Writer::Entry &e;
    z_stream strm{};
    array<uint8_t, 65536> out{};
};

ZipSerialize::ZipSerialize() noexcept = default;

ZipSerialize::ZipSerialize(ZipSerialize &&) noexcept = default;

ZipSerialize::~ZipSerialize() noexcept = default;

ZipSerialize::Write ZipSerialize::addFile(string_view containerPath, const Properties &prop, bool compress) const
{
    DEBUG("ZipSerialize::addFile(%.*s)", STR_VIEW_FMT(containerPath));
    if(!writer)
        THROW("Zip file is not opened for creation");
    switch(writer->state)
    {
    case Writer::State::Finished:
        THROW("ZIP file has already been finalized");
    case Writer::State::Entry:
        THROW("A ZIP entry is still open.");
    case Writer::State::Failed:
        THROW("Zip file has an incomplete entry");
    case Writer::State::Open:
        break;
    }
    if(containerPath.size() > U16_MAX || prop.comment.size() > U16_MAX)
        THROW("ZIP entry name or comment exceeds 65535 bytes.");
    if(writer->entries.size() >= size_t(U16_MAX) - 1)
        THROW("ZIP64 is not supported: entry count exceeds 65534.");
    if(LocalFileHeader::SIZE + containerPath.size() >= U32_MAX - writer->writeOffset)
        THROW("ZIP64 is not supported: entry '%.*s' offset exceeds 4 GiB.", STR_VIEW_FMT(containerPath));

    Writer::Entry &entry = writer->entries.emplace_back(Writer::Entry {
        .name = string(containerPath),
        .comment = prop.comment,
        .header = {
            .method = uint16_t(compress ? Z_DEFLATED : 0),
            .nameLength = uint16_t(containerPath.size()),
            .commentLength = uint16_t(prop.comment.size()),
            .localHeaderOffset = uint32_t(writer->writeOffset),
        },
    });
    unique_ptr<WriteImpl> impl;
    try {
        timeToDos(prop.time, entry.header.dosDate, entry.header.dosTime);
        impl = make_unique<WriteImpl>(*writer, entry);
    } catch(...) {
        writer->entries.pop_back();
        throw;
    }

    try {
        writer->state = Writer::State::Entry;
        // Write the local file header (CRC and sizes are patched by ~Write()).
        LocalFileHeader lh{
            .versionNeeded = entry.header.versionNeeded,
            .flags = entry.header.flags,
            .method = entry.header.method,
            .dosTime = entry.header.dosTime,
            .dosDate = entry.header.dosDate,
            .nameLength = entry.header.nameLength,
        };
        writer->append(lh.encode());
        writer->append(entry.name);
        return Write(std::move(impl));
    } catch(...) {
        writer->state = Writer::State::Failed;
        throw;
    }
}

/**
 * Creates a ZIP archive for streaming writing.
 *
 * @param path archive path.
 */
ZipSerialize ZipSerialize::create(string_view path)
{
    DEBUG("ZipSerialize::create(%.*s)", STR_VIEW_FMT(path));
    ZipSerialize z;
    z.writer = make_unique<Writer>(path);
    return z;
}

void ZipSerialize::finish()
{
    if(!writer)
        THROW("Zip file is not opened for creation");
    switch(writer->state)
    {
    case Writer::State::Finished:
        return;
    case Writer::State::Entry:
        THROW("A ZIP entry is still open.");
    case Writer::State::Failed:
        THROW("A ZIP entry was left incomplete.");
    case Writer::State::Open:
        break;
    }
    writer->state = Writer::State::Failed;

    string appComment = appInfo();
    if(appComment.size() > U16_MAX)
        THROW("ZIP file comment exceeds 65535 bytes.");

    const uint64_t cdStart = writer->writeOffset;
    uint64_t cdSize = 0;
    for(const auto &e: writer->entries)
        cdSize += CentralDirectoryHeader::SIZE + e.header.fieldsSize();
    if(cdSize + EndOfCentralDirectory::SIZE + appComment.size() >= U32_MAX - cdStart)
        THROW("ZIP64 is not supported: ZIP file exceeds 4 GiB.");
    for(const auto &e: writer->entries)
    {
        writer->append(e.header.encode());
        writer->append(e.name);
        writer->append(e.comment);
    }

    EndOfCentralDirectory eocd {
        .diskEntryCount = uint16_t(writer->entries.size()),
        .entryCount = uint16_t(writer->entries.size()),
        .centralDirectorySize = uint32_t(cdSize),
        .centralDirectoryOffset = uint32_t(cdStart),
        .commentLength = uint16_t(appComment.size()),
    };
    writer->append(eocd.encode());
    writer->append(appComment);
    if(!writer->file.close())
        THROW("Failed to write to ZIP file.");
    writer->state = Writer::State::Finished;
}

/**
 * Opens a ZIP archive for strict reading.
 *
 * @param path archive path.
 */
ZipSerialize ZipSerialize::open(string_view path)
{
    DEBUG("ZipSerialize::open(%.*s)", STR_VIEW_FMT(path));
    ZipSerialize z;
    z.reader = make_unique<Reader>(path);
    return z;
}

/**
 * List all files from ZIP file.
 *
 * @return returns list of ZIP content.
 * @throws Exception throws exception if there were errors during locating files in zip.
 */
vector<string_view> ZipSerialize::list() const
{
    if(!reader)
        THROW("ZIP file is not open for reading");
    vector<string_view> list;
    list.reserve(reader->entries.size());
    for(const auto &entry: reader->entries)
        list.push_back(entry.name);
    return list;
}

uint64_t ZipSerialize::totalUncompressedSize() const noexcept
{
    return reader ? reader->uncompressedSize : 0;
}

/**
 * Reads current file from ZIP file.
 *
 * @param file path to opened ZIP in file.
 * @throws Exception throws exception if the extraction of the current file fails from ZIP file
 */
ZipSerialize::Read ZipSerialize::read(string_view file) const
{
    if(!reader)
        THROW("ZIP file is not open for reading");
    DEBUG("ZipSerialize::read(%.*s)", STR_VIEW_FMT(file));
    const auto &entry = reader->find(file);
    return {make_unique<ReadImpl>(*reader, entry), size_t(entry.uncompressed)};
}

/**
 * Reads mimetype.
 *
 * @throws IOException exception is thrown if there was error reading mimetype file.
 */
string ZipSerialize::mimetype() const
{
    DEBUG("ZipSerialize::mimetype()");
    string text = read("mimetype");
    text.erase(text.find_last_not_of(" \n\r\f\t\v") + 1);
    if(text.empty())
        THROW("Failed to read mimetype.");
    // Reject UTF-16 byte-order marks.
    if(text.starts_with("\xFF\xFE") || text.starts_with("\xFE\xFF"))
        THROW("Mimetype file must be UTF-8 format.");
    // Accept and remove a UTF-8 byte-order mark.
    if(text.starts_with("\xEF\xBB\xBF"))
        text.erase(text.cbegin(), text.cbegin() + 3);
    return text;
}

ZipSerialize::Properties ZipSerialize::properties(string_view file) const
{
    if(!reader)
        THROW("ZIP file is not open for reading");
    const auto &entry = reader->find(file);
    Properties prop{string(entry.commentLength, 0), dosToTime(entry.dosDate, entry.dosTime), static_cast<unsigned long>(entry.uncompressed)};
    reader->file.readAt(entry.commentOffset, span(reinterpret_cast<uint8_t*>(prop.comment.data()), prop.comment.size()));
    return prop;
}

ZipSerialize::Read::Read(unique_ptr<ReadImpl> impl, size_t size) noexcept: d(std::move(impl)), size(size) {}
ZipSerialize::Read::~Read() noexcept = default;

size_t ZipSerialize::Read::operator()(void *data, size_t size) const
{
    return d->read(data, size);
}

ZipSerialize::Write::Write(unique_ptr<WriteImpl> &&impl) noexcept : d(std::move(impl)) {}

ZipSerialize::Write::~Write() noexcept
{
    if(!d)
        return;
    try {
        if(d->zip.state == Writer::State::Entry)
        {
            if(d->e.header.method == Z_DEFLATED && !d->strm.state &&
               deflateInit2(&d->strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK)
                THROW("Failed to initialize deflate.");
            if(d->strm.state)
            {
                d->strm.next_in = nullptr;
                d->strm.avail_in = 0;
                for(int ret = Z_OK; ret == Z_OK;) {
                    d->strm.next_out = d->out.data();
                    d->strm.avail_out = uInt(d->out.size());
                    ret = deflate(&d->strm, Z_FINISH);
                    if(ret != Z_OK && ret != Z_STREAM_END)
                        THROW("Failed to finalize ZIP entry. ZLib error: %d", ret);
                    if(size_t produced = d->out.size() - d->strm.avail_out; produced > 0)
                    {
                        d->zip.append(d->out.data(), produced);
                        d->e.header.compressed += uint32_t(produced);
                    }
                }
            }

            // Patch the local header now that the CRC and sizes are known.
            array<uint8_t, 12> patch{};
            span<uint8_t> p = patch;
            wr(p, d->e.header.crc);
            wr(p, d->e.header.compressed);
            wr(p, d->e.header.uncompressed);
            d->zip.file.writeAt(d->e.header.localHeaderOffset + 14, patch);

            d->zip.state = Writer::State::Open;
        }
    } catch(const Exception &e) {
        // Never let an exception escape a destructor; mark the container as
        // failed so that no central directory is written for a partial entry.
        ERR("Failed to finalize ZIP entry '%s': %s", d->e.name.c_str(), e.msg().c_str());
        d->zip.state = Writer::State::Failed;
    } catch(...) {
        d->zip.state = Writer::State::Failed;
    }
    if(d->strm.state)
        deflateEnd(&d->strm);
}

void ZipSerialize::Write::operator()(const void *data, size_t size) const try
{
    if(!d || size == 0)
        return;
    if(size >= U32_MAX - d->e.header.uncompressed)
        THROW("ZIP64 is not supported: entry '%s' exceeds 4 GiB.", d->e.name.c_str());

    d->e.header.crc = uint32_t(crc32(d->e.header.crc, static_cast<const Bytef*>(data), uInt(size)));
    d->e.header.uncompressed += uint32_t(size);
    if(d->e.header.method == 0) // stored
    {
        d->zip.append(data, size);
        d->e.header.compressed += uint32_t(size);
        return;
    }
    if(!d->strm.state && deflateInit2(&d->strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        THROW("Failed to initialize deflate.");
    d->strm.next_in = const_cast<Bytef*>(static_cast<const Bytef*>(data));
    d->strm.avail_in = uInt(size);
    do {
        d->strm.next_out = d->out.data();
        d->strm.avail_out = uInt(d->out.size());
        if(int ret = deflate(&d->strm, Z_NO_FLUSH); ret != Z_OK)
            THROW("Failed to deflate ZIP entry. ZLib error: %d", ret);
        if(size_t produced = d->out.size() - d->strm.avail_out; produced > 0)
        {
            d->zip.append(d->out.data(), produced);
            d->e.header.compressed += uint32_t(produced);
        }
    } while(d->strm.avail_out == 0);
} catch(...) {
    d->zip.state = Writer::State::Failed;
    throw;
}
