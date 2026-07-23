// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "DataFile_p.h"

#include "crypto/Digest.h"
#include "util/File.h"
#include "util/log.h"
#include "util/ZipSerialize.h"

#include <array>
#include <filesystem>
#include <fstream>
#include <sstream>

using namespace digidoc;
using namespace digidoc::util;
using namespace std;

/**
 * @class digidoc::DataFile
 *
 * @brief Data file wrapper providing methods for handling signed files or files to be signed in <code>Container</code>.
 */
/**
 * @fn digidoc::DataFile::calcDigest
 * Calculates digest for data file. If digest is already calculated returns it,
 * otherwise calculates the digest.
 *
 * Supported uris:
 * - http://www.w3.org/2000/09/xmldsig#sha1
 * - http://www.w3.org/2001/04/xmldsig-more#sha224
 * - http://www.w3.org/2001/04/xmlenc#sha256
 * - http://www.w3.org/2001/04/xmldsig-more#sha384
 * - http://www.w3.org/2001/04/xmlenc#sha512
 *
 * @param method method uri for calculating digest.
 * @return returns calculated digest value.
 * @throws Exception throws exception if the file does not exist, cannot be read completely or digest calculation fails.
 */
/**
 * @fn digidoc::DataFile::id
 * Returns data file id
 */
/**
 * @fn digidoc::DataFile::fileName
 * Returns data file name
 */
/**
 * @fn digidoc::DataFile::fileSize
 * Returns data file size
 */
/**
 * @fn digidoc::DataFile::mediaType
 * Returns data file's media type
 */
/**
 * @fn void digidoc::DataFile::saveAs(const std::string &path) const
 *
 * Saves a copy of the data file as file specified by path.
 * @param path full file path, where the data file should be saved to. If file exists, it is overwritten
 * @throws Exception if part of path does not exist or path is existing directory (without file name)
 */
/**
 * @fn void digidoc::DataFile::saveAs(std::ostream &os) const
 * Saves a copy of the data file as file specified by stream.
 * @param os stream where data is written
 */

DataFile::DataFile() = default;
DataFile::~DataFile() = default;

/** @cond INTERNAL */

struct DataFilePrivate::Private {
    optional<unsigned long> size;
};

DataFilePrivate::DataFilePrivate(unique_ptr<istream> &&is, string filename, string mediatype, string id, optional<unsigned long> size)
    : d(make_unique<Private>(size))
    , m_is(std::move(is))
    , m_id(std::move(id))
    , m_filename(std::move(filename))
    , m_mediatype(std::move(mediatype))
{}

DataFilePrivate::DataFilePrivate(const ZipSerialize &z, string filename, string mediatype)
    : d(make_unique<Private>())
    , m_filename(std::move(filename))
    , m_mediatype(std::move(mediatype))
{
    auto r = z.read(m_filename);
    d->size.emplace((unsigned long)r.size);
    if(!useMemoryForDataFile(r.size, z.totalUncompressedSize()))
    {
        try {
            m_tempFile = util::File::tempFileName();
            error_code ec;
            const auto space = filesystem::space(m_tempFile.parent_path(), ec);
            if(ec)
                THROW("Failed to determine available disk space for extracting ZIP entry '%s'.", m_filename.c_str());
            if(space.available < r.size)
                THROW("Insufficient disk space for extracting ZIP entry '%s': requires %zu bytes, %ju bytes available.",
                    m_filename.c_str(), r.size, space.available);

            auto fs = make_unique<fstream>(m_tempFile, fstream::in|fstream::out|fstream::binary|fstream::trunc);
            if(!fs->is_open())
                THROW("Failed to open destination file");
            array<char,10240> buf{};
            for(size_t size = 0, currentStreamSize = 0;
                (size = r(buf.data(), buf.size())) > 0; currentStreamSize += size)
            {
                if(currentStreamSize + size > r.size)
                    THROW("ZIP entry actual size exceeds uncompressed_size %zu", r.size);
                if(!fs->write(buf.data(), size))
                    THROW("Failed to write '%s' data to stream. Stream size: %zu", m_filename.c_str(), currentStreamSize);
            }
            if(!fs->flush())
                THROW("Failed to flush '%s' data to temporary file.", m_filename.c_str());
            fs->clear();
            if(!fs->seekg(0, istream::beg))
                THROW("Failed to rewind '%s' temporary file.", m_filename.c_str());
            m_is = std::move(fs);
        } catch(...) {
            if(!m_tempFile.empty())
            {
                error_code ec;
                filesystem::remove(m_tempFile, ec);
            }
            throw;
        }
    }
    else
        m_is = make_unique<stringstream>(r(MAX_MEM_FILE));
}

DataFilePrivate::~DataFilePrivate() noexcept
{
    m_is.reset();
    if(!m_tempFile.empty())
    {
        error_code ec;
        filesystem::remove(m_tempFile, ec);
    }
}

void DataFilePrivate::read(const function<void(const char *data, size_t size)> &callback) const
{
    const auto expected = fileSize();
    m_is->clear();
    if(!m_is->seekg(0))
        THROW("Failed to read data file '%s'.", m_filename.c_str());
    array<char,10240> buf{};
    uint64_t total = 0;
    while(*m_is)
    {
        m_is->read(buf.data(), buf.size());
        if(auto size = m_is->gcount(); size > 0)
        {
            callback(buf.data(), size_t(size));
            total += uint64_t(size);
        }
    }
    // libc++ reports file read errors as end of file, so also compare the size when it is known.
    if(m_is->bad() || (d->size.has_value() && total != expected))
        THROW("Failed to read data file '%s'.", m_filename.c_str());
}

void DataFilePrivate::digest(const Digest &digest) const
{
    read([&digest](const char *data, size_t size) { digest.update(reinterpret_cast<const unsigned char*>(data), size); });
}

vector<unsigned char> DataFilePrivate::calcDigest(const string &method) const
{
    Digest d(method);
    digest(d);
    return d.result();
}

unsigned long DataFilePrivate::fileSize() const
{
    if(d->size.has_value())
        return d->size.value();
    m_is->clear();
    m_is->seekg(0, istream::end);
    istream::pos_type pos = m_is->tellg();
    if(pos < 0)
        return 0;
    d->size.emplace((unsigned long)pos);
    return d->size.value();
}

void DataFilePrivate::saveAs(const string& path) const
{
    ofstream ofs(File::encodeName(path), ofstream::binary);
    saveAs(ofs);
}

void DataFilePrivate::saveAs(ostream &os) const
{
    m_is->clear();
    bool seekFailed = !m_is->seekg(0);
    if(seekFailed)
        m_is->clear();
    if(m_is->peek() == istream::traits_type::eof())
    {
        if(seekFailed || m_is->bad() || d->size.value_or(0) != 0)
            THROW("Failed to read data file '%s'.", m_filename.c_str());
        return;
    }
    os << m_is->rdbuf();
}

/** @endcond */
