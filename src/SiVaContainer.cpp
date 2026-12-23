// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

/*
 * Validation Service
 * https://open-eid.github.io/SiVa/
 */

#include "SiVaContainer.h"
#include "SiVaContainer_p.h"

#include "ASiContainer.h"
#include "Conf.h"
#include "DataFile_p.h"
#include "XMLDocument.h"
#include "crypto/Connect.h"
#include "util/algorithm.h"
#include "util/File.h"

#include "json.hpp"

#include <fstream>
#include <optional>
#include <sstream>

using namespace digidoc;
using namespace digidoc::util;
using namespace std;
using json = nlohmann::json;

namespace
{
struct RetryWithoutHashCode {};
struct UnknownFile {};
}

struct SiVaContainer::Private
{
    ~Private()
    {
        for_each(signatures.cbegin(), signatures.cend(), default_delete<Signature>());
        for_each(dataFiles.cbegin(), dataFiles.cend(), default_delete<DataFile>());
    }

    std::filesystem::path path;
    string  mediaType;
    vector<DataFile*> dataFiles;
    vector<Signature*> signatures;
};

SignatureSiVa::SignatureSiVa(SiVaSignatureInfo &&_info)
    : info(std::move(_info))
{}

vector<unsigned char> SignatureSiVa::dataToSign() const
{
    THROW("Not implemented.");
}

void SignatureSiVa::setSignatureValue(const vector<unsigned char> & /*signatureValue*/)
{
    THROW("Not implemented.");
}

void SignatureSiVa::validate() const
{
    validate(POLv2);
}

void SignatureSiVa::validate(const string &policy) const
{
    validateSiVaSignature(info, _exceptions, _containerErrors, _warnings, policy);
}


SiVaContainer::SiVaContainer(const string &path, ContainerOpenCB *cb, bool useHashCode)
    : d(make_unique<Private>())
{
    DEBUG("SiVaContainer::SiVaContainer(%s, %d)", path.c_str(), useHashCode);
    unique_ptr<istream> ifs = make_unique<ifstream>(d->path = File::encodeName(path), ifstream::binary);
    auto fileName = File::fileName(path);
    istream *is = ifs.get();
    optional<ZipSerialize> z;
    vector<string_view> list;
    if(File::fileExtension(path, {"ddoc"}))
    {
        ifs = parseDDoc(*ifs, useHashCode);
        is = ifs.get();
    }
    else if(File::fileExtension(path, {"pdf"}))
    {
        d->mediaType = "application/pdf";
        d->dataFiles.push_back(new DataFilePrivate(std::move(ifs), string(fileName), "application/pdf"));
    }
    else if(File::fileExtension(path, {"asice", "sce", "asics", "scs"}))
    {
        z.emplace(ZipSerialize::open(path));
        list = z->list();
        if(list.front() != "mimetype")
            throw UnknownFile {};
        if(d->mediaType = z->mimetype();
            d->mediaType != ASiContainer::MIMETYPE_ASIC_E && d->mediaType != ASiContainer::MIMETYPE_ASIC_S)
            throw UnknownFile {};
        // ETSI EN 319 162-1 names CAdES signatures META-INF/*signature*.p7s; SiVa ignores other .p7s files
        if(none_of(list, isSiVaCAdESSignature))
            throw UnknownFile {};
        const size_t dataFileCount = count_if(list.cbegin(), list.cend(), isSiVaRootDataFile);
        if(dataFileCount > ASiContainer::MAX_DATA_FILES)
            THROW("Container exceeds maximum data file count of %zu", ASiContainer::MAX_DATA_FILES);
    }
    else
        throw UnknownFile {};

    validate(*is, fileName, cb, useHashCode, z ? &*z : nullptr, list);
}

SiVaContainer::SiVaContainer(istream &ddoc, const string &fileName, ContainerOpenCB *cb, bool useHashCode)
    : d(make_unique<Private>())
{
    DEBUG("SiVaContainer::SiVaContainer(%s, %d)", fileName.c_str(), useHashCode);
    auto document = parseDDoc(ddoc, useHashCode);
    validate(*document, fileName, cb, useHashCode);
}

void SiVaContainer::validate(istream &document, string_view fileName, ContainerOpenCB *cb, bool useHashCode,
    const ZipSerialize *zip, const vector<string_view> &list)
{
    if(useHashCode && cb && !cb->validateOnline())
        THROW("Online validation disabled");

    array<unsigned char, 4800> buf{};
    string b64;
    document.clear();
    document.seekg(0);
    while(document)
    {
        document.read((char*)buf.data(), buf.size());
        if(document.gcount() <= 0)
            break;

        size_t pos = b64.size();
        b64.resize(b64.size() + ((buf.size() + 2) / 3) * 4);
        int size = EVP_EncodeBlock((unsigned char*)&b64[pos], buf.data(), int(document.gcount()));
        b64.resize(pos + size);
    }

    string req = json({
        {"filename", fileName},
        {"document", std::move(b64)},
        {"signaturePolicy", "POLv4"}
    }).dump();
    Connect::Result r = Connect(CONF(verifyServiceUri), "POST", 120, CONF(verifyServiceCerts)).exec({
        {"Content-Type", "application/json;charset=UTF-8"}
    }, (const unsigned char*)req.c_str(), req.size());
    req.clear();

    if(!r && !r.isStatusCode("400"))
        THROW("Failed to send request to SiVa");

    auto report = parseSiVaReport(r.content);
    if(report.requestErrors)
    {
        Exception e(EXCEPTION_PARAMS("Signature validation"));
        for(const string &error: *report.requestErrors)
            EXCEPTION_ADD(e, "%s", error.c_str());
        throw e;
    }

    if(zip && report.signatures.empty())
        THROW("SiVa did not report signatures for the ASiC container");
    set<string, less<>> signedFiles;
    for(SiVaSignatureReport &signature: report.signatures)
    {
        auto s = unique_ptr<SignatureSiVa>(new SignatureSiVa(std::move(signature.info)));
        for(const string &message: signature.errors)
        {
            if(message.find("Bad digest for DataFile", 0) != string::npos && useHashCode)
                throw RetryWithoutHashCode {};
            s->_exceptions.emplace_back(EXCEPTION_PARAMS("%s", message.c_str()));
        }
        for(const string &message: signature.warnings)
        {
            if(message == "Old and unsupported format: SK-XML version: 1.0")
                continue;
            auto code = Exception::GeneralWarning;
            if(message == "X509IssuerName has none or invalid namespace: null" ||
                message == "X509SerialNumber has none or invalid namespace: null")
                code = Exception::IssuerNameSpaceWarning;
            else if(message.find("Bad digest for DataFile") != string::npos)
                code = Exception::DataFileNameSpaceWarning;
            s->_warnings.emplace_back(EXCEPTION_PARAMS("%s", message.c_str())).setCode(code);
        }
        if(zip && !signature.signatureScopesError.empty())
            s->_containerErrors.emplace_back(EXCEPTION_PARAMS("%s", signature.signatureScopesError.c_str()));
        else if(zip)
        {
            set<string, less<>> covered;
            // Omits ARCHIVED scopes: they name files inside a signed ZIP data file, not container entries
            for(const string &name: signature.signatureScopes)
            {
                if(find(list.cbegin(), list.cend(), name) == list.cend())
                    s->_containerErrors.emplace_back(EXCEPTION_PARAMS("Signed data file '%s' is not listed in container", name.c_str()));
                covered.insert(name);
                signedFiles.insert(name);
            }
            // Like local ASiC validation, every signature must cover every data file
            for(string_view file: uncoveredSiVaDataFiles(list, covered))
                s->_containerErrors.emplace_back(EXCEPTION_PARAMS("Data file '%.*s' is not covered by the signature", STR_VIEW_FMT(file)));
        }
        d->signatures.push_back(s.release());
    }

    if(!zip)
        return;
    // Verify skipped entries too: a descriptor can otherwise hide local files
    // beyond the actual DEFLATE end inside the declared compressed size.
    extractSiVaDataFiles(*zip, list, signedFiles, [&](string_view file) {
        d->dataFiles.push_back(new DataFilePrivate(*zip, string(file), "application/octet-stream"));
    });
}

SiVaContainer::~SiVaContainer() = default;

void SiVaContainer::addDataFile(const string & /*path*/, const string & /*mediaType*/)
{
    THROW("Not supported.");
}

void SiVaContainer::addDataFile(unique_ptr<istream> /*is*/, const string & /*fileName*/, const string & /*mediaType*/)
{
    THROW("Not supported.");
}

void SiVaContainer::addAdESSignature(istream & /*signature*/)
{
    THROW("Not supported.");
}

unique_ptr<Container> SiVaContainer::createInternal(const string & /*path*/)
{
    return {};
}

string SiVaContainer::mediaType() const
{
    return d->mediaType;
}

vector<DataFile *> SiVaContainer::dataFiles() const
{
    return d->dataFiles;
}

unique_ptr<Container> SiVaContainer::openInternal(const string &path, ContainerOpenCB *cb)
{
    try {
        return unique_ptr<Container>(new SiVaContainer(path, cb, true));
    } catch(const RetryWithoutHashCode &) {
        return unique_ptr<Container>(new SiVaContainer(path, cb, false));
    } catch(const UnknownFile &) {
        return {};
    }
}

unique_ptr<Container> SiVaContainer::openDDoc(istream &ddoc, const string &fileName, ContainerOpenCB *cb)
{
    auto open = [&](bool useHashCode) -> unique_ptr<Container> {
        ddoc.clear();
        ddoc.seekg(0);
        return unique_ptr<Container>(new SiVaContainer(ddoc, fileName, cb, useHashCode));
    };
    try {
        return open(true);
    } catch(const RetryWithoutHashCode &) {
        return open(false);
    }
}

unique_ptr<istream> SiVaContainer::parseDDoc(istream &ddoc, bool useHashCode)
{
    try
    {
        d->mediaType = "application/x-ddoc";
        auto doc = XMLDocument::openStream(ddoc, {}, true);
        for(auto dataFile: doc)
        {
            if(dataFile.name() != "DataFile")
                continue;
            auto contentType = dataFile["ContentType"];
            if(contentType == "HASHCODE")
                THROW("Currently supports only content types EMBEDDED_BASE64 for DDOC format");
            if(contentType != "EMBEDDED_BASE64")
                continue;
            auto fileName = dataFile["Filename"];
            ASiContainer::validateDataFileName(fileName);
            d->dataFiles.push_back(new DataFilePrivate(make_unique<stringstream>(from_base64<string>(dataFile)),
                string(fileName),
                string(dataFile["MimeType"]),
                string(dataFile["Id"])));
            if(!useHashCode)
                continue;
            Digest calc(URI_SHA1);
            doc.c14n(calc, XMLDocument::C14D_ID_1_0, dataFile);
            dataFile.setProperty("ContentType", "HASHCODE");
            dataFile.setProperty("DigestType", "sha1");
            dataFile.setProperty("DigestValue", to_base64(calc.result()));
            dataFile = std::string_view{};
        }
        auto result = make_unique<stringstream>();
        if(!doc.save([&result](const char *data, size_t size) { result->write(data, streamsize(size)); }))
            THROW("Failed to save DDoc");
        return result;
    }
    catch(const Exception &)
    {
        throw;
    }
    catch(...)
    {
        THROW("Failed to parse DDoc XML.");
    }
}

string SiVaContainer::path() const
{
    return File::decodeName(d->path);
}

Signature* SiVaContainer::prepareSignature(Signer * /*signer*/)
{
    THROW("Not implemented.");
}

vector<Signature *> SiVaContainer::signatures() const
{
    return d->signatures;
}

void SiVaContainer::removeDataFile(unsigned int /*index*/)
{
    THROW("Not supported.");
}

void SiVaContainer::removeSignature(unsigned int /*index*/)
{
    THROW("Not implemented.");
}

void SiVaContainer::save(const string &path)
{
    if(d->path.empty() || path.empty())
        return; // This is readonly container
    auto dest = File::encodeName(path);
    if(std::error_code ec;
        !std::filesystem::copy_file(d->path, dest, ec))
        THROW("Failed to save container");
    d->path = std::move(dest);
}

Signature *SiVaContainer::sign(Signer * /*signer*/)
{
    THROW("Not implemented.");
}
