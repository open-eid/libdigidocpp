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
#include "crypto/TS.h"
#include "util/algorithm.h"
#include "util/DateTime.h"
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
    constexpr array QES { "QESIG", "QES", "QESEAL",
        "ADESEAL_QC", "ADESEAL" }; // Special treamtent for E-Seals
    Exception e(EXCEPTION_PARAMS("Signature validation"));
    try {
        for(const Exception &exception: _exceptions)
            e.addCause(exception);
        for(const Exception &warning: _warnings)
        {
            if(!Exception::hasWarningIgnore(warning.code()))
                e.addCause(warning);
        }
        if(!Exception::hasWarningIgnore(Exception::SignatureDigestWeak) &&
            Digest::isWeakDigest(_signatureMethod))
        {
            Exception ex(EXCEPTION_PARAMS("Signature digest weak"));
            ex.setCode(Exception::SignatureDigestWeak);
            e.addCause(ex);
        }
        if(_indication == "TOTAL-PASSED")
        {
            // DDoc returns _signatureLevel empty
            if(policy == POLv2 && !_signatureLevel.empty() && !contains(QES, _signatureLevel))
            {
                Exception ex(EXCEPTION_PARAMS("Signing certificate does not meet Qualification requirements"));
                ex.setCode(Exception::CertificateIssuerMissing);
                e.addCause(ex);
            }
        }
    } catch(const Exception &ex) {
        e.addCause(ex);
    } catch(...) {
        EXCEPTION_ADD(e, "Failed to validate signature");
    }
    if(!e.causes().empty())
        throw e;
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
        z.emplace(path, false);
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
    Connect::Result r = Connect(CONF(verifyServiceUri), "POST", 0, CONF(verifyServiceCerts)).exec({
        {"Content-Type", "application/json;charset=UTF-8"}
    }, (const unsigned char*)req.c_str(), req.size());
    req.clear();

    if(!r && !r.isStatusCode("400"))
        THROW("Failed to send request to SiVa");

    json result = json::parse(r.content, nullptr, false);
    if(result.is_discarded())
        THROW("Failed to parse to SiVa response");

    if(result.contains("requestErrors"))
    {
        Exception e(EXCEPTION_PARAMS("Signature validation"));
        for(const json &error: result["requestErrors"])
            EXCEPTION_ADD(e, "%s", error.value<string>("message", {}).data());
        throw e;
    }

    const auto &reportSignatures = result["validationReport"]["validationConclusion"]["signatures"];
    if(zip && (!reportSignatures.is_array() || reportSignatures.empty()))
        THROW("SiVa did not report signatures for the ASiC container");
    set<string, less<>> signedFiles;
    for(const json &signature: reportSignatures)
    {
        auto s = unique_ptr<SignatureSiVa>(new SignatureSiVa);
        s->_id = signature["id"];
        s->_signingTime = signature["claimedSigningTime"];
        s->_profile = signature["signatureFormat"];
        s->_indication = signature["indication"];
        s->_subIndication = signature.value<string>("subIndication", {});
        s->_signedBy = signature["signedBy"];
        s->_signatureMethod = signature.value<string>("signatureMethod", {});
        s->_signatureLevel = signature.value<string>("signatureLevel", {});
        if(auto info = signature.value<json>("info", {}); !info.is_null())
        {
            s->_bestTime = info.value<string>("bestSignatureTime", {});
            s->_tsTime = info.value<string>("timestampCreationTime", {});
            s->_ocspTime = info.value<string>("ocspResponseCreationTime", {});
            if(info.contains("timeAssertionMessageImprint"))
                s->_messageImprint = from_base64(info["timeAssertionMessageImprint"].get<string_view>());
            for(const json &signerRole: info.value<json>("signerRole", {}))
                s->_signerRoles.push_back(signerRole["claimedRole"]);
            if(json signatureProductionPlace = info.value<json>("signatureProductionPlace", {}); !signatureProductionPlace.is_null())
            {
                s->_city = signatureProductionPlace.value<string>("city", {});
                s->_stateOrProvince = signatureProductionPlace.value<string>("stateOrProvince", {});
                s->_postalCode = signatureProductionPlace.value<string>("postalCode", {});
                s->_country = signatureProductionPlace.value<string>("countryName", {});
            }
            for(const json &tsa: info.value<json>("archiveTimeStamps", {}))
            {
                TS ts(from_base64(tsa.value<string_view>("content", {})));
                s->_archiveTimeStamps.push_back({ts.cert(), util::date::to_string(ts.time())});
            }
        }
        for(const json &certificate: signature.value<json>("certificates", {}))
        {
            auto der = from_base64(certificate.value<string_view>("content", {}));
            if(certificate["type"] == "SIGNING")
                s->_signingCertificate = X509Cert(der, X509Cert::Der);
            if(certificate["type"] == "REVOCATION")
                s->_ocspCertificate = X509Cert(der, X509Cert::Der);
            if(certificate["type"] == "SIGNATURE_TIMESTAMP")
                s->_tsCertificate = X509Cert(der, X509Cert::Der);
            if(certificate["type"] == "ARCHIVE_TIMESTAMP" && s->_archiveTimeStamps.empty())
                s->_archiveTimeStamps.push_back({X509Cert(der, X509Cert::Der), {}});
        }
        for(const json &error: signature.value<json>("errors", {}))
        {
            string message = error["content"];
            if(message.find("Bad digest for DataFile", 0) != string::npos && useHashCode)
                throw RetryWithoutHashCode {};
            s->_exceptions.emplace_back(EXCEPTION_PARAMS("%s", message.c_str()));
        }
        for(const json &warning: signature.value<json>("warnings", {}))
        {
            string message = warning["content"];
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
        if(zip)
        {
            try
            {
                // Omits ARCHIVED scopes: they name files inside a signed ZIP data file, not container entries
                const auto covered = requireSiVaSignatureScopes(signature);
                for(const string &name: covered)
                {
                    if(find(list.cbegin(), list.cend(), name) == list.cend())
                        s->_exceptions.emplace_back(EXCEPTION_PARAMS("Signed data file '%s' is not listed in container", name.c_str()));
                    signedFiles.insert(name);
                }
                // Like local ASiC validation, every signature must cover every data file
                for(string_view file: uncoveredSiVaDataFiles(list, covered))
                    s->_exceptions.emplace_back(EXCEPTION_PARAMS("Data file '%.*s' is not covered by the signature", STR_VIEW_FMT(file)));
            }
            catch(const Exception &e)
            {
                s->_exceptions.push_back(e);
            }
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
