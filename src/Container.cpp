// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "Container.h"

#include "ASiC_E.h"
#include "ASiC_S.h"
#include "Exception.h"
#include "SiVaContainer.h"
#include "XMLDocument.h"
#include "XmlConf.h"
#include "crypto/Signer.h"
#include "crypto/X509CertStore.h"
#include "util/algorithm.h"
#include "util/File.h"
#include "util/log.h"

#include <libxml/parser.h>
#ifndef XMLSEC_NO_XSLT
#include <libxslt/xslt.h>
#endif
#include <xmlsec/xmlsec.h>
#include <xmlsec/crypto.h>

#include <functional>
#include <sstream>
#include <thread>

using namespace digidoc;
using namespace std;

namespace digidoc
{
static string m_appName = "libdigidocpp";
static string m_userAgent = "libdigidocpp";
static vector<decltype(&Container::createPtr)> m_createList {};
static vector<std::unique_ptr<Container> (*)(const std::string &path, ContainerOpenCB *cb)> m_openList {};
int initXmlSecCallback();
}

/**
 * @typedef initCallBack
 * @param e digidoc::Exception that occured on initialization
 *
 * Used in digidoc::initialize to notfiy if the initalization has completed
 */

/**
 * Returns registered application name
 */
string digidoc::appInfo() { return m_appName; }

/**
 * Returns user-agent info
 * @since 3.14.3
 */
string digidoc::userAgent() { return m_userAgent; }

/**
 * Returns libdigidocpp library version
 */
string digidoc::version() {
    return VERSION_STR;
}

/**
 * Libdigidocpp’s initialization method: initializes dependent libraries,
 * loads configuration settings from default configuration files (see \ref configuration) and initializes
 * certificate store using TSL lists
 *
 * @param appInfo Application name for user agent string and container comments
 * @param callBack Callback when background thread TSL loading is completed
 */
void digidoc::initialize(const string &appInfo, initCallBack callBack)
{
    initialize(appInfo, appInfo, callBack);
}

/**
 * Libdigidocpp’s initialization method: initializes dependent libraries,
 * loads configuration settings from default configuration files (see \ref configuration) and initializes
 * certificate store using TSL lists
 *
 * @since 3.14.3
 * @param appInfo Application name for container comments
 * @param userAgent Application info for user agent string
 * @param callBack Callback when background thread TSL loading is completed
 */
void digidoc::initialize(const string &appInfo, const string &userAgent, initCallBack callBack)
{
    m_appName = appInfo;
    m_userAgent = userAgent;

    LIBXML_TEST_VERSION
    if(xmlSecInit() < 0)
        THROW("Error during initialisation of xmlsec.");
    if(xmlSecCheckVersion() != 1)
        THROW("Error during initialisation of xmlsec. Loaded xmlsec library version is not compatible");
#ifdef XMLSEC_CRYPTO_DYNAMIC_LOADING
    if(xmlSecCryptoDLLoadLibrary("openssl") < 0)
        THROW("Error during initialisation of xmlsec. Unable to load default xmlsec-crypto library");
#endif
    if(xmlSecCryptoAppInit(nullptr) < 0)
        THROW("Error during initialisation of xmlsec. Crypto initialization failed.");
    if(xmlSecCryptoInit() < 0)
        THROW("Error during initialisation of xmlsec. xmlsec-crypto initialization failed.");
    if(initXmlSecCallback() < 0)
        THROW("Error during initialisation of xmlsec. Failed to register custom callbacks.");

    INFO("Libxml2 version: %s", LIBXML_DOTTED_VERSION);
    INFO("OpenSSL version: %s", OpenSSL_version(OPENSSL_VERSION_STRING));
    INFO("Xmlsec1 version: %s", XMLSEC_VERSION);
    INFO("digidocpp version: %s", VERSION_STR);

    if(!Conf::instance())
        Conf::init(new XmlConfCurrent);

    Container::addContainerImplementation<SiVaContainer>();
    Container::addContainerImplementation<ASiC_S>();

    if(callBack)
    {
        thread([callBack]{
            try {
                X509CertStore::instance()->update();
                callBack(nullptr);
            }
            catch(const Exception &e) {
                ERR("Failed to load TSL lists: %s", e.msg().c_str());
                callBack(&e);
            }
            catch(const std::exception &e) {
                Exception ex(EXCEPTION_PARAMS("Failed to load TSL lists: %s", e.what()));
                ERR("%s", ex.msg().c_str());
                callBack(&ex);
            }
            catch(...) {
                Exception ex(EXCEPTION_PARAMS("Failed to load TSL lists: unknown error"));
                ERR("%s", ex.msg().c_str());
                callBack(&ex);
            }
        }).detach();
    }
    else
        X509CertStore::instance()->update();
}

/**
 * The termination method closes libraries used in Libdigidocpp
 * implementation and deletes temporary files that may have been
 * written to disk when working with the library.
 */
void digidoc::terminate()
{
    try {
        Conf::init(nullptr);
    } catch (...) {
        // Don't throw on terminate
    }

    XMLSchema::clearCache();

    xmlSecCryptoShutdown();
    xmlSecCryptoAppShutdown();
    xmlSecShutdown();
#ifndef XMLSEC_NO_XSLT
    xsltCleanupGlobals();
#endif
    xmlResetLastError();
    xmlCleanupParser();
    m_createList.clear();
    m_openList.clear();
    m_appName.clear();
    m_userAgent.clear();
}

/**
 * @struct digidoc::ContainerOpenCB
 * @brief Used on container open to provide additional info.
 *
 * ContainerOpenCB struct is used on
 * digidoc::Container::openPtr(const std::string &path, digidoc::ContainerOpenCB *cb)
 * when additional info is requested.
 */

/**
 * @fn digidoc::ContainerOpenCB::validateOnline
 * Asks whether the document may be sent to the SiVa service for validation.
 *
 * Called before a format that is not validated locally, such as PDF, legacy DDoc or an ASiC
 * container with CAdES signatures, is sent to SiVa. Return false to keep the document on the
 * computer: opening such formats then fails, and an ASiC-S container that encloses a DDoc is
 * opened as a plain time-stamped container. The default implementation returns true.
 *
 * The callback controls only these SiVa requests. It does not disable other network access,
 * such as TSL updates or OCSP and time-stamp requests, which do not send document content.
 */
/**
 * @fn digidoc::ContainerOpenCB::~ContainerOpenCB
 * Releases resources.
 */

/**
 * @class digidoc::Container
 * @brief Offers functionality for handling data files and signatures in a container.
 *
 * Container can contain several files and all these files can be signed using
 * signing certificates. Container can only be signed if it contains data files.
 * data files can be added and removed from container only if the container is
 * not signed. To add or remove data files from signed container remove all the
 * signatures before modifying data files list in container.
 */

/**
 * Create a new container object and specify the DigiDoc container type
 */
Container::Container() = default;

/**
 * Releases resources.
 */
Container::~Container() = default;

/**
 * @fn digidoc::Container::addDataFile(const std::string &path, const std::string &mediaType)
 * Adds data file from file system to the container.
 *
 * @param path a data file, which is added to the container.
 * @param mediaType MIME type of the data file, for example “text/plain” or “application/msword”
 * @throws Exception exception is thrown if the data file path is incorrect or a data file
 * with same file name already exists. Also, no data file can be added if the container
 * already has one or more signatures.
 * @throws Exception if the stored file name or MIME type is not valid UTF-8 or contains
 * a character disallowed by XML 1.0. Invalid metadata is rejected without adding the data file.
 * @note ASiC containers reject data files larger than 1 GiB or a combined data-file size above 2032 MiB when adding them.
 * @note When saving an ASiC container, the ZIP entry uses the source file's
 * modification time captured when the file was added.
 * @note Data files can be removed from container only after all signatures are removed.
 * @see \ref adddatafile "Adding data files"
 */

/**
 * Adds the data from an input stream (i.e. the data file contents can be read from internal memory buffer).
 *
 * Takes ownership std::istream *is object.
 * @deprecated Since 3.14.4, use digidoc::Container::addDataFile(std::unique_ptr<std::istream> is, const std::string &fileName, const std::string &mediaType)
 * @param is input stream from where data is read
 * @param fileName data file name in the container
 * @param mediaType MIME type of the data file, for example “text/plain” or “application/msword”
 * @throws Exception exception is thrown if the data file path is incorrect or a data file
 * with same file name already exists. Also, no data file can be added if the container
 * already has one or more signatures. A null input stream or stream buffer is rejected.
 * @throws Exception if the stored file name or MIME type is not valid UTF-8 or contains
 * a character disallowed by XML 1.0. Invalid metadata is rejected without adding the data file.
 * @note Data files can be removed from container only after all signatures are removed.
 */
void Container::addDataFile(istream *is, const string &fileName, const string &mediaType)
{
    addDataFile(unique_ptr<istream>(is), fileName, mediaType);
}

/**
 * Adds the data from an input stream (i.e. the data file contents can be read from internal memory buffer).
 *
 * @since 3.14.4
 * @param is input stream from where data is read
 * @param fileName data file name in the container
 * @param mediaType MIME type of the data file, for example “text/plain” or “application/msword”
 * @throws Exception exception is thrown if the data file path is incorrect or a data file
 * with same file name already exists. Also, no data file can be added if the container
 * already has one or more signatures. A null input stream or stream buffer is rejected.
 * @throws Exception if the stored file name or MIME type is not valid UTF-8 or contains
 * a character disallowed by XML 1.0. Invalid metadata is rejected without adding the data file.
 * @note ASiC containers reject streams larger than 1 GiB or a combined known data-file size above 2032 MiB
 * when their size can be determined by seeking.
 * @note When saving an ASiC data file added from a stream, the ZIP entry uses
 * the stored modification time for that file name, or the current time if no
 * ZIP properties exist for it.
 * @note Data files can be removed from container only after all signatures are removed.
 * @see \ref adddatafile "Adding data files"
 */
void Container::addDataFile(unique_ptr<istream> /*is*/, const string & /*fileName*/, const string & /*mediaType*/)
{
    THROW("Not implemented.");
}

/**
 * Returns the path of the container.
 * @return path of the container.
 * @since 4.5.0
 */
string Container::path() const
{
    THROW("Not implemented.");
}

/**
 * Adds signature to the container.
 *
 * @param signature signature, which is added to the container.
 * @throws Exception throws exception if there are no data files in container.
 */
void Container::addAdESSignature(const std::vector<unsigned char> &signature)
{
    stringstream s({signature.begin(), signature.end()});
    addAdESSignature(s);
}

/**
 * @fn digidoc::Container::addAdESSignature(std::istream &signature)
 * Adds signature to the container.
 *
 * @param signature signature, which is added to the container.
 * @throws Exception throws exception if there are no data files in container.
 */

/**
 * Create a new container object and specify the DigiDoc container type
 *
 * @deprecated Since 3.14.4, use Container::createPtr
 * This method gives ownership of object to caller
 */
Container* Container::create(const std::string &path)
{
    return createPtr(path).release();
}

/**
 * Create a new container object and specify the DigiDoc container type
 * @since 3.14.4
 */
unique_ptr<Container> Container::createPtr(const std::string &path)
{
    for(auto create: m_createList)
    {
        if(unique_ptr<Container> container = create(path))
            return container;
    }
    return ASiC_E::createInternal(path);
}

/**
 * Extends the validity of signatures in the container by adding a new timestamp.
 *
 * For ASiC-E and ASiC-S containers, considers only signatures whose signing
 * certificate has country=EE; non-Estonian signatures are ignored when deciding
 * whether extension is possible. For ASiC-E containers with valid LT-level EE
 * signatures, extends eligible non-e-seal signatures in place by adding an
 * archive timestamp. For ASiC-S containers, re-timestamps the existing EE
 * timestamp token. If in-place extension is not possible, wraps the original
 * container as a data file in a new ASiC-S container and adds a timestamp.
 * Archive timestamps and the wrapping container's timestamp are requested from
 * the archive time-stamping service (ConfV6::TSUrlArchive()).
 *
 * Containers where all considered EE signatures are T-level (time-stamp profile without OCSP)
 * cannot be extended and will throw. Containers with no Estonian signing certificates will throw.
 * Since 4.6.0, extension fails if the ASiC-S time-stamp token or an ASiC-E signature
 * time-stamp token checked for extension cannot be read.
 *
 * @param doc container whose signatures are to be extended.
 * @param signer signer used to create the new timestamp; its profile will be set automatically.
 * @param extendedCount set to the number of signatures extended in place; 0 if the container was wrapped.
 * @return new ASiC-S container if wrapping was necessary; empty unique_ptr if extended in place.
 * @throws Exception if the container has no signatures, no EE signatures, all signatures are T-level,
 *     a required time-stamp token cannot be read, or extension fails.
 * @since 4.5.0
 */
std::unique_ptr<Container> Container::extendContainerValidity(Container &doc, Signer *signer, size_t &extendedCount) try
{
    extendedCount = 0;
    auto signatures = doc.signatures();
    if(doc.mediaType() == ASiContainer::MIMETYPE_ASIC_S &&
        !signatures.empty() && signatures.front()->profile() == ASiC_S::ASIC_TST_PROFILE)
        signatures.resize(1);
    if(signatures.empty())
        THROW("Container does not contain signatures");

    if(doc.mediaType() == ASiContainer::MIMETYPE_ASIC_S ||
        doc.mediaType() == ASiContainer::MIMETYPE_ASIC_E)
    {
        bool extendInPlace = true;
        size_t tCount = 0;
        size_t eeCount = 0;
        for(Signature *s: signatures)
        {
            auto signingCert = s->signingCertificate();
            if(!signingCert && s->profile() == ASiC_S::ASIC_TST_PROFILE)
                THROW("Time-stamp token cannot be read, cannot extend validity");
            if(signingCert.subjectName("C") != "EE" ||
                contains(signingCert.qcStatements(), digidoc::X509Cert::QCT_ESEAL))
                continue;
            ++eeCount;

            const string &prof = s->profile();
            if(prof.find(ASiC_S::ASIC_TST_PROFILE) != string::npos)
                break;
            if(prof.find(ASiC_E::ASIC_TS_PROFILE) == string::npos)
            {
                extendInPlace = false;
                break;
            }

            auto tsCert = s->TimeStampCertificate();
            if(!tsCert)
                THROW("Time-stamp token cannot be read, cannot extend validity");
            if(auto list = s->ArchiveTimeStamps(); !list.empty() && (!list.back().cert || !list.back().cert.isValid()))
            {
                extendInPlace = false;
                break;
            }
            else if(list.empty() && (!tsCert.isValid() || !signingCert.isValid()))
            {
                extendInPlace = false;
                break;
            }
            // Time-stamp signatures without OCSP cert are considered T-level signatures
            else if(auto ocspCert = s->OCSPCertificate(); !ocspCert)
            {
                ++tCount;
                continue;
            }
            else if(!ocspCert.isValid())
            {
                extendInPlace = false;
                break;
            }

            try {
                s->validate();
            } catch(const Exception &e) {
                std::function<bool (const Exception &)> isInvalid;
                isInvalid = [&](const Exception &e) {
                    for(const Exception &child: e.causes())
                    {
                        switch(child.code())
                        {
                        case Exception::MimeTypeWarning:
                            continue;
                        case Exception::CertificateIssuerMissing:
                        case Exception::CertificateUnknown:
                        case Exception::OCSPResponderMissing:
                        case Exception::OCSPCertMissing:
                            //break; TODO: should we extend?
                        default:
                            break;
                        }
                        if(isInvalid(child))
                            return true;
                    }
                    return e.causes().empty();
                };
                if(isInvalid(e))
                {
                    extendInPlace = false;
                    break;
                }
            }
        }
        if(tCount > 0 && tCount == eeCount)
            THROW("Container contains only T-level signatures, cannot extend validity");
        if(eeCount == 0)
            THROW("Container does not contain signatures with Estonian signing certificate, cannot extend validity");

        if(extendInPlace)
        {
            for(Signature *s: signatures)
            {
                if(auto cert = s->signingCertificate();
                    cert.subjectName("C") != "EE" ||
                    contains(cert.qcStatements(), digidoc::X509Cert::QCT_ESEAL) ||
                    (s->profile().find(ASiC_E::ASIC_TS_PROFILE) != string::npos && !s->OCSPCertificate()))
                    continue;
                if(s->profile().find(ASiC_E::ASIC_TS_PROFILE) != string::npos)
                    signer->setProfile(string(ASiC_E::ASIC_TSA_PROFILE));
                else
                    signer->setProfile(string(ASiC_S::ASIC_TST_PROFILE));
                s->extendSignatureProfile(signer);
                ++extendedCount;
            }
            return {};
        }
    }

    signer->setProfile(string(ASiC_S::ASIC_TST_PROFILE));
    auto asics = ASiC_S::createInternal(doc.path() + ".asics");
    asics->addDataFile(doc.path(), doc.mediaType());
    static_cast<ASiC_S*>(asics.get())->sign(signer, true);
    return asics;
} catch(const Exception &e) {
    THROW_CAUSE(e, "Failed to extend signature");
}

/**
 * @fn digidoc::Container::dataFiles
 * List of all the data files in the container
 *
 * Since 4.6.0, for an ASiC-S container whose enclosed DDoc was opened through
 * SiVa using a callback allowing online validation, returns the data files of
 * the DDoc. If the enclosed DDoc is not opened through SiVa, returns the DDoc
 * file itself.
 *
 * Container holds ownership of data files objects
 */

/**
 * @fn digidoc::Container::mediaType
 * Returns current data file format
 */

/**
 * Returns unique signature id
 */
unsigned int Container::newSignatureId() const
{
    vector<Signature*> list = signatures();
    for(unsigned int id = 0; ; ++id)
        if(!any_of(list, [id](Signature *s){ return s->id() == Log::format("S%u", id); }))
            return id;
}

/**
 * Opens container from a file
 *
 * This method gives ownership of object to caller
 *
 * @deprecated Since 3.14.4, use Container::openPtr
 * @param path
 * @throws Exception
 */
Container* Container::open(const string &path)
{
    return openPtr(path).release();
}

/**
 * Opens container from a file
 *
 * @since 3.14.4
 * @param path
 * @throws Exception
 */
unique_ptr<Container> Container::openPtr(const string &path)
{
    return openPtr(path, {});
}

/**
 * Opens container from a file
 *
 * @since 3.17.0
 * @param path
 * @param cb Callback that decides whether the document may be sent to SiVa
 *     (digidoc::ContainerOpenCB::validateOnline). Without a callback, SiVa is contacted when needed.
 * @throws Exception
 */
unique_ptr<Container> Container::openPtr(const string &path, ContainerOpenCB *cb)
{
    for(auto open: m_openList)
    {
        if(unique_ptr<Container> container = open(path, cb))
            return container;
    }
    return ASiC_E::openInternal(path);
}

/**
 * @fn digidoc::Container::prepareSignature(Signer *signer)
 *
 * Prepares Signature object that can later signed.
 *
 * Container holds ownership of Signature object
 *
 * @see digidoc::Signature::dataToSign
 * @see digidoc::Signature::setSignatureValue
 * @see digidoc::Signature::extendSignatureProfile
 *
 * @param signer signer implementation.
 * @throws Exception exception is thrown if signing the container failed.
 */

/**
 * @fn digidoc::Container::removeDataFile
 * Removes data file from container by data file index. Data files can be
 * removed from container only after all signatures are removed.
 *
 * @param index data file's index, which will be removed.
 * @throws Exception throws exception if the data file id is incorrect or there are
 * one or more signatures.
 * @see digidoc::Container::dataFiles
 */

/**
 * @fn digidoc::Container::removeSignature
 * Removes signature from container by signature index.
 *
 * @param index signature's index, which will be removed.
 * @throws Exception throws exception if the signature id is incorrect or the
 * container is an ASiC-S container exposing a DDoc opened through SiVa.
 * @see digidoc::Container::signatures
 */

/**
 * @fn digidoc::Container::save
 * Saves the container.
 *
 * @throws Exception is thrown if there was a failure saving container. For example added
 * data file does not exist or cannot be read completely.
 */

/**
 * @fn digidoc::Container::sign(Signer *signer)
 *
 * Signs all data files in container.
 *
 * This method does not take ownership of signer object.
 * Container holds ownership of Signature object.
 *
 * @param signer signer implementation.
 * @throws Exception exception is thrown if signing the container failed.
 */

/**
 * Adds container implementation
 *
 * It must contain static members:
 * * static Container* createInternal(const std::string &path);
 * * static Container* openInternal(const std::string &path, digidoc::ContainerOpenCB *cb);
 *
 * @see Container::create, Container::open
 */
template<class T>
void Container::addContainerImplementation()
{
    m_createList.push_back(&T::createInternal);
    m_openList.push_back(&T::openInternal);
}

/**
 * @fn digidoc::Container::signatures
 * Returns list of all container's signatures.
 *
 * Since 4.6.0, for an ASiC-S container whose enclosed DDoc was opened through
 * SiVa using a callback allowing online validation, returns the time-stamp token
 * followed by the signatures of the DDoc. Otherwise, returns only the
 * container's own signatures.
 *
 * Container holds ownership of signature objects
 */
