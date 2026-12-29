// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#define BOOST_TEST_MODULE "C++ Unit Tests for libdigidocpp"
#include "test.h"
#include "Responder.h"
#include "ThrowingSignature.h"
#include "ZipFixture.h"

#include <boost/mpl/list.hpp>

#include <DataFile.h>
#include <DataFile_p.h>
#include <Signature.h>
#include <XmlConf.h>
#include <XMLDocument.h>
#include <crypto/Digest.h>
#include <crypto/OpenSSLHelpers.h>
#include <crypto/PKCS12Signer.h>
#include <crypto/TSL.h>
#include <crypto/X509Crypto.h>
#include <util/DateTime.h>
#include <util/log.h>
#include <util/text.h>
#include <util/ZipSerialize.h>

#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <zlib.h>

#ifdef TEST_PKCS11_DRIVER
#include <crypto/PKCS11Signer.h>
#include <crypto/pkcs11.h>
#endif

#ifdef _WIN32
#include <windows.h>
#elif defined(TEST_PKCS11_DRIVER)
#include <dlfcn.h>
#endif

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <optional>
#include <thread>

namespace digidoc
{

class TestFixture: public DigiDocPPFixture
{
public:
    inline static bool initiallyAllowsSHA1 = false;

    TestFixture()
    {
        initiallyAllowsSHA1 = allowsSHA1Verification();
        initialize("untitestboost");
        TestConfig::tsaUrl = responder.tsaUrl();
        TestConfig::ocspUrl = responder.ocspUrl();
        responder.addIssuer(X509Cert("inter.crt", X509Cert::Pem).handle());
        responder.setStatus(PKCS12Signer("signer3.p12", "signer3").cert().handle(), V_OCSP_CERTSTATUS_UNKNOWN);
    }

    static bool allowsSHA1Verification()
    {
        X509Cert cert("ca.crt", X509Cert::Pem);
        EVP_PKEY *pub = X509_get0_pubkey(cert.handle());
        auto ctx = make_unique_ptr<EVP_MD_CTX_free>(EVP_MD_CTX_new());
        if(!pub || !ctx)
            THROW_OPENSSLEXCEPTION("Failed to prepare SHA-1 policy check");
        const bool allowed = EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha1(), nullptr, pub) == 1;
        ERR_clear_error();
        return allowed;
    }

    test::Responder responder{loadPKCS12("tsa.p12", "tsa"), loadPKCS12("ocsp.p12", "ocsp")};
};

class ASiCE: public Container
{
public:
    static const string TYPE, EXT;
};
class ASiCS: public Container
{
public:
    static const string TYPE, EXT;
};
const string ASiCE::TYPE = "application/vnd.etsi.asic-e+zip";
const string ASiCE::EXT = "asice";
const string ASiCS::TYPE = "application/vnd.etsi.asic-s+zip";
const string ASiCS::EXT = "asics";
}

BOOST_GLOBAL_FIXTURE(TestFixture);

namespace
{
using digidoc::test::put;

class SyntheticZip
{
public:
    SyntheticZip(size_t count, uint32_t compressed, uint32_t uncompressed, bool asic = false)
        : path(util::File::tempFileName())
    {
        vector<unsigned char> data;
        vector<uint32_t> offsets;
        vector<string> names;
        vector<string> contents(count);
        if(asic)
        {
            contents.at(0) = "application/vnd.etsi.asic-e+zip";
            contents.at(1) = "<manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\" manifest:version=\"1.2\">"
                "<manifest:file-entry manifest:full-path=\"/\" manifest:media-type=\"application/vnd.etsi.asic-e+zip\"/>";
            for(size_t i = 2; i < count; ++i)
                contents[1] += "<manifest:file-entry manifest:full-path=\"entry-" + to_string(i) + "\" manifest:media-type=\"text/plain\"/>";
            contents[1] += "</manifest:manifest>";
        }
        auto crc = [&](size_t i) { return uint32_t(crc32(0, reinterpret_cast<const Bytef*>(contents[i].data()), uInt(contents[i].size()))); };
        for(size_t i = 0; i < count; ++i)
        {
            names.push_back(asic && i < 2 ? (i == 0 ? "mimetype" : "META-INF/manifest.xml") : "entry-" + to_string(i));
            offsets.push_back(uint32_t(data.size()));
            put(data, 0x04034b50, 4);
            put(data, 20, 2);
            put(data, 0, 2);
            put(data, 0, 2);
            put(data, 0, 2);
            put(data, 0, 2);
            put(data, crc(i), 4);
            put(data, uint32_t(contents[i].size()), 4);
            put(data, uint32_t(contents[i].size()), 4);
            put(data, uint16_t(names.back().size()), 2);
            put(data, 0, 2);
            data.insert(data.end(), names.back().cbegin(), names.back().cend());
            data.insert(data.end(), contents[i].cbegin(), contents[i].cend());
        }

        const uint32_t centralDirectoryOffset = uint32_t(data.size());
        for(size_t i = 0; i < count; ++i)
        {
            put(data, 0x02014b50, 4);
            put(data, 20, 2);
            put(data, 20, 2);
            put(data, 0, 2);
            put(data, 0, 2);
            put(data, 0, 2);
            put(data, 0, 2);
            put(data, crc(i), 4);
            put(data, asic ? uint32_t(contents[i].size()) : compressed, 4);
            put(data, asic ? uint32_t(contents[i].size()) : uncompressed, 4);
            put(data, uint16_t(names[i].size()), 2);
            put(data, 0, 2);
            put(data, 0, 2);
            put(data, 0, 2);
            put(data, 0, 2);
            put(data, 0, 4);
            put(data, offsets[i], 4);
            data.insert(data.end(), names[i].cbegin(), names[i].cend());
        }

        const uint32_t centralDirectorySize = uint32_t(data.size()) - centralDirectoryOffset;
        put(data, 0x06054b50, 4);
        put(data, 0, 2);
        put(data, 0, 2);
        put(data, uint16_t(count), 2);
        put(data, uint16_t(count), 2);
        put(data, centralDirectorySize, 4);
        put(data, centralDirectoryOffset, 4);
        put(data, 0, 2);

        ofstream file(path, ios::binary | ios::trunc);
        file.write(reinterpret_cast<const char*>(data.data()), streamsize(data.size()));
        if(!file)
            throw runtime_error("Failed to create synthetic ZIP test input");
    }

    ~SyntheticZip()
    {
        error_code ec;
        fs::remove(path, ec);
    }

    string name() const { return path.string(); }

private:
    fs::path path;
};

bool isDecompressionLimit(const Exception &e) { return exceptionContains(e, "ZIP decompression limit exceeded"); }
bool isEntryCountLimit(const Exception &e) { return exceptionContains(e, "maximum entry count"); }
bool isDataFileCountLimit(const Exception &e) { return exceptionContains(e, "maximum data file count of 1000"); }

struct TemporaryContainer
{
    fs::path path = util::File::tempFileName();
    ~TemporaryContainer()
    {
        error_code ec;
        fs::remove(path, ec);
    }
    string name() const { return util::File::decodeName(path); }
};

void copyZip(const string &from, const string &to, const function<void(string_view name, string &data)> &edit)
{
    ZipSerialize original(from, false);
    ZipSerialize zip(to, true);
    for(string_view name: original.list())
    {
        string data = original.read(name);
        edit(name, data);
        zip.addFile(name, {}, name != "mimetype")(data);
    }
}

void appendToTimeStampToken(string_view name, string &data)
{
    if(name == "META-INF/timestamp.tst")
        data.push_back('\0');
}
}

BOOST_AUTO_TEST_SUITE(SignatureValidatorSuite)
using digidoc::test::ThrowingSignature;

BOOST_AUTO_TEST_CASE(causeLessExceptionIsInvalid)
{
    ThrowingSignature signature(Exception(EXCEPTION_PARAMS("Validation failed without causes")));
    Signature::Validator validator(&signature);

    BOOST_CHECK_EQUAL(validator.status(), Signature::Validator::Invalid);
    BOOST_CHECK_EQUAL(validator.diagnostics(), "Validation failed without causes\n");
    BOOST_CHECK(validator.warnings().empty());
}

BOOST_AUTO_TEST_CASE(nestedWarningRemainsWarning)
{
    Exception warning(EXCEPTION_PARAMS("Signature digest weak"));
    warning.setCode(Exception::SignatureDigestWeak);
    ThrowingSignature signature(Exception(EXCEPTION_PARAMS("Signature validation"), warning));
    Signature::Validator validator(&signature);

    BOOST_CHECK_EQUAL(validator.status(), Signature::Validator::Warning);
    BOOST_CHECK_EQUAL(validator.diagnostics(), "Signature digest weak\n");
    BOOST_REQUIRE_EQUAL(validator.warnings().size(), 1U);
    BOOST_CHECK_EQUAL(validator.warnings().front(), Exception::SignatureDigestWeak);
}

BOOST_AUTO_TEST_CASE(generalWarningDiagnosticsCanBeHidden)
{
    Exception warning(EXCEPTION_PARAMS("SiVa warning"));
    warning.setCode(Exception::GeneralWarning);
    Exception result(EXCEPTION_PARAMS("Signature validation"), warning);
    ThrowingSignature signature(result);

    Signature::Validator validator(&signature);
    BOOST_CHECK_EQUAL(validator.status(), Signature::Validator::Warning);
    BOOST_CHECK_EQUAL(validator.diagnostics(), "SiVa warning\n");

    Signature::Validator quiet(&signature, false);
    BOOST_CHECK_EQUAL(quiet.status(), Signature::Validator::Warning);
    BOOST_CHECK(quiet.diagnostics().empty());
    BOOST_REQUIRE_EQUAL(quiet.warnings().size(), 1U);
    BOOST_CHECK_EQUAL(quiet.warnings().front(), Exception::GeneralWarning);

    result.addCause(Exception(EXCEPTION_PARAMS("Invalid signature")));
    ThrowingSignature invalid(std::move(result));
    Signature::Validator quietInvalid(&invalid, false);
    BOOST_CHECK_EQUAL(quietInvalid.status(), Signature::Validator::Invalid);
    BOOST_CHECK_EQUAL(quietInvalid.diagnostics(), "Invalid signature\n");
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(LogSuite)
BOOST_AUTO_TEST_CASE(logEntryIsWrittenImmediately)
{
    const string marker = "log entry is immediately available";
    const auto path = util::File::encodeName(Conf::instance()->logFile());
    const auto size = util::File::fileSize(path);
    INFO("%s", marker.c_str());

    BOOST_CHECK_GT(util::File::fileSize(path), size);
    ifstream log{path, ios::binary};
    log.seekg(streamoff(size));
    const string contents{istreambuf_iterator<char>{log}, istreambuf_iterator<char>{}};
    BOOST_CHECK_NE(contents.find(marker), string::npos);
}

BOOST_AUTO_TEST_CASE(memoryLogEntryIsWrittenImmediately)
{
    const string marker = "memory log entry is immediately available";
    const auto path = util::File::encodeName(Conf::instance()->logFile());
    const auto size = util::File::fileSize(path);
    const unsigned char data[] {0x01, 0x23, 0x45, 0x67};
    DEBUGMEM(marker.c_str(), data, sizeof(data));

    BOOST_CHECK_GT(util::File::fileSize(path), size);
    ifstream log{path, ios::binary};
    log.seekg(streamoff(size));
    const string contents{istreambuf_iterator<char>{log}, istreambuf_iterator<char>{}};
    BOOST_CHECK_NE(contents.find(marker), string::npos);
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(SignerSuite)
#ifdef _WIN32
BOOST_AUTO_TEST_CASE(pkcs11DriverSearch)
{
    const auto driver = util::File::encodeName(TEST_PKCS11_DRIVER);
    const auto previous = fs::current_path();
    fs::current_path(driver.parent_path());
    BOOST_CHECK_THROW(PKCS11Signer{util::File::decodeName(driver.filename())}, Exception);
    fs::current_path(previous);
    {
        PKCS11Signer signer(TEST_PKCS11_DRIVER);
        BOOST_CHECK_THROW(PKCS11Signer{TEST_PKCS11_DRIVER}, Exception);
    }
    BOOST_CHECK(!GetModuleHandleW(driver.filename().c_str()));
}
#endif

#ifdef TEST_PKCS11_DRIVER
BOOST_AUTO_TEST_CASE(pkcs11SigningSession)
{
    PKCS11Signer signer(TEST_PKCS11_DRIVER);
#ifdef _WIN32
    const auto module = GetModuleHandleW(util::File::encodeName(TEST_PKCS11_DRIVER).filename().c_str());
    BOOST_REQUIRE(module);
    auto getFunctions = CK_C_GetFunctionList(GetProcAddress(module, "C_GetFunctionList"));
#else
    auto module = make_unique_ptr<dlclose>(dlopen(TEST_PKCS11_DRIVER, RTLD_LAZY));
    BOOST_REQUIRE(module);
    auto getFunctions = CK_C_GetFunctionList(dlsym(module.get(), "C_GetFunctionList"));
#endif
    BOOST_REQUIRE(getFunctions);
    CK_FUNCTION_LIST *f = nullptr;
    BOOST_REQUIRE_EQUAL(getFunctions(&f), CKR_OK);
    BOOST_REQUIRE(f);

    static const vector<CK_BYTE> cert = PKCS12Signer("signer1.p12", "signer1").cert();
    static CK_ULONG remaining, opened, closed, logouts, certificates, finalized;
    static CK_RV login, keyTypeResult;
    static CK_FLAGS flags;
    static CK_KEY_TYPE keyType;
    opened = closed = logouts = certificates = finalized = 0;
    login = keyTypeResult = CKR_OK;
    flags = CKF_LOGIN_REQUIRED;
    keyType = CKK_RSA;
    f->C_GetSlotList = [](CK_BBOOL, CK_SLOT_ID *slots, CK_ULONG *count) {
        *count = slots ? 2 : 3;
        if(slots)
        {
            slots[0] = 1;
            slots[1] = 2;
        }
        return CKR_OK;
    };
    f->C_OpenSession = [](CK_SLOT_ID slot, CK_FLAGS, void *, CK_NOTIFY, CK_SESSION_HANDLE *handle) {
        ++opened;
        *handle = slot;
        return slot == 2 ? CKR_OK : CKR_TOKEN_NOT_PRESENT;
    };
    f->C_CloseSession = [](CK_SESSION_HANDLE) { ++closed; return CKR_OK; };
    f->C_FindObjectsInit = [](CK_SESSION_HANDLE, CK_ATTRIBUTE *attrs, CK_ULONG count) {
        const auto cls = *static_cast<CK_OBJECT_CLASS*>(attrs[0].pValue);
        remaining = cls == CKO_CERTIFICATE ? 1100 : 1;
        if(cls != CKO_CERTIFICATE && (count != 3 || attrs[2].ulValueLen != 1))
            return CKR_ARGUMENTS_BAD;
        return CKR_OK;
    };
    f->C_FindObjects = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE *objects, CK_ULONG capacity, CK_ULONG *count) {
        *count = min({remaining, capacity, 31UL});
        for(CK_ULONG i = 0; i < *count; ++i)
            objects[i] = remaining--;
        return CKR_OK;
    };
    f->C_FindObjectsFinal = [](CK_SESSION_HANDLE) {
        return ++finalized == 1 ? CKR_GENERAL_ERROR : CKR_OK;
    };
    f->C_GetAttributeValue = [](CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE *attr, CK_ULONG) {
        if(attr->type == CKA_KEY_TYPE)
        {
            *static_cast<CK_KEY_TYPE*>(attr->pValue) = keyType;
            return keyTypeResult;
        }
        if(attr->type == CKA_VALUE)
        {
            attr->ulValueLen = CK_ULONG(cert.size());
            if(attr->pValue)
            {
                ++certificates;
                copy(cert.begin(), cert.end(), static_cast<CK_BYTE*>(attr->pValue));
            }
        }
        else
        {
            attr->ulValueLen = attr->pValue ? 1 : 2;
            if(attr->pValue)
                *static_cast<CK_BYTE*>(attr->pValue) = 1;
        }
        return CKR_OK;
    };
    f->C_GetTokenInfo = [](CK_SLOT_ID, CK_TOKEN_INFO *info) {
        fill_n(info->label, sizeof(info->label), 'A');
        info->manufacturerID[0] = 'B';
        info->flags = flags;
        return CKR_OK;
    };
    f->C_Login = [](CK_SESSION_HANDLE, CK_USER_TYPE, CK_BYTE *, CK_ULONG) { return login; };
    f->C_Logout = [](CK_SESSION_HANDLE) { ++logouts; return CKR_OK; };
    f->C_SignInit = [](CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE) { return CKR_OK; };
    f->C_Sign = [](CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *output, CK_ULONG *size) {
        *size = output ? 1 : 2;
        if(output)
            *output = 42;
        return CKR_OK;
    };

    BOOST_REQUIRE(signer.cert());
    BOOST_CHECK_EQUAL(opened, 2U);
    BOOST_CHECK_EQUAL(closed, 1U);
    BOOST_CHECK_EQUAL(certificates, 1024U);
    BOOST_CHECK_EQUAL(finalized, 1 + certificates);
    const auto sign = [&] { return signer.sign(URI_SHA256, {}); };
    BOOST_CHECK_EQUAL(sign(), vector<CK_BYTE>{42});
    BOOST_CHECK_EQUAL(logouts, 1U);
    login = CKR_USER_ALREADY_LOGGED_IN;
    BOOST_CHECK_NO_THROW(sign());
    BOOST_CHECK_EQUAL(logouts, 1U);
    login = CKR_GENERAL_ERROR;
    BOOST_CHECK_EXCEPTION(sign(), Exception, [](const Exception &e) {
        return e.code() == Exception::PINFailed && e.msg().find("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'") != string::npos;
    });
    BOOST_CHECK_EQUAL(logouts, 1U);
    login = CKR_OK;
    keyTypeResult = CKR_ATTRIBUTE_TYPE_INVALID;
    BOOST_CHECK_THROW(sign(), Exception);
    BOOST_CHECK_EQUAL(logouts, 2U);
    keyTypeResult = CKR_OK;
    keyType = CKK_DSA;
    BOOST_CHECK_THROW(sign(), Exception);
    BOOST_CHECK_EQUAL(logouts, 3U);
    flags = 0;
    keyType = CKK_EC;
    BOOST_CHECK_NO_THROW(sign());
    BOOST_CHECK_EQUAL(logouts, 3U);
    BOOST_CHECK_EQUAL(closed, 7U);
}
#endif

BOOST_AUTO_TEST_CASE(signerParameters)
{
    unique_ptr<Signer> signer;

    BOOST_CHECK_THROW(signer = make_unique<PKCS12Signer>("signer1.p12", "signer0"), Exception); // wrong pass
    BOOST_CHECK_THROW(signer = make_unique<PKCS12Signer>("signer0.p12", "signer1"), Exception); // missing file
    BOOST_CHECK_THROW(signer = make_unique<PKCS12Signer>("test1.txt", "signer1"), Exception); // invalid file
    BOOST_CHECK_NO_THROW(signer = make_unique<PKCS12Signer>("signer1.p12", "signer1"));
    if(!signer)
        return;

    signer->setSignatureProductionPlace("Tartu", "Tartumaa", "12345", "Estonia");

    vector<string> roles{"Role1"};
    signer->setSignerRoles( roles );

    BOOST_CHECK_EQUAL(signer->signerRoles(), roles);
    BOOST_CHECK_EQUAL(signer->city(), "Tartu");
    BOOST_CHECK_EQUAL(signer->stateOrProvince(), "Tartumaa");
    BOOST_CHECK_EQUAL(signer->postalCode(), "12345");
    BOOST_CHECK_EQUAL(signer->countryName(), "Estonia");

    const vector<unsigned char> data {'S', 'i', 'g', 'n', 'a', 't', 'u', 'r', 'e', '\0' };
    const vector<unsigned char> digest = Digest(URI_SHA256).result(data);
    vector<unsigned char> signature;
    BOOST_CHECK_NO_THROW(signature = signer->sign(URI_SHA256, digest));

    const vector<unsigned char> sig {
        0x5F, 0x3E, 0xE2, 0xC0, 0x43, 0x93, 0x30, 0x07, 0x96, 0x9D, 0x7E, 0x1E,
        0xCF, 0xCF, 0x2D, 0xA3, 0x2F, 0xDE, 0x3A, 0x04, 0x8B, 0x33, 0xD3, 0x20,
        0x2F, 0xEA, 0x94, 0x66, 0x87, 0x99, 0xB3, 0x57, 0x77, 0xEC, 0xED, 0x48,
        0x60, 0xE3, 0x34, 0xDE, 0xD7, 0x7C, 0x3B, 0xCB, 0x38, 0x19, 0xBB, 0xE8,
        0xB8, 0xD4, 0x0B, 0x25, 0xD7, 0x84, 0x54, 0x67, 0x5F, 0xD8, 0xCD, 0x05,
        0x0B, 0x92, 0x1C, 0xF2, 0xFB, 0xEE, 0x36, 0x2D, 0x88, 0xF0, 0xCE, 0x76,
        0x0C, 0x76, 0x77, 0xF0, 0x2D, 0xB0, 0xB2, 0x64, 0x00, 0xEF, 0x05, 0xA6,
        0xDA, 0x2C, 0x7C, 0x64, 0xBE, 0x6B, 0x87, 0x4E, 0x15, 0xA6, 0x6D, 0x8B,
        0xB2, 0x82, 0xAA, 0x7C, 0xB1, 0x72, 0x7E, 0x11, 0x35, 0xEE, 0x18, 0x05,
        0xCE, 0xEF, 0x13, 0xE2, 0xF6, 0xF3, 0xCC, 0xD1, 0x8D, 0x38, 0xD5, 0x33,
        0xFB, 0x95, 0x59, 0x78, 0xCC, 0xBD, 0x93, 0x7E, 0x65, 0xBD, 0xBF, 0x71,
        0x17, 0x6B, 0x60, 0x75, 0xF8, 0xD0, 0x0D, 0x2B, 0xFA, 0xF4, 0xAC, 0xB6,
        0xB9, 0xF8, 0xAE, 0xF1, 0x07, 0x32, 0xD7, 0x6D, 0x77, 0xF2, 0x42, 0x11,
        0x10, 0x61, 0x2E, 0x5C, 0x4F, 0x3D, 0x3A, 0xDD, 0xE7, 0x0A, 0x25, 0xB1,
        0x31, 0x22, 0xC4, 0x92, 0x9D, 0xFA, 0x47, 0xF6, 0xE8, 0x15, 0xED, 0xF8,
        0xEC, 0x14, 0xD4, 0xBC, 0xB2, 0x26, 0xB8, 0x95, 0xAF, 0x39, 0xF5, 0x61,
        0xD4, 0x5E, 0x27, 0xEC, 0x87, 0x8D, 0x86, 0x7B, 0xB8, 0xB3, 0x09, 0xF7,
        0xC0, 0xC9, 0x31, 0xBF, 0xA1, 0x22, 0x24, 0xAD, 0x08, 0xC9, 0xCB, 0xF1,
        0x59, 0x5F, 0x83, 0x20, 0x26, 0xEB, 0x81, 0xE2, 0xF1, 0xF9, 0x35, 0xD8,
        0xE2, 0xA7, 0xBF, 0x10, 0xE5, 0x32, 0xDB, 0x7F, 0xFE, 0x14, 0x23, 0xE1,
        0x38, 0x9C, 0x2F, 0x72, 0x9C, 0x56, 0x44, 0xF2, 0x85, 0xA0, 0xF4, 0x3D,
        0x12, 0x61, 0x4D, 0x00
    };
    BOOST_CHECK_EQUAL(signature, sig);
}

BOOST_AUTO_TEST_CASE(signerXMLTextValidation)
{
    PKCS12Signer signer{"signer1.p12", "signer1"};
    signer.setSignerRoles({"Role1"});
    signer.setSignatureProductionPlaceV2("Tartu", "Street", "Tartumaa", "12345", "Estonia");

    const string invalidControl{"Role\x1B", 5};
    BOOST_CHECK_THROW(signer.setSignerRoles({invalidControl}), Exception);
    BOOST_CHECK_EQUAL(signer.signerRoles(), vector<string>{"Role1"});
    BOOST_CHECK_THROW(signer.setSignatureProductionPlace(
        invalidControl, "Tartumaa", "12345", "Estonia"), Exception);
    BOOST_CHECK_EQUAL(signer.city(), "Tartu");

    const string invalidUTF8{"Street\xED\xA0\x80", 9};
    BOOST_CHECK_THROW(signer.setSignatureProductionPlaceV2(
        "Tartu", invalidUTF8, "Tartumaa", "12345", "Estonia"), Exception);
    BOOST_CHECK_EQUAL(signer.streetAddress(), "Street");

    // Signer metadata is raw UTF-8. XML-looking input is literal text and will
    // be escaped by libxml2 when it is eventually inserted into the document.
    BOOST_CHECK_NO_THROW(signer.setSignerRoles({"&#x1B;"}));
    BOOST_CHECK_EQUAL(signer.signerRoles(), vector<string>{"&#x1B;"});
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(X509CertSuite)
BOOST_AUTO_TEST_CASE(retainsCertificateHandle)
{
    X509Cert original("test.crt");
    X509Cert retained(original.handle());
    BOOST_REQUIRE(retained);
    BOOST_CHECK(retained.handle() == original.handle());
    original = X509Cert();
    BOOST_CHECK_EQUAL(retained, X509Cert("test.crt"));
}

BOOST_AUTO_TEST_CASE(parameters)
{
    PKCS12Signer signer1("signer1.p12", "signer1");
    X509Cert c = signer1.cert();
    BOOST_CHECK_EQUAL(c, signer1.cert());
    BOOST_CHECK_EQUAL(!c, false);
    BOOST_CHECK_EQUAL(c, true);

    BOOST_CHECK_EQUAL(c.serial(), "2");
    BOOST_CHECK_EQUAL(c.subjectName("CN"), "signer1");
    BOOST_CHECK_EQUAL(c.subjectName("C"), "EE");
    BOOST_CHECK_EQUAL(c.issuerName("CN"), "libdigidocpp Inter");
    BOOST_CHECK_EQUAL(c.issuerName("C"), "EE");
    BOOST_CHECK_EQUAL(c.keyUsage(), vector<X509Cert::KeyUsage>{ X509Cert::NonRepudiation});
    BOOST_CHECK_EQUAL(c.isValid(), true);
}

BOOST_AUTO_TEST_CASE(requiresOneDERCertificate)
{
    const X509Cert cert("test.crt");
    vector<unsigned char> der = cert;
    BOOST_REQUIRE(!der.empty());
    BOOST_CHECK_EQUAL(X509Cert(der), cert);

    TemporaryContainer file;
    BOOST_REQUIRE(ofstream(file.path, ios::binary).write(reinterpret_cast<const char*>(der.data()), streamsize(der.size())));
    BOOST_CHECK_EQUAL(X509Cert(file.name(), X509Cert::Der), cert);

    der.push_back(0);
    BOOST_CHECK_EXCEPTION(X509Cert(der, X509Cert::Der), Exception, [](const Exception &e) {
        return e.msg().contains("single DER-encoded X.509 certificate");
    });
    BOOST_CHECK_EQUAL(X509Cert(der.data(), der.size() - 1), cert);
    BOOST_REQUIRE(ofstream(file.path, ios::binary | ios::app).put('\0'));
    BOOST_CHECK_EXCEPTION(X509Cert(file.name(), X509Cert::Der), Exception, [&](const Exception &e) {
        return e.msg().contains("single DER-encoded X.509 certificate") && e.msg().contains(file.name());
    });
}

BOOST_AUTO_TEST_CASE(legacySHA1Certificate)
{
    auto d = Container::openPtr("sha1-cert-ocsp.bdoc");
    BOOST_REQUIRE_EQUAL(d->signatures().size(), 1);
    const auto *signature = d->signatures().front();
    BOOST_CHECK_EQUAL(signature->id(), "S1");
    BOOST_REQUIRE(X509_get0_pubkey(signature->signingCertificate().handle()));
    BOOST_CHECK_EQUAL(X509_get_signature_nid(signature->signingCertificate().handle()), NID_sha1WithRSAEncryption);
    const bool before = TestFixture::allowsSHA1Verification();
    BOOST_CHECK_EQUAL(before, TestFixture::initiallyAllowsSHA1);
    signature->validate();
    BOOST_CHECK_EQUAL(TestFixture::allowsSHA1Verification(), before);
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(X509CryptoSuite)
BOOST_AUTO_TEST_CASE(rejectsTrailingDERData)
{
    auto digest = from_base64("MDEwDQYJYIZIAWUDBAIBBQAEIOOwxEKY/BwUmvv0yJlvuSQnrkHkZJuTTKSVmRt4UrhV");
    BOOST_CHECK_EQUAL(Digest::digestInfoUri(digest), URI_SHA256);
    BOOST_CHECK_EQUAL(Digest::digestInfoDigest(digest), Digest(URI_SHA256).result());
    digest.push_back(0);
    BOOST_CHECK(Digest::digestInfoUri(digest).empty());
    BOOST_CHECK(Digest::digestInfoDigest(digest).empty());

    XMLDocument tsl("EE_T.xml");
    auto properties = tsl/XMLName{"Signature", DSIG_NS}/"Object"/XMLName{"QualifyingProperties", XADES_NS};
    vector<unsigned char> issuer = properties/"SignedProperties"/"SignedSignatureProperties"/
        "SigningCertificateV2"/"Cert"/"IssuerSerialV2";
    const X509Crypto crypto(X509Cert("TSL.crt", X509Cert::Pem));
    BOOST_CHECK(crypto.compareIssuerToDer(issuer));
    issuer.push_back(0);
    BOOST_CHECK(!crypto.compareIssuerToDer(issuer));

    constexpr array<unsigned char, 9> signature{0x30, 6, 2, 1, 1, 2, 1, 2, 0};
    BOOST_CHECK((d2i<d2i_ECDSA_SIG, ECDSA_SIG_free>(signature.data(), signature.size() - 1)));
    BOOST_CHECK((!d2i<d2i_ECDSA_SIG, ECDSA_SIG_free>(signature)));
}

BOOST_AUTO_TEST_CASE(parameters)
{
    BOOST_CHECK_EQUAL(X509Crypto(X509Cert("ca.crt", X509Cert::Pem)).isRSAKey(), true);
    BOOST_CHECK_EQUAL(X509Crypto(X509Cert("unicode.crt", X509Cert::Pem)).isRSAKey(), false);

    X509Cert cert("47101010033.cer", X509Cert::Pem);
    X509Crypto crypto(cert);
    BOOST_CHECK_EQUAL(crypto.compareIssuerToString(cert.issuerName()), 0);
    BOOST_CHECK_EQUAL(crypto.compareIssuerToString("emailAddress=pki@sk.ee,CN=TEST of ESTEID-SK 2015,O=AS Sertifitseerimiskeskus,C=EE"), -1);
    BOOST_CHECK_EQUAL(crypto.compareIssuerToString("emailAddress=pki@sk.ee,CN=TEST of EST\\45ID-SK 2015,O=AS Sertifitseerimiskeskus,C=EE"), -1);
    BOOST_CHECK_EQUAL(crypto.compareIssuerToString(cert.issuerName()+"EE"), -1);

    X509Cert cert1("unicode.crt", X509Cert::Pem);
    BOOST_CHECK_EQUAL(X509Crypto(cert1).compareIssuerToString(cert1.issuerName()), 0);

    X509Crypto test(X509Cert("test.crt", X509Cert::Pem));
    BOOST_CHECK_EQUAL(test.compareIssuerToString("CN=\\\"test\\\""), 0);
    X509Crypto comma(X509Cert("comma.crt", X509Cert::Pem));
    BOOST_CHECK_EQUAL(comma.compareIssuerToString("CN=test\\, comma"), 0);
}

BOOST_AUTO_TEST_CASE(negativeRSAModulus)
{
    // 47101010033.cer encodes the RSA modulus as a negative INTEGER, like the Estonian
    // ID-card certificates issued 2014-2015. OpenSSL 4.0 no longer decodes such keys.
    X509Crypto crypto(X509Cert("47101010033.cer", X509Cert::Pem));
    BOOST_CHECK_EQUAL(crypto.isRSAKey(), OpenSSL_version_num() < 0x40000000L);
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(DocSuite)
using DocTypes = boost::mpl::list<ASiCE>;
BOOST_AUTO_TEST_CASE_TEMPLATE(constructor, Doc, DocTypes)
{
    auto d = Container::createPtr("test." + Doc::EXT);
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 0U);
    BOOST_CHECK_EQUAL(d->signatures().size(), 0U);
    BOOST_CHECK_EQUAL(d->mediaType(), Doc::TYPE);
    BOOST_CHECK_THROW(d->addDataFile("mimetype", "text/plain"), Exception);
    BOOST_CHECK_THROW(d->addDataFile("test.txt", "textplain"), Exception);
    BOOST_CHECK_THROW(d->addDataFile(make_unique<stringstream>(), "folder/test.txt", "text/plain"), Exception);
    BOOST_CHECK_THROW(d->addDataFile("test.txt", "text/plain"), Exception);
    BOOST_CHECK_NO_THROW(d->addDataFile("test1.txt", "text/plain"));
    BOOST_CHECK_THROW(d->addDataFile("test1.txt", "text/plain"), Exception);

    d = Container::openPtr("test." + Doc::EXT);
    if(!d)
       return;
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EQUAL(d->mediaType(), Doc::TYPE);
}

BOOST_AUTO_TEST_CASE(dataFileXMLTextValidation)
{
    constexpr array invalid {
        string_view{"bad\0.txt", 8},
        string_view{"bad\x1B.txt"},
        string_view{"bad\x80.txt"},
        string_view{"bad\xED\xA0\x80.txt"},
        string_view{"bad\xEF\xBF\xBE.txt"},
        string_view{"bad\xEF\xBF\xBF.txt"}
    };
    const auto fileNameError = [](const Exception &e) { return e.msg().contains("document file name"); };
    const auto mediaTypeError = [](const Exception &e) { return e.msg().contains("document media type"); };
    for(string_view extension: {".asice", ".asics"})
    {
        auto d = Container::createPtr(string("xml-datafile").append(extension));
        for(string_view value: invalid)
        {
            const string fileName(value);
            const string mime = string("text/plain;").append(value);
            BOOST_CHECK_EXCEPTION(d->addDataFile(make_unique<stringstream>("data"), fileName, "text/plain"),
                Exception, fileNameError);
            BOOST_CHECK_EXCEPTION(d->addDataFile(fileName, "text/plain"), Exception, fileNameError);
            BOOST_CHECK_EXCEPTION(d->addDataFile(make_unique<stringstream>("data"), "data.txt", mime),
                Exception, mediaTypeError);
            BOOST_CHECK_EXCEPTION(d->addDataFile("test1.txt", mime), Exception, mediaTypeError);
            BOOST_CHECK(d->dataFiles().empty());
        }
    }
}

BOOST_AUTO_TEST_CASE(dataFileXMLTextRoundTrip)
{
    // TAB, LF and CR are legal XML characters and must survive attribute serialization.
    const string fileName = "Jüri & Mari &#x1B;\xC2\x9C\t\n\r.txt";
    const string mime = "text/plain; name=\"a&b\t\n\r\"";
    auto d = Container::createPtr("xml-datafile.asice");
    BOOST_REQUIRE_NO_THROW(d->addDataFile(make_unique<stringstream>("data"), fileName, mime));
    BOOST_REQUIRE_NO_THROW(d->save());
    BOOST_REQUIRE_NO_THROW(d = Container::openPtr("xml-datafile.asice"));
    BOOST_REQUIRE_EQUAL(d->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(d->dataFiles().front()->fileName(), fileName);
    BOOST_CHECK_EQUAL(d->dataFiles().front()->mediaType(), mime);
}

BOOST_AUTO_TEST_CASE(emptyDataFile)
{
    auto d = Container::createPtr("empty-datafile.asice");
    d->addDataFile(make_unique<stringstream>(), "empty.txt", "text/plain");
    d->addDataFile(make_unique<stringstream>("data"), "data.txt", "text/plain");
    for(const DataFile *file: d->dataFiles())
    {
        ostringstream os;
        file->saveAs(os);
        BOOST_CHECK(os.good());
        BOOST_CHECK_EQUAL(os.str().size(), file->fileSize());
    }
}

BOOST_AUTO_TEST_CASE(nullDataFileStream)
{
    auto container = Container::createPtr("null-stream.asice");
    BOOST_CHECK_EXCEPTION(container->addDataFile(unique_ptr<istream>{}, "data.txt", "text/plain"),
        Exception, [](const Exception &e) { return exceptionContains(e, "stream buffer is null"); });
    BOOST_CHECK_EXCEPTION(container->addDataFile(make_unique<istream>(nullptr), "data.txt", "text/plain"),
        Exception, [](const Exception &e) { return exceptionContains(e, "stream buffer is null"); });
    BOOST_CHECK(container->dataFiles().empty());
}

BOOST_AUTO_TEST_CASE(nonSeekableDataFile)
{
    struct NonSeekableBuf: stringbuf
    {
        using stringbuf::stringbuf;
        pos_type seekoff(off_type, ios_base::seekdir, ios_base::openmode) override { return pos_type(off_type(-1)); }
        pos_type seekpos(pos_type, ios_base::openmode) override { return pos_type(off_type(-1)); }
    } buf("data");

    auto d = Container::createPtr("nonseekable-datafile.asice");
    d->addDataFile(make_unique<istream>(&buf), "data.txt", "text/plain");
    ostringstream os;
    d->dataFiles().front()->saveAs(os);
    BOOST_CHECK_EQUAL(os.str(), "data");
    BOOST_CHECK(os.good());

    ostringstream exhausted;
    BOOST_CHECK_THROW(d->dataFiles().front()->saveAs(exhausted), Exception);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(document, Doc, DocTypes)
{
    auto d = Container::createPtr("test." + Doc::EXT);

    BOOST_CHECK_THROW(d->removeDataFile(0U), Exception);

    // Add first Document
    BOOST_CHECK_NO_THROW(d->addDataFile("test1.txt", "text/plain"));
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 1U);
    if(!d->dataFiles().empty())
    {
        const DataFile *doc1 = d->dataFiles().front();
        BOOST_CHECK_EQUAL(doc1->fileName(), "test1.txt");
        BOOST_CHECK_EQUAL(doc1->mediaType(), "text/plain");
    }

    // Add second Document
    BOOST_CHECK_NO_THROW(d->addDataFile("test2.bin", "text/plain"));
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 2U);
    if(!d->dataFiles().empty())
    {
        const DataFile *doc2 = d->dataFiles().back();
        BOOST_CHECK_EQUAL(doc2->fileName(), "test2.bin");
        BOOST_CHECK_EQUAL(doc2->mediaType(), "text/plain");
    }

    // Remove first Document
    BOOST_CHECK_NO_THROW(d->removeDataFile(0U));
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 1U);
    if(!d->dataFiles().empty())
    {
        const DataFile *doc3 = d->dataFiles().front();
        BOOST_CHECK_EQUAL(doc3->fileName(), "test2.bin");
        BOOST_CHECK_EQUAL(doc3->mediaType(), "text/plain");
    }

    // Remove second Document
    BOOST_CHECK_NO_THROW(d->removeDataFile(0U));
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 0U);

    d = Container::openPtr("test." + Doc::EXT);
    const DataFile *data = d->dataFiles().front();
    BOOST_CHECK_NO_THROW(data->saveAs("test1.tmp"));

    BOOST_CHECK_EQUAL(data->calcDigest(URI_SHA1), vector<unsigned char>({
        0x1B, 0xE1, 0x68, 0xFF, 0x83, 0x7F, 0x04, 0x3B, 0xDE, 0x17,
        0xC0, 0x31, 0x43, 0x41, 0xC8, 0x42, 0x71, 0x04, 0x7B, 0x31 }));
    BOOST_CHECK_EQUAL(data->calcDigest(URI_SHA224), vector<unsigned char>({
        0xD7, 0x60, 0x41, 0x11, 0x2E, 0x34, 0x3B, 0x2B, 0xDC, 0x14,
        0xD4, 0x39, 0x34, 0xE5, 0xAE, 0xD7, 0xAB, 0xF9, 0x01, 0x92,
        0xC6, 0x54, 0x3B, 0xDF, 0x2A, 0xE4, 0xF8, 0x1B }));
    BOOST_CHECK_EQUAL(data->calcDigest(URI_SHA256), vector<unsigned char>({
        0xA8, 0x83, 0xDA, 0xFC, 0x48, 0x0D, 0x46, 0x6E, 0xE0, 0x4E,
        0x0D, 0x6D, 0xA9, 0x86, 0xBD, 0x78, 0xEB, 0x1F, 0xDD, 0x21,
        0x78, 0xD0, 0x46, 0x93, 0x72, 0x3D, 0xA3, 0xA8, 0xF9, 0x5D,
        0x42, 0xF4 }));
    BOOST_CHECK_EQUAL(data->calcDigest(URI_SHA384), vector<unsigned char>({
        0x63, 0x7E, 0x2E, 0xDD, 0x55, 0x55, 0x70, 0xED, 0xA9, 0x66,
        0xD9, 0x9D, 0x4E, 0x77, 0xD9, 0xFB, 0xB3, 0xAA, 0xB8, 0x4A,
        0x49, 0x8F, 0xF5, 0x5A, 0xC2, 0x1B, 0x96, 0x3C, 0x1E, 0x05,
        0xC2, 0xAD, 0xDF, 0xB5, 0xC1, 0x5C, 0xD2, 0x07, 0x1E, 0x7E,
        0xDD, 0x47, 0x35, 0x9D, 0x78, 0x79, 0x41, 0xD3 }));
    BOOST_CHECK_EQUAL(data->calcDigest(URI_SHA512), vector<unsigned char>({
        0x79, 0x85, 0x55, 0x83, 0x70, 0xF0, 0xDE, 0x86, 0xA8, 0x64,
        0xE0, 0x05, 0x0A, 0xFD, 0xF4, 0x5D, 0x70, 0x29, 0xB8, 0x79,
        0x8B, 0xCD, 0x72, 0xCD, 0xDB, 0xF7, 0x81, 0x32, 0x9F, 0x99,
        0x38, 0x0E, 0x3F, 0x3B, 0x1A, 0xFD, 0xCA, 0x67, 0x65, 0xD8,
        0x9F, 0xC3, 0x88, 0xB2, 0x13, 0xDF, 0x8F, 0x6A, 0x19, 0x3C,
        0xFC, 0x56, 0xD4, 0xFF, 0x2E, 0xF6, 0xE0, 0xA9, 0x9B, 0xD8,
        0x83, 0xA6, 0xD9, 0x8C }));
    BOOST_CHECK_EQUAL(data->calcDigest(URI_SHA3_224), vector<unsigned char>({
        0x8A, 0x02, 0x0A, 0x4C, 0x68, 0x12, 0x07, 0x36, 0x2D, 0xEA,
        0x91, 0xD5, 0x9F, 0x66, 0x0A, 0x47, 0xA1, 0x83, 0xE1, 0xE3,
        0xD4, 0x88, 0x32, 0x8D, 0xDD, 0x64, 0xA7, 0xE4}));
    BOOST_CHECK_EQUAL(data->calcDigest(URI_SHA3_256), vector<unsigned char>({
        0x85, 0x9A, 0x7A, 0x76, 0x03, 0x02, 0x8D, 0xEE, 0xB3, 0xB6,
        0x62, 0x34, 0xCF, 0xFA, 0x51, 0x91, 0x46, 0x6D, 0x1A, 0x05,
        0x38, 0xE4, 0x49, 0xA1, 0x98, 0x12, 0x27, 0x3B, 0x0D, 0x98,
        0xDC, 0x1C }));
    BOOST_CHECK_EQUAL(data->calcDigest(URI_SHA3_384), vector<unsigned char>({
        0x81, 0xEC, 0x6A, 0x88, 0x5D, 0x9F, 0x59, 0x16, 0x0B, 0x93,
        0x18, 0x55, 0xF3, 0x42, 0x2E, 0x37, 0x07, 0x2C, 0xDA, 0x80,
        0x59, 0xDA, 0xE0, 0x63, 0xEB, 0x64, 0x71, 0x6F, 0xE4, 0xC4,
        0xE9, 0xC0, 0xE7, 0x01, 0xE3, 0xE6, 0x47, 0x13, 0x15, 0xBA,
        0x44, 0x6B, 0xAD, 0x40, 0x31, 0x81, 0x1E, 0x5D }));
    BOOST_CHECK_EQUAL(data->calcDigest(URI_SHA3_512), vector<unsigned char>({
        0x05, 0x05, 0xDA, 0x4C, 0x58, 0x3D, 0x0B, 0xFA, 0x95, 0x69,
        0x2B, 0xF9, 0x84, 0x5A, 0xBF, 0x2A, 0x40, 0xF3, 0x2E, 0x34,
        0xCA, 0xEF, 0x5A, 0xCC, 0x57, 0xBD, 0x30, 0x15, 0xAE, 0xFA,
        0x54, 0x77, 0x78, 0x47, 0xCD, 0xA6, 0x8D, 0x01, 0x7A, 0xCF,
        0xED, 0x63, 0x4F, 0x07, 0x95, 0x7A, 0x5C, 0xE6, 0x01, 0xB2,
        0x3B, 0x1C, 0xC0, 0x40, 0xA9, 0xDE, 0xC5, 0x44, 0x3A, 0x6C,
        0x9F, 0x56, 0xC9, 0x48 }));
}

BOOST_AUTO_TEST_CASE_TEMPLATE(signature, Doc, DocTypes)
{
    auto d = Container::createPtr("test." + Doc::EXT);

    BOOST_CHECK_THROW(d->removeSignature(0U), Exception);

    PKCS12Signer signer1("signer1.p12", "signer1");
    signer1.setProfile("time-stamp");
    BOOST_CHECK_THROW(d->sign(&signer1), Exception);

    // Add first Signature
    BOOST_CHECK_NO_THROW(d->addDataFile("test1.txt", "text/plain"));
    BOOST_CHECK_NO_THROW(d->sign(&signer1));
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
    if(d->signatures().size() == 1)
    {
        BOOST_CHECK_EQUAL(d->signatures().at(0)->signingCertificate(), signer1.cert());
        BOOST_CHECK_NO_THROW(d->signatures().at(0)->validate());
    }
    BOOST_CHECK_NO_THROW(d->save(Doc::EXT + ".tmp"));

    // Signed container cannot add and remove documents
    BOOST_CHECK_THROW(d->addDataFile("test1.txt", "text/plain"), Exception);
    BOOST_CHECK_THROW(d->removeDataFile(0U), Exception);

    // Add second Signature
    PKCS12Signer signer2("signer2.p12", "signer2");
    BOOST_CHECK_NO_THROW(d->sign(&signer2));
    BOOST_CHECK_EQUAL(d->signatures().size(), 2U);
    if(d->signatures().size() == 2)
    {
        BOOST_CHECK_EQUAL(d->signatures().at(1)->signingCertificate(), signer2.cert());
        BOOST_CHECK_NO_THROW(d->signatures().at(1)->validate());
    }
    BOOST_CHECK_NO_THROW(d->save());

    // Remove first Signature
    BOOST_CHECK_NO_THROW(d->removeSignature(0U));
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
    if(d->signatures().size() == 1)
        BOOST_CHECK_EQUAL(d->signatures().at(0)->signingCertificate(), signer2.cert());

    if(d->mediaType() == ASiCE::TYPE)
    {
        PKCS12Signer signer3("signerEC.p12", "signerEC");
        Signature *s3 = nullptr;
        BOOST_CHECK_NO_THROW(s3 = d->sign(&signer3));
        BOOST_CHECK_EQUAL(d->signatures().size(), 2U);
        if(s3)
        {
            BOOST_CHECK_EQUAL(s3->signatureMethod(), "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384");
            BOOST_CHECK_EQUAL(s3->signingCertificate(), signer3.cert());
            BOOST_CHECK_NO_THROW(s3->validate());
        }
        BOOST_CHECK_NO_THROW(d->save());

        // Reload from file and validate
        d = Container::openPtr(Doc::EXT + ".tmp");
        BOOST_CHECK_EQUAL(d->signatures().size(), 2U);
        if(d->signatures().empty())
            return;
        if(s3 = d->signatures().back(); s3)
        {
            BOOST_CHECK_EQUAL(s3->signingCertificate(), signer3.cert());
            BOOST_CHECK_NO_THROW(s3->validate());
        }

        // Remove third Signature
        BOOST_CHECK_NO_THROW(d->removeSignature(1U));
        BOOST_CHECK_EQUAL(d->signatures().size(), 1U);

        // TSA signature
        signer2.setProfile("time-stamp-archive");
        BOOST_CHECK_NO_THROW(s3 = d->sign(&signer2));
        BOOST_CHECK_EQUAL(s3->signingCertificate(), signer2.cert());
        BOOST_CHECK_NO_THROW(s3->validate());
        // Extend TSA
        BOOST_CHECK_NO_THROW(s3->extendSignatureProfile(&signer2));
        BOOST_CHECK_NO_THROW(s3->validate());
        BOOST_CHECK_NO_THROW(d->save(Doc::EXT + "-TSA.tmp"));
        BOOST_CHECK_NO_THROW(d->removeSignature(1U));
        BOOST_CHECK_EQUAL(d->signatures().size(), 1U);

        // Save with no SignatureValue and later add signautre value
        signer2.setProfile("time-stamp");
        d = Container::createPtr(Doc::EXT + ".tmp");
        BOOST_CHECK_NO_THROW(d->addDataFile("test1.txt", "text/plain"));
        Signature *s = nullptr;
        BOOST_CHECK_NO_THROW(s = d->prepareSignature(&signer2));
        vector<unsigned char> signatureValue;
        BOOST_CHECK_NO_THROW(signatureValue = signer2.sign(s->signatureMethod(), s->dataToSign()));
        BOOST_CHECK_NO_THROW(d->save());
        d = Container::openPtr(Doc::EXT + ".tmp");
        s = d->signatures().back();
        BOOST_CHECK_NO_THROW(s->setSignatureValue(signatureValue));
        BOOST_CHECK_NO_THROW(s->extendSignatureProfile(&signer2));
        BOOST_CHECK_NO_THROW(d->save());
        BOOST_CHECK_NO_THROW(s->validate());

        if constexpr (VERSION_CHECK(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR, XMLSEC_VERSION_SUBMINOR) >= VERSION_CHECK(1, 3, 0))
        {
            // RSA PSS tests
            d = Container::createPtr(Doc::EXT + ".tmp");
            BOOST_CHECK_NO_THROW(d->addDataFile("test1.txt", "text/plain"));
            signer1.setMethod("http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1");
            BOOST_CHECK_NO_THROW(s = d->sign(&signer1));
            BOOST_CHECK_NO_THROW(s->validate());
            BOOST_CHECK_EQUAL(s->signatureMethod(), signer1.method());
        }
    }

    // Remove second Signature
    BOOST_CHECK_NO_THROW(d->removeSignature(0U));
    BOOST_CHECK_EQUAL(d->signatures().size(), 0U);
}

BOOST_AUTO_TEST_CASE(archiveTimeStampEmptyReferenceURI)
{
    TemporaryContainer signedContainer;
    fs::remove(signedContainer.path);
    signedContainer.path += ".asice";
    {
        auto d = Container::createPtr(signedContainer.name());
        BOOST_REQUIRE_NO_THROW(d->addDataFile("test1.txt", "text/plain"));
        PKCS12Signer signer("signer2.p12", "signer2");
        signer.setProfile("time-stamp-archive");
        BOOST_REQUIRE_NO_THROW(d->sign(&signer));
        BOOST_REQUIRE_NO_THROW(d->save());
    }

    ZipSerialize original(signedContainer.name(), false);
    constexpr array<string_view, 2> references {R"(URI="test1.txt")", R"(URI="#)"};
    constexpr array<string_view, 2> replacements {"", R"(URI="")"};
    for(string_view reference: references)
    for(string_view replacement: replacements)
    BOOST_TEST_CONTEXT(reference << " -> " << replacement)
    {
        string xml = original.read("META-INF/signatures0.xml");
        size_t pos = xml.find(reference);
        BOOST_REQUIRE_NE(pos, string::npos);
        xml.replace(pos, xml.find('"', pos + 5) + 1 - pos, replacement);

        TemporaryContainer temporary;
        fs::remove(temporary.path);
        temporary.path += ".asice";
        {
            ZipSerialize zip(temporary.name(), true);
            zip.addFile("mimetype", {}, false)(ASiCE::TYPE);
            for(string_view name: original.list())
            {
                if(name == "META-INF/signatures0.xml")
                    zip.addFile(name, {})(xml);
                else if(name != "mimetype")
                    zip.addFile(name, {})(original.read(name).operator string());
            }
        }
        auto d = Container::openPtr(temporary.name());
        BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
        BOOST_CHECK_EXCEPTION(d->signatures().front()->validate(), Exception,
            [](const Exception &e) { return exceptionContains(e, "Archive time-stamp reference URI missing"); });
    }
}

BOOST_AUTO_TEST_CASE(weakDigest)
{
    // ETSI TS 119 312 V2.1.1 Annex D discontinues SHA-224; SHA3-224 is not in any table
    for(const auto *uri: {URI_SHA1, URI_RSA_SHA1, URI_ECDSA_SHA1,
            URI_SHA224, URI_RSA_SHA224, URI_RSA_PSS_SHA224, URI_ECDSA_SHA224,
            URI_SHA3_224, URI_RSA_PSS_SHA3_224})
        BOOST_CHECK_MESSAGE(Digest::isWeakDigest(uri), uri);
    for(const auto *uri: {URI_SHA256, URI_SHA384, URI_SHA512,
            URI_SHA3_256, URI_SHA3_384, URI_SHA3_512,
            URI_RSA_PSS_SHA3_256, URI_ECDSA_SHA3_256, URI_ECDSA_SHA3_384, URI_ECDSA_SHA3_512})
        BOOST_CHECK_MESSAGE(!Digest::isWeakDigest(uri), uri);

    // ETSI TS 119 312 Table 16 defines no ECDSA-SHA3-224 signature suite URI
    const string ecdsaSha3_224 = "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-224";
    BOOST_CHECK_THROW(Digest::toMethod(ecdsaSha3_224), Exception);
    BOOST_CHECK_EQUAL(Digest::toEcUri(URI_SHA3_224), string());
    BOOST_CHECK_EQUAL(Digest::toEcUri(ecdsaSha3_224), string());

    auto d = Container::createPtr("weak.asice");
    BOOST_CHECK_NO_THROW(d->addDataFile("test1.txt", "text/plain"));
    PKCS12Signer signerEC("signerEC.p12", "signerEC");
    signerEC.setMethod(URI_SHA3_224);
    BOOST_CHECK_THROW(d->sign(&signerEC), Exception);
    BOOST_CHECK_EQUAL(d->signatures().size(), 0U);

    PKCS12Signer signer1("signer1.p12", "signer1");
    signer1.setMethod(URI_SHA224);
    Signature *s = nullptr;
    BOOST_REQUIRE_NO_THROW(s = d->sign(&signer1));
    BOOST_CHECK_EQUAL(s->signatureMethod(), URI_RSA_SHA224);
    Signature::Validator validator(s);
    BOOST_CHECK_EQUAL(validator.status(), Signature::Validator::Warning);
    BOOST_REQUIRE_EQUAL(validator.warnings().size(), 1U);
    BOOST_CHECK_EQUAL(validator.warnings().front(), Exception::SignatureDigestWeak);
}

BOOST_AUTO_TEST_CASE_TEMPLATE(files, Doc, DocTypes)
{
    PKCS12Signer signer1("signer1.p12", "signer1");
    for(const string &data : {"0123456789~#%&()=`@{[]}'", "öäüõ", "test%20file", "test file"})
    {
        auto d = Container::createPtr("test." + Doc::EXT);
        const Signature *s1 = nullptr;
        BOOST_CHECK_NO_THROW(d->addDataFile(data + ".txt", "text/plain"));
        BOOST_CHECK_NO_THROW(s1 = d->sign(&signer1));
        if(s1)
            s1->validate();
        d->save(data + Doc::EXT + ".tmp");
        d = Container::openPtr(data + Doc::EXT + ".tmp");
        BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
        if(d->signatures().empty())
            return;
        s1 = d->signatures().front();
        s1->validate();
    }
}

BOOST_AUTO_TEST_CASE_TEMPLATE(signatureParameters, Doc, DocTypes)
{
    auto d = Container::createPtr("test." + Doc::EXT);
    PKCS12Signer signer1("signer1.p12", "signer1");

    signer1.setSignatureProductionPlace("Tartu", "Tartumaa", "12345", "Estonia");

    vector<string> roles{"Role1"};
    signer1.setSignerRoles( roles );

    const Signature *s1 = nullptr;
    BOOST_CHECK_NO_THROW(d->addDataFile("test1.txt", "text/plain"));
    BOOST_CHECK_NO_THROW(d->addDataFile("test2.bin", "text/plain"));
    BOOST_CHECK_NO_THROW(s1 = d->sign(&signer1));
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
    if(s1)
    {
        BOOST_CHECK_NO_THROW(s1->validate());
        BOOST_CHECK_EQUAL(s1->id(), "S0");
        BOOST_CHECK_EQUAL(s1->signingCertificate(), signer1.cert());
        BOOST_CHECK_EQUAL(s1->signerRoles(), roles);
        BOOST_CHECK_EQUAL(s1->city(), "Tartu");
        BOOST_CHECK_EQUAL(s1->stateOrProvince(), "Tartumaa");
        BOOST_CHECK_EQUAL(s1->postalCode(), "12345");
        BOOST_CHECK_EQUAL(s1->countryName(), "Estonia");
        string time_s = util::date::to_string(time(nullptr)).substr(0, 16);
        BOOST_WARN_EQUAL(s1->claimedSigningTime().substr(0, 16), time_s);
        BOOST_WARN_EQUAL(s1->OCSPProducedAt().substr(0, 16), time_s);
        BOOST_CHECK_EQUAL(s1->OCSPCertificate().subjectName("CN"), "libdigidocpp OCSP");
    }

    BOOST_CHECK_NO_THROW(d->save(Doc::EXT + ".tmp")); //Check if reloading and binary files work
    d = Container::openPtr(Doc::EXT + ".tmp");
    if(d->signatures().size() == 1U)
        BOOST_CHECK_NO_THROW(d->signatures().front()->validate());

    PKCS12Signer signer3("signer3.p12", "signer3");
    BOOST_CHECK_THROW(d->sign(&signer3), Exception); // OCSP UNKNOWN
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(ConfSuite)
BOOST_AUTO_TEST_CASE(XmlConfCase) {
    struct UserConfGuard {
        fs::path path = util::File::encodeName(util::File::path(util::File::digidocppPath(), "digidocpp.conf"));
        optional<string> backup;
        UserConfGuard()
        {
            if(ifstream f{path, ios::binary})
                backup.emplace(istreambuf_iterator<char>{f}, istreambuf_iterator<char>{});
        }
        ~UserConfGuard()
        {
            error_code ec;
            if(backup)
                ofstream{path, ios::binary|ios::trunc} << *backup;
            else
                fs::remove(path, ec);
        }
    } guard;

    XmlConfCurrent c("digidocpp.conf", util::File::path(DIGIDOCPPCONF, "conf.xsd"));
    BOOST_CHECK_EQUAL(c.logLevel(), 2);
    BOOST_CHECK_EQUAL(c.logFile(), "digidocpp-test.log");
    BOOST_CHECK_EQUAL(c.digestUri(), URI_SHA512);
    //BOOST_CHECK_EQUAL(c.PKCS11Driver(), PKCS11_MODULE);
    BOOST_CHECK_EQUAL(c.proxyHost(), "host");
    BOOST_CHECK_EQUAL(c.proxyPort(), "port");
    BOOST_CHECK_EQUAL(c.proxyUser(), "user");
    BOOST_CHECK_EQUAL(c.proxyPass(), "pass");
    BOOST_CHECK_EQUAL(c.ocsp("ISSUER NAME"), "http://ocsp.issuer.com");
    BOOST_CHECK_EQUAL(c.verifyServiceUri(), SIVA_URL);
    const string testurl = "https://test.url";
    c.setVerifyServiceUri(testurl);
    BOOST_CHECK_EQUAL(c.verifyServiceUri(), testurl);

    // ts.url.archive is unset in the fixture, so archive time-stamps fall back
    // to the signature TSA, and keep following it when that one is changed.
    BOOST_CHECK_EQUAL(c.TSUrlArchive(), c.TSUrl());
    const string tsurl = "https://test.url/ts";
    c.setTSUrl(tsurl);
    BOOST_CHECK_EQUAL(c.TSUrl(), tsurl);
    BOOST_CHECK_EQUAL(c.TSUrlArchive(), tsurl);

    // Once set, the archive TSA is independent of the signature TSA.
    const string tsarchiveurl = "https://test.url/ts-archive";
    c.setTSUrlArchive(tsarchiveurl);
    BOOST_CHECK_EQUAL(c.TSUrlArchive(), tsarchiveurl);
    BOOST_CHECK_EQUAL(c.TSUrl(), tsurl);
    BOOST_CHECK(c.TSCertsArchive() == c.TSCerts());
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_CASE(tslSequenceNumber)
{
    XMLDocument doc("TSL.xml");
    auto number = doc/"SchemeInformation"/"TSLSequenceNumber";
    BOOST_REQUIRE(bool(number));
    number = " \t+0042 \n"sv;
    TemporaryContainer temporary;
    BOOST_REQUIRE(doc.save(temporary.name()));
    BOOST_CHECK_EQUAL(TSL(temporary.name()).sequenceNumber(), 42ULL);
}

BOOST_AUTO_TEST_SUITE(ZipSerializeSuite)
static_assert(is_invocable_v<ZipSerialize::Write, vector<uint8_t>>);
static_assert(!is_invocable_v<ZipSerialize::Write, vector<uint32_t>>);
static_assert(!is_convertible_v<ZipSerialize::Read, vector<uint32_t>>);

BOOST_AUTO_TEST_CASE(byteBuffer)
{
    TemporaryContainer temporary;
    {
        ZipSerialize zip(temporary.name(), true);
        zip.addFile("data", {})(from_base64<vector<std::byte>>("AP8="));
    }
    ZipSerialize zip(temporary.name(), false);
    vector<std::byte> data = zip.read("data");
    BOOST_REQUIRE_EQUAL(data.size(), 2U);
    BOOST_CHECK(data[0] == std::byte{0});
    BOOST_CHECK(data[1] == std::byte{0xff});
}

BOOST_AUTO_TEST_CASE(usesTemporaryStorageWhenContainerExceedsMemoryLimit)
{
    BOOST_CHECK(useMemoryForDataFile(1, MAX_MEM_FILE));
    BOOST_CHECK(!useMemoryForDataFile(1, uint64_t(MAX_MEM_FILE) + 1));
}

BOOST_AUTO_TEST_CASE(reopensHighlyCompressibleData)
{
    TemporaryContainer temporary;

    const auto path = util::File::decodeName(temporary.path);
    auto container = Container::createPtr(path);
    container->addDataFile(make_unique<istringstream>(string(1500, ' ')), "space_1500.txt", "text/plain");
    container->save();

    auto reopened = Container::openPtr(path);
    BOOST_REQUIRE_EQUAL(reopened->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(reopened->dataFiles().front()->fileName(), "space_1500.txt");
    ostringstream output;
    reopened->dataFiles().front()->saveAs(output);
    const auto content = output.str();
    BOOST_CHECK_EQUAL(content.size(), 1500U);
    BOOST_CHECK(all_of(content.cbegin(), content.cend(), [](char c) { return c == ' '; }));
}

BOOST_AUTO_TEST_CASE(rejectsOversizedEntry)
{
    SyntheticZip zip(1, 1024U*1024*1024 + 1, 1024U*1024*1024 + 1);
    BOOST_CHECK_EXCEPTION(Container::openPtr(zip.name()), Exception, isDecompressionLimit);
}

BOOST_AUTO_TEST_CASE(rejectsOversizedDataFileOnAdd)
{
    struct SizedBuffer: streambuf
    {
        streamoff size;
        explicit SizedBuffer(streamoff size): size(size) {}
        pos_type seekoff(off_type, ios_base::seekdir direction, ios_base::openmode) override
        {
            return direction == ios::end || direction == ios::cur ? pos_type(size) : pos_type(off_type(-1));
        }
    };
    for(uint64_t size: {1ULL << 30, (1ULL << 30) + 1, (1ULL << 32) + 1})
    {
        SizedBuffer buffer{streamoff(size)};
        auto container = Container::createPtr("size-limit.asice");
        if(size == (1ULL << 30))
        {
            BOOST_CHECK_NO_THROW(container->addDataFile(make_unique<istream>(&buffer), "data.txt", "text/plain"));
            BOOST_CHECK_EQUAL(container->dataFiles().size(), 1U);
        }
        else
        {
            BOOST_CHECK_EXCEPTION(container->addDataFile(make_unique<istream>(&buffer), "data.txt", "text/plain"),
                Exception, [](const Exception &e) { return exceptionContains(e, "maximum size of 1 GiB"); });
            BOOST_CHECK(container->dataFiles().empty());
        }
    }
    {
        constexpr streamoff size = 800LL*1024*1024;
        array<SizedBuffer, 3> buffers{SizedBuffer(size), SizedBuffer(size), SizedBuffer(size)};
        auto container = Container::createPtr("total-size-limit.asice");
        container->addDataFile(make_unique<istream>(&buffers[0]), "first.txt", "text/plain");
        container->addDataFile(make_unique<istream>(&buffers[1]), "second.txt", "text/plain");
        BOOST_CHECK_EXCEPTION(container->addDataFile(make_unique<istream>(&buffers[2]), "third.txt", "text/plain"),
            Exception, [](const Exception &e) { return exceptionContains(e, "maximum total size of 2032 MiB"); });
        BOOST_CHECK_EQUAL(container->dataFiles().size(), 2U);
        container->removeDataFile(0);
        BOOST_CHECK_NO_THROW(container->addDataFile(make_unique<istream>(&buffers[2]), "third.txt", "text/plain"));
    }
    for(uint64_t total: {ZipSerialize::MAX_DATA_SIZE, ZipSerialize::MAX_DATA_SIZE + 1, ZipSerialize::MAX_TOTAL_SIZE})
    {
        array<SizedBuffer, 2> buffers{SizedBuffer(1LL << 30), SizedBuffer(streamoff(total - (1ULL << 30)))};
        auto container = Container::createPtr("metadata-reserve.asice");
        container->addDataFile(make_unique<istream>(&buffers[0]), "first.txt", "text/plain");
        if(total == ZipSerialize::MAX_DATA_SIZE)
        {
            BOOST_CHECK_NO_THROW(container->addDataFile(make_unique<istream>(&buffers[1]), "second.txt", "text/plain"));
            BOOST_CHECK_EQUAL(container->dataFiles().size(), 2U);
        }
        else
        {
            BOOST_CHECK_EXCEPTION(container->addDataFile(make_unique<istream>(&buffers[1]), "second.txt", "text/plain"),
                Exception, [](const Exception &e) { return exceptionContains(e, "maximum total size of 2032 MiB"); });
            BOOST_CHECK_EQUAL(container->dataFiles().size(), 1U);
        }
    }
}

BOOST_AUTO_TEST_CASE(rejectsOversizedContainer)
{
    SyntheticZip zip(3, 800U*1024*1024, 800U*1024*1024);
    BOOST_CHECK_EXCEPTION(Container::openPtr(zip.name()), Exception, isDecompressionLimit);
}

BOOST_AUTO_TEST_CASE(rejectsTooManyEntries)
{
    SyntheticZip zip(2001, 0, 0);
    BOOST_CHECK_EXCEPTION(Container::openPtr(zip.name()), Exception, isEntryCountLimit);
}

BOOST_AUTO_TEST_CASE(rejectsTooManyDataFilesOnOpen)
{
    SyntheticZip zip(1003, 0, 0, true); // 1001 data files, mimetype and manifest
    BOOST_CHECK_EXCEPTION(Container::openPtr(zip.name()), Exception, isDataFileCountLimit);
}

BOOST_AUTO_TEST_CASE(reopensMaximumDataFileCountWithSignatures)
{
    TemporaryContainer temporary;
    auto container = Container::createPtr(temporary.name());
    for(size_t i = 0; i < 1000; ++i)
        container->addDataFile(make_unique<istringstream>("data"), "file-" + to_string(i), "text/plain");
    container->save();
    BOOST_CHECK_EQUAL(Container::openPtr(temporary.name())->dataFiles().size(), 1000U);

    const auto before = fs::file_size(temporary.path);
    BOOST_CHECK_EXCEPTION(container->addDataFile(make_unique<istringstream>("extra"), "extra.txt", "text/plain"),
        Exception, isDataFileCountLimit);
    BOOST_CHECK_EQUAL(fs::file_size(temporary.path), before);
    BOOST_CHECK_EQUAL(container->dataFiles().size(), 1000U);

    PKCS12Signer signer("signer1.p12", "signer1");
    // Create signatures locally; this test exercises ZIP round-tripping without OCSP/TSA requests.
    signer.setProfile("BES");
    for(size_t i = 0; i < 3; ++i)
    {
        auto *signature = container->prepareSignature(&signer);
        signature->setSignatureValue(signer.sign(signature->signatureMethod(), signature->dataToSign()));
    }
    container->save();
    auto reopened = Container::openPtr(temporary.name());
    BOOST_REQUIRE_EQUAL(reopened->dataFiles().size(), 1000U);
    BOOST_REQUIRE_EQUAL(reopened->signatures().size(), 3U);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(FileUtilSuite)
static_assert(util::File::fileName("/dir/file.txt") == "file.txt");
static_assert(util::File::fileName(R"(C:\dir\file.txt)") == "file.txt");
static_assert(util::File::fileName("file.txt") == "file.txt");
static_assert(util::File::fileName("").empty());
static_assert(util::File::directory("/dir/file.txt") == "/dir");
static_assert(util::File::directory(R"(C:\dir\file.txt)") == R"(C:\dir)");
static_assert(util::File::directory("file.txt").empty());
static_assert(util::File::directory("").empty());

BOOST_AUTO_TEST_CASE(ToUriPathEscapesSingleDigitBytes)
{
    const string fileName = "file\n\t.txt";
    const string uriPath = util::File::toUriPath(fileName);

    BOOST_CHECK_EQUAL(uriPath, "file%0A%09.txt");
    BOOST_CHECK_EQUAL(util::File::fromUriPath(uriPath), fileName);
}

BOOST_AUTO_TEST_CASE(FromUriPathConvertsAsciiEncodingToCharacters)
{
    const string asciiEncodedStr = "%3dtest%20%40";
    const string expectedDecodedStr = "=test @";

    string result = util::File::fromUriPath(asciiEncodedStr);

    BOOST_CHECK_EQUAL(expectedDecodedStr, result);
}

BOOST_AUTO_TEST_CASE(FromUriPathDoesNotConvertIncompleteAsciiCode)
{
    const string asciiEncodedStr = "%3dtest%20%4";
    const string expectedDecodedStr = "=test %4";

    string result = util::File::fromUriPath(asciiEncodedStr);

    BOOST_CHECK_EQUAL(expectedDecodedStr, result);
}

BOOST_AUTO_TEST_CASE(FromUriPathPreservesTrailingPercentageSign)
{
    const string asciiEncodedStr = "%3dtest%20%";
    const string expectedDecodedStr = "=test %";

    string result = util::File::fromUriPath(asciiEncodedStr);

    BOOST_CHECK_EQUAL(expectedDecodedStr, result);
}

BOOST_AUTO_TEST_CASE(FromUriPathPreservesInvalidEscape)
{
    BOOST_CHECK_EQUAL(util::File::fromUriPath("file%A.txt"), "file%A.txt");
}

BOOST_AUTO_TEST_CASE(FromUriPathRejectsEncodedNul)
{
    BOOST_CHECK_EXCEPTION(util::File::fromUriPath("test1.txt%00x"), Exception, [](const Exception &e) {
        return e.msg().contains("encoded NUL character");
    });
}

BOOST_AUTO_TEST_CASE(HexToBinConvertsHexEncodedStringToBinaryData)
{
    const string asciiEncodedStr = "3031323334";
    const vector<unsigned char> expectedDecodedData { '0', '1', '2', '3', '4' };

    auto result = util::File::hexToBin(asciiEncodedStr);

    BOOST_CHECK_EQUAL(expectedDecodedData, result);
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(DDocSuite)
BOOST_AUTO_TEST_CASE(rejectsDataFileNamesWithPaths)
{
    // Refusing online validation makes an accepted DDoc fail before any request is sent
    struct OfflineCB final: public ContainerOpenCB {
        bool validateOnline() const final { return false; }
    } cb;
    const auto open = [&cb](string_view fileName) {
        TemporaryContainer ddoc;
        fs::remove(ddoc.path);
        ddoc.path += ".ddoc";
        ofstream(ddoc.path) << R"(<?xml version="1.0" encoding="UTF-8"?>)"
            R"(<SignedDoc format="DIGIDOC-XML" version="1.3" xmlns="http://www.sk.ee/DigiDoc/v1.3.0#">)"
            R"(<DataFile ContentType="EMBEDDED_BASE64" Filename=")" << fileName
            << R"(" Id="D0" MimeType="text/plain" Size="4">ZGF0YQ==</DataFile></SignedDoc>)";
        return Container::openPtr(ddoc.name(), &cb);
    };

    BOOST_CHECK_EXCEPTION(open("test.txt"), Exception, [](const Exception &e) {
        return e.msg() == "Online validation disabled";
    });
    constexpr array<string_view, 6> invalid {"", ".", "..", "../test.txt", "folder/test.txt", R"(folder\test.txt)"};
    for(string_view fileName: invalid)
    {
        BOOST_TEST_CONTEXT(fileName)
            BOOST_CHECK_EXCEPTION(open(fileName), Exception, [](const Exception &e) {
                return exceptionContains(e, "cannot contain directory path");
            });
    }
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(ASiCETestSuite)
BOOST_AUTO_TEST_CASE(siva_data_file_limit_is_checked_before_online_validation)
{
    struct OfflineCB final: public ContainerOpenCB {
        bool validateOnline() const final { return false; }
    } cb;

    for(size_t count: {1000U, 1001U})
    {
        vector<test::Entry> entries{{"mimetype", ASiCE::TYPE},
            {"META-INF/signature.p7s", "signature"}, {"META-INF/", ""}, {"folder/", ""}};
        entries.reserve(entries.size() + count);
        for(size_t i = 0; i < count; ++i)
            entries.push_back({"file-" + to_string(i), "data"});
        test::Fixture zip{span<const test::Entry>(entries)};
        fs::remove(zip.path);
        zip.path += ".asice";
        if(count > 1000)
            BOOST_CHECK_EXCEPTION(Container::openPtr(zip.save(), &cb), Exception, isDataFileCountLimit);
        else
            BOOST_CHECK_EXCEPTION(Container::openPtr(zip.save(), &cb), Exception, [](const Exception &e) {
                return e.msg() == "Online validation disabled";
            });
    }
}

BOOST_AUTO_TEST_CASE(only_cades_signature_names_route_to_siva)
{
    // Refusing online validation makes a SiVa-routed open fail before any request is sent
    struct OfflineCB final: public ContainerOpenCB {
        bool validateOnline() const final { return false; }
    } cb;

    // META-INF/file.p7s is not a CAdES signature, so the XAdES container is opened locally
    auto d = Container::openPtr("xades-unrelated-p7s.asice", &cb);
    BOOST_REQUIRE(d);
    BOOST_CHECK_EQUAL(d->mediaType(), ASiCE::TYPE);
    BOOST_REQUIRE_EQUAL(d->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(d->dataFiles().front()->fileName(), "test1.txt");
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);

    BOOST_CHECK_EXCEPTION(Container::openPtr("xades-signature-p7s.asice", &cb), Exception, [](const Exception &e) {
        return e.msg() == "Online validation disabled";
    });

    // Only a container whose first entry is mimetype is sent to SiVa; a misplaced one is opened locally and rejected
    vector<digidoc::test::Entry> entries;
    for(auto &[name, content]: digidoc::test::readEntries("xades-signature-p7s.asice"))
    {
        const bool compressed = name != "mimetype";
        entries.push_back({std::move(name), std::move(content), compressed});
    }
    BOOST_REQUIRE_EQUAL(entries.front().name, "mimetype");
    rotate(entries.begin(), next(entries.begin()), entries.end());
    digidoc::test::Fixture fixture(entries);
    fs::remove(fixture.path);
    fixture.path += ".asice";
    BOOST_CHECK_EXCEPTION(Container::openPtr(fixture.save(), &cb), Exception, [](const Exception &e) {
        return exceptionContains(e, "required mimetype not found") && !exceptionContains(e, "Online validation disabled");
    });
}

BOOST_AUTO_TEST_CASE(local_file_hidden_in_mimetype_entry_is_rejected)
{
    // A deflated mimetype whose declared compressed size also covers a hidden local
    // entry is caught when the mimetype is read for its media type.
    BOOST_CHECK_THROW(Container::openPtr("asice-mimetype-carrier.asice"), Exception);
}

BOOST_AUTO_TEST_CASE(local_file_hidden_in_meta_entry_is_rejected)
{
    // META-INF/extra.xml declares a compressed size that also covers a hidden local
    // entry a streaming reader would expose; opening must read it and reject it.
    BOOST_CHECK_THROW(Container::openPtr("asice-hidden-in-meta.asice"), Exception);
    // The same container without the hidden bytes opens normally.
    auto d = Container::openPtr("asice-extra-meta.asice");
    BOOST_REQUIRE(d);
    BOOST_REQUIRE_EQUAL(d->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(d->dataFiles().front()->fileName(), "test1.txt");
}

BOOST_AUTO_TEST_CASE(empty_supplemental_certificates_do_not_break_validation)
{
    for(const char *file: {"keyinfo-empty-cert.asice",
            "certvalues-empty-cert.asice",
            "keyinfo-whitespace-cert.asice"})
    {
        BOOST_TEST_CONTEXT(file)
        {
            auto d = Container::openPtr(file);
            BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
            try {
                d->signatures().front()->validate();
            } catch(const Exception &e) {
                // These fixtures use a TSA not trusted by the test TSL. No signer
                // or OCSP validation failures may accompany that independent error.
                BOOST_REQUIRE_EQUAL(e.causes().size(), 1U);
                BOOST_CHECK_EQUAL(e.causes().front().code(), Exception::CertificateUnknown);
                BOOST_CHECK_EQUAL(fs::path(e.causes().front().file()).filename().string(), "TS.cpp");
            }
            BOOST_CHECK(d->signatures().front()->OCSPCertificate());
        }
    }
}

BOOST_AUTO_TEST_CASE(key_substitution_detected)
{
    auto d = Container::openPtr("forged_lt.asice");
    BOOST_REQUIRE(d && !d->signatures().empty());
    // signingCertificate() must still return signer2 (the "impersonated" cert)
    BOOST_CHECK_EQUAL(d->signatures().at(0)->signingCertificate().subjectName("CN"), "MÖLDER,HUGO MARTIN,38910239121");
    BOOST_CHECK_THROW(d->signatures().at(0)->validate(), Exception);
}

BOOST_AUTO_TEST_CASE(signer_certificate_is_the_one_checked_for_trust)
{
    // KeyInfo: empty certificate and the trusted signer, then a re-signed copy with another CN and the same key
    auto d = Container::openPtr("keyinfo-split-signer.asice");
    BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
    const Signature *s = d->signatures().front();
    BOOST_CHECK_EQUAL(s->signingCertificate().subjectName("CN"), "FORGED,SIGNER,38001085718");
    // The fixture's untrusted TSA is reported as well; the copy must fail on its own chain
    BOOST_CHECK_EXCEPTION(s->validate(), Exception, [](const Exception &e) {
        const auto causes = e.causes();
        return any_of(causes.cbegin(), causes.cend(), [](const Exception &cause) {
            return cause.code() == Exception::CertificateIssuerMissing;
        });
    });
}

BOOST_AUTO_TEST_CASE(manifest_data_file_paths_are_supported)
{
    auto d = Container::openPtr("asice-path.asice");
    BOOST_REQUIRE_EQUAL(d->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(d->dataFiles().front()->fileName(), "folder/test1.txt");
}

BOOST_AUTO_TEST_CASE(manifest_data_file_relative_paths_are_rejected)
{
    BOOST_CHECK_THROW(Container::openPtr("asice-relative.asice"), Exception);
}

BOOST_AUTO_TEST_CASE(manifest_data_file_dot_and_empty_paths_are_rejected)
{
    BOOST_CHECK_THROW(Container::openPtr("dot.asice"), Exception);
    BOOST_CHECK_THROW(Container::openPtr("pt-empty.asice"), Exception);
}

BOOST_AUTO_TEST_CASE(signature_must_cover_every_data_file)
{
    // B-level fixtures signed with signer1, so LT validation always reports this cause as well
    constexpr string_view missingLT = "UnsignedProperties block 'UnsignedSignatureProperties' is missing.";

    // SignedInfo references only the SignedProperties
    for(const char *file: {"unbound-signature.asice", "unbound-signature.adoc"})
    {
        BOOST_TEST_CONTEXT(file)
        {
            auto d = Container::openPtr(file);
            BOOST_REQUIRE_EQUAL(d->dataFiles().size(), 1U);
            BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
            try {
                d->signatures().front()->validate();
                BOOST_ERROR("Signature validated without covering the data file");
            } catch(const Exception &e) {
                BOOST_REQUIRE_EQUAL(e.causes().size(), 2U);
                BOOST_CHECK_EQUAL(e.causes().front().msg(), "Manifest datafile not listed in signature references unsigned.txt");
                BOOST_CHECK_EQUAL(e.causes().back().msg(), missingLT);
            }
        }
    }

    // ADoc 1.0 has no DataObjectFormat elements and may sign META-INF metadata files
    auto d = Container::openPtr("adoc-no-dataobjectformat.adoc");
    BOOST_REQUIRE_EQUAL(d->dataFiles().size(), 1U);
    BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
    try {
        d->signatures().front()->validate();
        BOOST_ERROR("B-level signature validated");
    } catch(const Exception &e) {
        BOOST_REQUIRE_EQUAL(e.causes().size(), 1U);
        BOOST_CHECK_EQUAL(e.causes().front().msg(), missingLT);
    }
}

BOOST_AUTO_TEST_CASE(signature_covers_many_and_empty_data_files)
{
    PKCS12Signer signer("signer1.p12", "signer1");
    signer.setProfile("BES");
    for(auto [count, content]: {pair<size_t, const char*>{20, "data"}, pair<size_t, const char*>{1, ""}})
    BOOST_TEST_CONTEXT(count)
    {
        TemporaryContainer temporary;
        auto d = Container::createPtr(temporary.name());
        for(size_t i = 0; i < count; ++i)
            d->addDataFile(make_unique<istringstream>(content), "file-" + to_string(i), "text/plain");
        auto *signature = d->prepareSignature(&signer);
        signature->setSignatureValue(signer.sign(signature->signatureMethod(), signature->dataToSign()));
        // The B-level signature fails only for its missing LT properties
        BOOST_CHECK_EXCEPTION(signature->validate(), Exception, [](const Exception &e) {
            const auto causes = e.causes();
            return causes.size() == 1 && causes.front().msg() == "UnsignedProperties block 'UnsignedSignatureProperties' is missing.";
        });
    }
}

BOOST_AUTO_TEST_CASE(FileSchemeReferenceURI)
{
    // The URI names an existing file on disk, but only container files may be read
    TemporaryContainer temporary;
    copyZip("adoc-no-dataobjectformat.adoc", temporary.name(), [](string_view name, string &data) {
        constexpr string_view uri = R"(URI="test1.txt")";
        if(name != "META-INF/signatures0.xml")
            return;
        const auto pos = data.find(uri);
        BOOST_REQUIRE(pos != string::npos);
        // A Windows path starts with a drive letter and needs a third slash
        data.replace(pos, uri.size(), string(R"(URI="file://)")
            .append(DATA_DIR[0] == '/' ? "" : "/").append(DATA_DIR R"(/signer1.p12")"));
    });
    auto d = Container::openPtr(temporary.name());
    BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EXCEPTION(d->signatures().front()->validate(), Exception, [](const Exception &e) {
        return exceptionContains(e, "Failed to locate file");
    });
}

BOOST_AUTO_TEST_CASE(LeadingSlashReferenceURI)
{
    // URI="/test1.txt" is not a container-relative reference, so it does not match test1.txt
    auto d = Container::openPtr("test-leading-slash-uri.asice");
    BOOST_REQUIRE_EQUAL(d->dataFiles().size(), 1U);
    BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EQUAL(d->dataFiles().front()->fileName(), "test1.txt");
    BOOST_CHECK_EXCEPTION(d->signatures().front()->validate(), Exception, [](const Exception &e) {
        return exceptionContains(e, "Manifest datafile not listed in signature references test1.txt");
    });
}

BOOST_AUTO_TEST_CASE(adoc_ocsp_requires_trusted_time_stamped_signature)
{
    test::Listener server(true);
    atomic<int> connections {0};
    jthread acceptor([&](const stop_token &token) {
        test::ThreadCleanup cleanup;
        // Never answer; close only long after the client should have timed out
        vector<pair<unique_free_d<BIO_free_all>, chrono::steady_clock::time_point>> clients;
        while(!token.stop_requested())
        {
            if(BIO_do_accept(server.bio.get()) > 0)
            {
                ++connections;
                clients.emplace_back(BIO_pop(server.bio.get()), chrono::steady_clock::now());
            }
            else
                this_thread::sleep_for(10ms);
            erase_if(clients, [](const auto &client) { return chrono::steady_clock::now() - client.second > 20s; });
        }
    });

    // Send every OCSP request to the listener
    struct OCSPConfig: TestConfig
    {
        OCSPConfig(string &&tsl, string &&path, string url)
            : TestConfig(std::move(tsl), std::move(path)), url(std::move(url)) {}
        string ocsp(const string &/*issuer*/) const final { return url; }
        string url;
    };
    test::ConfScope<OCSPConfig> conf(server.url());

    // Names the TSL-listed inter.crt as issuer without being signed by it
    X509Cert inter("inter.crt");
    auto key = make_unique_ptr<EVP_PKEY_free>(EVP_RSA_gen(2048));
    auto cert = make_unique_ptr<X509_free>(X509_new());
    BOOST_REQUIRE(key && cert);
    X509_set_version(cert.get(), X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
    X509_set_issuer_name(cert.get(), X509_get_subject_name(inter.handle()));
    auto subject = make_unique_ptr<X509_NAME_free>(X509_NAME_new());
    X509_NAME_add_entry_by_txt(subject.get(), "CN", MBSTRING_UTF8, (const unsigned char*)"Untrusted signer", -1, -1, 0);
    X509_set_subject_name(cert.get(), subject.get());
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), -20L * 365 * 24 * 3600);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 20L * 365 * 24 * 3600);
    X509_set_pubkey(cert.get(), key.get());
    X509V3_CTX ctx {};
    X509V3_set_ctx(&ctx, cert.get(), cert.get(), nullptr, nullptr, 0);
    auto keyUsage = make_unique_ptr<X509_EXTENSION_free>(
        X509V3_EXT_conf_nid(nullptr, &ctx, NID_key_usage, "critical,nonRepudiation"));
    BOOST_REQUIRE(keyUsage && X509_add_ext(cert.get(), keyUsage.get(), -1));
    BOOST_REQUIRE_GT(X509_sign(cert.get(), key.get(), EVP_sha256()), 0);
    const vector<unsigned char> untrusted = i2d<i2d_X509>(cert);
    const vector<unsigned char> trusted = i2d<i2d_X509>(PKCS12Signer("signer1.p12", "signer1").cert().handle());

    // ADoc built from tsl.asice without revocation values, so opening it may request OCSP
    constexpr string_view ADOC = "application/vnd.lt.archyvai.adoc-2008";
    ZipSerialize original("tsl.asice", false);
    const string signatures = original.read("META-INF/signatures0.xml");
    const string data = original.read("test.txt");
    string manifest = original.read("META-INF/manifest.xml");
    size_t pos = manifest.find(ASiCE::TYPE);
    BOOST_REQUIRE(pos != string::npos);
    manifest.replace(pos, ASiCE::TYPE.size(), ADOC);

    auto requests = [&](const vector<unsigned char> &signer, bool timestamp) {
        string signature = signatures;
        auto replace = [&signature](string_view begin, string_view end, string_view value) {
            size_t from = signature.find(begin);
            size_t to = signature.find(end, from);
            BOOST_REQUIRE(from != string::npos && to != string::npos);
            signature.replace(from, to + end.size() - from, value);
        };
        string base64(4 * ((signer.size() + 2) / 3), 0);
        base64.resize(size_t(EVP_EncodeBlock((unsigned char*)base64.data(), signer.data(), int(signer.size()))));
        replace("<ds:X509Certificate>", "</ds:X509Certificate>", "<ds:X509Certificate>" + base64 + "</ds:X509Certificate>");
        replace("<xades:RevocationValues", "</xades:RevocationValues>", {});
        if(!timestamp)
            replace("<xades:SignatureTimeStamp", "</xades:SignatureTimeStamp>", {});

        TemporaryContainer temporary;
        fs::remove(temporary.path);
        temporary.path += ".adoc";
        {
            ZipSerialize zip(temporary.name(), true);
            zip.addFile("mimetype", {}, false)(ADOC);
            zip.addFile("test.txt", {})(data);
            zip.addFile("META-INF/manifest.xml", {})(manifest);
            zip.addFile("META-INF/signatures0.xml", {})(signature);
        }
        const int before = connections;
        auto d = Container::openPtr(temporary.name());
        BOOST_REQUIRE(d);
        BOOST_CHECK_EQUAL(d->mediaType(), ADOC);
        BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
        return connections - before;
    };
    BOOST_CHECK_EQUAL(requests(untrusted, true), 0);
    BOOST_CHECK_EQUAL(requests(trusted, false), 0);
    const auto start = chrono::steady_clock::now();
    BOOST_CHECK_EQUAL(requests(trusted, true), 1);
    BOOST_CHECK_LT(chrono::duration_cast<chrono::seconds>(chrono::steady_clock::now() - start).count(), 15);
}

BOOST_AUTO_TEST_CASE(ReferenceURIWithEncodedNul)
{
    // URI="test1.txt%00x": xmlsec would digest test1.txt, so the decoded NUL must be rejected
    auto d = Container::openPtr("test-nul-uri.asice");
    BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EXCEPTION(d->signatures().front()->validate(), Exception, [](const Exception &e) {
        return exceptionContains(e, "encoded NUL character");
    });
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(ASiCSTestSuite)
namespace
{
vector<digidoc::test::Entry> asicsEntries(bool xades)
{
    vector<digidoc::test::Entry> result{{"mimetype", ASiCS::TYPE}};
    for(auto &[name, content]: digidoc::test::readEntries(xades ? "asice-extra-meta.asice" : "test.asics"))
    {
        if(name == "mimetype")
            continue;
        if(xades && name.starts_with("META-INF/"))
        {
            if(name.contains("signatures") && name.ends_with(".xml"))
                result.push_back({"META-INF/signatures.xml", std::move(content), true});
        }
        else
            result.push_back({std::move(name), std::move(content), true});
    }
    return result;
}

void checkASiCS(const string &path)
{
    auto container = Container::openPtr(path);
    BOOST_REQUIRE(container);
    BOOST_CHECK_EQUAL(container->mediaType(), ASiCS::TYPE);
    BOOST_CHECK_EQUAL(container->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(container->signatures().size(), 1U);
}
}

BOOST_AUTO_TEST_CASE(readsLateMimetype)
{
    for(bool xades: {false, true})
    {
        auto entries = asicsEntries(xades);
        rotate(entries.begin(), next(entries.begin()), entries.end());
        entries.back().compressed = true;
        entries.back().descriptor = true;
        // Without a leading mimetype, only the extension identifies ASiC-S.
        const auto asics = [](digidoc::test::Fixture &fixture) {
            fs::remove(fixture.path);
            fixture.path += ".asics";
        };
        digidoc::test::Fixture fixture(entries);
        asics(fixture);
        checkASiCS(fixture.save());
        fixture.hideLocalFile(entries.size() - 1);
        BOOST_CHECK_THROW(Container::openPtr(fixture.save()), Exception);

        entries.pop_back();
        digidoc::test::Fixture withoutMimetype(entries);
        asics(withoutMimetype);
        checkASiCS(withoutMimetype.save());
    }
}

BOOST_AUTO_TEST_CASE(rejectsCAdESSignatureNotSentToSiVa)
{
    struct OfflineCB final: public ContainerOpenCB {
        bool validateOnline() const final { return false; }
    } cb;
    const auto check = [&cb](const vector<digidoc::test::Entry> &entries, string_view extension, string_view message) {
        digidoc::test::Fixture fixture(entries);
        fs::remove(fixture.path);
        fixture.path += extension;
        BOOST_CHECK_EXCEPTION(Container::openPtr(fixture.save(), &cb), Exception, [message](const Exception &e) {
            return exceptionContains(e, message);
        });
    };
    constexpr string_view rejected = "can not be validated locally";
    for(bool xades: {false, true})
        BOOST_TEST_CONTEXT("xades " << xades)
        {
            auto entries = asicsEntries(xades);
            entries.push_back({"META-INF/signature.p7s", "CAdES"});
            check(entries, ".asics", "Online validation disabled");
            // SiVa is selected by extension, so other names are opened locally
            check(entries, ".zip", rejected);

            rotate(entries.begin(), next(entries.begin()), entries.end());
            check(entries, ".asics", rejected);
            entries.pop_back();
            check(entries, ".asics", rejected);
        }

    // Without another signature the error must still name the CAdES signature
    check({{"test.txt", "data"}, {"META-INF/signature.p7s", "CAdES"}}, ".asics", rejected);
}

BOOST_AUTO_TEST_CASE(readsIgnoredMetadata)
{
    for(bool xades: {false, true})
        for(const char *name: {"META-INF/extra.xml", "META-INF/"})
        {
            auto entries = asicsEntries(xades);
            entries.push_back({name, "", true, true});
            digidoc::test::Fixture fixture(entries);
            checkASiCS(fixture.save());
            fixture.hideLocalFile(entries.size() - 1);
            BOOST_CHECK_THROW(Container::openPtr(fixture.save()), Exception);
        }
}

BOOST_AUTO_TEST_CASE(checksIgnoredMetadataCRC)
{
    for(bool xades: {false, true})
    {
        auto entries = asicsEntries(xades);
        entries.push_back({"META-INF/extra.xml", ""});
        digidoc::test::Fixture fixture(entries);
        checkASiCS(fixture.save());
        fixture.patch(fixture.local.back() + 14, 1, 4);
        fixture.patch(fixture.central.back() + 16, 1, 4);
        BOOST_CHECK_THROW(Container::openPtr(fixture.save()), Exception);
    }
}

BOOST_AUTO_TEST_CASE(OpenValidASiCSContainer)
{
    auto d = Container::openPtr("test.asics");
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EQUAL(d->mediaType(), ASiCS::TYPE);

    const DataFile *doc = d->dataFiles().front();
    BOOST_CHECK_EQUAL(doc->fileName(), "test1.txt");

    if(const auto *ts = d->signatures().front())
    {
        BOOST_CHECK_NO_THROW(ts->validate());
        BOOST_CHECK_EQUAL("8766262679921277358", ts->id()); // Serial number: 0x79A805763478B9AE
        BOOST_CHECK_EQUAL("2016-11-02T11:07:45Z", ts->TimeStampTime());
        BOOST_CHECK_EQUAL("DEMO of SK TSA 2014", ts->TimeStampCertificate().subjectName("CN"));
    }
}

BOOST_AUTO_TEST_CASE(OpenValidASiCSContainerWithOtherMeta)
{
    auto d = Container::openPtr("test-meta.asics");
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EQUAL(d->mediaType(), ASiCS::TYPE);

    const DataFile *doc = d->dataFiles().front();
    BOOST_CHECK_EQUAL(doc->fileName(), "test1.txt");

    const auto ts = d->signatures().front();
    BOOST_CHECK_NO_THROW(ts->validate());
}

BOOST_AUTO_TEST_CASE(OpenCMSTimeStampASiCSContainer)
{
    // The token is pkcs7-signedData carrying id-smime-ct-TSTInfo, which d2i_PKCS7
    // rejects, so TS falls back to the CMS path where the message imprint is
    // compared by hand rather than by TS_RESP_verify_token. The same token over
    // matching and forged content pins both directions of that comparison.
    auto d = Container::openPtr("ASICS-test-match.asics");
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EQUAL(d->mediaType(), ASiCS::TYPE);
    BOOST_CHECK_EQUAL(d->dataFiles().front()->fileName(), "valid-bdoc-tm.bdoc");
    BOOST_CHECK_NO_THROW(d->signatures().front()->validate());

    auto forged = Container::openPtr("CMS-imprint-mismatch.asics");
    BOOST_CHECK_EQUAL(forged->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(forged->signatures().size(), 1U);
    BOOST_CHECK_EQUAL(forged->dataFiles().front()->fileName(), "forged-document.txt");
    BOOST_CHECK_THROW(forged->signatures().front()->validate(), Exception);
}

BOOST_AUTO_TEST_CASE(rejectsTrailingTimeStampData)
{
    for(const char *file: {"test.asics", "ASICS-test-match.asics"})
    BOOST_TEST_CONTEXT(file)
    {
        TemporaryContainer temporary;
        copyZip(file, temporary.name(), appendToTimeStampToken);
        auto d = Container::openPtr(temporary.name());
        BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
        BOOST_CHECK_THROW(d->signatures().front()->validate(), Exception);
    }
}

BOOST_AUTO_TEST_CASE(rejectsTrailingTSAResponseData)
{
    auto d = Container::createPtr("trailing.asics");
    d->addDataFile("test1.txt", "text/plain");
    PKCS12Signer signer("signer1.p12", "signer1");
    signer.setProfile("TimeStampToken");
    const auto url = TestConfig::tsaUrl;
    TestConfig::tsaUrl += "-trailing";
    BOOST_CHECK_EXCEPTION(d->sign(&signer), Exception, [](const Exception &e) {
        return exceptionContains(e, "Failed to parse TS response");
    });
    TestConfig::tsaUrl = url;
    BOOST_CHECK(d->signatures().empty());
}

BOOST_AUTO_TEST_CASE(OpenInvalidTsASiCSContainer)
{
    auto d = Container::openPtr("test-invalidts.asics");
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EQUAL(d->mediaType(), ASiCS::TYPE);

    const DataFile *doc = d->dataFiles().front();
    BOOST_CHECK_EQUAL(doc->fileName(), "test2.txt");

    const auto ts = d->signatures().front();
    BOOST_CHECK_THROW(ts->validate(), Exception);
}

BOOST_AUTO_TEST_CASE(ArchiveManifestChain)
{
    struct Root { string_view uri, rootfile; };
    struct Manifest { string_view name, sigReference; array<string_view, 2> roots; Root extra{}; };
    struct Case { string_view error; array<Manifest, 2> manifests; };
    constexpr string_view root = "META-INF/ASiCArchiveManifest.xml";
    constexpr string_view first = "META-INF/ASiCArchiveManifest001.xml";
    constexpr string_view second = "META-INF/ASiCArchiveManifest002.xml";
    constexpr string_view tst = "META-INF/timestamp.tst";
    constexpr string_view tst1 = "META-INF/timestamp001.tst";
    constexpr string_view tst2 = "META-INF/timestamp002.tst";
    constexpr string_view repeated = "is referenced more than once";
    constexpr array cases {
        Case{{}, {{{root, tst2, {first}}, {first, tst1, {}}}}},
        Case{repeated, {{{root, tst1, {root}}}}},
        Case{repeated, {{{root, tst2, {first}}, {first, tst1, {root}}}}},
        Case{repeated, {{{root, tst1, {first}}, {first, tst1, {}}}}},
        Case{repeated, {{{root, tst, {}}}}},
        Case{repeated, {{{root, root, {}}}}},
        Case{"more than one Rootfile", {{{root, tst2, {first, second}}, {first, tst1, {}}}}},
        Case{{}, {{{root, tst2, {}, {first, "1"}}, {first, tst1, {}}}}},
        Case{"more than one Rootfile", {{{root, tst2, {first}, {second, "1"}}, {first, tst1, {}}}}},
        Case{"more than one Rootfile", {{{root, tst2, {first}, {second, " true "}}, {first, tst1, {}}}}},
        Case{"empty URI", {{{root, tst2, {first}, {"", "true"}}, {first, tst1, {}}}}},
        Case{"empty URI", {{{root, tst1, {}, {"", "1"}}}}},
    };

    ZipSerialize original("test.asics", false);
    const string data = original.read("test1.txt");
    const string timestamp = original.read(tst);
    for(size_t i = 0; i < cases.size(); ++i)
    BOOST_TEST_CONTEXT("case " << i)
    {
        const Case &c = cases[i];
        TemporaryContainer temporary;
        fs::remove(temporary.path);
        temporary.path += ".asics";
        {
            ZipSerialize zip(temporary.name(), true);
            zip.addFile("mimetype", {}, false)(ASiCS::TYPE);
            zip.addFile("test1.txt", {})(data);
            for(string_view name: {tst, tst1, tst2})
                zip.addFile(name, {})(timestamp);
            for(const Manifest &m: c.manifests)
            {
                if(m.name.empty())
                    continue;
                string xml = R"(<asic:ASiCManifest xmlns:asic="http://uri.etsi.org/02918/v1.2.1#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">)";
                xml.append(R"(<asic:SigReference MimeType="application/vnd.etsi.timestamp-token" URI=")")
                    .append(m.sigReference).append(R"("/>)");
                auto addRef = [&xml](string_view uri, string_view mime, string_view rootfile) {
                    xml.append(R"(<asic:DataObjectReference URI=")").append(uri)
                        .append(R"(" MimeType=")").append(mime).append("\"");
                    if(!rootfile.empty())
                        xml.append(R"( Rootfile=")").append(rootfile).append("\"");
                    xml.append(">")
                        .append(R"(<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>)"
                            "<ds:DigestValue>AA==</ds:DigestValue></asic:DataObjectReference>");
                };
                addRef("test1.txt", "text/plain", {});
                if(!m.extra.rootfile.empty())
                    addRef(m.extra.uri, "text/xml", m.extra.rootfile);
                for(string_view r: m.roots)
                {
                    if(!r.empty())
                        addRef(r, "text/xml", "true");
                }
                xml.append("</asic:ASiCManifest>");
                zip.addFile(m.name, {})(xml);
            }
        }
        if(c.error.empty())
        {
            auto d = Container::openPtr(temporary.name());
            BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
            BOOST_CHECK_EQUAL(d->signatures().front()->ArchiveTimeStamps().size(), 2U);
        }
        else
            BOOST_CHECK_EXCEPTION(Container::openPtr(temporary.name()), Exception,
                [&c](const Exception &e) { return exceptionContains(e, c.error); });
    }
}

BOOST_AUTO_TEST_CASE(ArchiveManifestTimeStampWithAnyRootMimeType)
{
    ZipSerialize original("test.asics", false);
    const string data = original.read("test1.txt");
    const string timestamp = original.read("META-INF/timestamp.tst");
    auto ref = [](string_view uri, string_view mime, string_view digest, string_view rootfile = {}) {
        string xml = R"(<asic:DataObjectReference URI=")";
        xml.append(uri).append(R"(" MimeType=")").append(mime).append("\"");
        if(!rootfile.empty())
            xml.append(R"( Rootfile=")").append(rootfile).append("\"");
        return xml.append(R"(><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>)")
            .append(digest).append("</ds:DigestValue></asic:DataObjectReference>");
    };
    auto manifest = [](string_view sigReference, const string &refs) {
        return string(R"(<asic:ASiCManifest xmlns:asic="http://uri.etsi.org/02918/v1.2.1#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">)")
            .append(R"(<asic:SigReference MimeType="application/vnd.etsi.timestamp-token" URI=")")
            .append(sigReference).append(R"("/>)").append(refs).append("</asic:ASiCManifest>");
    };
    auto sha256 = [](const string &content) {
        Digest digest(URI_SHA256);
        digest.update((const unsigned char*)content.data(), content.size());
        return to_base64(digest.result());
    };
    // The older manifest's time-stamp is a copy of the data file's one, so its imprint does not match.
    const string older = manifest("META-INF/timestamp001.tst",
        ref("test1.txt", "text/plain", sha256(data)) +
        ref("META-INF/timestamp.tst", "application/vnd.etsi.timestamp-token", sha256(timestamp)));
    for(string_view mime: {"text/xml", "application/xml"})
    BOOST_TEST_CONTEXT(mime)
    {
        TemporaryContainer temporary;
        fs::remove(temporary.path);
        temporary.path += ".asics";
        {
            ZipSerialize zip(temporary.name(), true);
            zip.addFile("mimetype", {}, false)(ASiCS::TYPE);
            zip.addFile("test1.txt", {})(data);
            for(string_view name: {"META-INF/timestamp.tst", "META-INF/timestamp001.tst", "META-INF/timestamp002.tst"})
                zip.addFile(name, {})(timestamp);
            zip.addFile("META-INF/ASiCArchiveManifest001.xml", {})(older);
            zip.addFile("META-INF/ASiCArchiveManifest.xml", {})(manifest("META-INF/timestamp002.tst",
                ref("META-INF/ASiCArchiveManifest001.xml", mime, "AA==", "true")));
        }
        auto d = Container::openPtr(temporary.name());
        BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
        BOOST_CHECK_EXCEPTION(d->signatures().front()->validate(), Exception, [](const Exception &e) {
            return exceptionContains(e, "message imprint mismatch") && !exceptionContains(e, "digest does not match");
        });
    }
}

BOOST_AUTO_TEST_CASE(ArchiveManifestChainRoundTrip)
{
    TemporaryContainer temporary;
    fs::remove(temporary.path);
    temporary.path += ".asics";
    PKCS12Signer signer("signer1.p12", "signer1");
    {
        auto d = Container::openPtr("test.asics");
        BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
        Signature *s = d->signatures().front();
        BOOST_REQUIRE_NO_THROW(s->extendSignatureProfile(&signer));
        BOOST_REQUIRE_NO_THROW(s->extendSignatureProfile(&signer));
        BOOST_REQUIRE_NO_THROW(d->save(temporary.name()));
    }
    auto d = Container::openPtr(temporary.name());
    BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EQUAL(d->signatures().front()->ArchiveTimeStamps().size(), 2U);
    BOOST_CHECK_NO_THROW(d->signatures().front()->validate());
}

BOOST_AUTO_TEST_CASE(TeRaASiCSContainer)
{
    auto d = Container::openPtr("test-tera.asics");
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EQUAL(d->mediaType(), ASiCS::TYPE);

    const DataFile *doc = d->dataFiles().front();
    BOOST_CHECK_EQUAL(doc->fileName(), "ddoc_for_testing.ddoc");
    BOOST_CHECK_EQUAL(doc->fileSize(), 8736U);

    const auto ts = d->signatures().front();
    BOOST_CHECK_NO_THROW(ts->validate());

    BOOST_CHECK_EQUAL("2017-04-10T06:27:28Z", ts->TimeStampTime());
    BOOST_CHECK_EQUAL("DEMO of SK TSA 2014", ts->TimeStampCertificate().subjectName("CN"));
}

BOOST_AUTO_TEST_CASE(TeRaASiCSContainerWithoutOnlineValidation)
{
    struct RejectOnline final: ContainerOpenCB
    {
        bool validateOnline() const final { return false; }
    } cb;

    auto d = Container::openPtr("test-tera.asics", &cb);
    BOOST_REQUIRE_EQUAL(d->dataFiles().size(), 1U);
    BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EQUAL(d->dataFiles().front()->fileName(), "ddoc_for_testing.ddoc");
    BOOST_CHECK_EQUAL(d->signatures().front()->profile(), "TimeStampToken");
    BOOST_CHECK_NO_THROW(d->signatures().front()->validate());
}

BOOST_AUTO_TEST_CASE(TeRaEmptyASiCSContainer)
{
    auto d = Container::openPtr("test-tera-empty.asics");
    BOOST_CHECK_EQUAL(d->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
    BOOST_CHECK_EQUAL(d->mediaType(), ASiCS::TYPE);

    const DataFile *doc = d->dataFiles().front();
    BOOST_CHECK_EQUAL(doc->fileName(), "emptyFile.ddoc");
    BOOST_CHECK_EQUAL(doc->fileSize(), 0U);

    const auto ts = d->signatures().front();
    BOOST_CHECK_NO_THROW(ts->validate());
}

BOOST_AUTO_TEST_CASE(OpenInvalidMimetypeContainer)
{
    BOOST_CHECK_THROW(Container::openPtr("test-invalid.asics"), Exception);
}

BOOST_AUTO_TEST_CASE(OpenASiCSContainerWithSubfolderDataObject)
{
    BOOST_CHECK_EXCEPTION(Container::openPtr("asics-subfolder.asics"), Exception,
        [](const Exception &e) { return exceptionContains(e, "Subfolders are not supported"); });
}

BOOST_AUTO_TEST_CASE(OpenContainersWithoutKnownExtension)
{
    struct TemporaryContainer
    {
        fs::path path = util::File::tempFileName();
        ~TemporaryContainer()
        {
            error_code ec;
            fs::remove(path, ec);
        }
    } temporary;

    constexpr array files {"test.asics", "test.asice"};
    for(const char *file: files)
    {
        BOOST_TEST_CONTEXT(file)
        {
            fs::copy_file(file, temporary.path, fs::copy_options::overwrite_existing);
            auto d = Container::openPtr(util::File::decodeName(temporary.path));
            BOOST_CHECK_EQUAL(d->mediaType(), string_view(file).ends_with(".asics") ? ASiCS::TYPE : ASiCE::TYPE);
            BOOST_CHECK_EQUAL(d->dataFiles().size(), 1U);
        }
    }
}

BOOST_AUTO_TEST_CASE(OpenRejectsNulInDataFileName)
{
    test::Fixture zip{{"mimetype", string(ASiCS::TYPE)}, {"document.cmd\0.pdf"s, "data"}};
    fs::remove(zip.path);
    zip.path += ".asics";
    BOOST_CHECK_EXCEPTION(Container::openPtr(zip.save()), Exception,
        [](const Exception &e) { return exceptionContains(e, "Invalid ZIP entry name"); });
}

BOOST_AUTO_TEST_CASE(UnidentifiedZipRequiresMimetype)
{
    constexpr array<string_view, 3> extensions {"", ".zip", ".edoc"};
    for(string_view extension: extensions)
    {
        test::Fixture zip{{"document.txt", "data"}};
        fs::remove(zip.path);
        zip.path += extension;
        BOOST_CHECK_EXCEPTION(Container::openPtr(zip.save()), Exception,
            [](const Exception &e) { return exceptionContains(e, "required mimetype not found"); });
    }
}

BOOST_AUTO_TEST_CASE(MisplacedMimetypeRequiresASiCSExtension)
{
    constexpr array<string_view, 3> extensions {".asics", ".scs", ""};
    for(string_view extension: extensions)
    {
        TemporaryContainer temporary;
        fs::remove(temporary.path);
        temporary.path += extension;
        fs::copy_file("misplaced-mimetype.asics", temporary.path);
        if(extension.empty())
            BOOST_CHECK_EXCEPTION(Container::openPtr(temporary.name()), Exception,
                [](const Exception &e) { return exceptionContains(e, "required mimetype not found"); });
        else
        {
            auto container = Container::openPtr(temporary.name());
            BOOST_CHECK_EQUAL(container->mediaType(), ASiCS::TYPE);
            BOOST_REQUIRE_EQUAL(container->signatures().size(), 1U);
            BOOST_CHECK_NO_THROW(container->signatures().front()->validate());
        }
    }
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(ExtendValiditySuite)

BOOST_AUTO_TEST_CASE(ThrowsWithNoSignatures)
{
    PKCS12Signer signer("signer1.p12", "signer1");
    auto d = Container::createPtr("extend.tmp.asice");
    BOOST_CHECK_NO_THROW(d->addDataFile("test1.txt", "text/plain"));
    size_t extendedCount{};
    BOOST_CHECK_THROW(Container::extendContainerValidity(*d, &signer, extendedCount), Exception);
}

BOOST_AUTO_TEST_CASE(ExtendAsiceInPlace)
{
    // Sign with TS profile, extend in place to TSA
    PKCS12Signer signer("signer2.p12", "signer2");
    signer.setProfile("time-stamp");
    auto d = Container::createPtr("extend.tmp.asice");
    BOOST_CHECK_NO_THROW(d->addDataFile("test1.txt", "text/plain"));
    BOOST_CHECK_NO_THROW(d->sign(&signer));
    BOOST_CHECK_NO_THROW(d->save());

    d = Container::openPtr("extend.tmp.asice");
    BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);

    unique_ptr<Container> wrapped;
    size_t extendedCount{};
    BOOST_CHECK_NO_THROW(wrapped = Container::extendContainerValidity(*d, &signer, extendedCount));
    BOOST_CHECK(!wrapped); // nullptr = extended in place, no new container created
    BOOST_CHECK_EQUAL(extendedCount, 1U);
    BOOST_CHECK_EQUAL(d->signatures().size(), 1U);
    if(!d->signatures().empty())
        BOOST_CHECK_NO_THROW(d->signatures().front()->validate());
}

BOOST_AUTO_TEST_CASE(TimeMarkSignatureNotExtended)
{
    PKCS12Signer signer("signer1.p12", "signer1");
    auto d = Container::openPtr("sha1-cert-ocsp.bdoc");
    BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
    Signature *s = d->signatures().front();
    BOOST_REQUIRE_EQUAL(s->profile(), "EPES/time-mark");
    for(const char *profile: {"time-stamp", "time-stamp-archive"})
    {
        signer.setProfile(profile);
        BOOST_CHECK_EXCEPTION(s->extendSignatureProfile(&signer), Exception, [](const Exception &e) {
            return exceptionContains(e, "Extending time-mark signatures is not supported");
        });
        BOOST_CHECK_EQUAL(s->profile(), "EPES/time-mark");
    }
}

BOOST_AUTO_TEST_CASE(ExtendAsicsInPlace)
{
    // ASiC-S timestamp token is always extended in place (re-timestamped)
    PKCS12Signer signer("signer1.p12", "signer1");
    auto d = Container::openPtr("test.asics");
    BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);

    unique_ptr<Container> wrapped;
    size_t extendedCount{};
    BOOST_CHECK_NO_THROW(wrapped = Container::extendContainerValidity(*d, &signer, extendedCount));
    BOOST_CHECK(!wrapped); // TST profile always extends in place
    BOOST_CHECK_EQUAL(extendedCount, 1U);
}

BOOST_AUTO_TEST_CASE(UnreadableTimeStampTokenNotExtended)
{
    PKCS12Signer signer("signer1.p12", "signer1");
    TemporaryContainer temporary;
    copyZip("test.asics", temporary.name(), appendToTimeStampToken);
    auto d = Container::openPtr(temporary.name());
    size_t extendedCount{};
    BOOST_CHECK_EXCEPTION(Container::extendContainerValidity(*d, &signer, extendedCount), Exception,
        [](const Exception &e) { return exceptionContains(e, "Time-stamp token cannot be read"); });
}

BOOST_AUTO_TEST_CASE(UnreadableSignatureTimeStampNotExtended)
{
    PKCS12Signer signer("signer2.p12", "signer2");
    for(const char *profile: {"time-stamp", "time-stamp-archive"})
    BOOST_TEST_CONTEXT(profile)
    {
        signer.setProfile(profile);
        TemporaryContainer original, temporary;
        auto d = Container::createPtr(original.name());
        d->addDataFile("test1.txt", "text/plain");
        BOOST_REQUIRE_NO_THROW(d->sign(&signer));
        d->save();

        copyZip(original.name(), temporary.name(), [](string_view name, string &data) {
            if(!name.starts_with("META-INF/signatures"))
                return;
            size_t start = data.find('>', data.find("EncapsulatedTimeStamp")) + 1;
            size_t end = data.find('<', start);
            auto der = from_base64(string_view(data).substr(start, end - start));
            der.push_back(0);
            data.replace(start, end - start, to_base64(der));
        });
        d = Container::openPtr(temporary.name());
        BOOST_REQUIRE_EQUAL(d->signatures().size(), 1U);
        BOOST_REQUIRE(!d->signatures().front()->TimeStampCertificate());
        size_t extendedCount{};
        BOOST_CHECK_EXCEPTION(Container::extendContainerValidity(*d, &signer, extendedCount), Exception,
            [](const Exception &e) { return exceptionContains(e, "Time-stamp token cannot be read"); });
    }
}

BOOST_AUTO_TEST_CASE(WrapContainerWithExpiredSignatures)
{
    // test.asice has signatures with expired certificates, expect wrapping into new ASiC-S
    PKCS12Signer signer("signer1.p12", "signer1");
    auto d = Container::openPtr("test.asice");
    BOOST_REQUIRE(!d->signatures().empty());

    unique_ptr<Container> wrapped;
    size_t extendedCount{};
    BOOST_CHECK_NO_THROW(wrapped = Container::extendContainerValidity(*d, &signer, extendedCount));
    BOOST_REQUIRE(wrapped);
    BOOST_CHECK_EQUAL(extendedCount, 0U);
    BOOST_CHECK_EQUAL(wrapped->mediaType(), ASiCS::TYPE);
    BOOST_REQUIRE_EQUAL(wrapped->dataFiles().size(), 1U);
    BOOST_CHECK_EQUAL(wrapped->dataFiles().front()->fileName(), "test.asice");
    BOOST_CHECK_EQUAL(wrapped->signatures().size(), 1U);
    if(!wrapped->signatures().empty())
        BOOST_CHECK_NO_THROW(wrapped->signatures().front()->validate());
}

BOOST_AUTO_TEST_CASE(WrapContainerUsesArchiveTSA)
{
    // The signature TSA is unreachable, so wrapping only succeeds from the archive TSA
    struct ArchiveTSAConfig: TestConfig
    {
        using TestConfig::TestConfig;
        string TSUrl() const final { return "http://127.0.0.1:1/"; }
        string TSUrlArchive() const final { return TestConfig::TSUrl(); }
    };
    test::ConfScope<ArchiveTSAConfig> conf;

    PKCS12Signer signer("signer1.p12", "signer1");
    auto d = Container::openPtr("test.asice");
    unique_ptr<Container> wrapped;
    size_t extendedCount{};
    BOOST_CHECK_NO_THROW(wrapped = Container::extendContainerValidity(*d, &signer, extendedCount));
    BOOST_CHECK(wrapped);
    BOOST_CHECK_EQUAL(extendedCount, 0U);
}

BOOST_AUTO_TEST_SUITE_END()


BOOST_AUTO_TEST_SUITE(XMLTestSuite)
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

BOOST_AUTO_TEST_CASE(XMLTextEscapingAndParsing)
{
    const string raw = "Jüri & Mari <Manager> \"'";
    auto doc = XMLDocument::create("root");
    XMLNode root = doc;
    BOOST_CHECK_NO_THROW(root = raw);

    string serialized;
    BOOST_REQUIRE(doc.save([&serialized](const char *data, size_t size) {
        serialized.append(data, size);
    }));
    BOOST_CHECK(serialized.contains("&amp;"));
    BOOST_CHECK(serialized.contains("&lt;Manager&gt;"));

    istringstream input{serialized};
    auto parsed = XMLDocument::openStream(input, {"root"});
    BOOST_CHECK_EQUAL(string(string_view(parsed)), raw);

    // The API accepts raw UTF-8, not pre-escaped XML. A character-reference-like
    // string is escaped as literal text and cannot smuggle an illegal character.
    root = "&#x1B;";
    serialized.clear();
    BOOST_REQUIRE(doc.save([&serialized](const char *data, size_t size) {
        serialized.append(data, size);
    }));
    BOOST_CHECK(serialized.contains("&amp;#x1B;"));

    istringstream encodedInput{serialized};
    parsed = XMLDocument::openStream(encodedInput, {"root"});
    BOOST_CHECK_EQUAL(string(string_view(parsed)), "&#x1B;");

    istringstream legalReference{"<root>&#xE4;</root>"};
    parsed = XMLDocument::openStream(legalReference, {"root"});
    BOOST_CHECK_EQUAL(string(string_view(parsed)), "ä");

    istringstream illegalReference{"<root>&#x1B;</root>"};
    BOOST_CHECK_THROW(XMLDocument::openStream(illegalReference, {"root"}), Exception);
}

BOOST_AUTO_TEST_CASE(SchemaPathWithSpaces)
{
    struct TempSchemaDir
    {
        fs::path path;
        ~TempSchemaDir()
        {
            error_code ec;
            fs::remove_all(path, ec);
        }
    } schemaDir{util::File::tempFileName().concat(" schema path")};

    fs::remove(schemaDir.path);
    fs::copy(DIGIDOCPPCONF, schemaDir.path, fs::copy_options::recursive);

    XMLDocument doc("TSL.xml");
    BOOST_CHECK_NO_THROW(XMLSchema::validate((schemaDir.path / "ts_119612v020201_201601xsd.xsd").string(), doc));
}

BOOST_AUTO_TEST_CASE(XMLBomb)
{
    BOOST_CHECK_THROW(XMLDocument("xml-bomb-attr.xml"), Exception);
    BOOST_CHECK_THROW(XMLDocument("xml-bomb-cont.xml"), Exception);
    if(std::fstream f{"xml-bomb-attr.xml"})
        BOOST_CHECK_THROW(XMLDocument::openStream(f), Exception);
    if(std::fstream f{"xml-bomb-cont.xml"})
        BOOST_CHECK_THROW(XMLDocument::openStream(f), Exception);
    if(std::fstream f{"xml-bomb-attr.xml"})
        BOOST_CHECK_THROW(XMLDocument::openStream(f, {}, true), Exception);
    if(std::fstream f{"xml-bomb-cont.xml"})
        BOOST_CHECK_THROW(XMLDocument::openStream(f, {}, true), Exception);
}
BOOST_AUTO_TEST_CASE(XMLUnicodePath)
{
    const string path = "libdigidocpp-\xC3\xB5-\xC3\xA4-\xC3\xB6-\xC3\xBC.xml";
    {
        ofstream out{util::File::encodeName(path), ofstream::binary|ofstream::trunc};
        BOOST_REQUIRE(out.is_open());
        out << "<root>unicode path</root>";
        BOOST_REQUIRE(out.good());
    }

    XMLDocument doc(path, {"root"});
    BOOST_CHECK(doc);
    BOOST_CHECK_EQUAL(string_view(doc), "unicode path");
    fs::remove(util::File::encodeName(path));
}
#if VERSION_CHECK(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR, XMLSEC_VERSION_SUBMINOR) >= VERSION_CHECK(1, 3, 14)
BOOST_AUTO_TEST_CASE(RSADigestInfoWithoutNull)
{
    constexpr array<unsigned char, 19> withNull {0x30, 0x31, 0x30, 0x0D,
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
    constexpr array<unsigned char, 17> withoutNull {0x30, 0x2F, 0x30, 0x0B,
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20};

    istringstream is("<root><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo>"
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>"
        "<ds:SignatureMethod Algorithm=\"" URI_RSA_SHA256 "\"/><ds:Reference URI=\"\"><ds:Transforms>"
        "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/></ds:Transforms>"
        "<ds:DigestMethod Algorithm=\"" URI_SHA256 "\"/><ds:DigestValue/></ds:Reference>"
        "</ds:SignedInfo><ds:SignatureValue/></ds:Signature></root>");
    auto doc = XMLDocument::openStream(is);
    auto signature = doc/XMLName{"Signature", DSIG_NS};
    BOOST_REQUIRE(signature);
    constexpr string_view content = "<root></root>";
    Digest reference(URI_SHA256);
    reference.update(reinterpret_cast<const unsigned char*>(content.data()), content.size());
    signature/"SignedInfo"/"Reference"/"DigestValue" = reference.result();
    Digest signedInfo(URI_SHA256);
    doc.c14n(signedInfo, "http://www.w3.org/2001/10/xml-exc-c14n#", signature/"SignedInfo");
    const vector<unsigned char> digest = signedInfo.result();

    const auto signer = loadPKCS12("signer1.p12", "signer1");
    const X509Cert cert(signer.cert.get());
    auto verify = [&](span<const unsigned char> prefix, bool validDigest) {
        vector<unsigned char> digestInfo(prefix.begin(), prefix.end());
        digestInfo.insert(digestInfo.end(), digest.begin(), digest.end());
        if(!validDigest)
            digestInfo.back() ^= 1;
        vector<unsigned char> value(size_t(EVP_PKEY_get_size(signer.key.get())));
        size_t size = value.size();
        auto ctx = make_unique_ptr<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new(signer.key.get(), nullptr));
        BOOST_REQUIRE(ctx);
        BOOST_REQUIRE(EVP_PKEY_sign_init(ctx.get()) == 1);
        BOOST_REQUIRE(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PADDING) == 1);
        BOOST_REQUIRE(EVP_PKEY_sign(ctx.get(), value.data(), &size, digestInfo.data(), digestInfo.size()) == 1);
        signature/"SignatureValue" = value;
        return XMLDocument::verifySignature(signature, cert);
    };
    BOOST_CHECK(verify(withNull, true));
    BOOST_CHECK(!verify(withNull, false));
    BOOST_CHECK(verify(withoutNull, true));
    BOOST_CHECK(!verify(withoutNull, false));
}
#endif
BOOST_AUTO_TEST_CASE(XMLXXE)
{
    BOOST_REQUIRE(fs::exists("xxe-sentinel.txt"));
    BOOST_REQUIRE(fs::exists("xxe-sentinel-dtd.dtd"));

    // Absolute file:// URIs so the entity loader can resolve them even from a
    // stream context (which has no base URL). Without protection these files
    // would be loaded and XXESENTINEL would appear in the document; with
    // protection they are blocked before any file access occurs.
    auto fileUri = [](const char *name) {
        auto s = fs::absolute(name).generic_string();
        return s.front() == '/' ? "file://" + s : "file:///" + s;
    };
    const auto sentinelUri = fileUri("xxe-sentinel.txt");
    const auto dtdUri      = fileUri("xxe-sentinel-dtd.dtd");

    // Each payload would leak XXESENTINEL into <root> if the relevant XXE
    // vector is not blocked.
    const std::string payloads[] = {
        // General entity via local file
        "<?xml version=\"1.0\"?>"
        "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"" + sentinelUri + "\">]>"
        "<root>&xxe;</root>",
        // General entity via network (blocked by XML_PARSE_NONET)
        "<?xml version=\"1.0\"?>"
        "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"http://evil.example.com/secret\">]>"
        "<root>&xxe;</root>",
        // External DTD subset that defines &sentinel; as XXESENTINEL
        "<?xml version=\"1.0\"?>"
        "<!DOCTYPE root SYSTEM \"" + dtdUri + "\">"
        "<root>&sentinel;</root>",
        // Parameter entity that injects the DTD to define &sentinel;
        "<?xml version=\"1.0\"?>"
        "<!DOCTYPE root ["
        "<!ENTITY % sentinel SYSTEM \"" + dtdUri + "\">"
        "%sentinel;"
        "]><root>&sentinel;</root>",
    };

    size_t payloadIndex = 0;
    for(const auto &payload : payloads) {
        for(bool huge : {false, true}) {
            std::istringstream is{std::string(payload)};
            auto doc = XMLDocument::openStream(is, {}, huge);
            xmlChar *raw = xmlNodeGetContent(doc.d);
            std::string_view text = raw ? (const char*)raw : "";
            BOOST_CHECK(!text.contains("XXESENTINEL"));
            xmlFree(raw);
        }

        const auto path = (fs::temp_directory_path() /
            ("libdigidocpp-xxe-payload-" + std::to_string(payloadIndex++) + ".xml")).string();
        std::ofstream out{path, std::ofstream::binary};
        BOOST_REQUIRE(out.is_open());
        out << payload;
        out.close();
        BOOST_REQUIRE(out.good());

        auto doc = XMLDocument(path);
        xmlChar *raw = xmlNodeGetContent(doc.d);
        std::string_view text = raw ? (const char*)raw : "";
        BOOST_CHECK(!text.contains("XXESENTINEL"));
        xmlFree(raw);
        fs::remove(path);
    }
}
BOOST_AUTO_TEST_SUITE_END()
