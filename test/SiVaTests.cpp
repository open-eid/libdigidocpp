// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#define BOOST_TEST_MODULE "SiVa tests"
#include "test.h"
#include "ThrowingSignature.h"
#include "ZipFixture.h"

#include <SiVaContainer_p.h>

#include <array>
#include <optional>

using digidoc::test::ThrowingSignature;

namespace
{
struct SiVaFixture
{
    SiVaFixture()
    {
        boost::unit_test::unit_test_monitor.register_exception_translator<Exception>(&DigiDocPPFixture::translate_exception);
    }
};
}

BOOST_GLOBAL_FIXTURE(SiVaFixture);

BOOST_AUTO_TEST_SUITE(SiVaScopeSuite)
BOOST_AUTO_TEST_CASE(requiresNonEmptyNamedScopes)
{
    using nlohmann::json;
    const auto names = requireSiVaSignatureScopes(json::array({{{"name", "document.txt"}}}));
    BOOST_REQUIRE_EQUAL(names.size(), 1U);
    BOOST_CHECK_EQUAL(names.front(), "document.txt");
}

BOOST_AUTO_TEST_CASE(ignoresScopesInsideSignedArchive)
{
    using nlohmann::json;
    // SiVa report of an ASiC-S container whose data file package.zip contains inner.txt
    const auto names = requireSiVaSignatureScopes(json::array({
        {{"name", "package.zip"}, {"scope", "FULL"}, {"content", "ASiCS archive"}},
        {{"name", "inner.txt"}, {"scope", "ARCHIVED"}, {"content", "ASiCS archive content"}}}));
    BOOST_REQUIRE_EQUAL(names.size(), 1U);
    BOOST_CHECK_EQUAL(names.front(), "package.zip");

    // An outer file with the name of an archived file is not covered
    const auto uncovered = uncoveredSiVaDataFiles({"package.zip", "inner.txt"}, {names.cbegin(), names.cend()});
    BOOST_REQUIRE_EQUAL(uncovered.size(), 1U);
    BOOST_CHECK_EQUAL(uncovered.front(), "inner.txt");
}

BOOST_AUTO_TEST_CASE(rejectsMissingOrMalformedScopeNames)
{
    using nlohmann::json;
    for(const json &scopes: {json(), json::array(), json("document.txt"),
            json::array({json::object()}), json::array({{{"name", ""}}}),
            json::array({{{"name", nullptr}}}), json::array({{{"name", 42}}}), json::array({"document.txt"})})
        BOOST_CHECK_THROW(requireSiVaSignatureScopes(scopes), Exception);
}

BOOST_AUTO_TEST_CASE(reportsDataFilesNotCoveredBySignature)
{
    const vector<string_view> files{"mimetype", "META-INF/manifest.xml", "META-INF/signature.p7s",
        "META-INF/", "signed.txt", "unsigned.txt", "folder/", "folder/nested.txt"};
    const auto uncovered = uncoveredSiVaDataFiles(files, {"signed.txt", "META-INF/ASiCManifest.xml"});
    constexpr array<string_view, 2> expected{"unsigned.txt", "folder/nested.txt"};
    BOOST_CHECK_EQUAL_COLLECTIONS(uncovered.cbegin(), uncovered.cend(), expected.cbegin(), expected.cend());
    BOOST_CHECK(uncoveredSiVaDataFiles(files, {"signed.txt", "unsigned.txt", "folder/nested.txt"}).empty());
}

BOOST_AUTO_TEST_CASE(classifiesSiVaContainerEntries)
{
    for(string_view file: {"META-INF/signature.p7s", "META-INF/signatures0.p7s", "META-INF/mysignature.p7s"})
        BOOST_CHECK_MESSAGE(isSiVaCAdESSignature(file), file);
    for(string_view file: {"META-INF/file.p7s", "META-INF/attachments/file.p7s", "META-INF/signature-info/file.p7s",
            "META-INF/signatures/signature.p7s", "signature.p7s", "META-INF/signature.xml", "META-INF\\signature.p7s"})
        BOOST_CHECK_MESSAGE(!isSiVaCAdESSignature(file), file);
    BOOST_CHECK(isSiVaRootDataFile("test.txt"));
    for(string_view file: {"mimetype", "META-INF/manifest.xml", "folder/", "folder/nested.txt", "/test.txt",
            "\\test.txt", "./test.txt"})
        BOOST_CHECK_MESSAGE(!isSiVaRootDataFile(file), file);
    BOOST_CHECK(isSiVaDataFile("folder/nested.txt"));
    BOOST_CHECK(!isSiVaDataFile("mimetype"));
}
BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(SiVaReportSuite)
namespace
{
constexpr string_view SIVA_SIGNATURE = "/validationReport/validationConclusion/signatures/0";

const vector<unsigned char> &siVaTestToken()
{
    static const auto token = [] {
        for(const auto &[name, content]: digidoc::test::readEntries(DATA_DIR "/test.asics"))
        {
            if(name == "META-INF/timestamp.tst")
                return vector<unsigned char>(content.cbegin(), content.cend());
        }
        return vector<unsigned char>{};
    }();
    BOOST_REQUIRE(!token.empty());
    return token;
}

nlohmann::json siVaCertificateEntry(const char *type, const X509Cert &cert)
{
    return {{"type", type}, {"content", to_base64(cert)}};
}

nlohmann::json validSiVaReport()
{
    auto report = nlohmann::json::parse(R"({"validationReport": {"validationConclusion": {"signatures": [{
        "id": "S0", "indication": "TOTAL-PASSED", "subIndication": null,
        "claimedSigningTime": "2026-01-01T00:00:00Z", "signatureFormat": "XAdES_BASELINE_LT",
        "signedBy": "SIGNER", "signatureMethod": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "signatureLevel": "QESIG",
        "info": {"bestSignatureTime": "2026-01-01T00:00:01Z", "timeAssertionMessageImprint": "AAEC",
            "signerRole": [{"claimedRole": "Role"}],
            "signatureProductionPlace": {"city": "Tallinn", "countryName": "EE"},
            "archiveTimeStamps": [{"content": null}]},
        "certificates": null,
        "errors": [{"content": "error"}], "warnings": [{"content": "warning"}],
        "signatureScopes": [{"name": "document.txt"}]}]}}})");
    auto &signature = report[nlohmann::json::json_pointer(string(SIVA_SIGNATURE))];
    signature["info"]["archiveTimeStamps"][0]["content"] = to_base64(siVaTestToken());
    signature["certificates"] = nlohmann::json::array({siVaCertificateEntry("SIGNING", X509Cert(DATA_DIR "/test.crt"))});
    return report;
}

bool isMalformedSiVaResponse(const Exception &e)
{
    return e.msg().starts_with("Malformed SiVa response");
}
}

BOOST_AUTO_TEST_CASE(readsCheckedFields)
{
    const auto report = parseSiVaReport(validSiVaReport().dump());
    BOOST_CHECK(!report.requestErrors);
    BOOST_REQUIRE_EQUAL(report.signatures.size(), 1U);
    const auto &s = report.signatures.front();
    BOOST_CHECK_EQUAL(s.info.id, "S0");
    BOOST_CHECK_EQUAL(s.info.indication, "TOTAL-PASSED");
    BOOST_CHECK(s.info.subIndication.empty());
    BOOST_CHECK_EQUAL(s.info.signedBy, "SIGNER");
    BOOST_CHECK(ranges::equal(s.info.messageImprint, array<unsigned char, 3>{0, 1, 2}));
    BOOST_CHECK_EQUAL(s.info.signerRoles, vector<string>{"Role"});
    BOOST_CHECK_EQUAL(s.info.city, "Tallinn");
    BOOST_CHECK(s.info.postalCode.empty());
    BOOST_REQUIRE_EQUAL(s.info.archiveTimeStamps.size(), 1U);
    BOOST_CHECK(s.info.archiveTimeStamps.front().cert == TS(siVaTestToken()).cert());
    BOOST_CHECK_EQUAL(s.info.archiveTimeStamps.front().time, "2016-11-02T11:07:45Z");
    BOOST_CHECK(s.info.signingCertificate == X509Cert(DATA_DIR "/test.crt"));
    BOOST_CHECK(!s.info.ocspCertificate);
    BOOST_CHECK(!s.info.tsCertificate);
    BOOST_CHECK_EQUAL(s.errors, vector<string>{"error"});
    BOOST_CHECK_EQUAL(s.warnings, vector<string>{"warning"});
    BOOST_CHECK_EQUAL(s.signatureScopes, vector<string>{"document.txt"});
    BOOST_CHECK(s.signatureScopesError.empty());
}

BOOST_AUTO_TEST_CASE(selectsCertificatesByType)
{
    using nlohmann::json;
    const X509Cert first(DATA_DIR "/test.crt"), second(DATA_DIR "/inter.crt");
    const json notDer = {{"type", "ARCHIVE_TIMESTAMP"}, {"content", "AA=="}};
    auto report = validSiVaReport();
    auto &signature = report[json::json_pointer(string(SIVA_SIGNATURE))];
    signature["info"].erase("archiveTimeStamps");
    signature["certificates"] = {
        siVaCertificateEntry("SIGNING", first), siVaCertificateEntry("SIGNING", second),
        siVaCertificateEntry("REVOCATION", first), siVaCertificateEntry("REVOCATION", second),
        siVaCertificateEntry("SIGNATURE_TIMESTAMP", first), siVaCertificateEntry("SIGNATURE_TIMESTAMP", second),
        siVaCertificateEntry("ARCHIVE_TIMESTAMP", first), notDer,
        {{"type", "OTHER"}, {"content", "AA=="}}};
    auto parsed = parseSiVaReport(report.dump());
    BOOST_REQUIRE_EQUAL(parsed.signatures.size(), 1U);
    const auto &info = parsed.signatures.front().info;
    BOOST_CHECK(info.signingCertificate == second);
    BOOST_CHECK(info.ocspCertificate == second);
    BOOST_CHECK(info.tsCertificate == second);
    BOOST_REQUIRE_EQUAL(info.archiveTimeStamps.size(), 1U);
    BOOST_CHECK(info.archiveTimeStamps.front().cert == first);
    BOOST_CHECK(info.archiveTimeStamps.front().time.empty());

    report = validSiVaReport();
    report[json::json_pointer(string(SIVA_SIGNATURE) + "/certificates")] = json::array({notDer});
    parsed = parseSiVaReport(report.dump());
    BOOST_REQUIRE_EQUAL(parsed.signatures.size(), 1U);
    BOOST_REQUIRE_EQUAL(parsed.signatures.front().info.archiveTimeStamps.size(), 1U);
    BOOST_CHECK(parsed.signatures.front().info.archiveTimeStamps.front().cert == TS(siVaTestToken()).cert());
}

BOOST_AUTO_TEST_CASE(acceptsMissingOrNullOptionalFields)
{
    using nlohmann::json;
    for(string_view key: {"subIndication", "claimedSigningTime", "info", "certificates", "errors", "warnings", "signatureScopes"})
    BOOST_TEST_CONTEXT(key)
    {
        for(bool erase: {true, false})
        {
            auto report = validSiVaReport();
            auto &signature = report[json::json_pointer(string(SIVA_SIGNATURE))];
            if(erase)
                signature.erase(string(key));
            else
                signature[string(key)] = nullptr;
            BOOST_CHECK_EQUAL(parseSiVaReport(report.dump()).signatures.size(), 1U);
        }
    }
    for(const json &signatures: {json(), json::array()})
    {
        auto report = validSiVaReport();
        report["validationReport"]["validationConclusion"]["signatures"] = signatures;
        BOOST_CHECK(parseSiVaReport(report.dump()).signatures.empty());
    }
}

BOOST_AUTO_TEST_CASE(returnsRequestErrors)
{
    auto report = parseSiVaReport(R"({"requestErrors": [{"message": "Bad request"}, {}]})");
    BOOST_REQUIRE(report.requestErrors);
    BOOST_CHECK_EQUAL(*report.requestErrors, (vector<string>{"Bad request", ""}));
    report = parseSiVaReport(R"({"requestErrors": []})");
    BOOST_REQUIRE(report.requestErrors);
    BOOST_CHECK(report.requestErrors->empty());
}

BOOST_AUTO_TEST_CASE(rejectsMalformedResponses)
{
    for(string_view content: {"", "not json", "[]", "\"report\"", "42"})
    BOOST_TEST_CONTEXT(content)
    {
        BOOST_CHECK_EXCEPTION(parseSiVaReport(content), Exception, [](const Exception &e) {
            return e.msg() == "Failed to parse to SiVa response";
        });
    }

    using nlohmann::json;
    const string signature(SIVA_SIGNATURE);
    const vector<pair<string, optional<json>>> cases {
        {"/requestErrors", "error"},
        {"/requestErrors", json::array({"error"})},
        {"/requestErrors", json::array({{{"message", 1}}})},
        {"/validationReport", nullopt},
        {"/validationReport", "report"},
        {"/validationReport/validationConclusion", nullopt},
        {"/validationReport/validationConclusion", json::array()},
        {"/validationReport/validationConclusion/signatures", "S0"},
        {"/validationReport/validationConclusion/signatures", json::object()},
        {signature, "S0"},
        {signature + "/id", nullopt},
        {signature + "/id", 1},
        {signature + "/indication", nullptr},
        {signature + "/indication", true},
        {signature + "/signedBy", 1},
        {signature + "/info", "info"},
        {signature + "/info/timeAssertionMessageImprint", json::array()},
        {signature + "/info/timeAssertionMessageImprint", "AAE"},
        {signature + "/info/signerRole", json::object()},
        {signature + "/info/signerRole/0", "Role"},
        {signature + "/info/signerRole/0/claimedRole", nullopt},
        {signature + "/info/signatureProductionPlace", "Tallinn"},
        {signature + "/info/signatureProductionPlace/city", 1},
        {signature + "/info/archiveTimeStamps/0/content", nullopt},
        {signature + "/info/archiveTimeStamps/0/content", ""},
        {signature + "/info/archiveTimeStamps/0/content", "AA=="},
        {signature + "/info/archiveTimeStamps/0/content", to_base64(X509Cert(DATA_DIR "/test.crt"))},
        {signature + "/certificates", "certificate"},
        {signature + "/certificates/0/type", nullopt},
        {signature + "/certificates/0/content", nullptr},
        {signature + "/certificates/0/content", "A?=="},
        {signature + "/certificates/0/content", ""},
        {signature + "/certificates/0/content", "AA=="},
        {signature + "/certificates/0/content", to_base64(siVaTestToken())},
        {signature + "/errors/0", "error"},
        {signature + "/errors/0/content", nullopt},
        {signature + "/warnings/0/content", 1},
    };
    for(const auto &[path, value]: cases)
    BOOST_TEST_CONTEXT(path)
    {
        auto report = validSiVaReport();
        const json::json_pointer pointer(path);
        if(value)
            report[pointer] = *value;
        else
            report[pointer.parent_pointer()].erase(pointer.back());
        BOOST_CHECK_EXCEPTION(parseSiVaReport(report.dump()), Exception, isMalformedSiVaResponse);
    }
}

BOOST_AUTO_TEST_CASE(rejectsTrailingDataAndInvalidArchiveTime)
{
    auto report = validSiVaReport();
    auto &signature = report[nlohmann::json::json_pointer(string(SIVA_SIGNATURE))];
    auto &content = signature["info"]["archiveTimeStamps"][0]["content"];
    auto token = siVaTestToken();
    token.push_back(0);
    content = to_base64(token);
    BOOST_CHECK_EXCEPTION(parseSiVaReport(report.dump()), Exception, isMalformedSiVaResponse);

    token.pop_back();
    const string_view bytes(reinterpret_cast<const char*>(token.data()), token.size());
    const auto pos = bytes.find("20161102110745");
    BOOST_REQUIRE_NE(pos, string_view::npos);
    token[pos + 4] = '9';
    content = to_base64(token);
    BOOST_CHECK_EXCEPTION(parseSiVaReport(report.dump()), Exception, isMalformedSiVaResponse);

    content = to_base64(siVaTestToken());
    vector<unsigned char> cert = X509Cert(DATA_DIR "/test.crt");
    cert.push_back(0);
    signature["certificates"][0]["content"] = to_base64(cert);
    BOOST_CHECK_EXCEPTION(parseSiVaReport(report.dump()), Exception, isMalformedSiVaResponse);
}

BOOST_AUTO_TEST_CASE(keepsMalformedScopesForSignatureValidation)
{
    auto report = validSiVaReport();
    report[nlohmann::json::json_pointer(string(SIVA_SIGNATURE) + "/signatureScopes")] = "document.txt";
    const auto parsed = parseSiVaReport(report.dump());
    BOOST_REQUIRE_EQUAL(parsed.signatures.size(), 1U);
    BOOST_CHECK(parsed.signatures.front().signatureScopes.empty());
    BOOST_CHECK_EQUAL(parsed.signatures.front().signatureScopesError,
        "SiVa did not report data file coverage for an ASiC signature");
}

BOOST_AUTO_TEST_CASE(qualificationRetryReportsWarningsOnce)
{
    struct NonQualifiedSignature final: digidoc::test::TestSignature
    {
        SiVaSignatureInfo info;
        vector<Exception> warnings;

        void validate() const override { validate(POLv2); }
        void validate(const string &policy) const override
        {
            validateSiVaSignature(info, {}, {}, warnings, policy);
        }
    } signature;
    signature.info.indication = "TOTAL-PASSED";
    signature.info.signatureLevel = "ADESIG";
    for(const char *text: {"First warning", "Second warning"})
        signature.warnings.emplace_back(EXCEPTION_PARAMS("%s", text)).setCode(Exception::GeneralWarning);

    for(bool details: {true, false})
    {
        Signature::Validator validator(&signature, details);
        BOOST_CHECK_EQUAL(validator.status(), Signature::Validator::NonQSCD);
        BOOST_CHECK_EQUAL(validator.warnings().size(), 2U);
        string expected = details ? "First warning\nSecond warning\n" : "";
        expected += "Signing certificate does not meet Qualification requirements\n";
        BOOST_CHECK_EQUAL(validator.diagnostics(), expected);
    }
}

BOOST_AUTO_TEST_CASE(mapsIndicationToValidationStatus)
{
    struct Result { Signature::Validator::Status status; string diagnostics; size_t warnings; };
    auto validate = [](string_view indication, const vector<Exception> &errors, const vector<Exception> &containerErrors,
            string_view signatureMethod = URI_RSA_SHA256) {
        SiVaSignatureInfo info;
        info.indication = indication;
        info.signatureMethod = signatureMethod;
        try {
            validateSiVaSignature(info, errors, containerErrors, {}, Signature::POLv2);
        } catch(const Exception &e) {
            ThrowingSignature signature(e);
            Signature::Validator validator(&signature);
            return Result{validator.status(), validator.diagnostics(), validator.warnings().size()};
        }
        return Result{Signature::Validator::Valid, {}, 0};
    };
    const vector<Exception> sivaError{Exception(EXCEPTION_PARAMS("No certificate chain found"))};
    const vector<Exception> coverage{Exception(EXCEPTION_PARAMS("Data file 'unsigned.txt' is not covered by the signature"))};

    BOOST_CHECK_EQUAL(validate("TOTAL-PASSED", {}, {}).status, Signature::Validator::Valid);
    BOOST_CHECK_EQUAL(validate("TOTAL-PASSED", {}, {}, {}).status, Signature::Validator::Valid);
    BOOST_CHECK_EQUAL(validate("INDETERMINATE", {}, {}, {}).status, Signature::Validator::Unknown);
    auto unsupported = validate("INDETERMINATE", {}, {}, "urn:unknown-method");
    BOOST_CHECK_EQUAL(unsupported.status, Signature::Validator::Unknown);
    BOOST_CHECK(unsupported.diagnostics.contains("urn:unknown-method"));
    BOOST_CHECK_EQUAL(validate("INDETERMINATE", {}, coverage, "urn:unknown-method").status, Signature::Validator::Invalid);
    auto weak = validate("INDETERMINATE", {}, {}, URI_RSA_SHA1);
    BOOST_CHECK_EQUAL(weak.status, Signature::Validator::Unknown);
    BOOST_CHECK_EQUAL(weak.warnings, 1U);
    BOOST_CHECK_EQUAL(weak.diagnostics, "Signature indication INDETERMINATE\nSignature digest weak\n");
    BOOST_CHECK_EQUAL(validate("TOTAL-PASSED", {}, {}, URI_RSA_SHA1).status, Signature::Validator::Warning);
    BOOST_CHECK_EQUAL(validate("TOTAL-PASSED", {}, coverage).status, Signature::Validator::Invalid);
    auto failed = validate("TOTAL-FAILED", {}, {});
    BOOST_CHECK_EQUAL(failed.status, Signature::Validator::Invalid);
    BOOST_CHECK_EQUAL(failed.diagnostics, "Signature indication TOTAL-FAILED\n");
    BOOST_CHECK_EQUAL(validate("TOTAL-FAILED", sivaError, {}).diagnostics, "No certificate chain found\n");
    for(string_view indication: {"INDETERMINATE", "UNKNOWN-INDICATION"})
    BOOST_TEST_CONTEXT(indication)
    {
        BOOST_CHECK_EQUAL(validate(indication, {}, {}).status, Signature::Validator::Unknown);
        BOOST_CHECK_EQUAL(validate(indication, sivaError, {}).status, Signature::Validator::Unknown);
        auto definite = validate(indication, sivaError, coverage);
        BOOST_CHECK_EQUAL(definite.status, Signature::Validator::Invalid);
        BOOST_CHECK(definite.diagnostics.contains("is not covered by the signature"));
        BOOST_CHECK(definite.diagnostics.contains("Signature indication " + string(indication)));
    }
    const auto sub = siVaIndicationError("INDETERMINATE", "NO_CERTIFICATE_CHAIN_FOUND", false, false);
    BOOST_REQUIRE(sub);
    BOOST_CHECK_EQUAL(sub->msg(), "Signature indication INDETERMINATE: NO_CERTIFICATE_CHAIN_FOUND");
}
BOOST_AUTO_TEST_SUITE_END()
