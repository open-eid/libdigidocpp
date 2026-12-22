// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include "SiVaContainer.h"
#include "XMLDocument.h"
#include "json.hpp"
#include "crypto/Digest.h"
#include "crypto/TS.h"
#include "util/DateTime.h"
#include "util/File.h"
#include "util/algorithm.h"
#include "util/ZipSerialize.h"
#include "util/log.h"

#include <array>
#include <optional>
#include <set>

namespace digidoc
{
inline bool isSiVaCAdESSignature(std::string_view file)
{
    return file.starts_with("META-INF/") && util::File::directory(file) == "META-INF" &&
        util::File::fileName(file).contains("signature") && util::File::fileExtension(file, {"p7s"});
}

constexpr bool isSiVaDataFile(std::string_view file) noexcept
{
    return file != "mimetype" && !file.starts_with("META-INF/") && !file.ends_with('/');
}

constexpr bool isSiVaRootDataFile(std::string_view file) noexcept
{
    return isSiVaDataFile(file) && file.find_first_of("/\\") == std::string_view::npos;
}

struct SiVaSignatureReport
{
    SiVaSignatureInfo info;
    std::string signatureScopesError;
    std::vector<std::string> errors, warnings, signatureScopes;
};

struct SiVaReport
{
    std::optional<std::vector<std::string>> requestErrors;
    std::vector<SiVaSignatureReport> signatures;
};

template<nlohmann::json::value_t type>
inline const nlohmann::json *siVaMember(const nlohmann::json &object, std::string_view key,
    bool required = false)
{
    const auto i = object.find(key);
    if(i == object.end() || i->is_null())
    {
        if(required)
            THROW("Malformed SiVa response: '%.*s' is missing", STR_VIEW_FMT(key));
        return nullptr;
    }
    if(i->type() != type)
        THROW("Malformed SiVa response: '%.*s' has an unexpected type", STR_VIEW_FMT(key));
    return &*i;
}

inline std::string siVaString(const nlohmann::json &object, std::string_view key, bool required = false)
{
    const auto *value = siVaMember<nlohmann::json::value_t::string>(object, key, required);
    return value ? value->get<std::string>() : std::string();
}

inline std::vector<unsigned char> siVaBase64(const nlohmann::json &object, std::string_view key, bool required = false)
{
    const auto *value = siVaMember<nlohmann::json::value_t::string>(object, key, required);
    std::vector<unsigned char> result;
    if(!value)
        return result;
    try {
        result = from_base64(value->get_ref<const std::string&>());
    } catch(const Exception &) {
        THROW("Malformed SiVa response: '%.*s' is not valid Base64", STR_VIEW_FMT(key));
    }
    if(required && result.empty())
        THROW("Malformed SiVa response: '%.*s' is empty", STR_VIEW_FMT(key));
    return result;
}

inline X509Cert siVaCertificate(const nlohmann::json &certificate, std::string_view type)
{
    const auto der = siVaBase64(certificate, "content", true);
    try {
        return X509Cert(der, X509Cert::Der);
    } catch(const Exception &) {
        THROW("Malformed SiVa response: '%.*s' certificate cannot be parsed", STR_VIEW_FMT(type));
    }
}

inline TSAInfo siVaArchiveTimeStamp(const nlohmann::json &timeStamp)
{
    TS ts(siVaBase64(timeStamp, "content", true));
    auto time = util::date::to_string(ts.time());
    if(time.empty())
        THROW("Malformed SiVa response: archive time-stamp token cannot be parsed");
    return {ts.cert(), std::move(time)};
}

template<typename F>
inline void forEachSiVaObject(const nlohmann::json &object, std::string_view key, F &&f)
{
    const auto *list = siVaMember<nlohmann::json::value_t::array>(object, key);
    if(list) for(const auto &item: *list)
    {
        if(!item.is_object())
            THROW("Malformed SiVa response: '%.*s' contains an entry that is not an object", STR_VIEW_FMT(key));
        f(item);
    }
}

inline std::vector<std::string> requireSiVaSignatureScopes(const nlohmann::json &scopes)
{
    if(!scopes.is_array() || scopes.empty())
        THROW("SiVa did not report data file coverage for an ASiC signature");
    std::vector<std::string> names;
    for(const auto &scope: scopes)
    {
        const auto name = scope.find("name");
        if(!scope.is_object() || name == scope.end() || !name->is_string() || name->get_ref<const std::string&>().empty())
            THROW("SiVa reported an ASiC signature scope without a valid data file name");
        if(const auto type = scope.find("scope"); type == scope.end() || *type != "ARCHIVED")
            names.push_back(name->get<std::string>());
    }
    return names;
}

inline SiVaReport parseSiVaReport(std::string_view content)
{
    using json = nlohmann::json;
    const json result = json::parse(content, nullptr, false);
    if(result.is_discarded() || !result.is_object())
        THROW("Failed to parse to SiVa response");

    SiVaReport report;
    if(siVaMember<json::value_t::array>(result, "requestErrors"))
    {
        auto &errors = report.requestErrors.emplace();
        forEachSiVaObject(result, "requestErrors", [&errors](const json &error) {
            errors.push_back(siVaString(error, "message"));
        });
        return report;
    }

    const json &validationReport = *siVaMember<json::value_t::object>(result, "validationReport", true);
    const json &conclusion = *siVaMember<json::value_t::object>(validationReport, "validationConclusion", true);
    forEachSiVaObject(conclusion, "signatures", [&report](const json &signature) {
        auto &s = report.signatures.emplace_back();
        s.info.id = siVaString(signature, "id", true);
        s.info.indication = siVaString(signature, "indication", true);
        s.info.subIndication = siVaString(signature, "subIndication");
        s.info.claimedSigningTime = siVaString(signature, "claimedSigningTime");
        s.info.signatureFormat = siVaString(signature, "signatureFormat");
        s.info.signedBy = siVaString(signature, "signedBy");
        s.info.signatureMethod = siVaString(signature, "signatureMethod");
        s.info.signatureLevel = siVaString(signature, "signatureLevel");
        if(const auto *info = siVaMember<json::value_t::object>(signature, "info"))
        {
            s.info.bestSignatureTime = siVaString(*info, "bestSignatureTime");
            s.info.timestampCreationTime = siVaString(*info, "timestampCreationTime");
            s.info.ocspResponseCreationTime = siVaString(*info, "ocspResponseCreationTime");
            s.info.messageImprint = siVaBase64(*info, "timeAssertionMessageImprint");
            forEachSiVaObject(*info, "signerRole", [&s](const json &role) {
                s.info.signerRoles.push_back(siVaString(role, "claimedRole", true));
            });
            if(const auto *place = siVaMember<json::value_t::object>(*info, "signatureProductionPlace"))
            {
                s.info.city = siVaString(*place, "city");
                s.info.stateOrProvince = siVaString(*place, "stateOrProvince");
                s.info.postalCode = siVaString(*place, "postalCode");
                s.info.countryName = siVaString(*place, "countryName");
            }
            forEachSiVaObject(*info, "archiveTimeStamps", [&s](const json &timeStamp) {
                s.info.archiveTimeStamps.push_back(siVaArchiveTimeStamp(timeStamp));
            });
        }
        forEachSiVaObject(signature, "certificates", [&s](const json &certificate) {
            const auto type = siVaString(certificate, "type", true);
            if(type == "SIGNING")
                s.info.signingCertificate = siVaCertificate(certificate, type);
            else if(type == "REVOCATION")
                s.info.ocspCertificate = siVaCertificate(certificate, type);
            else if(type == "SIGNATURE_TIMESTAMP")
                s.info.tsCertificate = siVaCertificate(certificate, type);
            else if(type == "ARCHIVE_TIMESTAMP" && s.info.archiveTimeStamps.empty())
                s.info.archiveTimeStamps.push_back({siVaCertificate(certificate, type), {}});
            else
                siVaBase64(certificate, "content", true);
        });
        forEachSiVaObject(signature, "errors", [&s](const json &error) {
            s.errors.push_back(siVaString(error, "content", true));
        });
        forEachSiVaObject(signature, "warnings", [&s](const json &warning) {
            s.warnings.push_back(siVaString(warning, "content", true));
        });
        try {
            static const json missing;
            const auto scopes = signature.find("signatureScopes");
            s.signatureScopes = requireSiVaSignatureScopes(scopes == signature.end() ? missing : *scopes);
        } catch(const Exception &e) {
            s.signatureScopesError = e.msg();
        }
    });
    return report;
}

inline std::optional<Exception> siVaIndicationError(std::string_view indication, std::string_view subIndication,
    bool hasErrors, bool hasContainerErrors)
{
    if(indication == "TOTAL-PASSED" || (indication == "TOTAL-FAILED" && (hasErrors || hasContainerErrors)))
        return {};
    Exception e(EXCEPTION_PARAMS("Signature indication %.*s%s%.*s", STR_VIEW_FMT(indication),
        subIndication.empty() ? "" : ": ", STR_VIEW_FMT(subIndication)));
    if(indication != "TOTAL-FAILED" && !hasContainerErrors)
        e.setCode(Exception::CertificateUnknown);
    return e;
}

inline void validateSiVaSignature(const SiVaSignatureInfo &info, const std::vector<Exception> &errors,
    const std::vector<Exception> &containerErrors, const std::vector<Exception> &warnings, const std::string &policy)
{
    constexpr std::array QES { "QESIG", "QES", "QESEAL", "ADESEAL_QC", "ADESEAL" };
    Exception e(EXCEPTION_PARAMS("Signature validation"));
    try {
        for(const Exception &exception: errors)
            e.addCause(exception);
        for(const Exception &exception: containerErrors)
            e.addCause(exception);
        for(const Exception &warning: warnings)
        {
            if(!Exception::hasWarningIgnore(warning.code()))
                e.addCause(warning);
        }
        if(auto indication = siVaIndicationError(info.indication, info.subIndication,
                !errors.empty(), !containerErrors.empty()))
            e.addCause(*indication);
        if(!info.signatureMethod.empty() && !Exception::hasWarningIgnore(Exception::SignatureDigestWeak) &&
            Digest::isWeakDigest(info.signatureMethod))
        {
            Exception ex(EXCEPTION_PARAMS("Signature digest weak"));
            ex.setCode(Exception::SignatureDigestWeak);
            e.addCause(ex);
        }
        if(info.indication == "TOTAL-PASSED")
        {
            if(policy == Signature::POLv2 && !info.signatureLevel.empty() && !contains(QES, info.signatureLevel))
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

inline std::vector<std::string_view> uncoveredSiVaDataFiles(const std::vector<std::string_view> &files,
    const std::set<std::string, std::less<>> &covered)
{
    std::vector<std::string_view> result;
    for(std::string_view file: files)
    {
        if(isSiVaDataFile(file) && !covered.contains(file))
            result.push_back(file);
    }
    return result;
}

template<class Extract>
void extractSiVaDataFiles(const ZipSerialize &zip, const std::vector<std::string_view> &files,
    const std::set<std::string, std::less<>> &signedFiles, Extract extract)
{
    std::array<char, 10240> buffer{};
    for(std::string_view file: files)
    {
        if(signedFiles.contains(file) && isSiVaRootDataFile(file))
        {
            extract(file);
            continue;
        }
        auto read = zip.read(file);
        while(read(buffer.data(), buffer.size()) != 0) {}
    }
}
}
