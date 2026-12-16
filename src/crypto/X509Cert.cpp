// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "X509Cert.h"
#include "X509CertStore.h"

#include "crypto/OpenSSLHelpers.h"
#include "util/log.h"

#include <openssl/asn1t.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

using namespace digidoc;
using namespace std;

// RFC 3739: NameRegistrationAuthorities is SEQUENCE OF GeneralName
using NameRegistrationAuthorities = STACK_OF(GENERAL_NAME);

/**
 * SemanticsInformation ::= SEQUENCE {
 *        semanticsIdentifier         OBJECT IDENTIFIER OPTIONAL,
 *        nameRegistrationAuthorities NameRegistrationAuthorities OPTIONAL
 *        }
 */
struct SemanticsInformation {
    ASN1_OBJECT *semanticsIdentifier;
    NameRegistrationAuthorities *nameRegistrationAuthorities;
};
DECLARE_ASN1_FUNCTIONS(SemanticsInformation)

/**
 * QcType ::= SEQUENCE OF OBJECT IDENTIFIER
 */
using QcType = STACK_OF(ASN1_OBJECT);
DECLARE_ASN1_FUNCTIONS(QcType)

/**
 * QCStatement ::= SEQUENCE {
 *     statementId        OBJECT IDENTIFIER,
 *     statementInfo      ANY DEFINED BY statementId OPTIONAL}
 */
struct QCStatement {
    ASN1_OBJECT *statementId;
#ifndef TEMPLATE
    ASN1_TYPE *statementInfo;
#else
    union {
        SemanticsInformation *semanticsInformation;
        ASN1_TYPE *other;
    } statementInfo;
#endif
};
DECLARE_ASN1_FUNCTIONS(QCStatement)

/**
 * QCStatements ::= SEQUENCE OF QCStatement
 */
using QCStatements = STACK_OF(QCStatement);
#ifdef LIBRESSL_VERSION_NUMBER
#include <openssl/safestack.h>
#define sk_QCStatement_num(st) sk_num((_STACK*)st)
#define sk_QCStatement_value(st, i) (QCStatement*)sk_value((_STACK*)st, i)
#else
DEFINE_STACK_OF(QCStatement)
#endif
DECLARE_ASN1_FUNCTIONS(QCStatements)

/**
 * @class digidoc::X509Cert
 *
 * @brief Wrapper for OpenSSL X509 certificate structure.
 */

/**
 * @enum digidoc::X509Cert::Format
 * Binary encoding format
 *
 * @var digidoc::X509Cert::Der
 * ASN.1 syntax
 *
 * @var digidoc::X509Cert::Pem
 * Base64 encoded ASN.1 syntax
 */

/**
 * @class digidoc::X509Cert
 *
 * @brief Wrapper for OpenSSL X509 certificate structure.
 */

/**
 * @enum digidoc::X509Cert::Format
 * Binary encoding format
 *
 * @var digidoc::X509Cert::Der
 * ASN.1 syntax
 *
 * @var digidoc::X509Cert::Pem
 * Base64 encoded ASN.1 syntax
 */

/**
 * @enum digidoc::X509Cert::KeyUsage
 * Key usage bits defined in certificate
 *
 * @var digidoc::X509Cert::DigitalSignature
 * Key used for verifying digital signatures, other than signatures on certificates and CRLs.
 * @var digidoc::X509Cert::NonRepudiation
 * Key used to provide a non-repudiation service which protects against the signing entity falsely denying some action.
 * Used for signing certificate selection in the current library.
 * @var digidoc::X509Cert::KeyEncipherment
 * Key used for enciphering private or shortcut keys.
 * @var digidoc::X509Cert::DataEncipherment
 * Key used for directly enciphering raw user data without the use of an intermediate symmetric cipher.
 * @var digidoc::X509Cert::KeyAgreement
 * Key used for key agreement.
 * @var digidoc::X509Cert::KeyCertificateSign
 * Key used for verifying signatures on public key certificates.
 * @var digidoc::X509Cert::CRLSign
 * Key used for verifying signatures on certificate revocation lists (e.g., CRLs).
 * @var digidoc::X509Cert::EncipherOnly
 * In conjunction with KeyAgreement, key used only for enciphering data while performing key agreement.
 * @var digidoc::X509Cert::DecipherOnly
 * In conjunction with KeyAgreement, key used only for deciphering data while performing key agreement.
 */

/**
 * https://www.rfc-editor.org/rfc/rfc3739.html - id-etsi-qcs-QcCompliance
 * @since 3.13.0
 */
const string X509Cert::QC_COMPLIANT = "0.4.0.1862.1.1";
/**
 * https://www.rfc-editor.org/rfc/rfc3739.html - id-etsi-qcs-QcSSCD
 * @since 3.13.0
 */
const string X509Cert::QC_SSCD = "0.4.0.1862.1.4";
/**
 * https://www.rfc-editor.org/rfc/rfc3739.html - id-etsi-qcs-QcPDS
 * @since 3.13.0
 */
const string X509Cert::QC_QCP = "0.4.0.1862.1.5";
/**
 * https://www.rfc-editor.org/rfc/rfc3739.html - id-etsi-qcs-QcType
 * @since 3.13.0
 */
const string X509Cert::QC_QCT = "0.4.0.1862.1.6";
/**
 * https://www.rfc-editor.org/rfc/rfc3739.html - id-qcs-pkixQCSyntax-v1
 * @since 3.13.0
 */
const string X509Cert::QC_SYNTAX1 = "1.3.6.1.5.5.7.11.1";
/**
 * https://www.rfc-editor.org/rfc/rfc3739.html - id-qcs-pkixQCSyntax-v2
 * @since 3.13.0
 */
const string X509Cert::QC_SYNTAX2 = "1.3.6.1.5.5.7.11.2";
/**
 * https://www.etsi.org/deliver/etsi_en/319400_319499/31941201/01.07.01_60/en_31941201v010701p.pdf - id-etsi-qcs-semanticsId-natural
 * @since 3.13.0
 */
const string X509Cert::QCS_NATURAL = "0.4.0.194121.1.1";
/**
 * https://www.etsi.org/deliver/etsi_en/319400_319499/31941201/01.07.01_60/en_31941201v010701p.pdf - id-etsi-qcs-semanticsId-legal
 * @since 3.13.0
 */
const string X509Cert::QCS_LEGAL = "0.4.0.194121.1.2";
/**
 * https://www.etsi.org/deliver/etsi_en/319400_319499/31941205/02.06.01_60/en_31941205v020601p.pdf - id-etsi-qct-esign
 * @since 3.13.0
 */
const string X509Cert::QCT_ESIGN = "0.4.0.1862.1.6.1";
/**
 * https://www.etsi.org/deliver/etsi_en/319400_319499/31941205/02.06.01_60/en_31941205v020601p.pdf - id-etsi-qct-eseal
 * @since 3.13.0
 */
const string X509Cert::QCT_ESEAL = "0.4.0.1862.1.6.2";
/**
 * https://www.etsi.org/deliver/etsi_en/319400_319499/31941205/02.06.01_60/en_31941205v020601p.pdf - id-etsi-qct-web
 * @since 3.13.0
 */
const string X509Cert::QCT_WEB = "0.4.0.1862.1.6.3";
/**
 * https://www.etsi.org/deliver/etsi_ts/101400_101499/101456/01.04.03_60/ts_101456v010403p.pdf
 * @since 3.13.0
 */
const string X509Cert::QCP_PUBLIC_WITH_SSCD = "0.4.0.1456.1.1";
/**
 * https://www.etsi.org/deliver/etsi_ts/101400_101499/101456/01.04.03_60/ts_101456v010403p.pdf
 * @since 3.13.0
 */
const string X509Cert::QCP_PUBLIC = "0.4.0.1456.1.2";
/**
 * https://www.etsi.org/deliver/etsi_en/319400_319499/31941102/02.06.01_60/en_31941102v020601p.pdf
 * @since 3.13.0
 */
const string X509Cert::QCP_NATURAL = "0.4.0.194112.1.0";
/**
 * https://www.etsi.org/deliver/etsi_en/319400_319499/31941102/02.06.01_60/en_31941102v020601p.pdf
 * @since 3.13.0
 */
const string X509Cert::QCP_LEGAL = "0.4.0.194112.1.1";
/**
 * https://www.etsi.org/deliver/etsi_en/319400_319499/31941102/02.06.01_60/en_31941102v020601p.pdf
 * @since 3.13.0
 */
const string X509Cert::QCP_NATURAL_QSCD = "0.4.0.194112.1.2";
/**
 * https://www.etsi.org/deliver/etsi_en/319400_319499/31941102/02.06.01_60/en_31941102v020601p.pdf
 * @since 3.13.0
 */
const string X509Cert::QCP_LEGAL_QSCD = "0.4.0.194112.1.3";
/**
 * https://www.etsi.org/deliver/etsi_en/319400_319499/31941102/02.06.01_60/en_31941102v020601p.pdf
 * @since 3.13.0
 */
const string X509Cert::QCP_WEB = "0.4.0.194112.1.4";

/**
 * Retains a reference to an OpenSSL X509 certificate.
 *
 * Since 4.6.0, this constructor shares the certificate with the caller. The
 * caller remains responsible for releasing its own reference. Treat the
 * certificate as read-only while it is shared. Use X509_dup() when you need
 * an independent certificate that you can modify.
 *
 * @param cert OpenSSL X509 certificate to retain. Pass nullptr to create an
 * empty object.
 */
X509Cert::X509Cert(X509* cert)
    : cert(cert && X509_up_ref(cert) == 1 ? cert : nullptr, X509_free)
{
}

/**
 * Creates X509 certificate from a vector of bytes.
 *
 * @param bytes X509 certificate data. An empty vector creates an empty certificate.
 * @param format <code>Format</code> input bytes format (Der or Pem).
 * @throws Exception if parsing fails or bytes follow the DER certificate.
 */
X509Cert::X509Cert(const vector<unsigned char> &bytes, Format format)
    : X509Cert(bytes.data(), bytes.size(), format)
{
}

/**
 * Creates X509 certificate from raw bytes.
 *
 * @param bytes Pointer to X509 certificate data. A null pointer or zero size creates an empty certificate.
 * @param size Size of the data in bytes.
 * @param format <code>Format</code> input bytes format (Der or Pem).
 * @throws Exception if parsing fails or bytes follow the DER certificate.
 */
X509Cert::X509Cert(const unsigned char *bytes, size_t size, Format format)
{
    if(!bytes || size == 0)
        return;
    if(format == Der)
    {
        cert = d2i<d2i_X509, X509_free>(bytes, size);
        if(!cert)
            THROW_OPENSSLEXCEPTION("Expected a single DER-encoded X.509 certificate");
    }
    else
    {
        auto bio = make_unique_ptr<BIO_free>(BIO_new_mem_buf((void*)bytes, int(size)));
        cert.reset(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
        if(!cert)
            THROW_OPENSSLEXCEPTION("Failed to parse PEM-encoded X.509 certificate");
    }
}

/**
 * Creates X509 certificate from a file.
 *
 * @param path Path to the X509 certificate file.
 * @param format <code>Format</code> input file format (Der or Pem).
 * @throws Exception if the file cannot be opened, parsing fails or bytes follow the DER certificate.
 */
X509Cert::X509Cert(const string &path, Format format)
{
    if(path.empty())
        THROW("No path given to parse X509.");
    auto bio = make_unique_ptr<BIO_free>(BIO_new_file(path.c_str(), "rb"));
    if(!bio)
        THROW_OPENSSLEXCEPTION("Failed to open X.509 certificate file '%s'", path.c_str());
    if(format == Der)
    {
        cert.reset(d2i_X509_bio(bio.get(), nullptr), X509_free);
        if(cert)
        {
            char byte;
            if(int rc = BIO_read(bio.get(), &byte, 1); rc < 0)
                THROW_OPENSSLEXCEPTION("Failed to read X.509 certificate file '%s'", path.c_str());
            else if(rc > 0)
                cert.reset();
        }
        if(!cert)
            THROW_OPENSSLEXCEPTION("Expected a single DER-encoded X.509 certificate in '%s'", path.c_str());
    }
    else
    {
        cert.reset(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
        if(!cert)
            THROW_OPENSSLEXCEPTION("Failed to parse PEM-encoded X.509 certificate in '%s'", path.c_str());
    }
}

/**
 * Copy constructor.
 */
X509Cert::X509Cert(const X509Cert &other) = default;

/**
 * Move constructor.
 */
X509Cert::X509Cert(X509Cert &&other) noexcept = default;

/**
 * Clean up underlying OpenSSL X509 data.
 */
X509Cert::~X509Cert() noexcept = default;

/**
 * Encodes the X509 certificate using DER encoding.
 *
 * @return DER encoded certificate bytes.
 */
X509Cert::operator std::vector<unsigned char>() const
{
    return i2d<i2d_X509>(cert);
}

/**
 * Checks if the certificate object holds a valid OpenSSL handle.
 *
 * @return true if handle is valid.
 */
X509Cert::operator bool() const
{
    return bool(cert);
}

/**
 * Returns X.509 certificate serial number in decimal string format.
 *
 * @return Decimal serial number string.
 * @throws Exception if the serial number cannot be retrieved.
 */
string X509Cert::serial() const
{
    if(!cert)
        return {};
    if(auto bn = make_unique_ptr<BN_free>(ASN1_INTEGER_to_BN(X509_get_serialNumber(cert.get()), nullptr)))
    {
        if(auto str = make_unique_ptr(BN_bn2dec(bn.get()), [](char *data) { OPENSSL_free(data); }))
            return str.get();
    }
    return {};
}

/**
 * Returns issuer name as an \ref RFC2253 "RFC 2253" string.
 *
 * @param obj If empty, returns the full issuer DN. If a short name (e.g., "CN", "O", "C") is provided,
 * returns only that component of the issuer name.
 * @return Issuer name string.
 * @throws Exception if the conversion failed.
 */
string X509Cert::issuerName(const string &obj) const
{
    return toString<X509_get_issuer_name>(obj);
}

template<auto Func>
constexpr auto X509Cert::extension(int nid) const noexcept
{
    return make_unique_cast<Func>(cert ? X509_get_ext_d2i(cert.get(), nid, nullptr, nullptr) : nullptr);
}

/**
 * Returns the certificate's key usage bits.
 *
 * @return Vector of <code>KeyUsage</code> enums.
 */
vector<X509Cert::KeyUsage> X509Cert::keyUsage() const
{
    vector<KeyUsage> usage;
    auto keyusage = extension<ASN1_BIT_STRING_free>(NID_key_usage);
    if(!keyusage)
        return usage;

    for(int n = 0; n < 9; ++n)
    {
        if(ASN1_BIT_STRING_get_bit(keyusage.get(), n))
            usage.push_back(KeyUsage(n));
    }
    return usage;
}

/**
 * Returns the certificate's policy OIDs.
 *
 * @return Vector of policy OID strings.
 */
vector<string> X509Cert::certificatePolicies() const
{
    vector<string> pol;
    auto cp = extension<CERTIFICATEPOLICIES_free>(NID_certificate_policies);
    if(!cp)
        return pol;
    for(int i = 0; i < sk_POLICYINFO_num(cp.get()); ++i)
        pol.push_back(toOID(sk_POLICYINFO_value(cp.get(), i)->policyid));
    return pol;
}

/**
 * Returns Qualified Certificate (QC) statements as defined in \ref RFC3739 "RFC 3739" and ETSI EN 319 412-5.
 *
 * @since 3.13.0
 * @return Vector of OID strings representing QC statements.
 */
vector<string> X509Cert::qcStatements() const
{
    vector<string> result;
    if(!cert)
        return result;
    int pos = X509_get_ext_by_NID(cert.get(), NID_qcStatements, -1);
    if(pos == -1)
        return result;
    auto *ext = X509_get_ext(cert.get(), pos);
    auto qc = make_unique_cast<QCStatements_free>(ASN1_item_unpack(X509_EXTENSION_get_data(ext), ASN1_ITEM_rptr(QCStatements)));
    if(!qc)
        return result;

    for(int i = 0; i < sk_QCStatement_num(qc.get()); ++i)
    {
        QCStatement *s = sk_QCStatement_value(qc.get(), i);
        string oid = toOID(s->statementId);
        if(oid == QC_SYNTAX2)
        {
#ifndef TEMPLATE
            if(auto si = make_unique_cast<SemanticsInformation_free>(ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(SemanticsInformation), s->statementInfo)))
                result.push_back(toOID(si->semanticsIdentifier));
#else
            result.push_back(toOID(s->statementInfo.semanticsInformation->semanticsIdentifier));
#endif
        }
        else if(oid == QC_QCT)
        {
#ifndef TEMPLATE
            auto qct = make_unique_cast<QcType_free>(ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(QcType), s->statementInfo));
            if(!qct)
                continue;
            for(int j = 0; j < sk_ASN1_OBJECT_num(qct.get()); ++j)
                result.push_back(toOID(sk_ASN1_OBJECT_value(qct.get(), j)));
#else
#endif
        }
        else
            result.push_back(std::move(oid));
    }
    return result;
}

/**
 * Returns subject name as an \ref RFC2253 "RFC 2253" string.
 *
 * @param obj If empty, returns the full subject DN. If a short name (e.g., "CN", "SN", "GN") is provided,
 * returns only that component of the subject name.
 * @return Subject name string.
 * @throws Exception if the conversion failed.
 */
string X509Cert::subjectName(const string &obj) const
{
    return toString<X509_get_subject_name>(obj);
}

string X509Cert::toOID(ASN1_OBJECT *obj)
{
    string oid(80, 0);
    oid.resize(size_t(OBJ_obj2txt(oid.data(), int(oid.size()), obj, 1)));
    return oid;
};

/**
 * Converts OpenSSL X509_NAME struct to string.
 *
 * @param obj Optional parameter to extract a specific component (e.g., "CN").
 * @return String representation of the name.
 * @throws Exception if conversion failed.
 */
template<auto Func>
string X509Cert::toString(const string &obj) const
{
    string str;
    if(!cert)
        return str;
    auto *name = Func(cert.get());
    if(!name)
        THROW_OPENSSLEXCEPTION("Failed to convert X.509 certificate name");

    if(!obj.empty())
    {
        for(int i = 0; i < X509_NAME_entry_count(name); ++i)
        {
            auto *e = X509_NAME_get_entry(name, i);
            if(obj != OBJ_nid2sn(OBJ_obj2nid(X509_NAME_ENTRY_get_object(e))))
                continue;

            char *data = nullptr;
            int size = ASN1_STRING_to_UTF8((unsigned char**)&data, X509_NAME_ENTRY_get_data(e));
            str.append(data, size_t(size));
            OPENSSL_free(data);
        }
    }
    else
    {
        auto mem = make_unique_ptr<BIO_free>(BIO_new(BIO_s_mem()));
        if(!mem)
            THROW_OPENSSLEXCEPTION("Failed to allocate memory for X509_NAME conversion");

        // Convert the X509_NAME struct to string.
        if(X509_NAME_print_ex(mem.get(), name, 0, XN_FLAG_RFC2253) < 0)
            THROW_OPENSSLEXCEPTION("Failed to convert X509_NAME struct to string");

        BUF_MEM *data = nullptr;
        BIO_get_mem_ptr(mem.get(), &data);
        str.assign(data->data, data->length);
    }

    return str;
}

/**
 * Returns a borrowed handle to the OpenSSL X509 certificate.
 *
 * Treat the certificate as read-only. To retain it independently of this
 * X509Cert, acquire a reference with X509_up_ref() and release it with X509_free().
 *
 * @return Pointer to the OpenSSL X509 certificate, or nullptr if empty.
 */
X509* X509Cert::handle() const
{
    return cert.get();
}

/**
 * Checks if the certificate is a Certificate Authority (CA).
 *
 * @return true if the certificate is a CA.
 */
bool X509Cert::isCA() const
{
    auto cons = extension<BASIC_CONSTRAINTS_free>(NID_basic_constraints);
    return cons && cons->ca > 0;
}

/**
 * Validates if the certificate is within its valid time period.
 *
 * @param t Pointer to time_t. If <code>nullptr</code>, the current system time is used.
 * @return true if the certificate is valid at time <code>t</code>.
 * @throws Exception if validation fails.
 */
bool X509Cert::isValid(time_t *t) const
{
    if(!cert)
        THROW_OPENSSLEXCEPTION("Failed to validate cert");
    int notBefore = X509_cmp_time(X509_get0_notBefore(cert.get()), t);
    int notAfter = X509_cmp_time(X509_get0_notAfter(cert.get()), t);
    if(notBefore == 0 || notAfter == 0)
        THROW_OPENSSLEXCEPTION("Failed to validate cert");
    return notBefore < 0 && notAfter > 0;
}

/**
 * Verifies if the certificate is signed by a trusted issuer.
 *
 * @since 4.4.0
 * @param noqscd If true, QSCD (Qualified Signature Creation Device) requirements are not checked.
 * @param validation_time Time at which the validation is performed.
 * @return true if the certificate is verified as trusted.
 * @throws Exception if verification error occurs.
 */
bool X509Cert::verify(bool noqscd, tm validation_time) const
{
    return X509CertStore::instance()->verify(*this, noqscd, validation_time, {});
}

/**
 * Returns true if certificate is signed by trusted issuer
 * @throws Exception if error
 */
bool X509Cert::verify(bool noqscd, tm validation_time, const vector<X509Cert> &untrusted) const
{
    return X509CertStore::instance()->verify(*this, noqscd, validation_time, untrusted);
}

/**
 * Checks if the certificate object is invalid (holds no handle).
 *
 * @return true if the certificate is invalid.
 */
bool X509Cert::operator !() const
{
    return !cert;
}

/**
 * Assignment operator.
 */
X509Cert& X509Cert::operator =(const X509Cert &other) = default;

/**
 * Move assignment operator.
 */
X509Cert& X509Cert::operator =(X509Cert &&other) noexcept = default;

/**
 * Compares the certificate with an OpenSSL X509 pointer.
 *
 * @param other Pointer to OpenSSL X509 structure.
 * @return true if both refer to the same certificate.
 */
bool X509Cert::operator ==(X509 *other) const
{
    if(cert.get() == other)
        return true;
    if(!cert || !other)
        return false;
    return X509_cmp(cert.get(), other) == 0;
}

/**
 * Compares two <code>X509Cert</code> objects.
 *
 * @param other Another <code>X509Cert</code> object.
 * @return true if both refer to the same certificate.
 */
bool X509Cert::operator ==(const X509Cert &other) const
{
    return operator==(other.cert.get());
}

/**
 * Compares two <code>X509Cert</code> objects for inequality.
 *
 * @param other Another <code>X509Cert</code> object.
 * @return true if the certificates are different.
 */
bool X509Cert::operator !=(const X509Cert &other) const
{
    return !operator ==(other);
}

ASN1_SEQUENCE(SemanticsInformation) = {
    ASN1_OPT(SemanticsInformation, semanticsIdentifier, ASN1_OBJECT),
    ASN1_SEQUENCE_OF_OPT(SemanticsInformation, nameRegistrationAuthorities, GENERAL_NAME)
} ASN1_SEQUENCE_END(SemanticsInformation)
IMPLEMENT_ASN1_FUNCTIONS(SemanticsInformation)

ASN1_ITEM_TEMPLATE(QcType) =
    ASN1_EX_TEMPLATE_TYPE(ASN1_TFLG_SEQUENCE_OF, 0, statements, ASN1_OBJECT)
ASN1_ITEM_TEMPLATE_END(QcType)
IMPLEMENT_ASN1_FUNCTIONS(QcType)

#ifdef TEMPLATE
ASN1_ADB_TEMPLATE(statementdefault) = ASN1_SIMPLE(QCStatement, statementInfo.other, ASN1_ANY);
ASN1_ADB(QCStatement) = {
    ADB_ENTRY(NID_id_qt_cps, ASN1_SIMPLE(QCStatement, statementInfo.semanticsInformation, SemanticsInformation))
} ASN1_ADB_END(QCStatement, 0, statementId, 0, &statementdefault_tt, NULL);
#endif

ASN1_SEQUENCE(QCStatement) = {
    ASN1_SIMPLE(QCStatement, statementId, ASN1_OBJECT),
#ifndef TEMPLATE
    ASN1_OPT(QCStatement, statementInfo, ASN1_ANY)
#else
    ASN1_ADB_OBJECT(QCStatement)
#endif
} ASN1_SEQUENCE_END(QCStatement)
IMPLEMENT_ASN1_FUNCTIONS(QCStatement)

ASN1_ITEM_TEMPLATE(QCStatements) =
    ASN1_EX_TEMPLATE_TYPE(ASN1_TFLG_SEQUENCE_OF, 0, statements, QCStatement)
ASN1_ITEM_TEMPLATE_END(QCStatements)
IMPLEMENT_ASN1_FUNCTIONS(QCStatements)
