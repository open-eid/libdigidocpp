/*
 * SPDX-FileCopyrightText: Estonian Information System Authority
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#define BOOST_TEST_MODULE "OCSP Tests for libdigidocpp"
#include "test.h"
#include "Responder.h"

#include <crypto/OCSP.h>
#include <crypto/OpenSSLHelpers.h>
#include <crypto/PKCS12Signer.h>
#include <crypto/X509CertStore.h>

#include <openssl/x509v3.h>

class OCSPFixture: public DigiDocPPFixture
{
public:
    OCSPFixture()
    {
        initialize("ocsp-tests");
        // These internal implementations are compiled into this test executable.
        X509CertStore::instance()->update();
        responder = make_unique<test::Responder>(loadPKCS12("tsa.p12", "tsa"), loadPKCS12("ocsp.p12", "ocsp"));
        responder->addIssuer(X509Cert("inter.crt", X509Cert::Pem).handle());
        TestConfig::ocspUrl = responder->ocspUrl();
    }

    ~OCSPFixture() override
    {
        responder.reset();
    }

    inline static unique_ptr<test::Responder> responder;
};

BOOST_GLOBAL_FIXTURE(OCSPFixture);

namespace
{

// Signs the responses of one test case with another key, then restores ocsp.p12.
struct ResponderKey
{
    ResponderKey(const char *path, const char *pass, bool embedCert = true, bool pss = false)
    {
        OCSPFixture::responder->setOCSPSigner(loadPKCS12(path, pass), embedCert, pss);
    }
    ~ResponderKey()
    {
        OCSPFixture::responder->setOCSPSigner(loadPKCS12("ocsp.p12", "ocsp"));
    }
};

}

BOOST_AUTO_TEST_CASE(issuerChecksMetadataAndSignature)
{
    X509Cert issuer("inter.crt");
    X509Cert root("ca.crt");
    PKCS12Signer signer("signer1.p12", "signer1");
    X509Cert cert = signer.cert();
    BOOST_CHECK(X509CertStore::isIssuedBy(cert.handle(), issuer));
    BOOST_CHECK(!X509CertStore::isIssuedBy(cert.handle(), root));
    BOOST_CHECK(!X509CertStore::isIssuedBy(nullptr, issuer));
    BOOST_CHECK(!X509CertStore::isIssuedBy(cert.handle(), X509Cert()));

    auto tampered = make_unique_ptr<X509_free>(X509_dup(cert.handle()));
    BOOST_REQUIRE(tampered);
    auto subject = make_unique_ptr<X509_NAME_free>(X509_NAME_dup(X509_get_subject_name(tampered.get())));
    BOOST_REQUIRE(subject);
    BOOST_REQUIRE_EQUAL(X509_NAME_add_entry_by_txt(subject.get(),
        "OU", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("tampered"), -1, -1, 0), 1);
    BOOST_REQUIRE_EQUAL(X509_set_subject_name(tampered.get(), subject.get()), 1);
    BOOST_REQUIRE_GT(i2d_re_X509_tbs(tampered.get(), nullptr), 0);
    // The issuer metadata still matches, but the certificate signature no longer does.
    BOOST_REQUIRE_EQUAL(X509_check_issued(issuer.handle(), tampered.get()), X509_V_OK);
    BOOST_CHECK(!X509CertStore::isIssuedBy(tampered.get(), issuer));
    BOOST_CHECK_EQUAL(ERR_peek_error(), 0UL);

    auto wrongAKI = make_unique_ptr<X509_free>(X509_dup(cert.handle()));
    auto aki = make_unique_ptr<AUTHORITY_KEYID_free>(AUTHORITY_KEYID_new());
    BOOST_REQUIRE(wrongAKI && aki);
    aki->keyid = ASN1_OCTET_STRING_new();
    BOOST_REQUIRE(aki->keyid);
    const unsigned char keyid[] {0x01, 0x02, 0x03};
    BOOST_REQUIRE_EQUAL(ASN1_OCTET_STRING_set(aki->keyid, keyid, sizeof(keyid)), 1);
    BOOST_REQUIRE_EQUAL(X509_add1_ext_i2d(wrongAKI.get(), NID_authority_key_identifier,
        aki.get(), 0, X509V3_ADD_REPLACE), 1);
    BOOST_CHECK(!X509CertStore::isIssuedBy(wrongAKI.get(), issuer));
}

BOOST_AUTO_TEST_CASE(issuerCheckClearsExtensionErrors)
{
    X509Cert issuer("inter.crt");
    PKCS12Signer signer("signer1.p12", "signer1");
    auto cert = make_unique_ptr<X509_free>(X509_dup(signer.cert().handle()));
    auto usage = make_unique_ptr<ASN1_BIT_STRING_free>(ASN1_BIT_STRING_new());
    BOOST_REQUIRE(cert && usage);
    // Empty key usage is invalid and makes X509_check_issued() queue an error.
    BOOST_REQUIRE_EQUAL(X509_add1_ext_i2d(cert.get(), NID_key_usage,
        usage.get(), 1, X509V3_ADD_REPLACE), 1);
    BOOST_REQUIRE_GT(i2d_re_X509_tbs(cert.get(), nullptr), 0);
    auto probe = make_unique_ptr<X509_free>(X509_dup(cert.get()));
    BOOST_REQUIRE(probe);
    BOOST_CHECK_NE(X509_check_issued(issuer.handle(), probe.get()), X509_V_OK);
    BOOST_CHECK_NE(ERR_peek_error(), 0UL);
    ERR_clear_error();

    BOOST_CHECK(!X509CertStore::isIssuedBy(cert.get(), issuer));
    BOOST_CHECK_EQUAL(ERR_peek_error(), 0UL);
}

BOOST_AUTO_TEST_CASE(rejectsTrailingOCSPData)
{
    const auto cert = PKCS12Signer("signer1.p12", "signer1").cert();
    const X509Cert issuer("inter.crt");
    vector<unsigned char> der = OCSP(cert, issuer);
    BOOST_REQUIRE_NO_THROW(OCSP(der).verifyResponse(cert, {}));
    der.push_back(0);
    const OCSP embedded(der);
    BOOST_CHECK_THROW(embedded.verifyResponse(cert, {}), Exception);
    BOOST_CHECK(!embedded.responderCert());
    BOOST_CHECK(vector<unsigned char>(embedded).empty());

    TestConfig::ocspUrl += "-trailing";
    BOOST_CHECK_EXCEPTION(OCSP(cert, issuer), Exception, [](const Exception &e) {
        return exceptionContains(e, "Failed to parse OCSP response");
    });
    TestConfig::ocspUrl = OCSPFixture::responder->ocspUrl();
}

BOOST_AUTO_TEST_CASE(delegatedResponderFromAIA)
{
    // The URL comes from the certificate's AIA (http://demo.sk.ee/ocsp), sent through the responder as a proxy.
    ResponderKey key("ocsp-delegate.p12", "ocsp-delegate");
    test::ScopedValue ocspUrl(TestConfig::ocspUrl, {});
    test::ScopedValue proxyPort(TestConfig::localProxyPort, OCSPFixture::responder->port());
    PKCS12Signer signer("signer1.p12", "signer1");
    X509Cert issuer("inter.crt", X509Cert::Pem);
    try {
        OCSP ocsp(signer.cert(), issuer);
        BOOST_CHECK(X509CertStore::isIssuedBy(ocsp.responderCert().handle(), issuer));
        BOOST_CHECK_NO_THROW(ocsp.verifyResponse(signer.cert(), {}));
    } catch(const Exception &e) {
        BOOST_ERROR(e.msg());
    }
}

BOOST_AUTO_TEST_CASE(delegatedResponderNeedsOCSPSigning)
{
    ResponderKey key("signer2.p12", "signer2");
    PKCS12Signer signer("signer1.p12", "signer1");
    X509Cert issuer("inter.crt", X509Cert::Pem);
    OCSP ocsp(signer.cert(), issuer);
    BOOST_CHECK(X509CertStore::isIssuedBy(ocsp.responderCert().handle(), issuer));
    BOOST_CHECK_EXCEPTION(ocsp.verifyResponse(signer.cert(), {}), Exception, [](const Exception &e) {
        return exceptionContains(e, "OCSP responder certificate does not have id-kp-OCSPSigning EKU") &&
            !exceptionContains(e, "root ca not trusted");
    });
}

BOOST_AUTO_TEST_CASE(delegatedResponderOnlyForItsCA)
{
    ResponderKey key("ocsp-delegate.p12", "ocsp-delegate");
    PKCS12Signer signer("signer1.p12", "signer1");
    X509Cert issuer("inter.crt", X509Cert::Pem);
    X509Cert other("47101010033.cer");
    X509Cert otherIssuer = X509CertStore::instance()->findIssuer(other, X509CertStore::CA);
    BOOST_REQUIRE(otherIssuer);
    OCSPFixture::responder->setExtraStatus(other.handle(), otherIssuer.handle());
    OCSP ocsp(signer.cert(), issuer);
    OCSPFixture::responder->setExtraStatus(nullptr, nullptr);
    BOOST_CHECK_EXCEPTION(ocsp.verifyResponse(signer.cert(), {}), Exception, [](const Exception &e) {
        return exceptionContains(e, "OCSP responder is not authorized for every certificate status in the response");
    });
}

BOOST_AUTO_TEST_CASE(crossCAResponder)
{
    // Historical SK setup: ocsp.p12 is issued by the root CA, not by the signer's CA.
    PKCS12Signer signer("signer1.p12", "signer1");
    X509Cert issuer("inter.crt", X509Cert::Pem);
    OCSP ocsp(signer.cert(), issuer);
    BOOST_CHECK(!X509CertStore::isIssuedBy(ocsp.responderCert().handle(), issuer));
    BOOST_CHECK_NO_THROW(ocsp.verifyResponse(signer.cert(), {}));
}

BOOST_AUTO_TEST_CASE(crossCAResponderMustBeListed)
{
    // Neither responder is a TSL OCSP service or issued by the SK CA of 47101010033.cer.
    X509Cert cert("47101010033.cer");
    X509Cert issuer = X509CertStore::instance()->findIssuer(cert, X509CertStore::CA);
    BOOST_REQUIRE(issuer);
    OCSPFixture::responder->addIssuer(issuer.handle());
    for(auto [path, pass]: {pair{"ocsp-delegate.p12", "ocsp-delegate"}, pair{"signer1.p12", "signer1"}})
    {
        BOOST_TEST_CONTEXT(path)
        {
            ResponderKey key(path, pass);
            OCSP ocsp(cert, issuer);
            BOOST_CHECK(!X509CertStore::isIssuedBy(ocsp.responderCert().handle(), issuer));
            BOOST_CHECK_EXCEPTION(ocsp.verifyResponse(cert, {}), Exception, [](const Exception &e) {
                return exceptionContains(e, "OCSP responder is not authorized for the certificate's CA");
            });
        }
    }
}

BOOST_AUTO_TEST_CASE(crossCAListedResponder)
{
    // ocsp.p12 is a TSL OCSP service, like SK OCSP RESPONDER 2011 answering for other CAs.
    X509Cert cert("47101010033.cer");
    X509Cert issuer = X509CertStore::instance()->findIssuer(cert, X509CertStore::CA);
    BOOST_REQUIRE(issuer);
    OCSPFixture::responder->addIssuer(issuer.handle());
    OCSP ocsp(cert, issuer);
    BOOST_CHECK(!X509CertStore::isIssuedBy(ocsp.responderCert().handle(), issuer));
    BOOST_CHECK_NO_THROW(ocsp.verifyResponse(cert, {}));
}

BOOST_AUTO_TEST_CASE(responderFromCertificateValues)
{
    // The response does not embed the signer certificate; it comes from CertificateValues.
    PKCS12Signer signer("signer1.p12", "signer1");
    X509Cert issuer("inter.crt", X509Cert::Pem);
    {
        ResponderKey key("ocsp-delegate.p12", "ocsp-delegate", false);
        OCSP ocsp(signer.cert(), issuer);
        BOOST_CHECK(!ocsp.responderCert());
        BOOST_CHECK_NO_THROW(ocsp.verifyResponse(signer.cert(), {PKCS12Signer("ocsp-delegate.p12", "ocsp-delegate").cert()}));
    }
    ResponderKey key("signer2.p12", "signer2", false);
    OCSP ocsp(signer.cert(), issuer);
    BOOST_CHECK_EXCEPTION(ocsp.verifyResponse(signer.cert(), {PKCS12Signer("signer2.p12", "signer2").cert()}), Exception, [](const Exception &e) {
        return exceptionContains(e, "OCSP responder certificate does not have id-kp-OCSPSigning EKU");
    });
}

BOOST_AUTO_TEST_CASE(pssResponderFromCertificateValues)
{
    // An ordinary RSA key signs with RSASSA-PSS padding; its certificate is not in the response.
    ResponderKey key("ocsp-delegate.p12", "ocsp-delegate", false, true);
    PKCS12Signer signer("signer1.p12", "signer1");
    X509Cert issuer("inter.crt", X509Cert::Pem);
    OCSP ocsp(signer.cert(), issuer);
    BOOST_CHECK_NO_THROW(ocsp.verifyResponse(signer.cert(), {PKCS12Signer("ocsp-delegate.p12", "ocsp-delegate").cert()}));
}

BOOST_AUTO_TEST_CASE(pssResponderFromTSL)
{
    // ocsp.p12 is listed in the TSL; the response signed with RSASSA-PSS padding does not embed it.
    ResponderKey key("ocsp.p12", "ocsp", false, true);
    PKCS12Signer signer("signer1.p12", "signer1");
    X509Cert issuer("inter.crt", X509Cert::Pem);
    OCSP ocsp(signer.cert(), issuer);
    BOOST_CHECK(ocsp.responderCert());
    BOOST_CHECK_NO_THROW(ocsp.verifyResponse(signer.cert(), {}));
}
