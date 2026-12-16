// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "Responder.h"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#include <sys/time.h>
#endif

#include <algorithm>
#include <array>
#include <cstdio>
#include <stdexcept>
#include <string_view>
#include <utility>

using namespace digidoc;
using namespace digidoc::test;
using namespace std;

namespace
{

[[noreturn]] void fail(const char *msg)
{
    ERR_print_errors_fp(stderr);
    throw runtime_error(msg);
}

}

/**
 * Starts RFC 3161 time-stamping and RFC 6960 OCSP services on a free 127.0.0.1
 * port, so that the signing tests do not depend on the network and the demo
 * services.
 *
 * The time-stamping unit and OCSP responder certificates and keys are
 * @a tsaKeys and @a ocspKeys. The test TSL (EE_T.xml) lists them as TSA/QTST
 * and Certstatus/OCSP/QC services, so their responses validate like those of
 * qualified services. The services answer POST requests to tsaUrl() and
 * ocspUrl() on a single thread, one connection at a time.
 *
 * The OCSP service reports certificates issued by an addIssuer() CA as good,
 * unless setStatus() says otherwise, and all other certificates as unknown.
 * It also accepts the absolute URLs of proxy requests, so port() can serve as
 * an HTTP proxy for the URLs in the test certificates.
 */
Responder::Responder(KeyPair tsaKeys, KeyPair ocspKeys)
    : ctx(TS_RESP_CTX_new())
    , ocspSigner(std::move(ocspKeys))
    , address(BIO_ADDR_new())
{
    if(!ctx || !address)
        fail("Failed to allocate the responder");

    auto policy = make_unique_ptr<ASN1_OBJECT_free>(OBJ_txt2obj("0.4.0.2023.1.1", 1)); // ETSI best practices policy
    if(TS_RESP_CTX_set_signer_cert(ctx.get(), tsaKeys.cert.get()) != 1 ||
        TS_RESP_CTX_set_signer_key(ctx.get(), tsaKeys.key.get()) != 1 ||
        !policy || TS_RESP_CTX_set_def_policy(ctx.get(), policy.get()) != 1 ||
        TS_RESP_CTX_set_signer_digest(ctx.get(), EVP_sha256()) != 1 ||
        TS_RESP_CTX_set_ess_cert_id_digest(ctx.get(), EVP_sha256()) != 1)
        fail("Failed to configure the time-stamping responder");
    for(const EVP_MD *md: {EVP_sha224(), EVP_sha256(), EVP_sha384(), EVP_sha512(),
            EVP_sha3_224(), EVP_sha3_256(), EVP_sha3_384(), EVP_sha3_512()})
    {
        if(TS_RESP_CTX_add_md(ctx.get(), md) != 1)
            fail("Failed to configure the time-stamping responder");
    }
    TS_RESP_CTX_set_serial_cb(ctx.get(), [](TS_RESP_CTX *, void *data) -> ASN1_INTEGER * {
        auto serial = make_unique_ptr<ASN1_INTEGER_free>(ASN1_INTEGER_new());
        if(!serial || ASN1_INTEGER_set(serial.get(), ++static_cast<Responder*>(data)->serial) != 1)
            return nullptr;
        return serial.release();
    }, this);

    BIO_ADDRINFO *info {};
    if(BIO_lookup_ex("127.0.0.1", "0", BIO_LOOKUP_SERVER, AF_INET, SOCK_STREAM, 0, &info) != 1)
        fail("Failed to resolve the responder address");
    socket = BIO_socket(BIO_ADDRINFO_family(info), BIO_ADDRINFO_socktype(info), BIO_ADDRINFO_protocol(info), 0);
    bool listening = socket != -1 && BIO_listen(socket, BIO_ADDRINFO_address(info), 0) == 1;
    BIO_ADDRINFO_free(info);
    BIO_sock_info_u sockInfo {address.get()};
    if(!listening || BIO_sock_info(socket, BIO_SOCK_INFO_ADDRESS, &sockInfo) != 1)
    {
        if(socket != -1)
            BIO_closesocket(socket);
        fail("Failed to start the responder");
    }
    char *port = BIO_ADDR_service_string(address.get(), 1);
    portNumber = port ? port : "";
    OPENSSL_free(port);
    string base = "http://127.0.0.1:" + portNumber;
    tsa = base + "/tsa";
    ocsp = base + "/ocsp";
    thread = std::thread(&Responder::run, this);
}

Responder::~Responder()
{
    stop = true;
    // Wake up the blocking accept() in run() with a connection of our own.
    if(int s = BIO_socket(BIO_ADDR_family(address.get()), SOCK_STREAM, 0, 0); s != -1)
    {
        BIO_connect(s, address.get(), 0);
        BIO_closesocket(s);
    }
    thread.join();
    BIO_closesocket(socket);
}

/**
 * Makes the OCSP service report certificates issued by @a issuer as good.
 */
void Responder::addIssuer(X509 *issuer)
{
    X509_up_ref(issuer);
    lock_guard lock(mutex);
    issuers.emplace_back(issuer);
}

/**
 * Sets the OCSP status of @a cert: V_OCSP_CERTSTATUS_GOOD, V_OCSP_CERTSTATUS_REVOKED
 * or V_OCSP_CERTSTATUS_UNKNOWN. Its issuer must have been added with addIssuer().
 */
void Responder::setStatus(X509 *cert, int status)
{
    lock_guard lock(mutex);
    auto issuer = ranges::find_if(issuers, [cert](const auto &i) {
        return X509_check_issued(i.get(), cert) == X509_V_OK;
    });
    if(issuer == issuers.cend())
        throw runtime_error("Responder::setStatus: the issuer has not been added");
    X509_up_ref(cert);
    statuses.push_back({make_unique_ptr<X509_free>(cert), issuer->get(), status});
}

/**
 * Signs the following OCSP responses with @a signer instead of the constructor's
 * OCSP responder key. Without @a embedCert the responses do not contain the
 * signer certificate, so the client must find it elsewhere. With @a pss an RSA
 * key signs with RSASSA-PSS padding.
 */
void Responder::setOCSPSigner(KeyPair signer, bool embedCert, bool pss)
{
    lock_guard lock(mutex);
    ocspSigner = std::move(signer);
    ocspSignFlags = embedCert ? 0 : OCSP_NOCERTS;
    ocspPSS = pss;
}

/**
 * Adds a good status for @a cert, issued by @a issuer, to every following OCSP
 * response, whatever the request asks for. Null pointers remove it.
 */
void Responder::setExtraStatus(X509 *cert, X509 *issuer)
{
    if(cert)
        X509_up_ref(cert);
    if(issuer)
        X509_up_ref(issuer);
    lock_guard lock(mutex);
    extraCert = make_unique_ptr<X509_free>(cert);
    extraIssuer = make_unique_ptr<X509_free>(issuer);
}

void Responder::run()
{
    while(!stop)
    {
        int client = BIO_accept_ex(socket, nullptr, 0);
        if(client == -1)
            continue;
        if(stop)
            BIO_closesocket(client);
        else
            handle(client);
        ERR_clear_error();
    }
    OPENSSL_thread_stop();
}

void Responder::handle(int client)
{
#ifdef _WIN32
    const DWORD timeout = 1000;
#else
    const timeval timeout {1, 0};
#endif
    for(int option: {SO_RCVTIMEO, SO_SNDTIMEO})
    {
        if(setsockopt(client, SOL_SOCKET, option,
            reinterpret_cast<const char*>(&timeout), sizeof(timeout)) != 0)
        {
            BIO_closesocket(client);
            return;
        }
    }
    auto sock = make_unique_ptr<BIO_free>(BIO_new_socket(client, BIO_CLOSE));
    if(!sock)
    {
        BIO_closesocket(client);
        return;
    }
    auto bio = make_unique_ptr<BIO_free_all>(BIO_new(BIO_f_buffer()));
    if(!bio)
        return;
    BIO_push(bio.get(), sock.release());

    // Request line, then the headers up to the empty line. The body is a DER
    // TimeStampReq or OCSPRequest that carries its own length, so
    // Content-Length is not needed.
    array<char, 1024> line {};
    if(BIO_gets(bio.get(), line.data(), int(line.size())) <= 0)
        return;
    string_view target = line.data();
    bool isPost = target.starts_with("POST ");
    if(isPost)
        target.remove_prefix(5);
    // Requests through a proxy carry the absolute URL (RFC 9112 section 3.2.2).
    if(target.starts_with("http://"))
        target.remove_prefix(min(target.find('/', 7), target.size()));
    target = target.substr(0, target.find(' '));
    constexpr string_view suffix = "-trailing";
    const bool trailingData = target.ends_with(suffix);
    if(trailingData)
        target.remove_suffix(suffix.size());
    bool isTSA = isPost && target == "/tsa";
    bool isOCSP = isPost && target == "/ocsp";
    do
    {
        if(BIO_gets(bio.get(), line.data(), int(line.size())) <= 0)
            return;
        if(stop)
            return;
    }
    while(string_view(line.data()) != "\r\n");

    unsigned char *der {};
    int size = -1;
    const char *contentType {};
    if(isTSA)
    {
        if(auto resp = make_unique_ptr<TS_RESP_free>(TS_RESP_create_response(ctx.get(), bio.get())))
            size = i2d_TS_RESP(resp.get(), &der);
        contentType = "application/timestamp-reply";
    }
    else if(isOCSP)
    {
        if(auto resp = ocspResponse(bio.get()))
            size = i2d_OCSP_RESPONSE(resp.get(), &der);
        contentType = "application/ocsp-response";
    }
    if(stop)
    {
        OPENSSL_free(der);
        return;
    }

    if(size > 0)
    {
        BIO_printf(bio.get(), "HTTP/1.0 200 OK\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %d\r\n"
            "Connection: close\r\n\r\n", contentType, size + int(trailingData));
        BIO_write(bio.get(), der, size);
        if(trailingData)
            BIO_write(bio.get(), "\0", 1);
    }
    else
        BIO_printf(bio.get(), "HTTP/1.0 %s\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n", contentType ? "500 Internal Server Error" : "404 Not Found");
    BIO_flush(bio.get());
    OPENSSL_free(der);
}

unique_free_d<OCSP_RESPONSE_free> Responder::ocspResponse(BIO *bio)
{
    auto req = make_unique_ptr<OCSP_REQUEST_free>(d2i_OCSP_REQUEST_bio(bio, nullptr));
    if(!req)
        return make_unique_ptr<OCSP_RESPONSE_free>(OCSP_response_create(OCSP_RESPONSE_STATUS_MALFORMEDREQUEST, nullptr));
    auto basic = make_unique_ptr<OCSP_BASICRESP_free>(OCSP_BASICRESP_new());
    auto thisUpdate = make_unique_ptr<ASN1_TIME_free>(X509_gmtime_adj(nullptr, 0));
    auto revocationTime = make_unique_ptr<ASN1_TIME_free>(X509_gmtime_adj(nullptr, -60 * 60));
    if(!basic || !thisUpdate || !revocationTime)
        return make_unique_ptr<OCSP_RESPONSE_free>(nullptr);

    lock_guard lock(mutex);
    for(int i = 0, count = OCSP_request_onereq_count(req.get()); i < count; ++i)
    {
        OCSP_CERTID *id = OCSP_onereq_get0_id(OCSP_request_onereq_get0(req.get(), i));
        ASN1_OBJECT *mdObj {};
        OCSP_id_get0_info(nullptr, &mdObj, nullptr, nullptr, id);
        const EVP_MD *md = EVP_get_digestbyobj(mdObj);
        int status = V_OCSP_CERTSTATUS_UNKNOWN;
        if(md && ranges::any_of(issuers, [&](const auto &issuer) {
                auto issuerId = make_unique_ptr<OCSP_CERTID_free>(OCSP_cert_to_id(md, nullptr, issuer.get()));
                return issuerId && OCSP_id_issuer_cmp(issuerId.get(), id) == 0;
            }))
        {
            status = V_OCSP_CERTSTATUS_GOOD;
            for(const CertStatus &s: statuses)
            {
                auto certId = make_unique_ptr<OCSP_CERTID_free>(OCSP_cert_to_id(md, s.cert.get(), s.issuer));
                if(certId && OCSP_id_cmp(certId.get(), id) == 0)
                    status = s.status;
            }
        }
        if(!OCSP_basic_add1_status(basic.get(), id, status, OCSP_REVOKED_STATUS_UNSPECIFIED,
                status == V_OCSP_CERTSTATUS_REVOKED ? revocationTime.get() : nullptr, thisUpdate.get(), nullptr))
            return make_unique_ptr<OCSP_RESPONSE_free>(nullptr);
    }
    if(extraCert)
    {
        auto id = make_unique_ptr<OCSP_CERTID_free>(OCSP_cert_to_id(nullptr, extraCert.get(), extraIssuer.get()));
        if(!id || !OCSP_basic_add1_status(basic.get(), id.get(), V_OCSP_CERTSTATUS_GOOD, 0, nullptr, thisUpdate.get(), nullptr))
            return make_unique_ptr<OCSP_RESPONSE_free>(nullptr);
    }
    auto mdctx = make_unique_ptr<EVP_MD_CTX_free>(EVP_MD_CTX_new());
    EVP_PKEY_CTX *pctx {};
    if(OCSP_copy_nonce(basic.get(), req.get()) <= 0 || !mdctx ||
        EVP_DigestSignInit(mdctx.get(), &pctx, EVP_sha256(), nullptr, ocspSigner.key.get()) != 1 ||
        (ocspPSS && (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0 ||
            EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) <= 0)) ||
        OCSP_basic_sign_ctx(basic.get(), ocspSigner.cert.get(), mdctx.get(), nullptr, ocspSignFlags) != 1)
        return make_unique_ptr<OCSP_RESPONSE_free>(nullptr);
    return make_unique_ptr<OCSP_RESPONSE_free>(OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic.get()));
}
