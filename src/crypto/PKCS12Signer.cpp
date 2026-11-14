// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "PKCS12Signer.h"

#include "crypto/Digest.h"
#include "crypto/OpenSSLHelpers.h"
#include "crypto/X509Cert.h"
#include "util/log.h"

using namespace digidoc;
using namespace std;

struct PKCS12Signer::Private: KeyPair {};

/**
 * @class digidoc::PKCS12Signer
 * @brief Implements <code>Signer</code> interface for PKCS#12 files.
 */


/**
 * Initializes the PKCS12 signer with PKCS#12 file and password.
 *
 * @param path PKCS#12 file path
 * @param pass PKCS#12 file password
 * @throws Exception throws exception if the file is not found, the password is wrong, or the file
 * does not contain a private key with a matching certificate
 */
PKCS12Signer::PKCS12Signer(const string &path, const string &pass)
    : d(make_unique<Private>(Private{loadPKCS12(path.c_str(), pass.c_str())}))
{}

PKCS12Signer::~PKCS12Signer() noexcept = default;

X509Cert PKCS12Signer::cert() const
{
    return X509Cert(d->cert.get());
}

vector<unsigned char> PKCS12Signer::sign(const string &method, const vector<unsigned char> &digest) const
{
    DEBUG("PKCS12Signer::sign(method = %s, digest = %zu)", method.c_str(), digest.size());

    int result = 0;
    vector<unsigned char> signature;
    size_t size = 0;
    auto ctx = make_unique_ptr<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new(d->key.get(), nullptr));
    if(!ctx || EVP_PKEY_sign_init(ctx.get()) <= 0)
        THROW_OPENSSLEXCEPTION("Failed to sign the digest");
    switch(EVP_PKEY_base_id(d->key.get()))
    {
    case EVP_PKEY_RSA:
    {
        if(Digest::isRsaPssUri(method)) {
            if(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PSS_PADDING) <= 0 ||
                EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx.get(), RSA_PSS_SALTLEN_DIGEST) <= 0)
                break;
        } else if(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PADDING) <= 0)
            break;
        if(EVP_PKEY_CTX_set_signature_md(ctx.get(), EVP_get_digestbynid(Digest::toMethod(method))) <= 0 ||
            EVP_PKEY_sign(ctx.get(), nullptr, &size, digest.data(), digest.size()) <= 0)
            break;
        signature.resize(size);
        result = EVP_PKEY_sign(ctx.get(), signature.data(), &size, digest.data(), digest.size());
        break;
    }
    case EVP_PKEY_EC:
    {
        if(EVP_PKEY_sign(ctx.get(), nullptr, &size, digest.data(), digest.size()) <= 0)
            break;
        vector<unsigned char> asn1(size);
        result = EVP_PKEY_sign(ctx.get(), asn1.data(), &size, digest.data(), digest.size());
        if(result <= 0)
            break;
        asn1.resize(size);
        auto sig = d2i<d2i_ECDSA_SIG, ECDSA_SIG_free>(asn1);
        if(!sig)
            THROW_OPENSSLEXCEPTION("Failed to decode the ECDSA signature");
        const BIGNUM *r = nullptr, *s = nullptr;
        ECDSA_SIG_get0(sig.get(), &r, &s);
        // RFC 9231 section 2.3.6: r and s are each padded to the curve order size
        const auto half = size_t(EVP_PKEY_bits(d->key.get()) + 7) / 8;
        signature.resize(half * 2);
        if(BN_bn2binpad(r, signature.data(), int(half)) <= 0)
            THROW("Error copying signature 'r' value to buffer");
        if(BN_bn2binpad(s, signature.data() + half, int(half)) <= 0)
            THROW("Error copying signature 's' value to buffer");
        break;
    }
    default: THROW("Unsupported private key");
    }
    if(result != 1)
        THROW_OPENSSLEXCEPTION("Failed to sign the digest");
    return signature;
}
