// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "XMLDocument.h"

#include <xmlsec/crypto.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/openssl/evp.h>

#include <openssl/x509.h>

#define VERSION_CHECK(major, minor, patch) (((major)<<16)|((minor)<<8)|(patch))

using namespace digidoc;

bool XMLDocument::verifySignature(XMLNode signature, const X509Cert &cert, [[maybe_unused]] Exception *e,
    xmlSecTransformUriType referenceUris) noexcept
{
    if(!cert)
        return false;
    auto mngr = make_unique_ptr<xmlSecKeysMngrDestroy>(xmlSecKeysMngrCreate());
    if(!mngr)
        return false;
    if(xmlSecCryptoAppDefaultKeysMngrInit(mngr.get()) < 0)
        return false;
    auto ctx = make_unique_ptr<xmlSecDSigCtxDestroy>(xmlSecDSigCtxCreate(mngr.get()));
    if(!ctx)
        return false;
    ctx->keyInfoReadCtx.flags |= XMLSEC_KEYINFO_FLAGS_X509DATA_DONT_VERIFY_CERTS;
#ifdef XMLSEC_DSIG_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS
    ctx->flags |= XMLSEC_DSIG_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS;
#endif
    ctx->enabledReferenceUris = referenceUris;
    auto pkey = make_unique_ptr<EVP_PKEY_free>(X509_get_pubkey(cert.handle()));
    if(!pkey) return false;
    auto data = make_unique_ptr<xmlSecKeyDataDestroy>(xmlSecOpenSSLEvpKeyAdopt(pkey.get()));
    if(!data) return false;
    pkey.release(); // adopted — data owns pkey now
    auto key = make_unique_ptr<xmlSecKeyDestroy>(xmlSecKeyCreate());
    if(!key) return false;
    if(xmlSecKeySetValue(key.get(), data.get()) < 0) return false;
    data.release(); // key owns data now
    ctx->signKey = key.release(); // ctx owns key, freed by xmlSecDSigCtxDestroy
    int result = xmlSecDSigCtxVerify(ctx.get(), signature.d);
#if VERSION_CHECK(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR, XMLSEC_VERSION_SUBMINOR) >= VERSION_CHECK(1, 3, 0)
    if(ctx->failureReason == xmlSecDSigFailureReasonReference)
    {
        for(xmlSecSize i = 0; i < xmlSecPtrListGetSize(&(ctx->signedInfoReferences)); ++i)
        {
            if(auto *ref = xmlSecDSigReferenceCtxPtr(xmlSecPtrListGetItem(&(ctx->signedInfoReferences), i));
                ref && ref->status != xmlSecDSigStatusSucceeded)
            {
                if(e)
                    e->addCause(Exception(EXCEPTION_PARAMS("Failed to validate Reference '%s'", ref->uri)));
                else
                    WARN("Failed to validate Reference '%s'", ref->uri);
            }
        }
    }
#endif
    if(result < 0)
        return false;
    return ctx->status == xmlSecDSigStatusSucceeded;
}
