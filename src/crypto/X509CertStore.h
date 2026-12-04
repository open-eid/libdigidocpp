// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include "../Exports.h"

#include "util/memory.h"

#include <vector>
#include <ctime>

using X509_STORE = struct x509_store_st;
using X509_STORE_CTX = struct x509_store_ctx_st;
using X509 = struct x509_st;

namespace digidoc
{
    class X509Cert;
    /**
     * X.509 certificate store interface.
     */
    class X509CertStore
    {
    public:
        enum Type { CA, TSA, OCSP, OCSPResponder };

        static X509CertStore* instance();

        void activate(const X509Cert &cert) const;
        std::vector<X509Cert> certs(Type type) const;
        X509Cert findIssuer(const X509Cert &cert, Type type) const;
        static bool isIssuedBy(X509 *cert, const X509Cert &issuer);
        static X509Cert issuerFromAIA(const X509Cert &cert);
        static unique_free_t<X509_STORE> createStore(Type type, tm &tm);
        static unique_free_t<X509> legacyCertificate(X509 *cert);
        void update() const;
        bool verify(const X509Cert &cert, bool noqscd, tm validation_time, const std::vector<X509Cert> &untrusted) const;

    private:
        X509CertStore();
        ~X509CertStore() noexcept;
        DISABLE_COPY(X509CertStore);

        static int validate(int ok, X509_STORE_CTX *ctx);
        static int getIssuer(X509 **issuer, X509_STORE_CTX *ctx, X509 *cert);
        struct Private;
        std::unique_ptr<Private> d;
    };
}
