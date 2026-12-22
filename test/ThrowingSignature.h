// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include "Exception.h"
#include "Signature.h"
#include "crypto/X509Cert.h"

#include <utility>

namespace digidoc::test
{
class TestSignature: public Signature
{
public:
    std::string id() const override { return {}; }
    std::string claimedSigningTime() const override { return {}; }
    std::string trustedSigningTime() const override { return {}; }
    X509Cert signingCertificate() const override { return X509Cert(); }
    std::string signatureMethod() const override { return {}; }
    std::vector<unsigned char> dataToSign() const override { return {}; }
    void setSignatureValue(const std::vector<unsigned char> &) override {}
    std::string profile() const override { return {}; }
};

class ThrowingSignature final: public TestSignature
{
public:
    explicit ThrowingSignature(Exception exception)
        : exception(std::move(exception))
    {}

    void validate() const override { throw exception; }

private:
    Exception exception;
};
}
