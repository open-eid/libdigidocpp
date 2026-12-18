// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include "Exception.h"
#include "util/algorithm.h"
#include "util/log.h"
#include "util/memory.h"

#include <openssl/err.h>
#include <openssl/pkcs12.h>

#include <utility>
#include <vector>

namespace digidoc
{

template<auto F, class T>
[[nodiscard]]
inline std::vector<unsigned char> i2d(T *obj)
{
    std::vector<unsigned char> result;
    if(!obj)
        return result;
    int size = F(obj, nullptr);
    if(size <= 0)
        return result;
    result.resize(size_t(size), 0);
    if(unsigned char *p = result.data(); F(obj, &p) != size)
        result.clear();
    return result;
}

template<auto F, class T>
[[nodiscard]]
inline std::vector<unsigned char> i2d(const T &obj)
{
    return i2d<F>(obj.get());
}

template<auto F, auto D>
[[nodiscard]]
inline unique_free_t<free_argument_t<D>> d2i(const unsigned char *data, size_t size)
{
    if(!data || size == 0 || !std::in_range<long>(size))
        return {nullptr, D};
    const auto *p = data;
    auto result = make_unique_ptr(F(nullptr, &p, long(size)), D);
    if(p != data + size)
        result.reset();
    return result;
}

template<auto F, auto D, ByteContainer C>
[[nodiscard]]
inline auto d2i(const C &data)
{
    return d2i<F, D>(reinterpret_cast<const unsigned char*>(data.data()), data.size());
}

/**
 * OpenSSL exception implementation. Thrown if the openssl returns error
 */
class OpenSSLException : public Exception
{
    public:
        OpenSSLException(const std::string &file, int line, const std::string &msg, unsigned long error = ERR_get_error())
            : Exception(file, line, msg)
        {
            for(; error != 0; error = ERR_get_error())
            {
                Exception e(ERR_lib_error_string(error), 0, ERR_error_string(error, nullptr));
#ifndef LIBRESSL_VERSION_NUMBER
                if(ERR_GET_LIB(error) == ERR_R_BIO_LIB && ERR_GET_REASON(error) == ERR_R_SYS_LIB)
                    e.setCode(ExceptionCode::HostNotFound);
#endif
                addCause(e);
            }
        }
};

#define THROW_OPENSSLEXCEPTION(...) throw OpenSSLException(EXCEPTION_PARAMS(__VA_ARGS__))

struct KeyPair
{
    unique_free_d<X509_free> cert;
    unique_free_d<EVP_PKEY_free> key;
};

[[nodiscard]]
inline KeyPair loadPKCS12(const char *path, const char *pass)
{
    auto bio = make_unique_ptr<BIO_free>(BIO_new_file(path, "rb"));
    if(!bio)
        THROW_OPENSSLEXCEPTION("Failed to open PKCS12 certificate: %s.", path);
    auto p12 = make_unique_ptr<PKCS12_free>(d2i_PKCS12_bio(bio.get(), nullptr));
    if(!p12)
        THROW_OPENSSLEXCEPTION("Failed to read PKCS12 certificate: %s.", path);
    X509 *cert {};
    EVP_PKEY *key {};
    if(!PKCS12_parse(p12.get(), pass, &key, &cert, nullptr))
        THROW_OPENSSLEXCEPTION("Failed to parse PKCS12 certificate.");
    KeyPair result{make_unique_ptr<X509_free>(cert), make_unique_ptr<EVP_PKEY_free>(key)};
    if(!result.cert || !result.key)
        THROW("PKCS12 file does not contain a private key with a matching certificate: %s.", path);
    return result;
}

}
