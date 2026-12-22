// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "Connect_p.h"

#include "Conf.h"
#include "Container.h"
#include "crypto/OpenSSLHelpers.h"
#include "util/algorithm.h"

#include <openssl/bio.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

#include <array>
#include <chrono>
#include <climits>
#include <cstdio>
#include <ctime>

#if defined(__aarch64__) || defined(__ARM64__) || defined(_M_ARM64)
#define TARGET_ARCH "arm64"
#elif defined(__arm__) || defined(_M_ARM)
#define TARGET_ARCH "arm"
#elif defined(__x86_64) || defined(__x86_64__) || defined(__amd64) || defined(_M_X64)
#define TARGET_ARCH "x86_64"
#else
#define TARGET_ARCH "x86"
#endif

using namespace digidoc;
using namespace std;

#if TARGET_OS_OSX || TARGET_OS_IOS
static constexpr auto CFScope(auto *value) noexcept
{
    return make_unique_ptr<CFRelease>(value);
}

SecTrustRef digidoc::createServerTrust(const char *host, const STACK_OF(X509) *certs)
{
    if(!host || !*host || sk_X509_num(certs) <= 0)
        return nullptr;
    auto hostname = CFScope(CFStringCreateWithCString(nullptr, host, kCFStringEncodingUTF8));
    auto chain = CFScope(CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks));
    if(!hostname || !chain)
        return nullptr;
    for(int i = 0; i < sk_X509_num(certs); ++i)
    {
        vector<unsigned char> der = i2d<i2d_X509>(sk_X509_value(certs, i));
        auto data = CFScope(CFDataCreateWithBytesNoCopy(nullptr, der.data(), CFIndex(der.size()), kCFAllocatorNull));
        auto cert = CFScope(SecCertificateCreateWithData(nullptr, data.get()));
        // SecTrust treats the first certificate as the leaf, so never skip a failed conversion.
        if(!cert)
            return nullptr;
        CFArrayAppendValue(chain.get(), cert.get());
    }
    auto policy = CFScope(SecPolicyCreateSSL(true, hostname.get()));
    SecTrustRef trust = nullptr;
    if(!policy || SecTrustCreateWithCertificates(chain.get(), policy.get(), &trust) != errSecSuccess)
        return nullptr;
    return trust;
}

// The system evaluates the chain, so keychain trust settings apply and iOS, which does not expose its roots, works
static int verifyWithSystemRoots(X509_STORE_CTX *ctx, void * /*arg*/)
{
    auto *ssl = static_cast<SSL*>(X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx()));
    const char *host = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    auto *certs = X509_STORE_CTX_get0_untrusted(ctx);
    auto trust = CFScope(createServerTrust(host, certs));
    // Fetching missing intermediates would run outside the connection timeout
    bool trusted = trust && sk_X509_value(certs, 0) == X509_STORE_CTX_get0_cert(ctx) &&
        SecTrustSetNetworkFetchAllowed(trust.get(), false) == errSecSuccess &&
        SecTrustEvaluateWithError(trust.get(), nullptr);
    X509_STORE_CTX_set_error(ctx, trusted ? X509_V_OK : X509_V_ERR_APPLICATION_VERIFICATION);
    return trusted;
}
#elifdef __ANDROID__
// Apps run with AT_SECURE, so OpenSSL ignores SSL_CERT_FILE; load only the system roots named by the old
// subject hash of the chain's issuers
static int verifyWithSystemRoots(X509_STORE_CTX *ctx, void * /*arg*/)
{
    const char *dir = androidCaDirectory("/apex/com.android.conscrypt/cacerts");
    X509_STORE *store = X509_STORE_CTX_get0_store(ctx);
    STACK_OF(X509) *certs = X509_STORE_CTX_get0_untrusted(ctx);
    for(int i = 0; i < sk_X509_num(certs); ++i)
    {
        unsigned long hash = X509_NAME_hash_old(X509_get_issuer_name(sk_X509_value(certs, i)));
        array<char, 64> path {};
        for(int n = 0; snprintf(path.data(), path.size(), "%s/%08lx.%d", dir, hash, n) > 0; ++n)
        {
            auto file = make_unique_ptr<fclose>(fopen(path.data(), "r"));
            if(!file)
                break;
            if(auto x509 = make_unique_ptr<X509_free>(PEM_read_X509(file.get(), nullptr, nullptr, nullptr)))
                X509_STORE_add_cert(store, x509.get());
        }
    }
    return X509_verify_cert(ctx);
}
#endif

static void loadSystemRoots(SSL_CTX *ctx)
{
#if TARGET_OS_OSX || TARGET_OS_IOS || defined(__ANDROID__)
    SSL_CTX_set_cert_verify_callback(ctx, verifyWithSystemRoots, nullptr);
#else
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    if(X509_STORE_set_default_paths(store) != 1)
        THROW_NETWORKEXCEPTION("Failed to load default TLS trust store")
#ifdef _WIN32
    if(X509_STORE_load_store(store, "org.openssl.winstore:") != 1)
        THROW_NETWORKEXCEPTION("Failed to load Windows TLS trust store")
#endif
#endif
}

Connect::Connect(const string &_url, string_view _method, int _timeout, vector<X509Cert> _certs, string _userAgentData, string_view _version)
    : Connect(_url, _method, _timeout, std::move(_certs), std::move(_userAgentData), _version, {nullptr, SSL_CTX_free})
{}

Connect::Connect(const string &_url, string_view _method, int _timeout, vector<X509Cert> _certs, string _userAgentData,
        string_view _version, unique_free_t<SSL_CTX> _ssl)
    : userAgentData(std::move(_userAgentData))
    , method(_method)
    , version(_version)
    , certs(std::move(_certs))
    , d(nullptr, BIO_free_all)
    , ssl(std::move(_ssl))
    , timeout(_timeout)
{
    DEBUG("Connecting to URL: %s", _url.c_str());
    char *_host = nullptr, *_port = nullptr, *_path = nullptr;
    int usessl = 0;
    if(!OCSP_parse_url(_url.c_str(), &_host, &_port, &_path, &usessl))
    {
        OpenSSLException e(EXCEPTION_PARAMS("Incorrect URL provided: '%s'.", _url.c_str()));
        e.setCode(Exception::InvalidUrl);
        throw e;
    }

    string host = _host ? _host : "";
    string port = _port ? _port : "80";
    string path = _path ? _path : "/";
    string url = (_path && char_traits<char>::length(_path) == 1 && _path[0] == '/' && _url[_url.size() - 1] != '/') ? _url + '/' : _url;
    OPENSSL_free(_host);
    OPENSSL_free(_port);
    OPENSSL_free(_path);
    if(size_t pos = url.find("://"); pos != string::npos) {
        if(pos = url.find('/', pos + 3); pos != string::npos)
            baseurl = url.substr(0, pos);
    }

    string hostname = host + ':' + port;
    Conf *c = Conf::instance();
    if(!c->proxyHost().empty() && !c->proxyPort().empty())
    {
        hostname = c->proxyHost() + ":" + c->proxyPort();
        if(usessl == 0 || (CONF(proxyForceSSL)))
            path = std::move(url);
    }

    DEBUG("Connecting to Host: %s timeout: %i", hostname.c_str(), _timeout);
    d.reset(BIO_new_connect(hostname.c_str()));
    if(!d)
        THROW_NETWORKEXCEPTION("Failed to create connection with host: '%s'", hostname.c_str())

    BIO_set_nbio(d.get(), _timeout > 0);
    const auto deadline = chrono::steady_clock::now() + chrono::seconds(timeout);
    if(int rc = timeout > 0 ? BIO_do_connect_retry(d.get(), timeout, -1) : BIO_do_connect(d.get()); rc < 1)
    {
        if(rc == 0 && timeout > 0)
            THROW_NETWORKEXCEPTION("Failed to create connection with host timeout: '%s'", hostname.c_str())
        THROW_NETWORKEXCEPTION("Failed to create connection with host: '%s'", hostname.c_str())
    }

    if(usessl > 0)
    {
        if(!c->proxyHost().empty() && (CONF(proxyTunnelSSL)))
        {
            BIO_printf(d.get(), "CONNECT %s:%s HTTP/1.0\r\n", host.c_str(), port.c_str());
            addHeader("Host", host + ':' + port);
            sendProxyAuth();
            doProxyConnect = true;
            Result r = exec();
            if(!r.isOK() || (r.result.find("established") == string::npos && r.result.find("ok") == string::npos))
                THROW_NETWORKEXCEPTION("Failed to create proxy connection with host: '%s'", hostname.c_str())
            doProxyConnect = false;
        }

        if(!ssl)
        {
            ssl.reset(SSL_CTX_new(TLS_client_method()));
            if(!ssl)
                THROW_NETWORKEXCEPTION("Failed to create ssl connection with host: '%s'", hostname.c_str())
            SSL_CTX_set_mode(ssl.get(), SSL_MODE_AUTO_RETRY);
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
            SSL_CTX_set_options(ssl.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif
            SSL_CTX_set_quiet_shutdown(ssl.get(), 1);
            SSL_CTX_set_verify(ssl.get(), SSL_VERIFY_PEER, nullptr);
            if(!certs.empty())
            {
                X509_STORE *store = SSL_CTX_get_cert_store(ssl.get());
                X509_STORE_set_flags(store, X509_V_FLAG_TRUSTED_FIRST | X509_V_FLAG_PARTIAL_CHAIN);
                for(const X509Cert &cert: certs)
                {
                    if(cert.handle())
                        X509_STORE_add_cert(store, cert.handle());
                }
            }
            else
                loadSystemRoots(ssl.get());
        }
        auto sbio = make_unique_ptr(BIO_new_ssl(ssl.get(), 1), BIO_free_all);
        if(!sbio)
            THROW_NETWORKEXCEPTION("Failed to create ssl connection with host: '%s'", hostname.c_str())
        SSL *session {};
        if(BIO_get_ssl(sbio.get(), &session) != 1 || !session)
            THROW_NETWORKEXCEPTION("Failed to create ssl connection with host: '%s'", hostname.c_str())
#if OPENSSL_VERSION_MAJOR >= 4
        if(SSL_set1_ipaddr(session, host.c_str()) != 1 && SSL_set1_dnsname(session, host.c_str()) != 1)
#else
        if(SSL_set1_host(session, host.c_str()) != 1)
#endif
            THROW_NETWORKEXCEPTION("Failed to set TLS host name: '%s'", host.c_str())
        SSL_set_tlsext_host_name(session, host.c_str());
        d.reset(BIO_push(sbio.release(), d.release()));
        int rc = 0;
        if(timeout == 0)
            rc = BIO_do_handshake(d.get());
        else if(auto remaining = chrono::ceil<chrono::seconds>(deadline - chrono::steady_clock::now()).count(); remaining > 0)
            rc = BIO_do_connect_retry(d.get(), int(remaining), -1);
        if(rc < 1)
        {
            if(long result = SSL_get_verify_result(session); result != X509_V_OK)
                THROW_NETWORKEXCEPTION("TLS certificate verification failed for host '%s': %s",
                    host.c_str(), X509_verify_cert_error_string(result))
            if(rc == 0 && timeout > 0)
                THROW_NETWORKEXCEPTION("Failed to create ssl connection with host timeout: '%s'", hostname.c_str())
            THROW_NETWORKEXCEPTION("Failed to create ssl connection with host: '%s'", hostname.c_str())
        }
    }

    BIO_printf(d.get(), "%.*s %s HTTP/%.*s\r\n", STR_VIEW_FMT(method), path.c_str(), STR_VIEW_FMT(version));
    addHeader("Connection", "close");
    if(port == "80" || port == "443")
        addHeader("Host", host);
    else
        addHeader("Host", host + ':' + port);
    if(const auto &agent = userAgentData.empty() ? userAgent() : userAgentData; !agent.empty())
        addHeader("User-Agent", "LIB libdigidocpp/" VERSION_STR " (" TARGET_ARCH ") APP " + agent);
    if(usessl == 0)
        sendProxyAuth();
}

void Connect::addHeader(string_view key, string_view value)
{
    BIO_printf(d.get(), "%.*s: %.*s\r\n", STR_VIEW_FMT(key), STR_VIEW_FMT(value));
}

Connect::Result Connect::exec(initializer_list<pair<string_view,string_view>> headers,
    const unsigned char *data, size_t size)
{
    for(const auto &[key, value]: headers)
        addHeader(key, value);

    const time_t deadline = time(nullptr) + timeout;
    if(size != 0)
    {
        addHeader("Content-Length", to_string(size));
        BIO_printf(d.get(), "\r\n");
        for(size_t sent = 0; sent < size;)
        {
            if(int rc = BIO_write(d.get(), data + sent, int(min<size_t>(size - sent, INT_MAX))); rc > 0)
                sent += size_t(rc);
            else if(!BIO_should_retry(d.get()) || (timeout > 0 && BIO_wait(d.get(), deadline, 100) != 1))
                THROW_NETWORKEXCEPTION("Failed to send request to '%s'", baseurl.c_str())
        }
    }
    else
        BIO_printf(d.get(), "\r\n");

    int rc = 0;
    size_t pos = 0;
    Result r;
    r.content.resize(1024);
    do {
        if(rc > 0) {
            pos += size_t(rc);
            if(pos > MAX_RESPONSE_SIZE)
                THROW_NETWORKEXCEPTION("HTTP response exceeds maximum allowed size of %zu bytes", MAX_RESPONSE_SIZE)
            if(pos >= r.content.size())
                r.content.resize(r.content.size() * 2);
        }
        rc = BIO_read(d.get(), &r.content[pos], int(r.content.size() - pos));
        if(rc == -1 && BIO_should_read(d.get()) != 1)
            break;
        // The tunnel carries TLS next, so read the CONNECT response headers and nothing more.
        if(doProxyConnect && rc > 0 && headerEnd({r.content.data(), pos + size_t(rc)}) != string_view::npos) {
            pos += size_t(rc);
            break;
        }
        if(rc == -1 && timeout > 0 && BIO_wait(d.get(), deadline, 100) != 1)
            break;
    } while(rc != 0);
    r.content.resize(pos);

    // Parse HTTP headers
    const size_t bodyStart = headerEnd(r.content);
    if(bodyStart == string_view::npos)
        THROW_NETWORKEXCEPTION("Invalid HTTP response: missing end of headers")
    for(string_view head = string_view(r.content).substr(0, bodyStart), line; nextLine(head, line);)
    {
        if(line.empty())
            break;
        if(r.result.empty())
        {
            r.result = to_lower(string(line));
            continue;
        }
        size_t colon = line.find(':');
        string_view value = colon == string_view::npos ? string_view{} : line.substr(colon + 1);
        r.headers[to_lower(string(line.substr(0, colon)))] = trim(value, " \t");
    }
    r.content.erase(0, bodyStart);

    // HEAD, 204 and 304 responses have no body, whatever their framing headers say.
    if(method == "HEAD" || r.isStatusCode("204") || r.isStatusCode("304"))
        r.content.clear();
    // Handle chunked transfer encoding
    else if(const auto it = r.headers.find("transfer-encoding");
        it != r.headers.cend() &&
        it->second.find("chunked") != string::npos) {
        size_t out = 0;
        for(pos = 0;;)
        {
            size_t end = r.content.find("\r\n", pos);
            if(end == string::npos)
                THROW_NETWORKEXCEPTION("Invalid HTTP chunked response: missing chunk size")
            string_view field = string_view(r.content).substr(pos, end - pos);
            if(size_t ext = field.find(';'); ext != string_view::npos)
                field = trim_suffix(field.substr(0, ext), " \t");
            size_t chunk = 0;
            if(!parseInteger(field, chunk, 16))
                THROW_NETWORKEXCEPTION("Invalid HTTP chunked response: chunk size '%.*s'", STR_VIEW_FMT(field))
            pos = end + 2;
            if(chunk == 0)
            {
                // The last chunk is followed by optional trailer fields and an empty line.
                if(r.content.compare(pos, 2, "\r\n") != 0 && !string_view(r.content).substr(pos).contains("\r\n\r\n"))
                    THROW_NETWORKEXCEPTION("Invalid HTTP chunked response: missing final CRLF")
                break;
            }
            if(chunk > r.content.size() - pos || r.content.compare(pos + chunk, 2, "\r\n") != 0)
                THROW_NETWORKEXCEPTION("Invalid HTTP chunked response: truncated chunk")
            copy_n(r.content.data() + pos, chunk, r.content.data() + out);
            out += chunk;
            pos += chunk + 2;
        }
        r.content.resize(out);
    }

    // Handle content encoding
    if(const auto it = r.headers.find("content-encoding");
        it != r.headers.cend())
        r.content = decompress(it->second, r.content);

    if(doProxyConnect || !r.isRedirect() || recursive > 3)
        return r;
    string &location = r.headers["location"];
    string url = location.find("://") != string::npos ? std::move(location) : baseurl + location;
    if(ssl && !to_lower(url.substr(0, 8)).starts_with("https://"))
        THROW_NETWORKEXCEPTION("Refusing redirect from HTTPS to a non-HTTPS URL: '%s'", url.c_str())
    Connect c(url, method, timeout, std::move(certs), std::move(userAgentData), version, std::move(ssl));
    c.recursive = recursive + 1;
    return c.exec(headers);
}

void Connect::sendProxyAuth()
{
    Conf *c = Conf::instance();
    if(c->proxyUser().empty() || c->proxyPass().empty())
        return;

    BIO_printf(d.get(), "Proxy-Authorization: Basic ");
    auto b64 = make_unique_ptr<BIO_free>(BIO_new(BIO_f_base64()));
    BIO_set_flags(b64.get(), BIO_FLAGS_BASE64_NO_NL);
    BIO_push(b64.get(), d.get());
    BIO_printf(b64.get(), "%s:%s", c->proxyUser().c_str(), c->proxyPass().c_str());
    (void)BIO_flush(b64.get());
    BIO_pop(b64.get());
    BIO_printf(d.get(), "\r\n");
}
