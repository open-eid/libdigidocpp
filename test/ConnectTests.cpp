// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#define BOOST_TEST_MODULE "Connect tests for libdigidocpp"
#include "test.h"

#include <crypto/Connect_p.h>
#include <crypto/OpenSSLHelpers.h>
#include <util/File.h>

#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <zlib.h>

#ifdef _WIN32
#include <windows.h>
#endif

#include <array>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <future>
#include <optional>
#include <thread>

using namespace chrono_literals;

namespace
{
struct ConnectFixture: public DigiDocPPFixture
{
    ConnectFixture()
    {
        initialize("connect-tests");
    }
};
}

BOOST_GLOBAL_FIXTURE(ConnectFixture);

namespace
{
struct Environment
{
    const char *name;
    optional<string> previous;

    Environment(const char *name, const string &value): name(name)
    {
        if(const char *old = getenv(name))
            previous = old;
        set(value.c_str());
    }

    ~Environment() { set(previous ? previous->c_str() : nullptr); }

    void set(const char *value) const
    {
#ifdef _WIN32
        _putenv_s(name, value ? value : "");
#else
        if(value)
            setenv(name, value, 1);
        else
            unsetenv(name);
#endif
    }
};

struct TLSFixture
{
    unique_free_d<EVP_PKEY_free> key {nullptr};
    unique_free_d<X509_free> cert {X509_new()};
    filesystem::path path = util::File::tempFileName();
    Environment caFile {"SSL_CERT_FILE", util::File::decodeName(path)};
    Environment caDirectory {"SSL_CERT_DIR", util::File::decodeName(path) + ".missing"};
    string error;
    int timeout = 5;

    explicit TLSFixture(const string &name = "localhost")
    {
        auto ctx = make_unique_ptr<EVP_PKEY_CTX_free>(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
        BOOST_REQUIRE(ctx);
        BOOST_REQUIRE_EQUAL(EVP_PKEY_keygen_init(ctx.get()), 1);
        BOOST_REQUIRE_EQUAL(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), NID_X9_62_prime256v1), 1);
        EVP_PKEY *generated = nullptr;
        BOOST_REQUIRE_EQUAL(EVP_PKEY_keygen(ctx.get(), &generated), 1);
        key.reset(generated);
        BOOST_REQUIRE(cert);
        BOOST_REQUIRE_EQUAL(X509_set_version(cert.get(), 2), 1);
        BOOST_REQUIRE_EQUAL(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1), 1);
        BOOST_REQUIRE(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60));
        BOOST_REQUIRE(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600));
        BOOST_REQUIRE_EQUAL(X509_set_pubkey(cert.get(), key.get()), 1);
        auto subject = make_unique_ptr<X509_NAME_free>(X509_NAME_new());
        BOOST_REQUIRE(subject);
        BOOST_REQUIRE_EQUAL(X509_NAME_add_entry_by_txt(subject.get(), "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>(name.c_str()), -1, -1, 0), 1);
        BOOST_REQUIRE_EQUAL(X509_set_subject_name(cert.get(), subject.get()), 1);
        BOOST_REQUIRE_EQUAL(X509_set_issuer_name(cert.get(), subject.get()), 1);
        string san = "DNS:" + name;
        auto names = make_unique_ptr<X509_EXTENSION_free>(X509V3_EXT_conf_nid(
            nullptr, nullptr, NID_subject_alt_name, san.data()));
        BOOST_REQUIRE(names);
        BOOST_REQUIRE_EQUAL(X509_add_ext(cert.get(), names.get(), -1), 1);
        auto usage = make_unique_ptr<X509_EXTENSION_free>(X509V3_EXT_conf_nid(
            nullptr, nullptr, NID_ext_key_usage, const_cast<char*>("serverAuth")));
        BOOST_REQUIRE(usage);
        BOOST_REQUIRE_EQUAL(X509_add_ext(cert.get(), usage.get(), -1), 1);
        BOOST_REQUIRE_GT(X509_sign(cert.get(), key.get(), EVP_sha256()), 0);
    }

    ~TLSFixture()
    {
        error_code ec;
        filesystem::remove(path, ec);
    }

    void trustDefault() const
    {
        auto file = make_unique_ptr<BIO_free>(BIO_new_file(util::File::decodeName(path).c_str(), "w"));
        BOOST_REQUIRE(file);
        BOOST_REQUIRE_EQUAL(PEM_write_bio_X509(file.get(), cert.get()), 1);
    }

    bool connect(string_view hostname = "localhost", vector<X509Cert> anchors = {},
        initializer_list<string_view> responses = {"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK"})
    {
        auto ctx = make_unique_ptr<SSL_CTX_free>(SSL_CTX_new(TLS_server_method()));
        BOOST_REQUIRE(ctx);
        BOOST_REQUIRE_EQUAL(SSL_CTX_use_certificate(ctx.get(), cert.get()), 1);
        BOOST_REQUIRE_EQUAL(SSL_CTX_use_PrivateKey(ctx.get(), key.get()), 1);
        test::Listener listener(true, "localhost:0");
        auto server = async(launch::async, [&]
        {
            test::ThreadCleanup cleanup;
            const auto deadline = chrono::steady_clock::now() + 10s;
            for(string_view response: responses)
            {
                while(BIO_do_accept(listener.bio.get()) != 1)
                {
                    if(!BIO_should_retry(listener.bio.get()) || chrono::steady_clock::now() >= deadline)
                        return false;
                    this_thread::sleep_for(5ms);
                }
                BIO *peer = BIO_pop(listener.bio.get());
                auto ssl = make_unique_ptr<SSL_free>(SSL_new(ctx.get()));
                if(!ssl)
                {
                    BIO_free_all(peer);
                    return false;
                }
                SSL_set_bio(ssl.get(), peer, peer);
                for(int result; (result = SSL_accept(ssl.get())) != 1;)
                {
                    int error = SSL_get_error(ssl.get(), result);
                    if((error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) ||
                        chrono::steady_clock::now() >= deadline)
                        return false;
                    this_thread::sleep_for(5ms);
                }
                string request;
                while(request.find("\r\n\r\n") == string::npos)
                {
                    if(chrono::steady_clock::now() >= deadline)
                        return false;
                    char buffer[1024];
                    int result = SSL_read(ssl.get(), buffer, sizeof(buffer));
                    if(result > 0)
                        request.append(buffer, size_t(result));
                    else
                    {
                        int error = SSL_get_error(ssl.get(), result);
                        if(error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
                            return false;
                        this_thread::sleep_for(5ms);
                    }
                }
                bool written = SSL_write(ssl.get(), response.data(), int(response.size())) == int(response.size());
                SSL_shutdown(ssl.get());
                if(!written)
                    return false;
            }
            return true;
        });
        bool accepted = false;
        try
        {
            Connect connection(listener.url("https", hostname), "GET", timeout, std::move(anchors));
            accepted = connection.exec().content == "OK";
        }
        catch(const Exception &e)
        {
            BOOST_CHECK_EQUAL(e.code(), Exception::NetworkError);
            error = e.msg();
        }
        const bool served = server.get();
        if(accepted)
            BOOST_CHECK(served);
        ERR_clear_error();
        return accepted;
    }
};

struct ProxyFixture
{
    struct ProxyConfig: TestConfig
    {
        using TestConfig::TestConfig;
        string port;
        string proxyHost() const final { return "127.0.0.1"; }
        string proxyPort() const final { return port; }
        bool proxyTunnelSSL() const final { return true; }
    };

    test::Listener listener {true};
    test::ConfScope<ProxyConfig> conf;

    ProxyFixture()
    {
        conf->port = listener.port;
    }

    // Answers the first CONNECT with reply (closing without one when empty) and later requests with 200 OK
    vector<string> tunnel(int timeout, string_view reply, string_view error = "Failed to create proxy connection")
    {
        auto server = async(launch::async, [&] {
            test::ThreadCleanup cleanup;
            vector<string> requests;
            auto deadline = chrono::steady_clock::now() + chrono::seconds(5);
            while(chrono::steady_clock::now() < deadline)
            {
                if(BIO_do_accept(listener.bio.get()) != 1)
                {
                    if(!BIO_should_retry(listener.bio.get()))
                        break;
                    this_thread::sleep_for(chrono::milliseconds(5));
                    continue;
                }
                auto peer = make_unique_ptr<BIO_free_all>(BIO_pop(listener.bio.get()));
                string &request = requests.emplace_back();
                while(request.find("\r\n\r\n") == string::npos && chrono::steady_clock::now() < deadline)
                {
                    char buffer[1024];
                    if(int read = BIO_read(peer.get(), buffer, sizeof(buffer)); read > 0)
                        request.append(buffer, size_t(read));
                    else if(!BIO_should_retry(peer.get()))
                        break;
                    else
                        this_thread::sleep_for(chrono::milliseconds(5));
                }
                string_view response = requests.size() == 1 ? reply : "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n";
                BIO_write(peer.get(), response.data(), int(response.size()));
                if(requests.size() == 1)
                    deadline = min(deadline, chrono::steady_clock::now() + chrono::seconds(1));
            }
            return requests;
        });
        BOOST_CHECK_EXCEPTION(Connect("https://localhost:1/", "GET", timeout), Exception, [error](const Exception &e) {
            return e.code() == Exception::NetworkError && e.msg().find(error) != string::npos;
        });
        return server.get();
    }
};

Connect::Result rawHttpResponse(string_view response, chrono::milliseconds delay = {}, string_view method = "GET",
    string_view body = {})
{
    test::Listener listener;
    BOOST_REQUIRE_EQUAL(BIO_socket_nbio(int(BIO_get_fd(listener.bio.get(), nullptr)), 1), 1);
    jthread server([&listener, response, delay, body](const stop_token &stop) {
        test::ThreadCleanup cleanup;
        const auto deadline = chrono::steady_clock::now() + 5s;
        while(BIO_do_accept(listener.bio.get()) != 1)
        {
            if(!BIO_should_retry(listener.bio.get()) || stop.stop_requested() || chrono::steady_clock::now() >= deadline)
                return;
            this_thread::sleep_for(5ms);
        }
        auto client = make_unique_ptr<BIO_free_all>(BIO_pop(listener.bio.get()));
        string request;
        array<char, 1024> buf{};
        size_t end = string::npos;
        while(end == string::npos || request.size() < end + body.size())
        {
            int rc = BIO_read(client.get(), buf.data(), int(buf.size()));
            if(rc <= 0)
                return;
            request.append(buf.data(), size_t(rc));
            if(end == string::npos && (end = request.find("\r\n\r\n")) != string::npos)
                end += 4;
        }
        if(string_view(request).substr(end) != body)
            return;
        this_thread::sleep_for(delay);
        BIO_write(client.get(), response.data(), int(response.size()));
        (void)BIO_flush(client.get());
    });
    return Connect(listener.url(), method, 5).exec({}, reinterpret_cast<const unsigned char*>(body.data()), body.size());
}

bool isNetworkError(const Exception &e, string_view text)
{
    return e.code() == Exception::NetworkError && exceptionContains(e, text);
}

string compressZeros(size_t size, int windowBits)
{
    const string data(size, '\0');
    z_stream s {
        .next_in = (Bytef*)data.data(),
        .avail_in = uInt(data.size())
    };
    BOOST_REQUIRE_EQUAL(deflateInit2(&s, Z_BEST_COMPRESSION, Z_DEFLATED, windowBits, 8, Z_DEFAULT_STRATEGY), Z_OK);
    auto stream = make_unique_ptr<deflateEnd>(&s);
    string out(deflateBound(&s, uLong(size)), 0);
    s.next_out = (Bytef*)out.data();
    s.avail_out = uInt(out.size());
    BOOST_REQUIRE_EQUAL(deflate(&s, Z_FINISH), Z_STREAM_END);
    out.resize(s.total_out);
    return out;
}
}

static_assert([] {
    string_view data = "A\r\nB\nC";
    string_view line;
    return nextLine(data, line) && line == "A" && nextLine(data, line) && line == "B" &&
        !nextLine(data, line) && data == "C";
}());
static_assert(headerEnd("A\n\nB") == 3);
static_assert(headerEnd("A\r\n\r\nB") == 5);
static_assert(headerEnd("\n") == 1);
static_assert(headerEnd("\r\n") == 2);
static_assert(headerEnd("A\r\r\n\r\n") == 6);
static_assert(headerEnd("A\r\nB\r\n") == string_view::npos);
static_assert(headerEnd("") == string_view::npos);

BOOST_AUTO_TEST_SUITE(ConnectSuite)

BOOST_AUTO_TEST_CASE(headerLineEndings)
{
    Connect::Result r = rawHttpResponse("HTTP/1.1 200 OK\nContent-Type: text/plain\n\nbody");
    BOOST_CHECK(r.isOK());
    BOOST_CHECK_EQUAL(r.headers["content-type"], "text/plain");
    BOOST_CHECK_EQUAL(r.content, "body");

    r = rawHttpResponse("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody");
    BOOST_CHECK_EQUAL(r.headers["content-type"], "text/plain");
    BOOST_CHECK_EQUAL(r.content, "body");

    r = rawHttpResponse("HTTP/1.1 200 OK\r\nContent-Type:text/plain\r\nX-Padded: \t value \t\r\nX-Empty:\r\nX-Bare\r\n\r\nbody");
    BOOST_CHECK_EQUAL(r.headers["content-type"], "text/plain");
    BOOST_CHECK_EQUAL(r.headers["x-padded"], "value");
    BOOST_CHECK(r.headers.contains("x-empty") && r.headers["x-empty"].empty());
    BOOST_CHECK(r.headers.contains("x-bare") && r.headers["x-bare"].empty());
    BOOST_CHECK_EQUAL(r.content, "body");

    for(string_view response: {"HTTP/1.1 200 OK\r\nContent-Type: text/plain", "HTTP/1.1 200 OK\r\n", ""})
    {
        BOOST_TEST_CONTEXT(response)
        BOOST_CHECK_EXCEPTION(rawHttpResponse(response), Exception,
            [](const Exception &e) { return isNetworkError(e, "missing end of headers"); });
    }

    r = rawHttpResponse("\n");
    BOOST_CHECK(!r.isOK());
    BOOST_CHECK(r.content.empty());
}

BOOST_AUTO_TEST_CASE(chunkedResponse)
{
    constexpr string_view header = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    auto response = [header](string_view body) { return string(header).append(body); };
    BOOST_CHECK_EQUAL(rawHttpResponse(response("4;name=value\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n")).content, "Wikipedia");
    BOOST_CHECK_EQUAL(rawHttpResponse(response("4 \t;name=value\r\nWiki\r\n0\r\n\r\n")).content, "Wiki");

    for(string_view body: {"zz\r\n", "-1\r\n", "\r\n", "1 \r\nx\r\n0\r\n\r\n", " ;name\r\nx\r\n0\r\n\r\n", "10000000000000000\r\n"})
    {
        BOOST_TEST_CONTEXT(body)
        BOOST_CHECK_EXCEPTION(rawHttpResponse(response(body)), Exception,
            [](const Exception &e) { return isNetworkError(e, "chunk size"); });
    }
    for(string_view body: {"a\r\nabc", "3\r\nabcde\r\n0\r\n\r\n", "3\r\nabc"})
    {
        BOOST_TEST_CONTEXT(body)
        BOOST_CHECK_EXCEPTION(rawHttpResponse(response(body)), Exception,
            [](const Exception &e) { return isNetworkError(e, "truncated chunk"); });
    }
    BOOST_CHECK_EXCEPTION(rawHttpResponse(response("")), Exception,
        [](const Exception &e) { return isNetworkError(e, "missing chunk size"); });
    BOOST_CHECK_EQUAL(rawHttpResponse(response("4\r\nWiki\r\n0\r\nX-Trailer: 1\r\n\r\n")).content, "Wiki");
    for(string_view body: {"4\r\nWiki\r\n0\r\n", "4\r\nWiki\r\n0\r\nX-Trailer: 1\r\n"})
    {
        BOOST_TEST_CONTEXT(body)
        BOOST_CHECK_EXCEPTION(rawHttpResponse(response(body)), Exception,
            [](const Exception &e) { return isNetworkError(e, "missing final CRLF"); });
    }
}

BOOST_AUTO_TEST_CASE(bodylessResponses)
{
    Connect::Result r = rawHttpResponse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: \"tag\"\r\n\r\n", {}, "HEAD");
    BOOST_CHECK(r.isOK());
    BOOST_CHECK_EQUAL(r.headers["etag"], "\"tag\"");
    BOOST_CHECK(r.content.empty());
    r = rawHttpResponse("HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n");
    BOOST_CHECK(r.content.empty());
    r = rawHttpResponse("HTTP/1.1 204 No Content\r\nContent-Encoding: gzip\r\n\r\n");
    BOOST_CHECK(r.content.empty());
}

BOOST_AUTO_TEST_CASE(statusCodeToken)
{
    Connect::Result r = rawHttpResponse("HTTP/1.1 200 Not 204 or 304\r\n\r\nbody");
    BOOST_CHECK(r.isOK());
    BOOST_CHECK(!r.isStatusCode("204") && !r.isStatusCode("304"));
    BOOST_CHECK_EQUAL(r.content, "body");
    for(string_view response: {"HTTP/1.1 2000 OK\r\n\r\n", "HTTP/1.1 404 Not 200\r\n\r\n", "HTTP/1.1\r\n\r\n"})
    {
        BOOST_TEST_CONTEXT(response)
        BOOST_CHECK(!rawHttpResponse(response).isOK());
    }
    BOOST_CHECK(rawHttpResponse("HTTP/1.1 200\r\n\r\n").isOK());
}

// clock() measures wall time on Windows, so use the process times there.
chrono::milliseconds processCpuTime()
{
#ifdef _WIN32
    FILETIME creation, exit, kernel, user;
    if(!GetProcessTimes(GetCurrentProcess(), &creation, &exit, &kernel, &user))
        return {};
    auto ticks = [](FILETIME t) { return (uint64_t(t.dwHighDateTime) << 32) | t.dwLowDateTime; };
    return chrono::duration_cast<chrono::milliseconds>(chrono::duration<uint64_t, ratio<1, 10'000'000>>(ticks(kernel) + ticks(user)));
#else
    return chrono::milliseconds(clock() * 1000 / CLOCKS_PER_SEC);
#endif
}

BOOST_AUTO_TEST_CASE(waitsForSlowResponseWithoutSpinning)
{
    constexpr auto delay = chrono::milliseconds(500);
    const auto cpu = processCpuTime();
    Connect::Result r = rawHttpResponse("HTTP/1.1 200 OK\r\n\r\nbody", delay);
    const auto used = processCpuTime() - cpu;
    BOOST_CHECK_EQUAL(r.content, "body");
    BOOST_CHECK_LT(used.count(), delay.count() / 2);
}

BOOST_AUTO_TEST_CASE(sendsLargeRequestBody)
{
    const string body(32 * 1024 * 1024, 'A');
    BOOST_CHECK_EQUAL(rawHttpResponse("HTTP/1.1 200 OK\r\n\r\nbody", {}, "POST", body).content, "body");
}

BOOST_AUTO_TEST_CASE(malformedContentEncoding)
{
    for(string_view encoding: {"gzip", "deflate"})
    {
        BOOST_TEST_CONTEXT(encoding)
        BOOST_CHECK_EXCEPTION(rawHttpResponse(
            string("HTTP/1.1 200 OK\r\nContent-Encoding: ").append(encoding).append("\r\n\r\nnot compressed")),
            Exception, [](const Exception &e) { return isNetworkError(e, "Failed to decompress HTTP content"); });
    }
}

BOOST_AUTO_TEST_CASE(decompressedResponseLimit)
{
    for(const auto &[encoding, windowBits]: {pair{"gzip", 16 + MAX_WBITS}, pair{"deflate", -MAX_WBITS}})
    {
        BOOST_TEST_CONTEXT(encoding)
        {
            BOOST_CHECK_EQUAL(decompress(encoding, compressZeros(MAX_RESPONSE_SIZE, windowBits)).size(), MAX_RESPONSE_SIZE);
            BOOST_CHECK_EXCEPTION(decompress(encoding, compressZeros(MAX_RESPONSE_SIZE + 1, windowBits)), Exception,
                [](const Exception &e) { return isNetworkError(e, "HTTP decompressed response exceeds maximum allowed size"); });
        }
    }
    BOOST_CHECK_EQUAL(decompress("br", "body"), "body");
    BOOST_CHECK(decompress("gzip", {}).empty());
}

BOOST_FIXTURE_TEST_CASE(proxyConnectRequest, ProxyFixture)
{
    auto requests = tunnel(1, "HTTP/1.0 403 Forbidden\r\n\r\n");
    BOOST_REQUIRE_EQUAL(requests.size(), 1U);
    BOOST_CHECK(requests.front().starts_with("CONNECT localhost:1 HTTP/1.0\r\n"));
    BOOST_CHECK_NE(requests.front().find("\r\nHost: localhost:1\r\n"), string::npos);
}

BOOST_FIXTURE_TEST_CASE(proxyConnectDoesNotFollowRedirect, ProxyFixture)
{
    auto requests = tunnel(1, "HTTP/1.0 302 Found\r\nLocation: " + listener.url() + "\r\n\r\n");
    BOOST_CHECK_EQUAL(requests.size(), 1U);
}

BOOST_TEST_DECORATOR(* boost::unit_test::timeout(20))
BOOST_FIXTURE_TEST_CASE(proxyClosesBeforeStatusLine, ProxyFixture)
{
    auto requests = tunnel(0, {}, "Invalid HTTP response: missing end of headers");
    BOOST_CHECK_EQUAL(requests.size(), 1U);
}

#if !TARGET_OS_OSX && !TARGET_OS_IOS && !defined(__ANDROID__)
BOOST_FIXTURE_TEST_CASE(acceptsDefaultTrustedServer, TLSFixture)
{
    trustDefault();
    BOOST_CHECK(connect());
}
#endif

BOOST_FIXTURE_TEST_CASE(rejectsUntrustedServer, TLSFixture)
{
    BOOST_CHECK(!connect());
    BOOST_CHECK_NE(error.find("TLS certificate verification failed"), string::npos);
}

BOOST_FIXTURE_TEST_CASE(blockingHandshake, TLSFixture)
{
    timeout = 0;
    BOOST_CHECK(!connect());
    BOOST_CHECK_NE(error.find("TLS certificate verification failed"), string::npos);
    BOOST_CHECK(connect("localhost", {X509Cert(cert.get())}));
}

#if !TARGET_OS_OSX && !TARGET_OS_IOS && !defined(__ANDROID__)
BOOST_FIXTURE_TEST_CASE(rejectsWrongHostname, TLSFixture)
{
    TLSFixture other("example.invalid");
    other.trustDefault();
    BOOST_CHECK(!other.connect());
    BOOST_CHECK_NE(other.error.find("hostname mismatch"), string::npos);
}
#endif

BOOST_FIXTURE_TEST_CASE(acceptsConfiguredTrustAnchor, TLSFixture)
{
    BOOST_CHECK(connect("localhost", {X509Cert(cert.get())}));
}

BOOST_FIXTURE_TEST_CASE(configuredTrustAnchorsReplaceDefaults, TLSFixture)
{
    TLSFixture other;
    caFile.set(util::File::decodeName(path).c_str());
    trustDefault();
    BOOST_CHECK(!connect("localhost", {X509Cert(other.cert.get())}));
}

BOOST_FIXTURE_TEST_CASE(followsRedirectToHTTPS, TLSFixture)
{
    BOOST_CHECK(connect("localhost", {X509Cert(cert.get())}, {
        "HTTP/1.0 302 Found\r\nLocation: /next\r\n\r\n",
        "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK"}));
}

BOOST_FIXTURE_TEST_CASE(rejectsRedirectToHTTP, TLSFixture)
{
    BOOST_CHECK(!connect("localhost", {X509Cert(cert.get())},
        {"HTTP/1.0 302 Found\r\nLocation: http://127.0.0.1:1/\r\n\r\n"}));
    BOOST_CHECK_NE(error.find("Refusing redirect from HTTPS"), string::npos);
}

BOOST_AUTO_TEST_CASE(androidCaDirectoryFallback)
{
    const auto dir = util::File::tempFileName();
#ifndef _WIN32
    filesystem::remove(dir);
#endif
    const auto path = util::File::decodeName(dir);
    BOOST_CHECK_EQUAL(androidCaDirectory(path.c_str()), "/system/etc/security/cacerts");
    BOOST_REQUIRE(filesystem::create_directory(dir));
    BOOST_CHECK_EQUAL(androidCaDirectory(path.c_str()), "/system/etc/security/cacerts");
    filesystem::remove(dir);
    BOOST_CHECK_EQUAL(androidCaDirectory("."), ".");
}

#if TARGET_OS_OSX || TARGET_OS_IOS
BOOST_FIXTURE_TEST_CASE(appleServerTrust, TLSFixture)
{
    auto chain = make_unique_ptr(sk_X509_new_null(), [](STACK_OF(X509) *s) { sk_X509_free(s); });
    BOOST_REQUIRE(chain);
    BOOST_REQUIRE_GT(sk_X509_push(chain.get(), cert.get()), 0);

    const auto der = i2d<i2d_X509>(cert);
    auto data = make_unique_ptr<CFRelease>(CFDataCreate(nullptr, der.data(), CFIndex(der.size())));
    BOOST_REQUIRE(data);
    auto anchor = make_unique_ptr<CFRelease>(SecCertificateCreateWithData(nullptr, data.get()));
    BOOST_REQUIRE(anchor);
    const void *value = anchor.get();
    auto anchors = make_unique_ptr<CFRelease>(CFArrayCreate(nullptr, &value, 1, &kCFTypeArrayCallBacks));
    BOOST_REQUIRE(anchors);
    auto verify = [&](const char *host) {
        auto trust = make_unique_ptr<CFRelease>(createServerTrust(host, chain.get()));
        BOOST_REQUIRE(trust);
        BOOST_REQUIRE_EQUAL(SecTrustSetNetworkFetchAllowed(trust.get(), false), errSecSuccess);
        BOOST_REQUIRE_EQUAL(SecTrustSetAnchorCertificates(trust.get(), anchors.get()), errSecSuccess);
        return SecTrustEvaluateWithError(trust.get(), nullptr);
    };
    BOOST_CHECK(verify("localhost"));
    BOOST_CHECK(!verify("example.invalid"));

    auto invalid = make_unique_ptr<X509_free>(X509_new());
    BOOST_REQUIRE(invalid);
    BOOST_REQUIRE_GT(sk_X509_insert(chain.get(), invalid.get(), 0), 0);
    auto trust = make_unique_ptr<CFRelease>(createServerTrust("localhost", chain.get()));
    BOOST_CHECK(!trust);
    ERR_clear_error();
}

BOOST_FIXTURE_TEST_CASE(appleDefaultTrustRejectsUnknownServer, TLSFixture)
{
    caFile.set(nullptr);
    caDirectory.set(nullptr);
    BOOST_CHECK(!connect());
}
#endif

BOOST_AUTO_TEST_SUITE_END()
