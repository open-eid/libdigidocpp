// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#ifdef UNIT_TEST_HEADER_ONLY
#include <boost/test/included/unit_test.hpp>
#else
#include <boost/test/unit_test.hpp>
#include <boost/test/unit_test_monitor.hpp>
#endif

#include <Container.h>
#include <Conf.h>
#include <Exception.h>
#include <XMLDocument.h>
#include <crypto/X509Cert.h>
#include <util/File.h>
#include <util/log.h>
#include <util/memory.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>

using namespace digidoc;
using namespace std;
namespace fs = filesystem;

namespace std
{
inline ostream &operator<<(ostream &os, const X509Cert &cert)
{
    return os << "X509Cert(" << cert.subjectName() << ')';
}

inline ostream &operator<<(ostream &os, const vector<unsigned char> &data)
{
    os << "Data(" << data.size() << ") { " << hex << uppercase << setfill('0');
    for(vector<unsigned char>::const_iterator i = data.begin(); i != data.end(); ++i)
        os << setw(2) << static_cast<int>(*i) << ' ';
    os << dec << nouppercase << setfill(' ') << '}';
    return os;
}

inline ostream &operator<<(ostream &os, const vector<string> &roles)
{
    os << "SignatureRoles(";
    for(const string &role: roles)
        os << role << ", ";
    return os << ')';
}

inline ostream &operator<<(ostream &os, const vector<X509Cert::KeyUsage> &usage)
{
    os << "X509Cert::KeyUsage(";
    for(X509Cert::KeyUsage i: usage)
    {
        switch(i)
        {
        case X509Cert::DigitalSignature: os << "DigitalSignature, "; break;
        case X509Cert::NonRepudiation: os << "NonRepudiation, "; break;
        case X509Cert::KeyEncipherment: os << "KeyEncipherment, "; break;
        case X509Cert::DataEncipherment: os << "DataEncipherment, "; break;
        case X509Cert::KeyAgreement: os << "KeyAgreement, "; break;
        case X509Cert::KeyCertificateSign: os << "KeyCertificateSign, "; break;
        case X509Cert::CRLSign: os << "CRLSign, "; break;
        case X509Cert::EncipherOnly: os << "EncipherOnly, "; break;
        case X509Cert::DecipherOnly: os << "DecipherOnly, "; break;
        default: os << "Unknown usage, "; break;
        }
    }
    return os << ')';
}
}

namespace digidoc
{

DIGIDOCPP_WARNING_PUSH
DIGIDOCPP_WARNING_DISABLE_MSVC(4996)
struct TestConfig: public ConfCurrent
{
    TestConfig(std::string &&_tsl, std::string &&_path)
        : tsl(std::move(_tsl))
        , path(std::move(_path))
    {}
    int logLevel() const override { return 4; }
    string logFile() const override
    {
        string file = TEST_LOG_DIR "/";
        file.append(util::File::fileName(boost::unit_test::framework::master_test_suite().argv[0]));
        if(tsl != "TSL.xml")
            file.append("-").append(tsl);
        return file.append(".log");
    }
    string xsdPath() const override { return DIGIDOCPPCONF; }
    set<string> OCSPTMProfiles() const override {
        set<string> profiles = ConfCurrent::OCSPTMProfiles();
        profiles.emplace("1.3.6.1.4.1.10015.3.1.1");
        return profiles;
    }
    string TSUrl() const override { return tsaUrl; }
    string ocsp(const string &issuer) const override { return ocspUrl.empty() ? ConfCurrent::ocsp(issuer) : ocspUrl; }
    string proxyHost() const override { return localProxyPort.empty() ? ConfCurrent::proxyHost() : "127.0.0.1"; }
    string proxyPort() const override { return localProxyPort.empty() ? ConfCurrent::proxyPort() : localProxyPort; }
    bool TSLAutoUpdate() const override { return false; }
    string TSLCache() const override { return path; }
    bool TSLOnlineDigest() const override { return false; }
    string TSLUrl() const override { return util::File::path(path, tsl); }
    vector<X509Cert> TSLCerts() const override { return { X509Cert(util::File::path(path, "TSL.crt"), X509Cert::Pem) }; }

    string tsl;
    string path;
    inline static string tsaUrl;
    inline static string ocspUrl;
    inline static string localProxyPort;
};
DIGIDOCPP_WARNING_POP

inline bool exceptionContains(const Exception &e, string_view text)
{
    if(e.msg().find(text) != string::npos)
        return true;
    const auto causes = e.causes();
    return any_of(causes.cbegin(), causes.cend(), [text](const Exception &cause) {
        return exceptionContains(cause, text);
    });
}

namespace test
{

struct ThreadCleanup
{
    ~ThreadCleanup() { OPENSSL_thread_stop(); }
};

struct Listener
{
    unique_free_d<BIO_free_all> bio;
    string port;

    explicit Listener(bool nonBlocking = false, const char *address = "127.0.0.1:0")
        : bio(BIO_new_accept(address))
    {
        BOOST_REQUIRE(bio);
        if(nonBlocking)
        {
            BIO_set_nbio_accept(bio.get(), 1);
            BIO_set_nbio(bio.get(), 1);
        }
        BOOST_REQUIRE_EQUAL(BIO_do_accept(bio.get()), 1);
        auto addr = make_unique_ptr<BIO_ADDR_free>(BIO_ADDR_new());
        BOOST_REQUIRE(addr);
        BIO_sock_info_u info {addr.get()};
        BOOST_REQUIRE_EQUAL(BIO_sock_info(int(BIO_get_fd(bio.get(), nullptr)), BIO_SOCK_INFO_ADDRESS, &info), 1);
        char *service = BIO_ADDR_service_string(addr.get(), 1);
        BOOST_REQUIRE(service);
        port = service;
        OPENSSL_free(service);
    }

    string url(string_view scheme = "http", string_view host = "127.0.0.1") const
    {
        return string(scheme).append("://").append(host).append(":").append(port).append("/");
    }
};

template<class T>
struct ConfScope
{
    template<class... Args>
    explicit ConfScope(Args &&...args)
    {
        auto *current = static_cast<TestConfig*>(Conf::instance());
        tsl = current->tsl;
        path = current->path;
        conf = new T(string(tsl), string(path), std::forward<Args>(args)...);
        Conf::init(conf);
    }
    ~ConfScope() { Conf::init(new TestConfig(std::move(tsl), std::move(path))); }
    ConfScope(const ConfScope &) = delete;
    ConfScope &operator=(const ConfScope &) = delete;
    T *operator->() const { return conf; }

    string tsl, path;
    T *conf;
};

template<class T>
struct ScopedValue
{
    ScopedValue(T &value, T replacement): value(value), previous(exchange(value, std::move(replacement))) {}
    ~ScopedValue() { value = std::move(previous); }
    ScopedValue(const ScopedValue &) = delete;
    ScopedValue &operator=(const ScopedValue &) = delete;

    T &value;
    T previous;
};

}

}


class DigiDocPPFixture
{
public:
    DigiDocPPFixture(std::string tsl = "TSL.xml")
    {
        //BOOST_MESSAGE("loading libdigidocpp: " + digidoc::version());
        string path = ".";
        int argc = boost::unit_test::framework::master_test_suite().argc;
        if(argc > 1)
        {
            //BOOST_MESSAGE("Data path " + string(boost::unit_test::framework::master_test_suite().argv[argc-1]));
            fs::current_path(boost::unit_test::framework::master_test_suite().argv[argc-1]);
            path = boost::unit_test::framework::master_test_suite().argv[argc-1];
        }
        if(!fs::is_regular_file(fs::path(tsl)))
            throw std::runtime_error("TSL file does not exist: " + tsl + " path: " + path);
        boost::unit_test::unit_test_monitor.register_exception_translator<Exception>(&translate_exception);
        Conf::init(new TestConfig(std::move(tsl), std::move(path)));
    }

    virtual ~DigiDocPPFixture()
    {
        XMLSchema::clearCache();
        digidoc::terminate();
        //BOOST_MESSAGE("unloading libdigidocpp");
    }

    static void translate_exception(const Exception &e)
    {
        stringstream s;
        s << '\n' << e.file() << '(' << e.line() << "): " << e.msg();
        BOOST_ERROR(s.str().c_str());
        for(const Exception &ex: e.causes())
            translate_exception(ex);
    }
};
