// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "Conf.h"
#include "Container.h"
#include "DataFile.h"
#include "Signature.h"
#include "XmlConf.h"
#include "crypto/Digest.h"
#include "crypto/PKCS11Signer.h"
#include "crypto/PKCS12Signer.h"
#include "crypto/TSL.h"
#include "crypto/WinSigner.h"
#include "crypto/X509Cert.h"
#include "util/File.h"
#include "util/log.h"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <sstream>
#include <unordered_map>

#ifdef _WIN32
#include <Windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

using namespace digidoc;
using namespace digidoc::util;
using namespace std;
namespace fs = filesystem;

namespace std
{
static ostream &operator<<(ostream &os, const X509Cert &cert)
{
    return os << cert.subjectName("CN");
}

static ostream &operator<<(ostream &os, const vector<unsigned char> &data)
{
    os << hex << uppercase << setfill('0');
    for(unsigned char i: data)
        os << setw(2) << static_cast<int>(i) << ' ';
    return os << dec << nouppercase << setfill(' ');
}

DIGIDOCPP_WARNING_PUSH
DIGIDOCPP_WARNING_DISABLE_GCC("-Wdeprecated-declarations")
DIGIDOCPP_WARNING_DISABLE_MSVC(4996)
static ostream &operator<<(ostream &os, const Exception::ExceptionCode code)
{
    switch(code)
    {
    case Exception::General: return os << "General";
    case Exception::NetworkError: return os << "NetworkError";
    case Exception::HostNotFound: return os << "HostNotFound";
    case Exception::InvalidUrl: return os << "InvalidUrl";
    case Exception::CertificateIssuerMissing: return os << "CertificateIssuerMissing";
    case Exception::CertificateRevoked: return os << "CertificateRevoked";
    case Exception::CertificateUnknown: return os << "CertificateUnknown";
    case Exception::OCSPBeforeTimeStamp: return os << "OCSPBeforeTimeStamp";
    case Exception::OCSPResponderMissing: return os << "OCSPResponderMissing";
    case Exception::OCSPCertMissing: return os << "OCSPCertMissing";
    case Exception::OCSPTimeSlot: return os << "OCSPTimeSlot";
    case Exception::OCSPRequestUnauthorized: return os << "OCSPRequestUnauthorized";
    case Exception::TSForbidden: return os << "TSForbidden";
    case Exception::TSTooManyRequests: return os << "TSTooManyRequests";
    case Exception::PINCanceled: return os << "PINCanceled";
    case Exception::PINFailed: return os << "PINFailed";
    case Exception::PINIncorrect: return os << "PINIncorrect";
    case Exception::PINLocked: return os << "PINLocked";
    case Exception::ReferenceDigestWeak: return os << "ReferenceDigestWeak";
    case Exception::SignatureDigestWeak: return os << "SignatureDigestWeak";
    case Exception::DataFileNameSpaceWarning: return os << "DataFileNameSpaceWarning";
    case Exception::IssuerNameSpaceWarning: return os << "IssuerNameSpaceWarning";
    case Exception::ProducedATLateWarning: return os << "ProducedATLateWarning";
    case Exception::MimeTypeWarning: return os << "MimeTypeWarning";
    case Exception::GeneralWarning: return os << "GeneralWarning";
    case Exception::DDocError: return os << "DDocError";
    }
    return os;
}

static ostream &operator<<(ostream &os, const Exception &e)
{
    os << e.file() << ":" << e.line() << " code(" << e.code() << ") " << e.msg() << endl;
    for(const Exception &ex: e.causes())
        os << ex;
    return os;
}

static ostream &operator<<(ostream &os, Signature::Validator::Status status)
{
    switch(status)
    {
    case Signature::Validator::Valid: return os;
    case Signature::Validator::Warning: return os << "(Warning)";
    case Signature::Validator::NonQSCD: return os << "(NonQSCD)";
    case Signature::Validator::Test:
    case Signature::Validator::Unknown: return os << "(Unknown)";
    case Signature::Validator::Invalid: return os << "(Invalid)";
    }
    return os;
}
DIGIDOCPP_WARNING_POP

static ostream &endl(ostream &os)
{
    return os.put('\n');
}
}

/**
 * Encodes a container data-file leaf (UTF-8) to a native filesystem path component. On Windows,
 * invalid filename characters and trailing spaces or dots are replaced with '_'. Reserved device
 * names are prefixed with '_' so extraction writes a regular file instead of accessing a device.
 * POSIX has no equivalent restrictions, so the leaf is encoded unchanged there.
 */
static fs::path safePath(string_view leaf)
{
#ifdef _WIN32
    static constexpr string_view invalidChars = R"(<>:"/\|?*)";
    static constexpr string_view reserved[] {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "COM¹", "COM²", "COM³",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        "LPT¹", "LPT²", "LPT³",
        "CONIN$", "CONOUT$" };

    string name(leaf);
    for(char &c: name)
        if(static_cast<unsigned char>(c) < 32 || invalidChars.find(c) != string_view::npos)
            c = '_';
    for(auto i = name.rbegin(); i != name.rend() && (*i == ' ' || *i == '.'); ++i)
        *i = '_';

    string stem(name.substr(0, name.find('.')));
    while(!stem.empty() && (stem.back() == ' ' || stem.back() == '.'))
        stem.pop_back();
    for(char &c: stem) if(c >= 'a' && c <= 'z') c -= 'a' - 'A';
    if(any_of(begin(reserved), end(reserved), [&stem](string_view r) { return r == stem; }))
        name.insert(name.begin(), '_');
    return File::encodeName(name);
#endif
    return File::encodeName(leaf);
}

struct CertSigner final: public Signer
{
    explicit CertSigner(X509Cert cert): _cert(std::move(cert)) {}
    X509Cert cert() const final { return _cert; }
    vector<unsigned char> sign(const string & /*method*/, const vector<unsigned char> & /*digest*/) const final
    {
        THROW("Not implemented");
    }
    X509Cert _cert;
};

struct PinBuffer final
{
    explicit PinBuffer(string_view pin = {}) : value(pin) {}
    PinBuffer(const PinBuffer &) = delete;
    PinBuffer &operator=(const PinBuffer &) = delete;

    ~PinBuffer() { wipe(value); }

    static void wipe(string &value) noexcept
    {
        for(volatile char &byte: value)
            byte = 0;
    }

    string value;
};

struct ReadPin final
{
#ifdef _WIN32
    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    bool console = GetConsoleMode(hStdin, &mode);
    ReadPin()
    {
        if(console)
            SetConsoleMode(hStdin, mode & ~ENABLE_ECHO_INPUT);
    }
    ~ReadPin()
    {
        if(console)
        {
            SetConsoleMode(hStdin, mode);
            cerr << endl;
        }
    }
#else
    termios o {};
    bool console = tcgetattr(STDIN_FILENO, &o) == 0;
    ReadPin()
    {
        termios n = o;
        n.c_lflag &= ~ECHO;
        if(console)
            tcsetattr(STDIN_FILENO, TCSANOW, &n);
    }
    ~ReadPin()
    {
        if(console)
        {
            tcsetattr(STDIN_FILENO, TCSANOW, &o);
            cerr << endl;
        }
    }
#endif
    ReadPin(const ReadPin &) = delete;
    ReadPin &operator=(const ReadPin &) = delete;

    [[nodiscard]] bool read(string &result, string_view prompt = {}) const
    {
        if(console && !prompt.empty())
            cerr << prompt << flush;
        return bool(getline(cin, result));
    }
};

/**
 * For demonstration purpose overwrites certificate selection to print out all
 * the certificates available on ID-Card.
 */
class ConsolePinSigner final : public PKCS11Signer
{
public:
    ConsolePinSigner(const string &driver, unique_ptr<PinBuffer> pin)
        : PKCS11Signer(driver)
        , suppliedPin(std::move(pin))
    {}

private:
    string pin(const X509Cert &certificate) const final
    {
        if(!suppliedPin->value.empty())
            return suppliedPin->value;
        ReadPin reader;
        cerr << "Please enter PIN for token '" << certificate.subjectName("CN") << "' or <enter> to cancel: " << flush;
        string result;
        if(reader.read(result) && !result.empty())
            return result;
        PinBuffer::wipe(result); // getline can retain partial input on failure.
        Exception e(EXCEPTION_PARAMS("PIN acquisition canceled."));
        e.setCode(Exception::PINCanceled);
        throw e;
    }

    X509Cert selectSigningCertificate(const vector<X509Cert> &certificates) const final
    {
        cout << "Available certificates:" << endl;
        for(const X509Cert &cert: certificates)
            cout << "  label: " << cert << endl;
        cout << "Selected:" << endl;
        X509Cert cert = certificates.front();
        cout << "  label: " << cert << endl;
        return cert;
    }

    unique_ptr<PinBuffer> suppliedPin;
};

static void hideArgument(char *value)
{
    for(; *value; ++value)
        *value = '*';
#ifdef _WIN32
    // Process listings on Windows read the command line from the PEB, not the CRT argv copy.
    wchar_t *cmd = GetCommandLineW();
    for(wchar_t *p = wcsstr(cmd, L"--pin="); p; p = wcsstr(p, L"--pin="))
    {
        p += 6;
        bool quoted = count(cmd, p, L'"') % 2;
        for(; *p && (quoted || (*p != L' ' && *p != L'\t')); ++p)
        {
            if(*p == L'"')
                quoted = !quoted;
            else
                *p = L'*';
        }
    }
#endif
}

struct value: public string_view {
    using string_view::string_view;
    using string_view::operator=;

    constexpr value(string_view arg, string_view param) noexcept
        : string_view(arg.size() > param.size() && arg.starts_with(param) ?
                          arg.substr(param.size()) : string_view{})
    {}

    operator string() const
    {
        return {begin(), end()};
    }

    constexpr operator bool() const noexcept
    {
        return !empty();
    }
};

class ToolConfig final: public XmlConfCurrent
{
public:
    enum Warning : uint8_t {
        WError,
        WWarning,
        WIgnore
    };

    ToolConfig(span<char *> options);
    int logLevel() const final { return _logLevel.value_or(XmlConfCurrent::logLevel()); }
    string logFile() const final { return _logFile.value_or(XmlConfCurrent::logFile()); }
    string digestUri() const final { return uri.value_or(XmlConfCurrent::digestUri()); }
    string signatureDigestUri() const final { return siguri.value_or(XmlConfCurrent::signatureDigestUri()); }
    bool TSLAllowExpired() const final { return expired.value_or(XmlConfCurrent::TSLAllowExpired()); }
    vector<X509Cert> TSLCerts() const final { return tslcerts.value_or(XmlConfCurrent::TSLCerts()); }
    string TSUrl() const final { return tsurl.value_or(XmlConfCurrent::TSUrl()); }
    vector<X509Cert> TSCerts() const final { return tscerts.value_or(XmlConfCurrent::TSCerts()); }
    string TSUrlArchive() const final { return tsurlarchive.value_or(XmlConfCurrent::TSUrlArchive()); }
    vector<X509Cert> TSCertsArchive() const final { return tscertsarchive.value_or(XmlConfCurrent::TSCertsArchive()); }
    string TSLUrl() const final { return tslurl.value_or(XmlConfCurrent::TSLUrl()); }

    unique_ptr<Signer> getSigner(bool getwebsigner = false);

    // Config
    optional<int> _logLevel;
    optional<bool> expired;
    optional<vector<X509Cert>> tslcerts;
    optional<string> _logFile;
    optional<string> tsurl;
    optional<vector<X509Cert>> tscerts;
    optional<string> tsurlarchive;
    optional<vector<X509Cert>> tscertsarchive;
    optional<string> tslurl;
    optional<string> uri;
    optional<string> siguri;

    // Signer
    value profile, city, street, state, postalCode, country, userAgent;
    vector<string> roles;
    bool XAdESEN = false;

    // Token
    optional<bool> rsaPss;
    value pkcs11, pkcs12, cert;
    unique_ptr<PinBuffer> pin;
    vector<unsigned char> thumbprint;
    bool cng = true, selectFirst = false;

    // Params
    value path;
    unordered_map<value,value,std::hash<string_view>> files;
    bool doSign = true, dontValidate = false;
    static string_view RED, GREEN, YELLOW, RESET;
};



/**
 * Prints application usage.
 */
static int printUsage(const char *executable)
{
    cout
    << "Usage: " << executable << " COMMAND [OPTIONS] FILE" << endl << endl
    << "  Command create:" << endl
    << "    Example: " << executable << " create --file=file1.txt --file=file2.txt demo-container.asice" << endl
    << "    Available options:" << endl
    << "      --file=        - File(s) to be signed, max 1 GiB each, 2032 MiB combined. The option can occur multiple times." << endl
    << "      --mime=        - Specifies the file's mime-type value. When used then must be written right " << endl
    << "                       after the \"--file\" parameter. Default value is application/octet-stream" << endl
    << "                       File names and mime-types must be valid UTF-8 without characters" << endl
    << "                       disallowed by XML 1.0, such as control characters." << endl
    << "      --dontsign     - Don't sign the newly created container." << endl
    << "      for additional options look sign command" << endl << endl
    << "  Command createBatch:" << endl
    << "    Example: " << executable << " createBatch folder/content/to/sign" << endl
    << "    Available options:" << endl
    << "      for additional options look sign command" << endl << endl
    << "  Command open:" << endl
    << "    Example: " << executable << " open container-file.asice" << endl
    << "    SiVa ASiC: lists/extracts only root data files reported in signature scopes." << endl
    << "      Each signature must cover every data file to validate successfully." << endl
    << "      --extractAll still requires the SiVa request for these containers." << endl
    << "    Available options:" << endl
    << "      --warnings=(ignore,warning,error) - hide warning details, show them (default), or fail on warnings" << endl
    << "      --extractAll[=path]    - extracts documents without validating signatures (to path when provided)" << endl
    << "      --validateOnExtract    - validates container before extracting files" << endl << endl
    << "      --offline              - Do not send the container to SiVa. TSL updates can still occur." << endl << endl
    << "  Command add:" << endl
    << "    Example: " << executable << " add --file=file1.txt container-file.asice" << endl
    << "    Available options:" << endl
    << "      --file and --mime look create command for info" << endl << endl
    << "  Command remove:" << endl
    << "    Example: " << executable << " remove --document=0 --document=1 --signature=1 container-file.asice" << endl
    << "    Available options:" << endl
    << "      --document=    - documents to remove" << endl
    << "      --signature=   - signatures to remove" << endl << endl
    << "  Command websign:" << endl
    << "    Example: " << executable << " websign --cert=signer.crt demo-container.asice" << endl
    << "    Available options:" << endl
    << "      --cert=        - signer token certificate" << endl
    << "      for additional options look sign command" << endl << endl
    << "  Command sign:" << endl
    << "    Example: " << executable << " sign demo-container.asice" << endl
    << "    Available options:" << endl
    << "      --profile=     - signature profile, TS, TSA, time-stamp, time-stamp-archive, TimeStampToken, time-stamp-token" << endl
    << "      --XAdESEN      - use XAdES EN profile" << endl
    << "      --city=        - city of production place" << endl
    << "      --street=      - streetAddress of production place in XAdES EN profile" << endl
    << "      --state=       - state of production place" << endl
    << "      --postalCode=  - postalCode of production place" << endl
    << "      --country=     - country of production place" << endl
    << "      --role=        - option can occur multiple times. Signer role(s)" << endl
#ifdef _WIN32
    << "      --cng          - Use CNG for signing (default on Windows)." << endl
    << "      --selectFirst  - Select first certificate in store." << endl
    << "      --thumbprint=  - Select certificate in store with specified thumbprint (HEX)." << endl
#endif
    << "      --pkcs11[=]    - Use PKCS#11 (default on Linux and macOS)." << endl
    << "                       Default driver: " << CONF(PKCS11Driver) << endl
#ifdef _WIN32
    << "                       Windows searches the tool directory and System32." << endl
    << "                       For other locations, specify the full driver path." << endl
#endif
    << "      --pkcs12=      - pkcs12 signer certificate (use --pin= for password)" << endl
    << "      --pin=         - PIN or PKCS#12 password: - reads a line from standard input" << endl
    << "                       and prompts without echo when reading from a terminal." << endl
    << "                       An empty input stream is an error." << endl
    << "                       env:NAME reads environment variable NAME." << endl
    << "                       Other values are masked at startup but can be seen before that." << endl
    << "                       PKCS#11 prompts if login requires a PIN supplied by the tool." << endl
    << "                       A protected authentication path handles PIN entry itself." << endl
#ifdef _WIN32
    << "                       CNG passes a supplied PIN to the provider, which handles prompts." << endl
#endif
    << "                       PKCS#12 uses an empty password if omitted." << endl
    << "      --sha(224,256,384,512) - Select the default digest for references and time-stamps." << endl
    << "      --sigsha(224,256,384,512) - Select the RSA signature hash." << endl
    << "      --sigpsssha(224,256,384,512) - Select the RSA signature hash and enable RSA-PSS padding." << endl
    << "      ECDSA selects the signature hash based on the EC key size." << endl
    << "      --rsapkcs15    - Use RSA PKCS1.5 padding" << endl
    << "      --rsapss       - Use RSA PSS padding" << endl
    << "      --tsurl=       - option to change TS URL (default " << CONF(TSUrl) << ")" << endl
    << "      --tscert=      - pin the TSA TLS certificate, PEM file" << endl
    << "      --tsurlarchive= - option to change archive (LTA) TS URL (default " << CONF(TSUrlArchive) << ")" << endl
    << "      --tscertarchive= - pin the archive (LTA) TSA TLS certificate, PEM file" << endl
    << "      --dontValidate - Don't validate container on signature creation" << endl
    << "      --userAgent=   - Additional application info sent to TSA or OCSP service" << endl << endl
    << "  Command extend:" << endl
    << "    Example: " << executable << " extend --signature=0 demo-container.asice" << endl
    << "    Available options:" << endl
    << "      --profile=     - signature profile, TS, TSA, time-stamp, time-stamp-archive" << endl
    << "      --signature=   - signature to extend" << endl
    << "      --dontValidate - Don't validate a directly extended signature after extension" << endl
    << "      --tsurl=, --tscert=, --tsurlarchive=, --tscertarchive= look sign command for info" << endl << endl
    << "  Command version:" << endl
    << "    Prints digidoc-tool and libdigidocpp versions." << endl << endl
    << "  All commands:" << endl
    << "      --nocolor      - Disable terminal colors" << endl
    << "      --loglevel=    - 0: errors, 1: warnings, 2: info, 3 or higher: debug" << endl
    << "      --logfile=     - Write logs to the specified file instead of the configured destination" << endl << endl
    << "  Testing with a custom trust list:" << endl
    << "      --tslurl=      - URL of the test list of trusted lists (LOTL)" << endl
    << "      --tslcert=     - File containing the test LOTL signing certificate" << endl;
    return EXIT_FAILURE;
}

string_view ToolConfig::RED = "\033[31m";
string_view ToolConfig::GREEN = "\033[32m";
string_view ToolConfig::YELLOW = "\033[33m";
string_view ToolConfig::RESET = "\033[0m";

ToolConfig::ToolConfig(span<char *> options)
{
    for(auto i = options.begin(); i != options.end(); ++i)
    {
        string_view arg(*i);
        if(value v{arg, "--profile="}) profile = v;
        else if(value v{arg, "--file="})
        {
            value mime(i + 1 != options.end() ? *(i + 1) : string_view(), "--mime=");
            files.emplace(v, mime ? mime : "application/octet-stream");
        }
#ifdef _WIN32
        else if(arg == "--cng") cng = true;
        else if(arg == "--selectFirst") selectFirst = true;
        else if(value v{arg, "--thumbprint="}) thumbprint = File::hexToBin(v);
#endif
        else if(arg == "--pkcs11")
            cng = false;
        else if(value v{arg, "--pkcs11="})
        {
            cng = false;
            pkcs11 = v;
        }
        else if(value v{arg, "--pkcs12="})
        {
            cng = false;
            pkcs12 = v;
        }
        else if(arg == "--dontValidate") dontValidate = true;
        else if(arg == "--XAdESEN") XAdESEN = true;
        else if(arg.starts_with("--pin="))
        {
            string_view supplied = arg.substr(6);
            pin = supplied.empty() ? nullptr : make_unique<PinBuffer>(supplied);
            if(supplied != "-" && !supplied.starts_with("env:"))
                hideArgument(*i + 6);
        }
        else if(value v{arg, "--cert="}) cert = v;
        else if(value v{arg, "--city="}) city = v;
        else if(value v{arg, "--street="}) street = v;
        else if(value v{arg, "--state="}) state = v;
        else if(value v{arg, "--postalCode="}) postalCode = v;
        else if(value v{arg, "--country="}) country = v;
        else if(value v{arg, "--role="}) roles.emplace_back(v);
        else if(value v{arg, "--userAgent="}) userAgent = v;
        else if(arg == "--sha224") uri = URI_SHA224;
        else if(arg == "--sha256") uri = URI_SHA256;
        else if(arg == "--sha384") uri = URI_SHA384;
        else if(arg == "--sha512") uri = URI_SHA512;
        else if(arg == "--sigsha224") siguri = URI_SHA224;
        else if(arg == "--sigsha256") siguri = URI_SHA256;
        else if(arg == "--sigsha384") siguri = URI_SHA384;
        else if(arg == "--sigsha512") siguri = URI_SHA512;
        else if(arg == "--sigpsssha224") { siguri = URI_SHA224; rsaPss = true; }
        else if(arg == "--sigpsssha256") { siguri = URI_SHA256; rsaPss = true; }
        else if(arg == "--sigpsssha384") { siguri = URI_SHA384; rsaPss = true; }
        else if(arg == "--sigpsssha512") { siguri = URI_SHA512; rsaPss = true; }
        else if(arg == "--rsapkcs15") rsaPss = false;
        else if(arg == "--rsapss") rsaPss = true;
        else if(value v{arg, "--tsurl="}) tsurl = v;
        else if(value v{arg, "--tsurlarchive="}) tsurlarchive = v;
        else if(value v{arg, "--tslurl="}) tslurl = v;
        else if(value v{arg, "--tscert="}) tscerts = vector<X509Cert>{ X509Cert(v) };
        else if(value v{arg, "--tscertarchive="}) tscertsarchive = vector<X509Cert>{ X509Cert(v) };
        else if(value v{arg, "--tslcert="}) tslcerts = vector<X509Cert>{ X509Cert(v) };
        else if(arg == "--TSLAllowExpired") expired = true;
        else if(arg == "--dontsign") doSign = false;
        else if(arg == "--nocolor") RED = GREEN = YELLOW = RESET = {};
        else if(value v{arg, "--loglevel="}) _logLevel = atoi(v.data());
        else if(value v{arg, "--logfile="}) _logFile = v;
        else path = arg;
    }
}

/**
 * Create Signer object from Params.
 *
 * @param getwebsigner get WebSigner object
 * @return Signer
 */
unique_ptr<Signer> ToolConfig::getSigner(bool getwebsigner)
{
    auto signer = [&]() -> unique_ptr<Signer> {
        if(getwebsigner)
            return make_unique<CertSigner>(X509Cert(cert, X509Cert::Pem));

        auto input = std::move(pin);
        if(!input)
            input = make_unique<PinBuffer>();
        else if(input->value == "-")
        {
            if(!ReadPin().read(input->value, "Enter PIN or PKCS#12 password: "))
                THROW("Failed to read PIN or PKCS#12 password from standard input.");
        }
        else if(input->value.starts_with("env:"))
        {
            const char *name = input->value.c_str() + 4;
            if(const char *var = getenv(name))
                input->value = var;
            else
                THROW("Environment variable '%s' is not set.", name);
        }
        else if(!input->value.empty())
            cout << YELLOW << "Warning: --pin=VALUE is visible to other processes, use --pin=- or --pin=env:NAME." << RESET << endl;

#ifdef _WIN32
        if(cng)
        {
            auto win = make_unique<WinSigner>(input->value, selectFirst);
            win->setThumbprint(thumbprint);
            return win;
        }
#endif
        if(!pkcs12.empty())
            return make_unique<PKCS12Signer>(pkcs12, input->value);
        return make_unique<ConsolePinSigner>(pkcs11, std::move(input));
    }();

    signer->setENProfile(XAdESEN);
    signer->setSignatureProductionPlaceV2(city, street, state, postalCode, country);
    signer->setSignerRoles(roles);
    signer->setProfile(profile);
    signer->setUserAgent(userAgent);
    if(rsaPss.has_value())
        signer->setMethod(rsaPss.value() ? Digest::toRsaPssUri(signatureDigestUri()) : Digest::toRsaUri(signatureDigestUri()));
    return signer;
}

DIGIDOCPP_WARNING_PUSH
DIGIDOCPP_WARNING_DISABLE_GCC("-Wdeprecated-declarations")
DIGIDOCPP_WARNING_DISABLE_MSVC(4996)
/**
 * Validate signature.
 *
 * @param signature Signature to validated
 * @return EXIT_FAILURE (1) - failure, EXIT_SUCCESS (0) - success
 */
static int validateSignature(const Signature *s, ToolConfig::Warning warning = ToolConfig::WWarning)
{
    int returnCode = EXIT_SUCCESS;
    Signature::Validator v(s, warning != ToolConfig::WIgnore);
    cout << "    Validation: ";
    switch (v.status()) {
    case Signature::Validator::Valid:
        cout << ToolConfig::GREEN << "OK";
        break;
    case Signature::Validator::Warning:
    case Signature::Validator::NonQSCD:
        if(warning != ToolConfig::WError)
        {
            cout << ToolConfig::YELLOW << "OK " << v.status();
            break;
        }
        [[fallthrough]];
    case Signature::Validator::Test:
    case Signature::Validator::Unknown:
    case Signature::Validator::Invalid:
        cout << ToolConfig::RED << "FAILED " << v.status();
        returnCode = EXIT_FAILURE;
        break;
    }
    cout << ToolConfig::RESET << endl;
    if(!v.warnings().empty() && warning != ToolConfig::WIgnore)
    {
        cout << "    Warnings: " << ToolConfig::YELLOW;
        string_view separator;
        for(Exception::ExceptionCode code: v.warnings())
        {
            cout << separator << code;
            separator = ", ";
        }
        cout << ToolConfig::RESET << endl;
    }
    if(auto diagnostics = v.diagnostics(); !diagnostics.empty())
        cout << "    Exception:" << endl << diagnostics << endl;
    return returnCode;
}
DIGIDOCPP_WARNING_POP

/**
 * Open container
 *
 * @param options command line options after the command name.
 * @param program command line argument.
 * @return EXIT_FAILURE (1) - failure, EXIT_SUCCESS (0) - success
 */
static int open(span<char *> options, const char *program)
{
    ToolConfig::Warning reportwarnings = ToolConfig::WWarning;
    value path;
    fs::path extractPath;
    bool validateOnExtract = false;
    int returnCode = EXIT_SUCCESS;
    struct OpenCB final: public ContainerOpenCB
    {
        bool online = true;
        bool validateOnline() const final { return online; }
    } cb;

    // Parse command line arguments.
    for(string_view arg: options)
    {
        if(arg == "--list")
            continue;
        if(value v{arg, "--warnings="})
        {
            if(v == "ignore") reportwarnings = ToolConfig::WIgnore;
            if(v == "error") reportwarnings = ToolConfig::WError;
        }
        else if(arg == "--extractAll")
            extractPath = fs::current_path();
        else if(value v{arg, "--extractAll="})
        {
            extractPath = fs::absolute(fs::path(v.begin(), v.end()));
            if(!fs::is_directory(extractPath))
                THROW("Path is not directory");
        }
        else if(arg == "--validateOnExtract")
            validateOnExtract = true;
        else if(arg == "--offline")
            cb.online = false;
        else
            path = arg;
    }

    if(path.empty())
        return printUsage(program);

    unique_ptr<Container> doc;
    try {
        doc = Container::openPtr(path, &cb);
    } catch(const Exception &e) {
        cout << "Failed to parse container" << endl;
        cout << "  Exception:" << endl << e;
        return EXIT_FAILURE;
    }

    auto extractFiles = [&doc,extractPath]() {
        cout << "Extracting documents: " << endl;
        for(const DataFile *file: doc->dataFiles())
        {
            try {
                string name = file->fileName();
                auto dst = extractPath / safePath(File::fileName(name));
                error_code ec;
                bool exists = fs::exists(dst, ec);
                if(ec)
                    THROW("Failed to inspect output file for document '%s'.", name.c_str());
                if(exists)
                    THROW("Refusing to overwrite existing output file for document '%s'.", name.c_str());
                ofstream ofs(dst, ofstream::binary);
                if(!ofs)
                    THROW("Failed to create file '%s'", name.c_str());
                file->saveAs(ofs);
                ofs.flush();
                if(!ofs)
                    THROW("Failed to write file '%s'", name.c_str());
                cout << "  Document(" << file->mediaType() << ") extracted to " << dst << " (" << file->fileSize() << " bytes)" << endl;
            } catch(const Exception &e) {
                cout << "  Document " << file->fileName() << " extraction: " << ToolConfig::RED << "FAILED" << ToolConfig::RESET << endl;
                cout << "  Exception:" << endl << e;
                return EXIT_FAILURE;
            }
        }
        return EXIT_SUCCESS;
    };

    if(!extractPath.empty() && !validateOnExtract)
        return extractFiles();

    cout << "Container file: " << path << endl;
    cout << "Container type: " << doc->mediaType() << endl;

    // Print container document list.
    cout << "Documents (" << doc->dataFiles().size() << "):\n" << endl;
    for(const DataFile *file: doc->dataFiles())
    {
        cout << "  Document (" << file->mediaType() << "): " << file->fileName()
             << " (" << file->fileSize() << " bytes)" << endl;
    }

    // Print container signatures list.
    cout << endl << "Signatures (" << doc->signatures().size() << "):" << endl;
    unsigned int pos = 0;
    for(const Signature *s: doc->signatures())
    {
        cout << "  Signature " << pos++ << " (" << s->profile() << "):" << endl
             << "    ID: " << s->id() << endl;
        // Validate signature. Checks, whether signature format is correct
        // and signed documents checksums are correct.
        if(validateSignature(s, reportwarnings) == EXIT_FAILURE)
            returnCode = EXIT_FAILURE;

        // Get signature production place info.
        if(!s->city().empty() || !s->stateOrProvince().empty() || !s->streetAddress().empty() || !s->postalCode().empty() || !s->countryName().empty())
        {
            cout << "    Signature production place:" << endl
                 << "      City:              " << s->city() << endl
                 << "      State or Province: " << s->stateOrProvince() << endl
                 << "      Street address:    " << s->streetAddress() << endl
                 << "      Postal code:       " << s->postalCode() << endl
                 << "      Country:           " << s->countryName() << endl;
        }

        // Get signer role info.
        vector<string> roles = s->signerRoles();
        if(!roles.empty())
        {
            cout << "    Signer role(s):" << endl;
            for(const string &role : roles)
                cout << "      " << role << endl;
        }

        vector<unsigned char> msgImprint = s->messageImprint();
        cout << "    EPES policy: " << s->policy() << endl
            << "    SPUri: " << s->SPUri() << endl
            << "    Signature method: " << s->signatureMethod() << endl
            << "    Signing time: " << s->claimedSigningTime() << endl
            << "    Signing cert: " << s->signingCertificate() << endl
            << "    Signed by: " << s->signedBy() << endl
            << "    Produced At: " << s->OCSPProducedAt() << endl
            << "    OCSP Responder: " << s->OCSPCertificate() << endl
            << "    Message imprint (" << msgImprint.size() << "): " << msgImprint << endl
            << "    TS: " << s->TimeStampCertificate() << endl
            << "    TS time: " << s->TimeStampTime() << endl;
        for(const auto &tsaInfo: s->ArchiveTimeStamps())
        {
            cout
                << "    TSA: " << tsaInfo.cert << '\n'
                << "    TSA time: " << tsaInfo.time << '\n';
        }
    }
    cout << "Container is "
        << (returnCode == EXIT_SUCCESS ? ToolConfig::GREEN : ToolConfig::RED)
        << (returnCode == EXIT_SUCCESS ? "valid" : "invalid") << ToolConfig::RESET << endl;
    if(returnCode == EXIT_SUCCESS && !extractPath.empty())
        return extractFiles();
    return returnCode;
}

/**
 * Extend signatures in container.
 *
 * @param options command line options after the command name.
 * @param program command line argument.
 * @return EXIT_FAILURE (1) - failure, EXIT_SUCCESS (0) - success
 */
static int extend(span<char *> options, const char *program)
{
    vector<unsigned int> extendId;
    bool dontValidate = false;
    CertSigner signer(X509Cert{});
    value path;
    for(string_view arg: options)
    {
        if(value v{arg, "--profile="})
            signer.setProfile(v);
        else if(value v{arg, "--signature="})
            extendId.push_back(unsigned(atoi(v.data())));
        else if(arg == "--dontValidate")
            dontValidate = true;
        else
            path = arg;
    }

    if(path.empty())
        return printUsage(program);

    unique_ptr<Container> doc;
    try {
        doc = Container::openPtr(path);
    } catch(const Exception &e) {
        cout << "Failed to parse container" << endl;
        cout << "  Exception:" << endl << e;
        return EXIT_FAILURE;
    }

    auto signatures = doc->signatures();
    if(signatures.empty())
    {
        cout << "  Container does not contain signatures\n";
        return EXIT_SUCCESS;
    }

    for(unsigned int i : extendId)
    {
        if(i >= signatures.size())
            THROW("Incorrect signature id %u, there are only %zu signatures in container.", i, signatures.size());
        cout << "  Extending signature " << i << " to " << signer.profile() << endl;
        Signature *s = doc->signatures().at(i);
        s->extendSignatureProfile(&signer);
        if(!dontValidate)
            validateSignature(s);
    }

    if(extendId.empty())
    {
        cout << "  Extending " << signatures.size() << " signature(s)\n";
        size_t extendedCount = 0;
        if(auto wrapped = Container::extendContainerValidity(*doc, &signer, extendedCount))
        {
            doc = std::move(wrapped);
            cout << "  Wrapped to new container\n";
        }
        else
            cout << "  Extended " << extendedCount << " of " << signatures.size() << " signature(s)\n";
    }

    doc->save();
    return EXIT_SUCCESS;
}

/**
 * Remove items from container.
 *
 * @param options command line options after the command name.
 * @param program command line argument.
 * @return EXIT_FAILURE (1) - failure, EXIT_SUCCESS (0) - success
 */
static int remove(span<char *> options, const char *program)
{
    vector<unsigned int> documents, signatures;
    value path;
    for(string_view arg: options)
    {
        if(value v{arg, "--document="})
            documents.push_back(unsigned(atoi(v.data())));
        else if(value v{arg, "--signature="})
            signatures.push_back(unsigned(atoi(v.data())));
        else
            path = arg;
    }

    if(path.empty())
        return printUsage(program);

    unique_ptr<Container> doc;
    try {
        doc = Container::openPtr(path);
    } catch(const Exception &e) {
        cout << "Failed to parse container" << endl;
        cout << "  Exception:" << endl << e;
        return EXIT_FAILURE;
    }

    sort(signatures.begin(), signatures.end(), greater<unsigned int>());
    for(unsigned int i : signatures)
    {
        cout << "  Removing signature " << i << endl;
        doc->removeSignature(i);
    }

    sort(documents.begin(), documents.end(), greater<unsigned int>());
    for(unsigned int i : documents)
    {
        cout << "  Removing document " << i << endl;
        doc->removeDataFile(i);
    }

    doc->save();
    return EXIT_SUCCESS;
}


/**
 * Add items to the container.
 *
 * @param p ToolConfig object.
 * @param program command line argument.
 * @return EXIT_FAILURE (1) - failure, EXIT_SUCCESS (0) - success
 */
static int add(const ToolConfig &p, const char *program)
{
    if(p.path.empty() || p.files.empty())
        return printUsage(program);

    unique_ptr<Container> doc;
    try {
        doc = Container::openPtr(p.path);
    } catch(const Exception &e) {
        cout << "Failed to parse container" << endl;
        cout << "  Exception:" << endl << e;
        return EXIT_FAILURE;
    }

    for(const auto &[file, mime]: p.files)
        doc->addDataFile(file, mime);
    doc->save();
    return EXIT_SUCCESS;
}

/**
 * Sign the container.
 *
 * @param doc the container that is to be signed
 * @param signer Signer to used for sign
 * @param dontValidate Do not validate result
 * @return EXIT_FAILURE (1) - failure, EXIT_SUCCESS (0) - success
 */
static int signContainer(Container *doc, const unique_ptr<Signer> &signer, bool dontValidate = false)
{
    if(Signature *signature = doc->sign(signer.get()))
        return dontValidate ? EXIT_SUCCESS : validateSignature(signature);
    return EXIT_FAILURE;
}

/**
 * Create new container and sign unless explicitly requested not to sign
 *
 * @param p ToolConfig object.
 * @param program command line argument.
 * @return EXIT_FAILURE (1) - failure, EXIT_SUCCESS (0) - success
 */
static int create(ToolConfig &p, const char *program)
{
    if(p.path.empty() || p.files.empty())
        return printUsage(program);

    unique_ptr<Container> doc;
    try {
        doc = Container::createPtr(p.path);
    } catch(const Exception &e) {
        cout << "Failed to parse container" << endl;
        cout << "  Exception:" << endl << e;
        return EXIT_FAILURE;
    }

    for(const auto &[file, mime]: p.files)
        doc->addDataFile(file, mime);

    int returnCode = EXIT_SUCCESS;
    if(p.doSign)
        returnCode = signContainer(doc.get(), p.getSigner(), p.dontValidate);
    doc->save();
    return returnCode;
}

/**
 * Create new container.
 *
 * @param p ToolConfig object
 * @param program command line argument.
 * @return EXIT_FAILURE (1) - failure, EXIT_SUCCESS (0) - success
 */
static int createBatch(ToolConfig &p, const char *program)
{
    if(p.path.empty())
        return printUsage(program);

    unique_ptr<Signer> signer = p.getSigner();
    error_code ec;
    int returnCode = EXIT_SUCCESS;
    for(const auto &file: fs::directory_iterator(string_view(p.path), ec))
    {
        if(!fs::is_regular_file(file.status()) || file.path().extension() == ".asice")
            continue;
        const auto path = file.path().string();
        cout << "Signing file: " << path << endl;
        try {
            unique_ptr<Container> doc = Container::createPtr(path + ".asice");
            doc->addDataFile(path, "application/octet-stream");
            if(signContainer(doc.get(), signer, p.dontValidate) == EXIT_FAILURE)
                returnCode = EXIT_FAILURE;
            doc->save();
        } catch(const Exception &e) {
            cout << "  Exception:" << endl << e;
            returnCode = EXIT_FAILURE;
        }
    }
    if(ec)
    {
        cout << "Failed to open directory " << p.path << endl;
        cout << "  Exception: " << ec.message() << endl;
        return EXIT_FAILURE;
    }
    return returnCode;
}

/**
 * Sign container.
 *
 * @param p ToolConfig object.
 * @param program command line argument.
 * @return EXIT_FAILURE (1) - failure, EXIT_SUCCESS (0) - success
 */
static int sign(ToolConfig &p, const char *program)
{
    if(p.path.empty())
        return printUsage(program);

    unique_ptr<Container> doc;
    try {
        doc = Container::openPtr(p.path);
    } catch(const Exception &e) {
        cout << "Failed to parse container" << endl;
        cout << "  Exception:" << endl << e;
        return EXIT_FAILURE;
    }

    int returnCode = signContainer(doc.get(), p.getSigner(), p.dontValidate);
    doc->save();
    return returnCode;
}

static int websign(ToolConfig &p, const char *program)
{
    if(p.path.empty())
        return printUsage(program);

    unique_ptr<Container> doc;
    try {
        doc = Container::createPtr(p.path);
    } catch(const Exception &e) {
        cout << "Failed to parse container" << endl;
        cout << "  Exception:" << endl << e;
        return EXIT_FAILURE;
    }

    for(const auto &[file, mime]: p.files)
        doc->addDataFile(file, mime);

    int returnCode = EXIT_FAILURE;
    if(auto signer = p.getSigner(true);
        Signature *signature = doc->prepareSignature(signer.get()))
    {
        cout << "Signature method: " << signature->signatureMethod() << endl
             << "Digest to sign:   " << signature->dataToSign() << endl
             << "Please enter signed digest in hex: " << endl;
        string signedData;
        cin >> signedData;
        signature->setSignatureValue(File::hexToBin(signedData));
        signature->extendSignatureProfile(signer.get());
        returnCode = validateSignature(signature);
    }
    doc->save();
    return returnCode;
}

static int tslcmd()
{
    int returnCode = EXIT_SUCCESS;
    string cache = CONF(TSLCache);
    auto certs = CONF(TSLCerts);
    for(const X509Cert &cert: certs)
        cout << "Signer: " << cert << endl;
    TSL t(File::path(cache, File::fileName(CONF(TSLUrl))));
    cout << "TSL: " << t.url() << endl
        << "         Type: " << t.type() << endl
        << "    Territory: " << t.territory() << endl
        << "     Operator: " << t.operatorName() << endl
        << "     Sequence: " << t.sequenceNumber() << endl
        << "       Issued: " << t.issueDate() << endl
        << "  Next update: " << t.nextUpdate() << endl;
    try {
        cout << "  Signature: ";
        t.validate(certs);
        cout << ToolConfig::GREEN << "VALID" << ToolConfig::RESET << endl;
    } catch(const Exception &e) {
        cout << ToolConfig::RED << "INVALID" << ToolConfig::RESET << endl;
        cout << "Caught Exception:" << endl << e;
        returnCode = EXIT_FAILURE;
    }
    for(const TSL::Service &s: t.services())
    {
        cout << " Service: " << s.name << endl;
        for(const X509Cert &x: s.certs)
            cout << "    Cert: " << x << endl;
    }
    cout << "Pointers: " << endl;
    for(const TSL::Pointer &p: t.pointers())
    {
        cout << "    Pointer: " << p.territory << endl
            << "        Url: " << p.location << endl;
        for(const X509Cert &cert: p.certs)
            cout << "     Signer: " << cert << endl;
        string path = cache + "/" + p.territory + ".xml";
        if(error_code ec; !fs::exists(fs::path(path), ec))
        {
            cout << "              TSL: missing" << endl;
            continue;
        }
        TSL tp(std::move(path));
        cout << "              TSL: " << p.location << endl
            << "             Type: " << tp.type() << endl
            << "        Territory: " << tp.territory() << endl
            << "         Operator: " << tp.operatorName() << endl
            << "         Sequence: " << tp.sequenceNumber() << endl
            << "           Issued: " << tp.issueDate() << endl
            << "      Next update: " << tp.nextUpdate() << endl;
        try {
            cout << "        Signature: ";
            tp.validate(p.certs);
            cout << ToolConfig::GREEN << "VALID" << ToolConfig::RESET << endl;
        } catch(const Exception &e) {
            cout << ToolConfig::RED << "INVALID" << ToolConfig::RESET << endl;
            cout << "Caught Exception:" << endl << e;
            returnCode = EXIT_FAILURE;
        }
        for(const TSL::Service &s: tp.services())
        {
            cout << "          Service: " << s.name << endl;
            if(!s.validity.empty())
            {
                if(const auto &v = s.validity.crbegin()->second; v)
                    cout << "             Type: " << v->type << endl;
            }
            for(const X509Cert &x: s.certs)
                cout << "             Cert: " << x << endl;
        }
    }
    return returnCode;
}

/**
 * Executes digidoc demonstration application.
 *
 * @param argc number of command line arguments.
 * @param argv command line arguments.
 * @return EXIT_FAILURE (1) - failure, EXIT_SUCCESS (0) - success
 */
int main(int argc, char *argv[]) try
{
#ifdef _WIN32
    struct codepage_scope {
        ~codepage_scope() noexcept { SetConsoleOutputCP(oldOutputCP); }
        UINT oldOutputCP;
    } scope{GetConsoleOutputCP()};
    SetConsoleOutputCP(CP_UTF8);
#endif
    printf("Version\n");
    printf("  digidoc-tool version: %s\n", VERSION_STR);
    printf("  libdigidocpp version: %s\n", version().c_str());

    const char *program = argv[0];
    const span args(argv, size_t(argc));
    const auto options = args.subspan(min<size_t>(args.size(), 2));
    ToolConfig *conf = nullptr;
    Conf::init(conf = new ToolConfig(options));
    stringstream info;
    info << "digidoc-tool/" << VERSION_STR << " (";
#ifdef _WIN32
    info << "Windows";
#elif __APPLE__
    info << "OS X";
#else
    info << "Unknown";
#endif
    info << ")";
    digidoc::initialize("digidoc-tool", info.str());
    atexit([] {
        digidoc::terminate();
        cout.flush();
    });

    if(args.size() < 2)
    {
        printUsage(program);
        return EXIT_SUCCESS;
    }

    string_view command(args[1]);
    if(command == "open")
        return open(options, program);
    if(command == "create")
        return create(*conf, program);
    if(command == "add")
        return add(*conf, program);
    if(command == "createBatch")
        return createBatch(*conf, program);
    if(command == "remove")
        return remove(options, program);
    if(command == "sign")
        return sign(*conf, program);
    if(command == "extend")
        return extend(options, program);
    if(command == "websign")
        return websign(*conf, program);
    if(command == "tsl")
        return tslcmd();
    if(command == "version")
        return EXIT_SUCCESS;
    return printUsage(program);
} catch(const Exception &e) {
    cout << "Caught Exception:" << endl << e;
    return EXIT_FAILURE;
} catch(const std::exception &e) {
    cout << "Caught Exception:" << endl << e.what();
    return EXIT_FAILURE;
}
