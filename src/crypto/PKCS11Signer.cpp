// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "PKCS11Signer.h"

#include "pkcs11.h"

#include "Conf.h"
#include "crypto/Digest.h"
#include "crypto/X509Cert.h"
#include "crypto/X509Crypto.h"
#include "util/algorithm.h"
#include "util/log.h"
#include "util/File.h"

#include <openssl/evp.h>

#include <array>
#include <string_view>

#ifdef _WIN32
#include <Windows.h>
#else
#include <dlfcn.h>
#endif

using namespace digidoc;
using namespace std;

struct PKCS11Signer::Private
{
#ifdef _WIN32
    CK_C_GetFunctionList load(const string &driver) noexcept
    {
#if WINAPI_FAMILY_PARTITION(WINAPI_PARTITION_DESKTOP)
        const auto path = util::File::encodeName(driver);
        DWORD flags = LOAD_LIBRARY_SEARCH_DEFAULT_DIRS;
        if(path.is_absolute())
            flags |= LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR;
        h = LoadLibraryExW(path.c_str(), nullptr, flags);
        return h ? CK_C_GetFunctionList(GetProcAddress(h, "C_GetFunctionList")) : nullptr;
#else
        return nullptr;
#endif
    }

    HMODULE h {};
#else
    CK_C_GetFunctionList load(const string &driver) noexcept
    {
        h = dlopen(driver.c_str(), RTLD_LAZY);
        return h ? CK_C_GetFunctionList(dlsym(h, "C_GetFunctionList")) : nullptr;
    }

    void *h {};
#endif

    ~Private() noexcept
    {
        OPENSSL_cleanse(pin.data(), pin.size());
        if(h)
#ifdef _WIN32
            FreeLibrary(h);
#else
            dlclose(h);
#endif
    }

    CK_FUNCTION_LIST *f {};
    struct SignSlot
    {
        X509Cert certificate;
        CK_SLOT_ID slot{};
        vector<CK_BYTE> id;
    } sign;
    string pin;
};

template<typename> struct function_traits;
template<typename R, typename C, typename... Ps>
struct function_traits<R (*C::*)(Ps...)>
{
    using arg_types = std::tuple<Ps...>;
    static constexpr std::size_t nargs = sizeof...(Ps);
};

template<auto Getter, typename... Args>
static auto PKCS11List(CK_FUNCTION_LIST *f, Args&&... args)
{
    using Traits = function_traits<decltype(Getter)>;
    using T = std::remove_pointer_t<std::tuple_element_t<Traits::nargs - 2, typename Traits::arg_types>>;
    std::vector<T> result;
    CK_ULONG count = 0;
    if((f->*Getter)(args..., static_cast<T*>(nullptr), &count) != CKR_OK || count == 0)
        return result;
    result.resize(size_t(count));
    if((f->*Getter)(args..., result.data(), &count) != CKR_OK || count > result.size())
        result.clear();
    else
        result.resize(size_t(count));
    return result;
}

struct PKCS11Session
{
    PKCS11Session(CK_FUNCTION_LIST *_f, CK_SLOT_ID slot) noexcept
        : f(_f)
    {
        if(f->C_OpenSession(slot, CKF_SERIAL_SESSION, nullptr, nullptr, &handle) != CKR_OK)
            handle = CK_INVALID_HANDLE;
    }

    DISABLE_COPY(PKCS11Session);

    ~PKCS11Session() noexcept
    {
        if(ownsLogin)
            f->C_Logout(handle);
        if(handle != CK_INVALID_HANDLE)
            f->C_CloseSession(handle);
    }

    vector<CK_BYTE> attribute(CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_TYPE type) const;
    vector<CK_OBJECT_HANDLE> findObject(CK_OBJECT_CLASS cls, const vector<CK_BYTE> &id = {}) const;
    explicit operator bool() const { return handle != CK_INVALID_HANDLE; }

    CK_FUNCTION_LIST *f;
    CK_SESSION_HANDLE handle = CK_INVALID_HANDLE;
    bool ownsLogin = false;
};

vector<CK_BYTE> PKCS11Session::attribute(CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_TYPE type) const
{
    vector<CK_BYTE> value;
    CK_ATTRIBUTE attr { type, nullptr, 0 };
    if(f->C_GetAttributeValue(handle, obj, &attr, 1) != CKR_OK ||
        attr.ulValueLen == CK_UNAVAILABLE_INFORMATION || !attr.ulValueLen)
        return value;
    value.resize(size_t(attr.ulValueLen));
    attr.pValue = value.data();
    if(f->C_GetAttributeValue(handle, obj, &attr, 1) != CKR_OK || attr.ulValueLen > value.size())
        value.clear();
    else
        value.resize(size_t(attr.ulValueLen));
    return value;
}

vector<CK_OBJECT_HANDLE> PKCS11Session::findObject(CK_OBJECT_CLASS cls, const vector<CK_BYTE> &id) const
{
    CK_BBOOL token = CK_TRUE;
    auto attrs = std::to_array<CK_ATTRIBUTE>({
        { CKA_CLASS, &cls, sizeof(cls) },
        { CKA_TOKEN, &token, sizeof(token) },
        { CKA_ID, CK_VOID_PTR(id.data()), CK_ULONG(id.size()) }
    });
    if(f->C_FindObjectsInit(handle, attrs.data(), CK_ULONG(attrs.size() - (id.empty() ? 1 : 0))) != CKR_OK)
        return {};

    // Bounds the search when a driver never reports the end of the results
    constexpr size_t maxObjects = 1024;
    vector<CK_OBJECT_HANDLE> result;
    array<CK_OBJECT_HANDLE, 32> batch;
    for(CK_ULONG count = 0; result.size() < maxObjects;)
    {
        const auto capacity = CK_ULONG(min(batch.size(), maxObjects - result.size()));
        if(f->C_FindObjects(handle, batch.data(), capacity, &count) != CKR_OK || count > capacity)
        {
            result.clear();
            break;
        }
        if(!count)
            break;
        result.insert(result.end(), batch.begin(), batch.begin() + count);
    }
    if(result.size() >= maxObjects)
        WARN("PKCS#11 object search stopped after %zu objects", result.size());
    f->C_FindObjectsFinal(handle);
    return result;
}


/**
 * @class digidoc::PKCS11Signer
 * @brief Implements <code>Signer</code> interface for ID-Cards, which support PKCS#11 protocol.
 *
 * Abstract method <code>selectSigningCertificate</code> is called if the signer needs
 * to choose the correct signing certificate. It is called also if there is only one certificate
 * found on ID-Card. Parameter <code>certificates</code> provides list of all certificates
 * found in the ID-Card.
 *
 * Abstract method <code>pin</code> is called if the selected certificate needs PIN
 * to log in.
 *
 * @see selectSigningCertificate
 * @see pin
 */


/**
 * Loads PKCS#11 driver.
 *
 * On Windows, a driver name is resolved using the default DLL search directories,
 * excluding the working directory and PATH. For an absolute path, the driver's
 * directory is also searched for its dependencies.
 *
 * @param driver Driver name or full path, or empty to use Conf::PKCS11Driver().
 * @throws Exception exception is thrown if the provided PKCS#11 driver loading failed.
 */
PKCS11Signer::PKCS11Signer(const string &driver)
    : d(make_unique<Private>())
{
    const string module = driver.empty() ? Conf::instance()->PKCS11Driver() : driver;
    DEBUG("PKCS11Signer(driver = '%s')", module.c_str());
    if(auto getFunctions = module.empty() ? nullptr : d->load(module);
        !getFunctions || getFunctions(&d->f) != CKR_OK || !d->f || d->f->C_Initialize(nullptr) != CKR_OK)
        THROW("Failed to load driver for PKCS #11 engine: %s.", module.c_str());
}

/**
 * Unload PKCS#11 module and releases acquired memory.
 */
PKCS11Signer::~PKCS11Signer() noexcept
{
    d->f->C_Finalize(nullptr);
}

/**
 * @brief Reimplemented parent class method <code>digidoc::Signer::cert</code>
 *
 * Searches up to 1024 certificates on each token it can open. Calls
 * selectSigningCertificate() with the eligible certificates and caches
 * the selected certificate for subsequent calls.
 * Skips certificates that cannot be read, including those with trailing bytes.
 *
 * @throws Exception throws exception if failed to select the signing certificate. For example
 * no cards found or card has no certificate.
 */
X509Cert PKCS11Signer::cert() const
{
    DEBUG("PKCS11Signer::getCert()");

    // If certificate is already selected return it.
    if(d->sign.certificate)
        return d->sign.certificate;

    // Load all slots.
    auto slots = PKCS11List<&CK_FUNCTION_LIST::C_GetSlotList>(d->f, CK_TRUE);
    if(slots.empty())
        THROW("Could not find any ID-Cards in any readers");

    // Iterate over all found slots, if the slot has a token, check if the token has any certificates.
    vector<X509Cert> certificates;
    vector<Private::SignSlot> certSlotMapping;
    for(const CK_SLOT_ID &slot: slots)
    {
        PKCS11Session session(d->f, slot);
        if(!session)
            continue;
        for(CK_OBJECT_HANDLE obj: session.findObject(CKO_CERTIFICATE))
        {
            X509Cert x509;
            try {
                x509 = X509Cert(session.attribute(obj, CKA_VALUE));
                if(!x509 || x509.isCA() || !x509.isValid() || !contains(x509.keyUsage(), X509Cert::NonRepudiation))
                    continue;
            } catch(const Exception &e) {
                WARN("Skipping PKCS#11 certificate in slot %lu: %s", slot, e.msg().c_str());
                continue;
            }
            vector<CK_BYTE> id = session.attribute(obj, CKA_ID);
            if(session.findObject(CKO_PUBLIC_KEY, id).empty())
                continue;
            certSlotMapping.push_back({x509, slot, std::move(id)});
            certificates.push_back(std::move(x509));
        }
    }

    if(certificates.empty())
        THROW("No certificates found.");

    // Let the application select the signing certificate.
    X509Cert selectedCert = selectSigningCertificate(certificates);
    if(!selectedCert)
        THROW("No certificate selected.");

    // Find the corresponding slot and PKCS11 certificate struct.
    for(Private::SignSlot &slot: certSlotMapping)
    {
        if(slot.certificate == selectedCert)
            d->sign = std::move(slot);
    }

    if(!d->sign.certificate)
        THROW("Could not find slot for selected certificate.");

    return d->sign.certificate;
}

string PKCS11Signer::method() const
{
    string parent = Signer::method();
    if(!d->sign.certificate || !X509Crypto(d->sign.certificate).isRSAKey() ||
        parent != CONF(signatureDigestUri))
        return parent;
    if(contains(PKCS11List<&CK_FUNCTION_LIST::C_GetMechanismList>(d->f, d->sign.slot), CKM_RSA_PKCS_PSS))
        return Digest::toRsaPssUri(std::move(parent));
    return parent;
}

/**
 * Abstract method that returns PIN code for the selected signing certificate.
 * If PIN code is not needed this method is never called. To cancel the login
 * this method should throw an exception.
 *
 * @param certificate certificate that is used for signing and needs a PIN
 * for login.
 * @return returns the PIN code to login.
 * @throws Exception should throw an exception if the login operation
 * should be canceled.
 */
string PKCS11Signer::pin(const X509Cert & /*certificate*/) const
{
    return d->pin;
}


/**
 * Abstract method for selecting the correct signing certificate. If none of
 * the certificates suit for signing, this method should throw an Exception.
 * This method is always called, when there is at least 1 certificate available.
 *
 * @param certificates available certificates to choose from.
 * @return returns the certificate used for signing.
 * @throws Exception should throw an exception if no suitable certificate
 * is in the list or the operation should be cancelled.
 */
X509Cert PKCS11Signer::selectSigningCertificate(const vector<X509Cert> &certificates) const
{
    return certificates.front();
}

/**
 * If sub class does not want reimplement <code>pin</code> method then it is possible set default pin
 *
 * @param pin
 */
void PKCS11Signer::setPin(const string &pin)
{
    OPENSSL_cleanse(d->pin.data(), d->pin.size());
    d->pin = pin;
}

/**
 * @brief Reimplemented parent class method <code>digidoc::Signer::sign</code>
 *
 * Signs the digest using the selected certificate. When login is required,
 * the signer uses the token's protected authentication path or calls pin().
 * It calls C_Logout on success or failure only if its own login succeeded.
 *
 * @param method digest method to be used
 * @param digest digest to sign
 * @return signature signed result
 * @throws Exception if the signing key type is unavailable or unsupported,
 * or signing fails.
 */
vector<unsigned char> PKCS11Signer::sign(const string &method, const vector<unsigned char> &digest) const
{
    DEBUG("sign(method = %s, digest = length=%zu)", method.c_str(), digest.size());

    if(!d->sign.certificate)
        THROW("Signing certificate is not selected.");

    CK_TOKEN_INFO token{};
    if(d->f->C_GetTokenInfo(d->sign.slot, &token) != CKR_OK)
        THROW("Failed to get token info.");

    if(token.flags & CKF_USER_PIN_TO_BE_CHANGED)
        THROW("PIN must be changed");
    if(token.flags & CKF_USER_PIN_LOCKED)
    {
        Exception e(EXCEPTION_PARAMS("PIN Locked"));
        e.setCode(Exception::PINLocked);
        throw e;
    }

    PKCS11Session session(d->f, d->sign.slot);
    if(!session)
        THROW("Failed to open session.");

    if(token.flags & CKF_LOGIN_REQUIRED)
    {
        CK_RV rv = CKR_OK;
        if(token.flags & CKF_PROTECTED_AUTHENTICATION_PATH)
            rv = d->f->C_Login(session.handle, CKU_USER, nullptr, 0);
        else
        {
            string _pin = pin(d->sign.certificate);
            rv = d->f->C_Login(session.handle, CKU_USER, CK_BYTE_PTR(_pin.c_str()), CK_ULONG(_pin.size()));
            OPENSSL_cleanse(_pin.data(), _pin.size());
        }
        switch(rv)
        {
        case CKR_OK:
            session.ownsLogin = true;
            break;
        case CKR_USER_ALREADY_LOGGED_IN: break;
        case CKR_CANCEL:
        case CKR_FUNCTION_CANCELED:
        {
            Exception e(EXCEPTION_PARAMS("PIN acquisition canceled."));
            e.setCode(Exception::PINCanceled);
            throw e;
        }
        case CKR_PIN_INCORRECT:
        {
            Exception e(EXCEPTION_PARAMS("PIN Incorrect"));
            e.setCode(Exception::PINIncorrect);
            throw e;
        }
        case CKR_PIN_LOCKED:
        {
            Exception e(EXCEPTION_PARAMS("PIN Locked"));
            e.setCode(Exception::PINLocked);
            throw e;
        }
        default:
            const string_view label(reinterpret_cast<const char*>(token.label), sizeof(token.label));
            Exception e(EXCEPTION_PARAMS("Failed to login to token '%.*s': %lu", STR_VIEW_FMT(label), rv));
            e.setCode(Exception::PINFailed);
            throw e;
        }
    }

    vector<CK_OBJECT_HANDLE> key = session.findObject(CKO_PRIVATE_KEY, d->sign.id);
    if(key.size() != 1)
        THROW("Could not get key that matches selected certificate.");

    // Sign the digest.
    CK_KEY_TYPE keyType {};
    CK_ATTRIBUTE attribute { CKA_KEY_TYPE, &keyType, sizeof(keyType) };
    if(d->f->C_GetAttributeValue(session.handle, key.front(), &attribute, 1) != CKR_OK ||
        attribute.ulValueLen != sizeof(keyType))
        THROW("Failed to read signing key type.");
    if(keyType != CKK_RSA && keyType != CKK_EC)
        THROW("Unsupported signing key type.");

    CK_RSA_PKCS_PSS_PARAMS pssParams { CKM_SHA256, CKG_MGF1_SHA256, 0 };
    CK_MECHANISM mech { keyType == CKK_ECDSA ? CKM_ECDSA : CKM_RSA_PKCS, nullptr, 0 };
    vector<CK_BYTE> data = digest;
    if(Digest::isRsaPssUri(method)) {
        int nid = Digest::toMethod(method);
        switch(nid)
        {
        case NID_sha224: pssParams = { CKM_SHA224, CKG_MGF1_SHA224, 0 }; break;
        case NID_sha256: pssParams = { CKM_SHA256, CKG_MGF1_SHA256, 0 }; break;
        case NID_sha384: pssParams = { CKM_SHA384, CKG_MGF1_SHA384, 0 }; break;
        case NID_sha512: pssParams = { CKM_SHA512, CKG_MGF1_SHA512, 0 }; break;
        case NID_sha3_224: pssParams = { CKM_SHA3_224, CKG_MGF1_SHA3_224, 0 }; break;
        case NID_sha3_256: pssParams = { CKM_SHA3_256, CKG_MGF1_SHA3_256, 0 }; break;
        case NID_sha3_384: pssParams = { CKM_SHA3_384, CKG_MGF1_SHA3_384, 0 }; break;
        case NID_sha3_512: pssParams = { CKM_SHA3_512, CKG_MGF1_SHA3_512, 0 }; break;
        default: break;
        }
        pssParams.sLen = CK_ULONG(EVP_MD_size(EVP_get_digestbynid(nid)));
        mech = { CKM_RSA_PKCS_PSS, &pssParams, sizeof(CK_RSA_PKCS_PSS_PARAMS) };
    }
    else if(keyType == CKK_RSA)
    {
        switch(Digest::toMethod(method))
        {
        case NID_sha1: data.insert(data.cbegin(),
            {0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14}); break;
        case NID_sha224: data.insert(data.cbegin(),
            {0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, 0x05, 0x00, 0x04, 0x1c}); break;
        case NID_sha256: data.insert(data.cbegin(),
            {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20}); break;
        case NID_sha384: data.insert(data.begin(),
            {0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30}); break;
        case NID_sha512: data.insert(data.cbegin(),
            {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40}); break;
        default: break;
        }
    }
    if(d->f->C_SignInit(session.handle, &mech, key.front()) != CKR_OK)
        THROW("Failed to sign digest");

    auto signature = PKCS11List<&CK_FUNCTION_LIST::C_Sign>(d->f, session.handle, data.data(), CK_ULONG(data.size()));
    if(signature.empty())
        THROW("Failed to sign digest");
    return signature;
}
