// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include "Container.h"
#include "Signature.h"
#include "crypto/X509Cert.h"

namespace digidoc
{
class SiVaContainer;
class Exception;
class ZipSerialize;

struct SiVaSignatureInfo
{
    std::string id, indication, subIndication, claimedSigningTime, signatureFormat, signedBy,
        signatureMethod, signatureLevel, bestSignatureTime, timestampCreationTime,
        ocspResponseCreationTime, city, stateOrProvince, postalCode, countryName;
    std::vector<std::string> signerRoles;
    std::vector<unsigned char> messageImprint;
    X509Cert signingCertificate, ocspCertificate, tsCertificate;
    std::vector<TSAInfo> archiveTimeStamps;
};

class SignatureSiVa final: public Signature
{
public:
    std::string id() const final { return info.id; }
    std::string claimedSigningTime() const final { return info.claimedSigningTime; }
    std::string trustedSigningTime() const final { return info.bestSignatureTime.empty() ? info.claimedSigningTime : info.bestSignatureTime; }
    X509Cert signingCertificate() const final { return info.signingCertificate; }
    std::string signedBy() const final { return info.signedBy; }
    std::string signatureMethod() const final { return info.signatureMethod; }
    void validate() const final;
    void validate(const std::string &policy) const final;
    std::vector<unsigned char> dataToSign() const final;
    void setSignatureValue(const std::vector<unsigned char> &signatureValue) final;

    // Xades properties
    std::string profile() const final { return info.signatureFormat; }
    std::string city() const final { return info.city; }
    std::string stateOrProvince() const final { return info.stateOrProvince; }
    std::string postalCode() const final { return info.postalCode; }
    std::string countryName() const final { return info.countryName; }
    std::vector<std::string> signerRoles() const final { return info.signerRoles; }

    //TM profile properties
    X509Cert OCSPCertificate() const final { return info.ocspCertificate; }
    std::string OCSPProducedAt() const final { return info.ocspResponseCreationTime; }

    //TS profile properties
    X509Cert TimeStampCertificate() const final { return info.tsCertificate; }
    std::string TimeStampTime() const final { return info.timestampCreationTime; }

    //TSA profile properties
    std::vector<TSAInfo> ArchiveTimeStamps() const final { return info.archiveTimeStamps; }

    // Other
    std::vector<unsigned char> messageImprint() const final { return  info.messageImprint; }

private:
    explicit SignatureSiVa(SiVaSignatureInfo &&info);
    DISABLE_COPY(SignatureSiVa);

    SiVaSignatureInfo info;
    std::vector<Exception> _exceptions;
    std::vector<Exception> _containerErrors;
    std::vector<Exception> _warnings;

    friend SiVaContainer;
};

class SiVaContainer final: public Container
{
public:
    ~SiVaContainer() final;

    void save(const std::string &path = {}) final;
    std::string mediaType() const final;

    void addDataFile(const std::string &path, const std::string &mediaType) final;
    void addDataFile(std::unique_ptr<std::istream> is, const std::string &fileName, const std::string &mediaType) final;
    std::vector<DataFile*> dataFiles() const final;
    void removeDataFile(unsigned int id) final;

    void addAdESSignature(std::istream &sigdata) final;
    Signature* prepareSignature(Signer *signer) final;
    std::vector<Signature*> signatures() const final;
    void removeSignature(unsigned int id) final;
    Signature* sign(Signer* signer) final;

    static std::unique_ptr<Container> createInternal(const std::string &path);
    static std::unique_ptr<Container> openDDoc(std::istream &ddoc,
        const std::string &fileName, ContainerOpenCB *cb);
    static std::unique_ptr<Container> openInternal(const std::string &path, ContainerOpenCB *cb);

private:
    std::string path() const final;
    SiVaContainer(const std::string &path, ContainerOpenCB *cb, bool useHashCode);
    SiVaContainer(std::istream &ddoc, const std::string &fileName, ContainerOpenCB *cb, bool useHashCode);
    DISABLE_COPY(SiVaContainer);

    std::unique_ptr<std::istream> parseDDoc(std::istream &ddoc, bool useHashCode);
    void validate(std::istream &document, std::string_view fileName, ContainerOpenCB *cb, bool useHashCode,
        const ZipSerialize *zip = nullptr, const std::vector<std::string_view> &list = {});

    struct Private;
    std::unique_ptr<Private> d;
};

}
