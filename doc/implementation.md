# Implementation notes {#implementation}

These notes describe how libdigidocpp handles containers and validates
signatures, including resource limits and compatibility exceptions. They also
cover software dependencies, bundled XML schemas, and interoperability
testing.

## Container entry limits {#container-entry-limits}

ZIP-based containers support up to 1000 data files. The ZIP reader also limits
the entire archive to 2000 entries, including `mimetype`, manifests, signature
files, other metadata, and directory entries. These are library resource limits;
signature and metadata files do not consume the data-file allowance.

Adding a 1001st data file is rejected. Multiple signatures stored in one XML
file consume one ZIP entry.

The ZIP reader limits each uncompressed entry to 1 GiB and the aggregate to 2 GiB.
Adding a data file larger than 1 GiB is rejected before inserting it into the
container, for filesystem files and streams whose size can be determined by seeking.
Adding a file that would take the combined known data-file sizes above 2032 MiB is
also rejected, reserving 16 MiB of the reader's 2 GiB allowance for `mimetype`,
manifests, and signatures. Non-seekable streams are not measured when added.
Signing and saving compare the number of bytes read with the size known when
adding, and fail if they differ. Files up to 500 MiB are copied into memory when
added, so later changes to them are neither detected nor used. Larger files and
caller-provided streams are read from the source each time, so a changed size is
detected, but changed content of the same size is not. The add-time checks do
not guarantee that metadata fits within the reserve; the reader applies its
2 GiB limit to all entries, including metadata.

In-memory reads of ZIP metadata entries, such as manifests and signature XML,
have a 10 MiB limit per entry. Data-file extraction uses separate limits and
can stream entries to temporary files. Ignored metadata that is only streamed
and discarded for integrity checks during opening is not subject to the 10 MiB
limit; see [ZIP container reading](#zip-reading).

## Mimetype compatibility {#mimetype-compatibility}

[ETSI EN 319 162-1](#ASiC), Annex A.1, requires the `mimetype` ZIP entry
to be uncompressed. Libdigidocpp deliberately accepts DEFLATE-compressed
`mimetype` entries when reading existing containers, as a compatibility
exception for previously created documents, including older jdigidoc files.
A compressed `mimetype` alone does not cause rejection. This exception is
retained alongside ZIP consistency checks; other ZIP integrity and signature
checks still apply. Containers written by this library use STORED
(uncompressed) mode for `mimetype`.

Earlier ASiC interoperability plug tests found that an uncompressed
`mimetype` entry was the most widely used approach.

The reader accepts and removes a UTF-8 byte-order mark and trailing ASCII whitespace.
UTF-16 byte-order marks (`FF FE` or `FE FF`) are rejected; no UTF-16 conversion is performed.

ASiC-S permits an absent `mimetype` entry (ETSI EN 319 162-1 V1.1.1, clause
4.3.3.2). When present, Annex A.1 also requires it to be first.
Accepting misplaced entries is another library compatibility tolerance.

When opening `.asics` or `.scs` files, the ASiC-S reader retains its tolerance
for a misplaced `mimetype` entry. For other extensions, including extensionless files,
the first ZIP entry must be `mimetype` and identify ASiC-S before the archive is
handled as ASiC-S. Consequently, an extensionless ASiC-S file with a misplaced
`mimetype` entry is rejected.

A container without any `mimetype` entry, which ASiC-S permits, opens through
`Container::openPtr` only as a `.asics` or `.scs` file. Other files fall back
to ASiC-E, which requires it. A container without a leading `mimetype` entry is
never sent to SiVa, even when it holds a CAdES signature.

The local ASiC-S reader rejects a container with a CAdES signature entry
(`META-INF/*signature*.p7s`) instead of ignoring the signature. This applies to
`.asics` and `.scs` files without a leading `mimetype` entry, and to ASiC-S
files with other extensions, which are not sent to SiVa either.

## ZIP archive comment {#zip-archive-comment}

When writing a container, libdigidocpp puts its application identification
string in the ZIP archive comment. This can help identify the software that
wrote the archive when troubleshooting a container.

## Local XAdES file references {#xades-file-references}

Local XAdES validation matches file references relative to the container root.
A reference must match the entry name, so `/test1.txt` does not cover
`test1.txt`; earlier releases rejected such references too. A relative path
such as `folder/test1.txt` still works where the format permits it.

The archive time-stamp digest covers every signature reference, so a
signature with an archive time-stamp fails validation when one of its
references has a missing or empty `URI` attribute.

Reference URIs are percent-decoded before matching. A URI that encodes a NUL
character (`%00`) is rejected, in XAdES references and in ASiC-S archive
manifest references, because the digest calculation would otherwise resolve it
to the part of the name before the NUL.

## ASiC data-file coverage policy {#asic-data-file-coverage}

Every signature must cover every data file in the container. This policy
applies to locally validated XAdES signatures and to CAdES ASiC signatures
validated through SiVa, whose coverage comes from the reported signature
scopes (see [ASiC routing and data-file exposure](#siva-asic-files)).
Coverage is checked independently for each signature; the union of several
signatures' references or scopes is insufficient. Incomplete coverage adds
signature validation errors even if SiVa reports that signature as valid.

For local XAdES signatures, validation reports
`Manifest datafile not listed in signature references` for each container data
file that the signature does not reference. ADOC signatures may also reference
the container's `META-INF` metadata files. If any file reference matches neither
a data file nor permitted ADOC metadata, validation reports
`Manifest references and signature references do not match`.

This is a deliberate library restriction. [ETSI EN 319 162-1 V1.1.1,
clauses 4.1.2 and 4.4.1](https://www.etsi.org/deliver/etsi_en/319100_319199/31916201/01.01.01_60/en_31916201v010101p.pdf)
allows signatures to cover different subsets of files. Consequently, otherwise
valid ASiC-E containers produced by other tools, including CAdES containers
validated through SiVa, can receive signature validation errors in
libdigidocpp.

## ZIP container reading {#zip-reading}

The internal ZIP reader indexes entries from the central directory and checks
their local headers when opening an archive. Names, compression flags and
methods, sizes, CRC values and data descriptors must agree, allowing the
placeholders used with data descriptors and ZIP64. Duplicate names,
overlapping entries, unindexed gaps, data before the first indexed entry and
trailing data beyond the end record's comment are rejected.

Stored and DEFLATE-compressed entries are supported, including ZIP64 sizes
and offsets. DEFLATE-compressed entries can use data descriptors, with or
without their optional signature. Multi-disk archives, encrypted entries and
other compression methods are unsupported.

Some layouts that the ZIP specification permits are rejected because readers
can interpret them differently. SiVa 3.11.3 rejects them as well:
- a stored entry with a data descriptor, whose end cannot be found without
  the central directory;
- ZIP64 sizes in the local header of an entry with a data descriptor;
- a ZIP64 extra field that appears without a `0xFFFFFFFF` marker in its
  header, or holds values other than the marked ones. In a local header,
  APPNOTE 4.5.3 requires both sizes in the field, so one marked size is
  enough for both; the unmarked 32-bit size must then equal its 64-bit value;
- a ZIP64 end record with extensible data;
- an Info-ZIP Unicode Path extra field (`0x7075`), which gives an entry a
  second name;
- a name marked as UTF-8 (general purpose bit 11) that is not valid UTF-8;
- a name with non-ASCII bytes that is not marked as UTF-8, so containers with
  names in a legacy encoding, or in UTF-8 without the flag, do not open.

Opening an archive checks its structure without decompressing entry contents.
Each entry stream reads by offset on the shared archive handle and maintains
its own decompression and CRC state.
When an entry is fully read, the reader verifies its actual uncompressed size,
CRC and compressed-stream boundary against the central directory. Entries
that are not fully read do not receive these content checks.

Opening a local ASiC-E or ASiC-S container also reads entries that its format
loader would otherwise ignore. Data files, manifests and signatures are read
by their normal loaders; remaining metadata is streamed to the end and
discarded using a 10 KiB buffer. A corrupt entry or a compressed stream ending
before its declared boundary prevents opening the container, even when that
entry is unused. This detects local file records hidden after the real end of
a DEFLATE stream inside the declared compressed size. Valid unused metadata
remains ignored by the format loader, but adds decompression work on opening.

ASiC-S files named `.asics` or `.scs` still accept an absent `mimetype` entry
or one that is not first in the ZIP index; see \ref mimetype-compatibility.
A non-first `mimetype` entry is streamed for integrity checks even though its
content is not used to select the container type.

These are library acceptance rules. Archives tolerated by the previous
minizip-based reader can now be rejected for inconsistent metadata or
unsupported layouts.

### ZIP container writing {#zip-writing}

The internal writer streams stored or DEFLATE-compressed entries to a new
archive. Entry sizes and CRC values are patched into their local headers when
each entry is closed. Saving explicitly finalizes the central directory and
closes the file so write failures reach the caller. If saving fails before that,
the file is left without a central directory and cannot be opened as a
container.

ZIP modification times cover the years 1980 to 2107. Times outside that range
are stored as the nearest supported time.

ZIP64 output is unsupported: entries and the archive must remain below 4 GiB,
the entry count is limited to 65,534, and each entry name, entry comment and
archive comment is limited to 65,535 bytes.

## Certificate validation behavior {#cert-notes}

1. For certificates used to validate commitment to signed content,
   \ref nat-cert "ETSI EN 319 412-2 V2.4.1", clause 4.3.2, permits key-usage
   types A, B, and F and recommends type A. All three types include the
   "Non-repudiation" bit, also called "Content Commitment". Libdigidocpp
   normally uses this bit when selecting certificates for qualified electronic
   signature creation.
2. Signature can be created with a certificate that doesn’t have
   "Non-repudiation" value in its "Key-Usage" field when specific parameters
   have been set but validation of such signature will produce a respective
   error message and the signature is not considered as a qualified electronic
   signature.
3. During signature validation, it is checked that the validity periods of the
   signer’s certificate and all the certificates in its CA chain include the
   signature creation time (value of the time in TSA response or case time-mark
   profile producedAt field in OCSP response).
4. An OCSP response must be signed by a responder whose certificate chains to a
   CA or OCSP service in the trusted lists. When the responder is the signer
   certificate's issuing CA or was issued by that CA, the authorization checks
   of \ref RFC6960 "RFC 6960" clause 4.2.2.2 apply: a delegated responder needs
   the `id-kp-OCSPSigning` extended key usage, and every certificate status in
   the response must be for a certificate of the same CA. A responder issued by
   a different CA is accepted only when the trusted lists name it as an OCSP
   service (`Certstatus/OCSP/QC`) and it has the `id-kp-OCSPSigning` extended
   key usage. This library policy keeps historical SK responses valid, whose
   responders were not issued by the signer certificate's CA: until November
   2023 `SK OCSP RESPONDER 2011` answered for all SK CAs, and SK's proxy OCSP
   service answered for some Finnish, Lithuanian and Latvian CAs.

## HTTP response limits {#http-response-limits}

The HTTP client limits the received response to 10 MiB. It also rejects a
compressed response body that decompresses to more than 10 MiB.

## Online validation through SiVa {#siva-requests}

PDF files, legacy DDoc files and ASiC containers with CAdES signatures are not
validated locally; the library sends them to the \ref SiVa service. The
document is base64-encoded into a JSON request together with its file name and
the `POLv4` signature policy, and posted to the URL configured with
`verify.serivceUri` (see \ref VerifyService-settings). When
digidoc::ConfV4::verifyServiceCerts returns a non-empty list, those certificates
are used as the exclusive trust anchors for the TLS connection. The default
list is empty, in which case the connection uses the platform's default
HTTPS trust configuration. HTTPS connections always verify the server
certificate chain and host name. See “HTTPS trust” in the
[configuration guide](configuration.md) for platform requirements.
The whole request is built in memory, so its size grows with the document.
Connecting, including the TLS handshake, times out after 120 seconds. Sending
the request and receiving the response, which includes SiVa's validation time,
must then finish within another 120 seconds; otherwise opening fails.

What is sent depends on the format:
- PDF files and ASiC containers with CAdES signatures are sent in full,
  including the signed data files.
- DDoc files are first sent in hashcode form: the content of each
  `EMBEDDED_BASE64` `<DataFile>` element is replaced with a SHA-1 digest of
  the canonicalized element, so the data file content is not sent. If SiVa
  answers with `Bad digest for DataFile`, the library repeats the request with
  the original DDoc, including the data file content. DDoc files whose data
  files are already in `HASHCODE` form are rejected. Before any request, a
  DDoc is also rejected if the `Filename` of an `EMBEDDED_BASE64` data file is
  empty, `.` or `..`, or contains `/` or `\`. DigiDoc4j, which SiVa uses for
  DDoc validation, likewise rejects path separators in these names.

Applications control whether a container is sent to SiVa with the
digidoc::ContainerOpenCB passed to digidoc::Container::openPtr.
If digidoc::ContainerOpenCB::validateOnline
returns `false`, the library does not contact SiVa and opening these formats
fails. Without a callback, formats that require SiVa are sent automatically.
Other network access, such as TSL updates and requests to OCSP or time-stamp
services, can still occur.

### ASiC routing and data-file exposure {#siva-asic-files}

ASiC containers whose first entry is `mimetype` are routed to SiVa when they
contain an entry directly in `META-INF/` whose file name contains `signature`
and has the `.p7s` extension, matching the CAdES signature-file naming
convention. An unrelated `.p7s` entry alone, including one in a subdirectory
of `META-INF/`, does not select SiVa validation.

The 1000-data-file limit is checked before contacting SiVa, independently of
signature scopes. It counts root-level data entries, excluding `mimetype`,
`META-INF/` entries and directories.

For these containers, data files are exposed only after the SiVa response has
been processed. Only root-level data files counted by that limit and named in
at least one signature's `signatureScopes` are exposed through
digidoc::Container::dataFiles, so a reported `mimetype` is not. Other
entries are read and discarded to verify their CRC, size and compressed-stream
boundary, as described in [ZIP container reading](#zip-reading). A failure in
these checks prevents opening the container, including when the affected entry
would not have been exposed. These content checks run after the SiVa request.

A reported signature scope whose name is absent from the ZIP index adds a
validation error to that signature. Missing, empty or malformed scopes also
add a signature validation error; they do not by themselves prevent the other
signatures from being opened. No files are exposed on behalf of a signature
with missing or malformed scopes. Files named by a reported scope can still
be exposed when that signature is invalid, so callers must validate signatures
before treating the files as signed. An ASiC response with no reported
signatures prevents opening the container.

When the signed data file of an ASiC-S container is itself a ZIP archive, SiVa
also reports the files inside it as `ARCHIVED` scopes. These are ignored,
because they do not name entries of the ASiC container; the archive's own scope
determines the coverage.

### DDoc enclosed in ASiC-S {#siva-enclosed-ddoc}

An ASiC-S container whose only data file is a `.ddoc` file and whose only
signature is an \ref RFC3161 "RFC 3161" time-stamp token can enclose a DDoc.
When a callback is passed and allows online validation, the enclosed DDoc is
sent to SiVa as described above. digidoc::Container::dataFiles then returns
the DDoc's data files, and digidoc::Container::signatures returns the
time-stamp token followed by the DDoc's signatures. Signatures cannot be
removed while the enclosed DDoc is exposed. Without a callback, when online
validation is not allowed, or when DDoc parsing or the SiVa request fails, the
container is opened as a plain time-stamped ASiC-S container and the `.ddoc`
file is its only data file. A SiVa report that marks a DDoc signature invalid
still exposes that signature and its validation errors.

Signature errors and warnings in the SiVa report are returned as causes of the
exception thrown by digidoc::Signature::validate. Known DDoc namespace warnings
use digidoc::Exception::IssuerNameSpaceWarning and
digidoc::Exception::DataFileNameSpaceWarning; all other SiVa warnings use
digidoc::Exception::GeneralWarning, with the warning text as the message. The
"Old and unsupported format: SK-XML version: 1.0" warning is not returned,
because it describes the container format, not the signature. Each call to
digidoc::Signature::validate applies the current warning ignore list
(digidoc::Exception::addWarningIgnore) to the stored report warnings.
Container-level warnings in the report are not returned.

The library checks the structure of the SiVa response before using it. The
response must be a JSON object. If it contains `requestErrors`, opening fails
with their messages. Otherwise `validationReport.validationConclusion` must be
an object, and `signatures`, when present, a list of objects. Each signature
needs string `id` and `indication` values. The other fields the library reads
are optional, but when present they must have the expected type, and the
entries of `certificates`, `signerRole`, `archiveTimeStamps`, `errors` and
`warnings` must be objects with their text field. Certificate `content` must be
non-empty Base64. For `SIGNING`, `REVOCATION` and `SIGNATURE_TIMESTAMP`
certificates, and for the first `ARCHIVE_TIMESTAMP` certificate when the
signature has no archive time-stamp tokens, it must also decode to a DER
X.509 certificate. Each archive time-stamp `content` must contain one token
with a readable date and time. The library rejects trailing bytes after a
parsed certificate or token. SiVa still decides whether the token is trusted.
`timeAssertionMessageImprint` must be valid Base64. A response that breaks
these rules prevents opening the container with
an error starting `Malformed SiVa response`, even when only one optional
certificate or archive time-stamp of one signature is malformed. Missing or
malformed signature scopes are handled as described in
[ASiC routing and data-file exposure](#siva-asic-files).

digidoc::Signature::validate also uses the `indication` reported for the
signature. `TOTAL-PASSED` adds nothing. `TOTAL-FAILED` adds a
`Signature indication TOTAL-FAILED` cause when neither SiVa nor the library's
ASiC scope checks reported an error for that signature, so the signature is
invalid even then. Any other indication, including `INDETERMINATE`, adds a
cause with digidoc::Exception::CertificateUnknown, which
digidoc::Signature::Validator reports as unknown even when SiVa also reported
errors or the library does not recognize the signature method. If the
library's own ASiC checks of the signature scopes failed, that cause has no
code and the signature stays invalid, because those failures do not depend on
certificate or trust-list information.

## Dependencies {#Dependencies}

### Software libraries {#libraries}

Libdigidocpp library depends on the software libraries listed below.
- OpenSSL (required) – Used for validating certificates and digest values.
- libxml2 (required) – Used for validating the documents according to XML
  Schema, reading and writing XML.
- xmlsec (required) – Used for handling signature related components.
- ZLIB (required) – Used by the internal ZIP reader and writer to decompress
  and compress ASiC entries.
- PKCS11 (optional) – Used for searching for default PKCS#11 driver in the
  system so that its path could be registered in configuration entries.
- Doxygen (optional) – Used for generating API documentation from source code.
- SWIG (optional) – Used for creating C#, Java, and Python bindings.

### XML Schemas {#Schemas}

Several XML schemas are used when creating digitally signed documents in ASiC
file format and validating their structure. The schemas are included in
etc/schema/ subdirectory of the Libdigidocpp distribution package, their
description is given in the list below.

> [!NOTE]
> Some modifications have been made to some of the schemas. Differences in
> comparison with the original schemas are listed in section
> \ref schema-modification of the current document.

- `OpenDocument_manifest_v1_2.xsd` – OASIS OpenDocument v1.2
  (\ref OpenDocument "OpenDocument"). Defines the structure of
  META-INF/manifest.xml file in ASiC container.
  https://docs.oasis-open.org/office/v1.2/os/OpenDocument-v1.2-os-manifest-schema.rng
- `OpenDocument_dsig.xsd` – OASIS OpenDocument v1.2
  (\ref OpenDocument "OpenDocument"). Defines the structure of
  META-INF/signature.xml file in ADOC container.
  https://docs.oasis-open.org/office/v1.2/os/OpenDocument-v1.2-os-dsig-schema.rng
- `en_31916201v010101.xsd` – Associated Signature Containers
  (\ref ASiC "ASiC"). Defines the format of container for encapsulating the
  signed documents, signatures and additional information.
  https://www.etsi.org/deliver/etsi_en/319100_319199/31916201/01.01.01_60/
- `xmldsig-core-schema.xsd` – XML Signature Core Schema Instance
  (\ref XML-DSIG "XML-DSIG"). Defines XML syntax for digital signatures.
  https://www.w3.org/TR/2008/REC-xmldsig-core-20080610/xmldsig-core-schema.xsd
- `XAdES01903v132-201601.xsd` – XML Advanced Electronic Signatures
  (\ref XAdES "XAdES EN"). Defines a set of extensions to XML-DSIG making it
  suitable for advanced electronic signature.
  https://uri.etsi.org/01903/v1.3.2/XAdES01903v132-201601.xsd
- `XAdES01903v141-201601.xsd` – Defines XML syntax for additional elements of
  XAdES signatures that were added with version 1.4.1 of the
  (\ref XAdES "XAdES EN") standard. Used for XAdES archive time-stamps,
  including the ArchiveTimeStamp element.
  https://uri.etsi.org/01903/v1.4.1/XAdES01903v141-201601.xsd
- `ts_119612v020201_201601xsd.xsd`, `ts_119612v020101_additionaltypes_xsd.xsd`,
  `ts_119612v020101_sie_xsd.xsd` – Defines the format of Trust Service status
  Lists (\ref TSL) that contain information about trusted CA, OCSP and TSA
  certificates.
- `conf.xsd` – Configuration properties’ schema. Defines the Libdigidocpp
  configuration file’s digidocpp.conf structure (see also
  \ref configuration).

The following figure describes dependencies between the abovementioned schemas
(direction of the arrow indicates the direction of dependency).

![Dependencies between XML Schemas](images/schemas.svg)

### XML schema modifications {#schema-modification}

The following section describes modifications that have been made to XML
schemas used in Libdigidocpp. The library uses several XML schemas when creating
digitally signed documents and validating their structure. The schemas are
included in etc/schema/ subdirectory of the Libdigidocpp distribution package,
their description has been provided in section \ref Schemas.

Modifications are marked between xml comment tags.

OASIS publishes the OpenDocument schemas in RELAX NG only, so
`OpenDocument_manifest_v1_2.xsd` and `OpenDocument_dsig.xsd` are not
distributed by OASIS but generated from the .rng files shipped alongside them
in etc/schema/, using [Trang](https://relaxng.org/jclark/trang.html):
```sh
java -jar trang.jar OpenDocument-v1.2-os-manifest-schema.rng OpenDocument_manifest_v1_2.xsd
java -jar trang.jar OpenDocument-v1.2-os-dsig-schema.rng OpenDocument_dsig.xsd
```
Trang carries the OASIS copyright notice across into its output. The
modifications listed below are applied to the generated files afterwards, so
regenerating a schema means re-applying them.

**Schema OpenDocument_manifest_v1_2.xsd**

1. The `manifest:version` attribute is optional, to keep backward compatibility
   with manifests that omit it.
   ```xml
   <xs:attribute name="version" form="qualified"><!-- use="required" removed to keep backward compatibility -->
   ```

**Schema OpenDocument_dsig.xsd**

1. Import the local XML Signature and XAdES schemas at the schema root.
   ```xml
   <xs:import namespace="http://www.w3.org/2000/09/xmldsig#" schemaLocation="xmldsig-core-schema.xsd"/>
   <xs:import namespace="http://uri.etsi.org/01903/v1.3.2#" schemaLocation="XAdES01903v132-201601.xsd"/>
   <xs:import namespace="http://uri.etsi.org/01903/v1.4.1#" schemaLocation="XAdES01903v141-201601.xsd"/>
   ```
2. In the `document-signatures` sequence, replace the generated signature
   declaration with a reference to the imported `ds:Signature` element. This
   validates the signature against the full XML Signature schema.
   ```xml
   <xs:element maxOccurs="unbounded" ref="ds:Signature"/>
   ```
3. The required `dsig:version` attribute has been commented out, so ADOC
   signature files without it are accepted.
   ```xml
   <!--xs:attributeGroup ref="dsig:dsig-document-signatures-attlist"/-->
   <!--xs:attributeGroup name="dsig-document-signatures-attlist">
     ...
   </xs:attributeGroup-->
   ```
4. The `ds:Signature` reference makes the wildcard `dsMarkup` type unused.
   Comment out that type.
   ```xml
   <!--xs:complexType name="dsMarkup" mixed="true">
     ...
   </xs:complexType-->
   ```

**Schema en_31916201v010101.xsd**

1. The schema’s location has been altered so that the imported schema file is
   looked up from the local file system.
   ```xml
   <xsd:import namespace="http://www.w3.org/2000/09/xmldsig#" schemaLocation="xmldsig-core-schema.xsd"/>
   <!-- originally "http://www.w3.org/TR/2002/REC-xmldsig-core-20020212/xmldsig-core-schema.xsd" -->
   ```
2. Additional schema’s location imports has been added so that the imported
   schema file is looked up from the local file system.
   ```xml
   <xsd:import namespace="http://uri.etsi.org/01903/v1.3.2#" schemaLocation="XAdES01903v132-201601.xsd"/>
   <xsd:import namespace="http://uri.etsi.org/01903/v1.4.1#" schemaLocation="XAdES01903v141-201601.xsd"/>
   ```

**Schema xmldsig-core-schema.xsd**

1. The XMLSchema.dtd reference has been commented out due to implementation
   issues (otherwise a warning message would be produced).
   ```xml
   <!--
   <!DOCTYPE schema
     PUBLIC "-//W3C//DTD XMLSchema 200102//EN" "http://www.w3.org/2001/XMLSchema.dtd"
    [
      <!ATTLIST schema
        xmlns:ds CDATA #FIXED "http://www.w3.org/2000/09/xmldsig#">
      <!ENTITY dsig 'http://www.w3.org/2000/09/xmldsig#'>
      <!ENTITY % p ''>
      <!ENTITY % s ''>
     ]>
   -->
   ```
2. The initial integer data type used in the original schema is converted into
   long data type when generating C++ source code from the current schema.
   However, as the SK issued certificates’ serial numbers are too long to fit
   into long type variable then the data type has been changed to string.
   ```xml
   <complexType name="X509IssuerSerialType">
     <sequence>
       <element name="X509IssuerName" type="string"/>
       <element name="X509SerialNumber" type="string"/> <!-- originally type="integer" -->
     </sequence>
   </complexType>
   ```

**Schema XAdES01903v132-201601.xsd**

1. The schema’s location has been modified so that the file is looked up from
   the local file system.
   ```xml
   <xsd:import namespace="http://www.w3.org/2000/09/xmldsig#" schemaLocation="xmldsig-core-schema.xsd"/>
   <!-- originally "http://www.w3.org/TR/2002/REC-xmldsig-core-20020212/xmldsig-core-schema.xsd" -->
   ```
2. The "type" attribute has been added, otherwise a warning message would be
   produced.
   ```xml
     <xsd:complexType name="SignaturePolicyIdentifierType">
       <xsd:choice>
         <xsd:element name="SignaturePolicyId" type="SignaturePolicyIdType"/>
         <xsd:element name="SignaturePolicyImplied" type="AnyType"/> <!-- added type="AnyType" -->
       </xsd:choice>
     </xsd:complexType>
   ```
3. The "type" attribute has been added, otherwise a warning message would be
   produced.
   ```xml
     <xsd:complexType name="CommitmentTypeIndicationType">
       <xsd:sequence>
         <xsd:element name="CommitmentTypeId" type="ObjectIdentifierType"/>
         <xsd:choice>
           <xsd:element name="ObjectReference" type="xsd:anyURI"
             maxOccurs="unbounded"/>
           <xsd:element name="AllSignedDataObjects" type="AnyType"/> <!-- added type="AnyType" -->
         </xsd:choice>
         <xsd:element name="CommitmentTypeQualifiers"
           type="CommitmentTypeQualifiersListType" minOccurs="0"/>
       </xsd:sequence>
     </xsd:complexType>
   ```
4. Change child elements of type SignedSignaturePropertiesType from
   "xsd:sequence" to "xsd:all" in order to allow the child elements to be
   listed in any order.
   ```xml
   <xsd:complexType name="SignedSignaturePropertiesType">
     <xsd:all>
       <xsd:element ref="SigningTime" minOccurs="0"/>
       <xsd:element ref="SigningCertificate" minOccurs="0"/>
       <xsd:element ref="SigningCertificateV2" minOccurs="0"/>
       <xsd:element ref="SignaturePolicyIdentifier" minOccurs="0"/>
       <xsd:element ref="SignatureProductionPlace" minOccurs="0"/>
       <xsd:element ref="SignatureProductionPlaceV2" minOccurs="0"/>
       <xsd:element ref="SignerRole" minOccurs="0"/>
       <xsd:element ref="SignerRoleV2" minOccurs="0"/>
       <xsd:any namespace="##other" minOccurs="0" maxOccurs="unbounded"/>
     </xsd:all>
     <xsd:attribute name="Id" type="xsd:ID" use="optional"/>
   </xsd:complexType>
   ```
5. Change child elements of type SignatureProductionPlaceType from
   "xsd:sequence" to "xsd:all" in order to allow the child elements to be
   listed in any order.
   ```xml
   <xsd:complexType name="SignatureProductionPlaceType">
     <xsd:all>
       <xsd:element name="City" type="xsd:string" minOccurs="0"/>
       <xsd:element name="StateOrProvince" type="xsd:string" minOccurs="0"/>
       <xsd:element name="PostalCode" type="xsd:string" minOccurs="0"/>
       <xsd:element name="CountryName" type="xsd:string" minOccurs="0"/>
     </xsd:all>
   </xsd:complexType>
   ```

**Schema XAdES01903v141-201601.xsd**

1. The schema's location has been modified so that the file is looked up from
   the local file system.
   ```xml
   <xsd:import namespace="http://uri.etsi.org/01903/v1.3.2#" schemaLocation="XAdES01903v132-201601.xsd"/>
   <!-- originally "http://uri.etsi.org/01903/v1.3.2/XAdES01903v132-201601.xsd" -->
   ```

**Schema ts_119612v020201_201601xsd.xsd**

1. The schemas' locations have been modified so that the file is looked up
   from the local file system.
   ```xml
   <xsd:import namespace="http://www.w3.org/XML/1998/namespace" schemaLocation="xml.xsd"/>
   <!-- originally "http://www.w3.org/2001/xml.xsd" -->
   <xsd:import namespace="http://www.w3.org/2000/09/xmldsig#" schemaLocation="xmldsig-core-schema.xsd"/>
   <!-- originally "http://www.w3.org/TR/2002/REC-xmldsig-core-20020212/xmldsig-core-schema.xsd" -->
   ```
2. The schemas' locations have been added so that TSL extension content can be
   validated through lax processing.
   ```xml
   <xsd:import namespace="http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#" schemaLocation="ts_119612v020101_sie_xsd.xsd"/>
   <xsd:import namespace="http://uri.etsi.org/02231/v2/additionaltypes#" schemaLocation="ts_119612v020101_additionaltypes_xsd.xsd"/>
   ```

**Schema ts_119612v020101_sie_xsd.xsd**

1. The schemas' locations have been modified so that the file is looked up
   from the local file system.
   ```xml
   <xsd:import namespace="http://uri.etsi.org/01903/v1.3.2#" schemaLocation="XAdES01903v132-201601.xsd"/>
   <!-- originally "http://uri.etsi.org/01903/v1.3.2/XAdES.xsd" -->
   ```

**Schema ts_119612v020101_additionaltypes_xsd.xsd**

1. The schemas' locations have been modified so that the file is looked up
   from the local file system.
   ```xml
   <xsd:import namespace="http://uri.etsi.org/02231/v2#" schemaLocation="ts_119612v020201_201601xsd.xsd"/>
   <!-- originally "http://uri.etsi.org/19612/v1.2.1/tsl.xsd" -->
   <xsd:import namespace="http://uri.etsi.org/01903/v1.3.2#" schemaLocation="XAdES01903v132-201601.xsd"/>
   <!-- originally "http://uri.etsi.org/01903/v1.3.2/XAdES.xsd" -->
   ```

## Interoperability testing {#testing}

### DigiDoc framework cross-usability tests {#cross-usability}

Automated cross-usability tests of digitally signed and encrypted files are
periodically carried out between different
\ref DD-libs "DigiDoc software libraries":
- Cross-usability of ASiC-E file format with TS (time-stamp) profile is tested
  between DigiDoc4j and Libdigidocpp libraries.

The interoperability tests are executed through the command line utility tools
of the software libraries (for example, in case of Libdigidocpp library, the
utility program described on the \ref digidoc-tool page).
