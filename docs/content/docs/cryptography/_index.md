---
title: "Understanding the Cryptography Inventory"
linkTitle: "Cryptography"
type: docs
weight: 7
description: >
  A practical guide to cryptography findings, missing information and errors.
---

This guide helps you read the **Cryptography** page without needing a security
background. An SBOM lists software components; a CBOM describes cryptography
such as algorithms, certificates and protocols. One product version may have
separate SBOM and CBOM documents. BOMHort groups them by project and version
for navigation but keeps their findings separate: matching versions do not
prove that the documents describe the same build or deployment.

**Important:** Results reflect what the documents declare, not what is actually
running. A missing result does not mean a project is safe or uses no
cryptography. The document may be incomplete, not yet inspected or produced by
a tool that did not record cryptography. PQC means *post-quantum
cryptography*: algorithms designed to resist attacks by sufficiently powerful
quantum computers. A PQC label or library capability is not proof that the
application is configured securely or uses that algorithm.

## Find projects to review

1. Open **Cryptography** and select **Review migration priorities**. This
   shows declared public-key algorithms that could be vulnerable to a
   sufficiently powerful quantum computer, including recognized RSA and
   elliptic-curve algorithms. The list is ordered by the number of references
   declared in each source document.
2. Open the **project** and **Document** links on an item. Check the version,
   source and ownership, and ask the project owner whether the algorithm is
   actually used and what it protects. Reference counts can include other
   cryptographic assets: they are **not** counts of users, deployments or
   affected components. A zero count does not prove no one uses the algorithm.
3. Use **Classification → Post-quantum algorithms** to find declared PQC
   algorithms, or **Hybrid algorithms** for recognized explicit hybrid
   algorithms. Confirm the configuration with the owner before describing a
   project as post-quantum ready.
4. On a project's **Cryptography** tab, choose **Load version history** to
   compare declarations across versions. Rows keep cluster and namespace
   separate and are ordered by latest document ingestion, not release date.
   The inspected-document count matters: a lower count in another version can
   reflect missing information rather than a real improvement.

By default the fleet view selects the latest product version within the chosen
ownership scope. Select **Include historical versions** to search older
versions. Project, cluster, namespace and tag filters select the documents;
name, primitive, parameter set, protocol version, certificate issuer and suite
filters select assets within them. Asset filters are combined: for example,
asking for both an algorithm's primitive and a certificate's issuer can
produce no result because those fields usually belong to different assets.
The inventory, migration and policy CSV downloads use the applied filters.

## What the labels mean

| Label | Meaning and next step |
|-------|-----------------------|
| **Quantum-vulnerable public-key** | A recognized public-key algorithm, such as RSA or a supported elliptic curve, could be broken by a sufficiently powerful quantum computer. Check actual use and plan a migration with the owner; the label is not evidence that an attack has happened. |
| **Reduced quantum margin** | A recognized symmetric or hash algorithm, currently AES-128 (including AES-128-GCM) or SHA-256, has a reduced theoretical security margin against quantum attacks. This is not the same as a demonstrated break of RSA or elliptic-curve public keys; ask a security specialist to assess the use. |
| **Post-quantum algorithm** | The document names an algorithm BOMHort recognizes as PQC. Confirm that it is enabled and used; the label alone is not a security certification. |
| **Hybrid algorithm** | The document names a recognized explicit combination of classical and post-quantum algorithms. A classical and a PQC algorithm merely appearing together is not enough to prove a hybrid. |
| **Unknown or other** | BOMHort cannot assign one of the above classes, or the asset is not an algorithm, such as a certificate. This is not a safe/unsafe verdict. Inspect the document and consult its producer or owner. |
| **Catalogued capability** | The library's recorded package and version match a reviewed upstream PQC capability threshold. Builds can disable features and applications may not use them. A library marked **Unknown** may still support PQC; check the stated reason and vendor information. |

## Read coverage and indicators

**Document coverage** counts documents, not projects. **Not inspected** means
that BOMHort has no recorded crypto inspection for that document; for example,
it may predate the feature or not be CycloneDX JSON. **Inspected without
declared assets** means no assets were recorded in that document, not that
the product contains none. If coverage is incomplete, request a suitable
up-to-date CBOM from the producer or ask an operator about reinspection.

**Declared crypto agility indicators** summarize the selected project,
version, cluster, namespace and tag, across separate documents. Select
**Load indicators** to calculate them. A *suite* is a named set of algorithms
declared for a protocol such as TLS. A suite may be counted in more than one
category. A reference is **unknown or ambiguous** if it is missing, duplicated,
not recognized, or the suite has no recognized algorithm references. The
**Suite references** filter finds protocol assets with these indicators; it
does not search algorithms directly. Older snapshots may lack indicators until
they are reinspected.

The function list counts distinct declared algorithm names for each function,
not the number of deployments or proof that an application can switch
algorithms. For example, `digest: 6` means six distinct names were declared
with the function `digest` (a hash); `tag` is a label supplied by the CBOM,
often associated with authentication tags. The meaning and completeness of
these fields depend on the document producer. Asset filters do not change
these aggregate indicators.

**Certificate expiry · next 90 days** includes already-expired certificates.
Missing or invalid expiry dates and uninspected documents are excluded, so an
empty list does not prove certificates are valid or absent. Open the document
and confirm which certificate is actually deployed before acting.

## TLS scan documents: what the evidence means

A scanner can export a CycloneDX CBOM containing both probe results and a
combined inventory of algorithms. Importing that file does not make BOMHort a
runtime monitor. Its timestamp and tool identity are claims from the producer,
not independent verification or a signature.

BOMHort recognizes a specific set of `tls:*` properties for probe results.
These property names are a supported producer profile, not a guarantee that
every CycloneDX producer uses the same names or meanings. Other properties
are not interpreted as TLS evidence. If a scan report contains information
that does not appear here, ask its producer which fields the CBOM exports;
an empty view does not prove that no probe or endpoint exists. The exact
supported names and limits are listed in the [API reference](/docs/api-reference/#get-apiv1sbomsidcrypto).

Document asset reference lists are deliberately bounded to protect ingestion
from exceptionally large dependency fan-outs. When `used_by_truncated` is
true, BOMHort omitted or shortened references; the displayed list is not
complete and cannot establish that no other component uses the asset.

Keep these three statements separate:

| Evidence | What it establishes | What it does not establish |
|----------|---------------------|----------------------------|
| An algorithm is linked to an application in the document | The producer associates that algorithm with the application. | Which connection used it, how often, or whether the association came from a probe or passive observation. |
| A probe reports a negotiated group, signature or cipher suite | The producer reports that its particular probe negotiated those values. | That every client or production deployment negotiates the same values. |
| A probe lists accepted groups | The producer reports that the endpoint accepted those groups during probing. | That the application's ordinary traffic used every group, or that classical alternatives prove a downgrade attack. |

For example, an endpoint can negotiate `X25519MLKEM768` (a recognized hybrid
key exchange) while using `SHA256withECDSA` for authentication. Read this as
**hybrid key exchange with classical authentication**, not a wholly
post-quantum-secure application. Key exchange protects the establishment of
session secrets; authentication helps establish who the other party is.
Bulk encryption, such as AES-GCM, is another separate role.

A TLS 1.3 cipher suite such as `TLS_AES_256_GCM_SHA384` describes symmetric
encryption and hashing; its name does not identify the key-exchange group or
prove post-quantum protection. Declared classical security strengths and NIST
quantum categories are source metadata, not BOMHort certification or proof of
compliance with NIST, BSI or CNSA requirements.

Endpoint names and reference strings are retained as source labels. A name
that looks like `namespace/service:port` does not independently establish its
Kubernetes ownership or map it to a production deployment. Scanner-generated
test-cluster infrastructure may also appear in the inventory.

A scan's PDF can contain information absent from its CBOM JSON: handshake
counts, peers, observation windows, failed probes or ports without successful
TLS. BOMHort cannot reconstruct those facts from asset dependencies. A missing
endpoint or unsuccessful TLS probe is not proof of plaintext traffic. Store
and review the source report alongside the CBOM when those details matter.

Certificate details may include source-reported serial numbers and fingerprints
from CycloneDX certificate properties and from X.509 component extensions.
Both serials are shown with their sources; conflicting serials are flagged
without choosing one. The CycloneDX fingerprint describes a hash excluding the
certificate signature; the SHA-256 extension's scope is unspecified, so their
values are not compared. These can help distinguish reported certificates, but
they are not independently verified and do not prove which certificate is
deployed or trusted. A serial number alone does not uniquely identify a
certificate; compare it with its issuer. Missing, invalid or duplicated
properties are not selected. Existing snapshots retain captured extension
values; capturing the newly supported CycloneDX properties requires
reinspection from the original document.

An endpoint's dependency references can also be incomplete: the source may
name an unknown or duplicate reference, or the extraction limit may be reached.
Older snapshots may not record completeness. An incomplete or unknown list
does not prove that the endpoint has no other dependencies.

## Policy and messages

The optional **Evaluate operator policy** setting checks declared assets
against rules configured by the operator. It does not change the
classification above. An **Allowed** result applies only to the matching rule;
another rule may still report a violation. **Violation** means a matching rule
rejects the declaration or its permitted period has expired. **Warning** or
**Deprecated** calls for review under the configured rule. **Exception**
means a specific, time-limited exception applies to a rule; check its reason
and expiry. **Unknown** means no rule gave an answer, not approval. Consult
the policy owner before making changes.

| Message | What it means | What to do |
|---------|---------------|------------|
| **Crypto not inspected** / **This document has not been inspected** | No crypto inspection is recorded. | Check the document format and ingestion history; ask an operator about [backfill or reinspection](/docs/deployment/#backfilling-crypto-assets). |
| **No cryptographic assets were declared** / **No declared assets found for this filter** | The inspected document or current filter returned no matching declarations. | Check coverage and remove filters. Obtain a CBOM if needed; do not conclude that cryptography is absent. |
| **No crypto policy is configured** | No local policy was supplied; this is not approval. | Ask the operator or policy owner whether a policy should be configured. |
| **Could not load cryptography inventory**, **agility indicators**, **certificate expiries**, **cryptographic libraries**, **library summary**, **cryptography documents**, **cryptography assets**, **cryptography indicators**, **cryptography policy findings** or **version history** | The corresponding request failed; the data is unavailable, not empty or safe. | Retry or refresh. If it persists, give an operator the page, project and time; they can check gateway/database connectivity, permissions and logs. Policy errors can also indicate an invalid configured policy. Do not send sensitive document contents in a support request. |
| **No catalogued libraries found** / **No library versions found** | No packages matched the current catalogue and selection. | Check filters and package metadata; ask the operator to review the catalogue. An unmatched library may still use cryptography. |
| **No declared certificates with a known expiry in this window** | No matching declaration had a usable expiry in the selected window. | Check document coverage and deployed certificates separately. |
| **No functions declared** / **no recognized algorithm references** | The selected documents did not supply usable function or suite-reference information. | Inspect the source document and ask its producer; an operator can reinspect older snapshots. |

For operators, the [deployment guide](/docs/deployment/#crypto-policy) explains
policy configuration and error handling, including invalid updates and
last-known-good behavior. Reinspection is a controlled maintenance operation;
follow its single-worker instructions rather than running it concurrently.
For detailed API fields and limits, see the [API reference](/docs/api-reference/#get-apiv1cryptoinventory).
