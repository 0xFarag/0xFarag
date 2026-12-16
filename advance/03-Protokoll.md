# W3 · Security evidence profile 1.5.5

**Status, 16 December 2026.** This document specifies the AuthzLedger Advance reference profile. Its wire formats are available for review. Repository rights continue to apply. No independent standard, certification, service availability or open-source grant is implied. References in this document were consulted on 16 December 2026. All limits below are implementation choices unless attributed to an RFC.

## 1. Claim and boundary

An issuer commits to a normalized account-access record. A separately pinned human reviewer key endorses that exact issuer statement. A local registrar records both signed objects in a two-entry Merkle tree. A relying party checks both profiles, three key bindings, two inclusion proofs and every classification offline. Agreement proves a relation between the supplied records, keys and root. It cannot prove that a human actually held a key, that a test was authorized, that the source is true, that time was trustworthy or that no competing checkpoint exists.

The implementation is a constrained application of [RFC 9943 §§6–7](https://www.rfc-editor.org/rfc/rfc9943.html) and [RFC 9942 §5](https://www.rfc-editor.org/rfc/rfc9942.html). The two-entry batch is intentionally finite. There is no remote transparency service, public append-only history, identity provider or claim of interoperability with arbitrary SCITT services. Registration uses an injected local append callback. The example writes an exclusive-create register file. Its two public test approvers simulate separate roles. Never trust those keys for real reviews.

## 2. Object model

The transport is a canonical JSON object. The two COSE objects are binary and carried as base64url. A single signature may cover several related objects. All associations are scoped to one tenant and one authorized mandate. Customer records must use opaque random identifiers with local reverse mappings. The readable names in AL-07 are synthetic.

| Object | Required binding and meaning | Implementation |
|---|---|---|
| Mandate and scope | tenant, mandate, scope, roe. The latter is a SHA-256 commitment to the approved rules. The recipient must resolve it separately. | Input record plus subject and external pins. |
| Identity | Role, tenant issuer URI, key fingerprint and external authorization to act for this mandate. | Role-specific pins for issuer, reviewer and log. Legal identity, delegation and assurance are external. |
| Finding | Unique resource within this mandate, initial release and baseline status. | Derived from owner and guest observations. A missing positive control keeps the record unconfirmed. |
| Authorization decision | Each recorded role is allow, deny or unknown on the same action and resource in a release. | Fixed read-access policy. The owner should see the content, a guest should not. A protocol adapter must never infer this solely from a response code. |
| Control observation | A release, both role decisions and one digest for the paired evidence. | A pair requires owner success and a determinate guest result. The verifier validates binding and structure. A reviewer validates what the digest represents. |
| Remediation claim | The provider may say claimed or none. | No automatic closure. An assertion by the provider cannot replace a retest. |
| Retest result | Ordered, controlled observations after the baseline. | One terminal state per resource. All earlier evidence remains bound. |
| Risk acceptance | A request, owner authority, reason commitment, residual risk and expiry are separate from remediation. | Wire values requested or none. An approved acceptance requires a separately signed object in the extension below. This version rejects accepted. |
| Provenance | Origin kind human, tool or ai, plus a local source ID. | Applies to the full batch. Split mixed sources across records. AI-origin records require the same human approval. |
| Review | SHA-256 of the issuer COSE object with its unprotected map cleared, subject, role and reviewed decision. | One human-reviewer signature over this endorsement. |

**Extension contract under review.** A future risk decision has a distinct content type and fields subject, originalStatementDigest, riskOwnerKeyId, decision, reasonCommitment, effectiveAt and expiresAt. Decision is accept, withdraw or expire. Owner policy must authorize that resource. Expiry returns the issue to active tracking. The original status is never overwritten. Future identity attestations must bind subject, organization, authority, validity interval, assurance level, credential status and proof-of-possession. Implementations of this version MUST reject these new objects in the packet.

## 3. Admission and transitions

The importer accepts the restricted observations document in fixtures/observations.json. Validate the mandate against the local authorization record before signing. Authenticate the client at the registrar boundary using a local operating-system role or equivalent policy. Never route application traffic or execute a source tool. Keep notes and source exports outside the transport.

| Prior state | New record | Output |
|---|---|---|
| Observation | Missing owner success or guest result, or no demonstrated initial violation | observation. A retest on this baseline is rejected. Reissue a corrected baseline. |
| Controlled violation | Owner and guest both allowed at baseline, authorized reviewer signs | confirmed baseline. With no later run the current state is not_retested. |
| Confirmed | Controlled owner success and guest denial | fix_verified for the latest recorded release. |
| Confirmed | Both allowed, no earlier verified correction | open. |
| Previously fixed | Both allowed on a later controlled retest | regression. A later valid correction may restore fix_verified. |
| Confirmed | Missing positive control or indeterminate guest result in the latest run | inconclusive. Never count it as fixed. |
| Any | Absent or invalid reviewer approval, registration or trust binding | Reject the entire delivered packet. Upstream drafts remain observations. |

The most recent run is the subject of the decision. A resource with no retest is different from a recorded inconclusive retest. A downstream policy may still require a newer release even for a recorded fix. Release ordinals are local positive integers, strictly increasing within a resource. They do not imply coverage of any omitted build. A source label and a digest are insufficient proof of a legitimate control without a reviewer who can inspect the authorized originals.

## 4. Wire contract

The machine-readable contracts are [packet.schema.json](../protocol/packet.schema.json), [anchors.schema.json](../protocol/anchors.schema.json) and [profile.cddl](../protocol/profile.cddl). Structural validation alone is insufficient. The verifier applies the following stricter constraints.

1. Transport is UTF-8, with no BOM, at most 131072 bytes per file, no extra whitespace except one optional final LF, no duplicate fields and nesting depth at most 12. Keys and signed string values are restricted to known ASCII names, opaque identifiers and enumerations. Object names sort lexicographically, arrays preserve order, numbers are bounded integers. This subset uses the serialization of [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html). The outer optional LF is outside the signed evidence. Base64url omits padding and MUST round-trip exactly.
2. Evidence has 1–24 unique resources, each with 1–8 runs. Digests are lower-case SHA-256 hex. Empty placeholders and repeated run digests are invalid. The issuer payload is the canonical JSON object with keys v, subject, evidence and decisions. The evidence value is SHA-256 over the canonical evidence object. The decisions array contains resource, baseline and state in input order. The reviewer payload has subject, statement, decision and role as specified above.
3. Use deterministic [CBOR](https://www.rfc-editor.org/rfc/rfc8949.html) with definite lengths and shortest integer encodings. Each [COSE_Sign1](https://www.rfc-editor.org/rfc/rfc9052.html) has tag 18. Use fully specified [Ed25519, algorithm −19](https://www.rfc-editor.org/rfc/rfc9864.html) only. Protected key ID 4 is the SHA-256 digest of the 32 raw public key bytes. The content type 3 is application/json for the two attached statements. Header 15 holds [CWT claims](https://www.rfc-editor.org/rfc/rfc9597.html), including claim 1 urn:authzledger:{tenant}:{role}, claim 2 urn:authzledger:{tenant}:{mandate}, claim 6 the batch time in Unix seconds. Roles are issuer, reviewer and log. Batch time is an untrusted, locally agreed timestamp repeated by the three signers. The log records its local registration time at append. The reference uses a single epoch for the entire batch.
4. Use the Sig_structure array [“Signature1”, protectedBytes, emptyByteString, payloadBytes]. Ed25519 produces 64 bytes. The issuer and reviewer see different preimages. The reviewer MUST examine the referenced records, the derived decisions and the exact issuer digest before authorizing the second signature. The register MUST validate both signatures against independent pins before appending. A failed append MUST NOT release a receipt.
5. Clear the unprotected maps before hashing the tagged issuer and reviewer objects. For ordered clean bytes A and B, compute L = SHA256(0x00 || A), R = SHA256(0x00 || B), root = SHA256(0x01 || L || R) using [RFC 9162 §2.1](https://www.rfc-editor.org/rfc/rfc9162.html). No other batch size is supported. The protected receipt map uses algorithm, key ID, claims and VDS 395 = 1. Both leaf proofs use the same detached-root signature.
6. Set each receipt payload to nil. The unprotected entry 396 contains a map with key −1 and one-element array of encoded proof bytes. Proofs are [2,0,[R]] and [2,1,[L]]. Attach one encoded receipt in the statement’s unprotected 394 array. The packet receiptSignature must equal the root signature in both objects. Reconstruct the expected bytes, compare all fields and encodings and reject any extra attachment. The Python cross-check independently decodes the fixed public vector.

## 5. Trust, disclosure and lifecycle

Supply anchors.json through a separate authenticated process. Trustees must check the role key against an independent fingerprint directory, the mandate, the reviewer’s authority and current revocation information. Use separate people and separate non-exportable key handles for operational use. The software enforces distinct raw keys. It cannot prove distinct people. A newly received package must never configure its own anchors.

Use minimumTime as a local lower bound, never as an independent clock proof. Local mode rejects future values beyond a five-minute skew allowance and known fixture keys. A stale offline trust file cannot establish current revocation status. Stop acceptance if freshness is uncertain. Record approved roots per subject outside the packet and require an out-of-band resolution of competing histories. A new signature cannot erase an earlier release. For rotation, independently authorize replacement pins, archive dated old pins for audit and publish the affected interval out of band. Quarantine signatures of unknown time after compromise. No autonomous key lookup or trusted timestamp is implemented.

For sensitive items use fresh high-entropy random salts in the private evidence commitments. Keep salts and raw inputs within the mandate. Reveal a salt and approved excerpt only to the authorized reviewer, through a separate confidential channel. Omit unrelated records before signing and issue a newly reviewed subset, referencing its parent in the private register. Never redact signed bytes in place. The two-leaf proofs disclose the companion leaf hash. They do not implement field-level zero-knowledge proofs. Metadata and low-entropy identifiers can still identify clients. Encryption, retention, deletion and access isolation belong to the host system.

## 6. Interchange boundaries

The following mappings are proposed adapters. None of the external formats is accepted by the strict wire decoder. The integration owner must publish a round-trip fixture and loss report before each adapter is enabled.

| Source or destination | Mapping | Preserve or reject |
|---|---|---|
| [in-toto](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) and [SLSA](https://slsa.dev/spec/v1.2/provenance) | Carry the digest of the original artifact as subject. Keep builder identity and provenance reference outside test conclusions. | Preserve the original envelope. Build provenance does not authorize a mandate. |
| [OSCAL assessment results](https://pages.nist.gov/OSCAL/learn/concepts/layer/assessment/assessment-results/) and [FedRAMP](https://www.fedramp.gov/) | Export observations and findings with explicit control references, resource digests and retest dates. Version the applicable program template. | Do not turn untested or unknown into satisfied. Buyer approval remains external. |
| [CSAF](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html) and [OpenVEX](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md) | Join on verified product and version identifiers plus vulnerability reference. | No automatic fixed or not_affected conclusion from a single role test. |
| [CVSS 4.0](https://www.first.org/cvss/v4.0/specification-document), [EPSS](https://www.first.org/epss/) and [CISA KEV](https://github.com/cisagov/kev-data) | Carry original vector, score source and observation date, catalog membership and snapshot digest separately. | Severity, probability and catalog membership cannot confirm a local finding. Missing entries are unknown. |
| [MITRE ATT&CK](https://attack.mitre.org/) and [CWE](https://cwe.mitre.org/) | Optional external taxonomy ID, version and rationale on an approved mapping record. | Classification does not establish exploitability, technical coverage or permission. |

## 7. Test vectors and governance

Run the offline commands in README.md. The AL-07 vector includes a signed issuer statement, a separately signed review and two inclusion proofs. Its expected root is recorded in fixtures/expected.json. Matching or differing files can be checked by recomputing the profile, without a server. The test suite includes a known [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) answer, alterations, unsupported fields, missing controls, changed keys, revocation and failed admission. The independent Python reader is limited to the checked-in fixture.

Profile version 1.5.5 is exact. Future versions must use an explicit version-to-verifier registry, retain negative vectors and publish migration and downgrade rules. No silent fallback. For the next 90 days the maintainer controls this draft. Before proposing an open license, the owner must review rights and contribution terms. Before v2, invite two independent implementers to exchange positive and negative vectors and document all disagreements. With two passing implementations and an independent security review, propose neutral stewardship through [OpenSSF](https://openssf.org/) or submit an [IETF Internet-Draft](https://www.ietf.org/participate/ids/). No affiliation or endorsement is claimed.
