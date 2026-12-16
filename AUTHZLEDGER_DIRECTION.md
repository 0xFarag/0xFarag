# AuthzLedger · Product direction

**A customer can check the signed files independently and see exactly which corrections were retested.**

[Handover guide](AUTHZLEDGER.md) · [Verify a sample](https://authzledger.com/pruefen/) · [Pilot terms](https://authzledger.com/pilot/) · [Security review](https://authzledger.com/#security-review)

## What a pilot must demonstrate

Use an authorized engagement and synthetic material. Record the scope, the two named participants, the intended recipient, the package format and the exact software versions. The recipient must be able to make three decisions without the author’s help.

1. **Evidence.** An observation without a valid control stays unconfirmed. The reviewer can trace each conclusion to the agreed scope and comparison.
2. **Retest.** A verified correction is limited to the selected case. The recipient can identify which items still lack new evidence and assign a follow-up.
3. **Integrity.** With the public key confirmed independently, the recipient can check the original offline, reject a changed test copy and document an unexpected key.

Record the result, any exception, the person responsible and the next review date. Keep client evidence, signing keys and private notes out of this repository and out of support requests.

## Product boundaries

The handover workflow reads existing observations. It has no need to launch external tools or upload raw evidence. The public recipient check stays free. A signature ties the inventory to a key. The recipient evaluates the findings separately.

Keep software release evidence, pilot acceptance and procurement decisions separate. Publish release numbers only alongside the corresponding tagged source and checksums. Treat contractual support, data processing terms and independent assurance as open items until documentation is available.

## Workbench 1.5.0 · Release record

AuthzLedger **1.5.0 was released on 20 October 2026** as one integrated local assessment suite on the 1.1.0 foundation.

- [Current release and six downloadable assets](https://github.com/0xFarag/0xFarag/releases/tag/v1.5.0)
- [Versioned source and installation](https://github.com/0xFarag/0xFarag/blob/v1.5.0/INSTALL.md)
- [Passing exact-commit CI: 682 tests and eight browser suites](https://github.com/0xFarag/0xFarag/actions/runs/39477528355)
- [Suite architecture, supported checks, adapters and acceptance criteria](https://github.com/0xFarag/0xFarag/blob/v1.5.0/docs/suite-1.5.0.md)
- [Demos, verification boundaries and release contract](https://github.com/0xFarag/0xFarag/blob/v1.5.0/docs/release-1.5.0.md)

## Delivered together in 1.5.0

Persistent engagement workspaces, explicit scope/RoE and budgets; bounded HTTP/TCP discovery; selected offline Nmap/Nuclei adapters; versioned control-bound checks; static approved playbooks; source-bound retests; offline surface deltas and a small reviewed knowledge pack; finite explicitly invoked schedules; frozen JSON/HTML/PDF and Ed25519-signed handover.

Studio and CLI share the existing services and execution context. The full release includes the A/B/C work packages; they are not deferred 1.2/1.3/1.4 releases.

## Historical 1.0 release record

The following record documents the earlier 1.0 foundation, its original metrics and validation priorities. Current installation and scope are linked above.

**Authorization Intelligence, built on evidence.**  
Know who can do what. Prove what changed.

AuthzLedger **1.0.0 was released on 9 October 2026** after its GitHub verification pipeline passed.

- [Stable release and seven downloadable assets](https://github.com/0xFarag/0xFarag/releases/tag/v1.0.0)
- [Product source and installation guide](https://github.com/0xFarag/0xFarag/tree/authzledger-v1.0.0)
- [Passing release pipeline](https://github.com/0xFarag/0xFarag/actions/runs/37874324250)
- [Architecture, feature interactions and official-source competitive comparison](https://github.com/0xFarag/0xFarag/blob/authzledger-v1.0.0/docs/product-1.0.md)
- [Immediate priorities, channel copy and 30-/90-day adoption plan](https://github.com/0xFarag/0xFarag/blob/authzledger-v1.0.0/docs/launch-1.0.md)

### Shipped in 1.0

The Living Authorization Graph separates intended permission, independently evaluated policy and controlled application observation. Differential intelligence records policy, contract, identity, control and coverage changes. Positive-control prerequisites, selective retests, finite assurance sessions and hash-chained local history retain the validity of evidence.

Studio and CLI expose the same core capabilities. Local rules and opt-in OPA use an explicit evaluator configuration. Ed25519-signed evidence packages bind the source contract, graph and report. The application reconstructs and verifies their semantic relationships; the independent standalone verifier checks authenticity and integrity against an externally trusted public key. Optional local Ollama advice remains separate from deterministic findings and cannot change a verdict.

The release includes the installable wheel, curated source ZIP, independent verifier, checksums, two verified 36-second films and subtitles. **233 automated tests passed locally and in GitHub CI**. Both local Chromium acceptance suites and the installed-distribution workflow passed. The release source tree matches the locally verified tree; wheel, source and film checksums match the published GitHub assets.

### Next gates, in order

1. Run controlled pilots on explicitly authorized applications; measure time to a reproducible finding, control validity and retest precision.
2. Obtain an independent security and authorization-method review. Publish limitations and comparative methodology alongside results.
3. Expand real policy-engine/model deployment validation and operating-system/browser coverage without weakening unknown/error semantics.
4. Validate customer demand and team workflows before adding hosted multi-user Retest-as-a-Service, durable remote infrastructure or billing.

The current product is a local workbench. Authored synthetic fixtures establish specific reproducible behavior; they do not establish universal scanner superiority, a world-first claim or guaranteed market adoption.

### Lineage

The released source preserves and extends [v0.3.4](https://github.com/0xFarag/0xFarag/releases/tag/v0.3.4) and the hardened [1.0 foundation](https://github.com/0xFarag/0xFarag/tree/authzledger-1.0-foundation). The standard branch remains the public engineering profile; product distributions have their own versioned branches and tags.
