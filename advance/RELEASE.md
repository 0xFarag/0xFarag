# AuthzLedger Advance 1.5.5

Signed pentest evidence with separate review, a local registration receipt and a free offline check.

- A synthetic input becomes a normalized evidence record, an issuer COSE_Sign1, a reviewer endorsement and two Merkle inclusion proofs.
- The local CLI and the browser distinguish a verified fix, an excluded retest, an open issue, a regression, an observation and an inconclusive result.
- The offline preview includes German, English, French, Italian and Arabic. Try the original and altered samples. No endpoint is required.
- The matrix helper compares recorded, authorized control decisions. No scanning, tool execution or customer credentials are required.

## Getting started

Extract the offline ZIP and open **web/dist/index.html**. For Node.js 24 run:

```sh
node protocol/cli.cjs fixtures/packet.json --trust fixtures/anchors.json
```

## Boundaries

Advance 1.5.5 is a standalone reference implementation. Classic Workbench 1.5.0 packages and Team releases remain separate. No migration, hosted register, customer authorization, audit opinion, trusted timestamp, real-person identity verification or certification is provided. Fixture signatures use public example keys. Do not send real customer data to a demo. Confirm operational keys independently. The included SHA-256 file is a distribution checksum, not a publisher identity signature.

The source, examples, schemas and tests share the release tag. No production website changes are included in this release.
