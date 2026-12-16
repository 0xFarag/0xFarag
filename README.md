# AuthzLedger Advance 1.5.5

**Which fixes were verified, and which items still need a retest?**

This reference implementation binds the recorded control evidence and retest decisions to an issuer signature, a separate review signature and a local two-entry inclusion receipt. Recipients can check the example without a paid account, cloud service, API token or scanner.

Advance is a separate offline evidence profile. The [classic Workbench release](https://github.com/0xFarag/0xFarag/releases/tag/v1.5.0) and Team packages have their own formats. The Advance reader rejects unrelated formats. The source branch contains a local preview of the website. It does not deploy the preview.

## Verify in a minute

With Node.js 24, from this directory:

```sh
node protocol/cli.cjs fixtures/packet.json --trust fixtures/anchors.json
```

For the interactive walkthrough, use Python 3.11 or newer:

```sh
python3 web/build.py
```

Open **web/dist/index.html** in a recent browser with Web Crypto Ed25519 support. The offline release ZIP already includes the built pages. If your browser restricts local Web Crypto, serve only the built directory on the local loopback interface with `python3 -m http.server 8090 --bind 127.0.0.1 --directory web/dist` and open [localhost](http://127.0.0.1:8090/).

Choose **Verify sample**. Then check the altered copy. The first check should match. The second should be rejected. The same example can be opened as a pair of local files. Both the browser and CLI enforce the exact Advance profile. Files are not transferred to an external service.

| AL-07 example | Expected result |
| --- | --- |
| statement | fix_verified |
| export | not_retested |
| summary | open |
| archive | regression |
| notice | observation |
| ledger | inconclusive |

**Trust boundary.** The fixture keys are deliberately public. The simulated review is not a real person's authorization. The included trust file is for demonstration only. For a real engagement, independently verify the origin, role, authority, mandate, clock policy and revocation state of all three public keys. Never trust a key file supplied alongside untrusted evidence. Signing, times and hashes cannot establish that a factual conclusion is correct. The local register has no global consistency guarantee. Use synthetic data until the relevant controls and handling agreements are in place.

## Reproduce

```sh
node --test protocol/verify.test.cjs
node protocol/example.cjs output-example
python3 -m unittest discover -s matrix -p 'test_*.py'
python3 web/test_site.py
python3 tools/package.py
```

Use a new output directory for each run. Writers refuse to replace fixture files. The normal runtime has no third-party package dependencies. Optional cross-checks are documented in [the test notes](advance/TESTS.md).

[Profile, boundaries and standard mappings](advance/03-Protokoll.md) · [Release notes](advance/RELEASE.md) · [JSON Schema](protocol/packet.schema.json) · [Trust schema](protocol/anchors.schema.json) · [CDDL](protocol/profile.cddl)

The [matrix helper](matrix/review.py) compares existing, authorized role records. It does not originate requests. Keep raw customer files and operator keys out of this repository. Send a minimal description of any suspected issue to [contact@authzledger.com](mailto:contact@authzledger.com). Do not send customer records or secrets.

© 2026 Nasser Aldin Farag (0xFarag). Source-visible. [Repository terms](LICENSE) and existing rights notices apply. The public specification is a draft. Changes to licensing require a separate decision.
