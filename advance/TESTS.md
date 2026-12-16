# Test contract

Run the commands in README.md from a clean checkout with Node.js 24 and Python 3.11 or newer. The required tests use local files and standard libraries only.

| Check | Acceptance condition |
| --- | --- |
| Node | Known answer, deterministic round trip, trust separation, altered evidence and altered envelope rejection. The log cannot issue a receipt after a denied append. |
| Matrix | Compare synthetic owner and guest results across releases. Missing controls and unrelated scopes must not yield a verified fix. |
| Static preview | All 46 documents have local assets, valid navigation, language links and the expected version. |
| Release | Generate the package twice and compare the hash. Verify the extracted fixture using the CLI. |

## Optional independent checks

Use a disposable Python environment with cbor2 5.6.5, cryptography 50.0.0 and jsonschema 4.26.0 for the fixed, checked-in vector only. Execute `python3 protocol/interop.py`. This second decoder validates the schemas, issuer and reviewer signatures, both proofs and both receipt verifications without importing the JavaScript implementation. It is a test harness for trusted repository fixtures.

With Playwright for Python and an installed Chromium binary, run `python3 web/test_site.py --browser --chromium /path/to/chromium`. The test routes only to the local build, checks five widths and verifies the original, altered and separately selected files in all five languages. These checks do not attest operating-system support, general interoperability or independent security review.

## Expected synthetic checkpoint

`d3a2853cb2010bcd323bdedca4d963d19fbf65f84f1c213666c663eeede7ace4`

In the illustrative evidence set there are five originally confirmed observations and one unconfirmed item. One correction is verified, one case is open, one is inconclusive, one is outside the retest and one has regressed. Count the inconclusive case as unresolved in a management summary.
