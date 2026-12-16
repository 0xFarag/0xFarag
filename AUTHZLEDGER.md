<a name="authzledger-150"></a>

# AuthzLedger · Verifiable pentest handovers

**Verify the files offline. See which fixes were checked and which still need a retest.**

AuthzLedger is a local evidence workbench for authorized engagements. The assessment team prepares one signed handover. The recipient can check it for free, even after the engagement ends.

[Verify a sample](https://authzledger.com/pruefen/) · [Download an offline verifier](https://authzledger.com/downloads/) · [Review the pilot](https://authzledger.com/pilot/) · [Security and procurement](https://authzledger.com/#security-review)

<a name="suite-workflow"></a>

## From observation to handover

| Stage | Responsibility | Record |
| :--- | :--- | :--- |
| Case | The tester identifies the authorized engagement, scope and rules of engagement. | Source references and the agreed boundaries. |
| Control | The tester records the expected behavior and comparison evidence. | A control tied to the same case, role and object. |
| Finding | The reviewer checks whether the evidence supports the conclusion. | An observation stays unconfirmed until it has valid controls. |
| Retest | The reviewer compares selected cases with the original evidence. | A result for each case, including any omitted from the retest. |
| Handover | The issuer releases the selected material and signs the inventory. | JSON, HTML and PDF reports from one frozen snapshot. |

The import workflow reads existing Burp, ZAP, HAR, OpenAPI, Nmap XML and Nuclei JSONL exports. It does not launch those tools. Keep raw exports, credentials and private notes on the approved device. Review every report before sharing the package through the agreed channel.

<a name="walk-through-the-product"></a>

## A selective retest, in two decisions

In this synthetic example, the customer asked the reviewer to recheck access to a statement. A separate export was outside the retest.

| Item | Evidence | Decision |
| :--- | :--- | :--- |
| Statement · `fix_verified` | The authorized role retained access and the guest saw no protected content. | Accept the fix for the recorded roles and version. |
| Export · `not_retested` | No new evidence was collected for the export. | Retain the prior status and assign a follow-up. |

A response status alone cannot establish whether protected content was disclosed. The reviewer needs evidence that addresses the actual control.

<a name="evidence-and-operating-boundaries"></a>

## Recipient verification

1. Obtain the original package and the issuer’s public key. Confirm its full fingerprint through an independent, trusted channel.
2. Choose a [verifier compatible with the package format](https://authzledger.com/downloads/). For an offline check, obtain the verifier first and disconnect before opening the package.
3. Check the Ed25519 signature on the inventory and the digest of each listed file. Hold acceptance if a file is missing, a digest differs or the key cannot be confirmed.
4. Record the package identifier, verifier version and result. Review the scope and the control behind each retest decision separately.

**What a match means.** The listed files match the inventory signed with the corresponding key. A signature does not encrypt the package, establish a trusted signing time or prove that a finding is correct.

The [public browser sample](https://authzledger.com/pruefen/) demonstrates a file check with a sample key. It is independent of the synthetic retest example above.

<a name="bring-a-pilot"></a>
<a name="pilot-and-evidence-lab--21-november-2026"></a>

## Pilot and licensing

**CHF 2,400 for 30 days**, two named users and one authorized engagement. Start with synthetic data. Ask the recipient to check the original, reject a modified test copy and distinguish a verified fix from an omitted retest without the tester’s help.

A CHF 1,200 credit applies to Team or Consultancy if ordered within 30 days of documented pilot acceptance. Prices exclude VAT.

| Plan | Price | Use |
| :--- | :--- | :--- |
| Recipient verification | Free | Check received packages without a paid author seat. |
| Solo | CHF 1,200 per year | One person, internal assessments. |
| Team | CHF 4,800 per year | Up to five people, internal assessments. |
| Consultancy | CHF 9,600 per year | Up to five people, including authorized client engagements. |
| Guided | CHF 2,400 extra | Two 90-minute sessions and a results workshop. |

[Request a pilot](https://authzledger.com/pilot/) · [Current pricing](https://authzledger.com/abos/) · [Procurement questions](https://authzledger.com/#security-review)

<a name="run-the-150-suite"></a>
<a name="inspect-the-150-release"></a>
<a name="inspect-the-release"></a>

## Releases and evidence

Workbench, Team and the recipient tools have separate release histories. Record the actual build, verifier and package format used for each acceptance test.

| Component | Reference |
| :--- | :--- |
| Stable Workbench v1.5.0 | [Release assets](https://github.com/0xFarag/0xFarag/releases/tag/v1.5.0) · [Installation](https://github.com/0xFarag/0xFarag/blob/v1.5.0/INSTALL.md) · [Source at the verified commit](https://github.com/0xFarag/0xFarag/tree/03aea857e35358ddeb13d2a861b633e60c1ca873) · [Verification receipt](https://authzledger.com/proof/v1.5.0/verification.json) |
| Team 1.5.0.6 | [Team packages and checksums](https://authzledger.com/downloads/#team) · [Team installation guide](https://github.com/0xFarag/0xFarag/blob/team-1.5.0.6/packaging/team/README.md) |
| Recipient tools | [Supported formats and downloads](https://authzledger.com/downloads/) |

<a name="historical-110-walkthrough"></a>
<a name="the-complete-workbench"></a>
<a name="run-the-local-lab"></a>

[Archived technical walkthroughs](https://github.com/0xFarag/0xFarag/blob/d055a16bea20754a9e165b422a4e16f76c8ca6c7/AUTHZLEDGER.md) · [Workbench release criteria](https://github.com/0xFarag/0xFarag/blob/v1.5.0/docs/release-1.5.0.md)

Built by [Nasser Aldin Farag / 0xFarag](https://github.com/0xFarag), Zürich, Switzerland. Source-visible, with commercial rights reserved. [Rights and licensing](AUTHZLEDGER_RIGHTS.md)
