# RevokeCheck

RevokeCheck tests whether Matter device-attestation revocation works in practice. If a
device's attestation key leaks, the only defence is a vendor CRL listed in the
Distributed Compliance Ledger (DCL) that commissioners must consult. RevokeCheck does two things:

1. **Ledger audit.** It snapshots every revocation distribution point in the DCL and
   the CRL each one points to. It then checks each point against the revocation-set
   algorithm of the Matter specification and the CRL validation rules of RFC 5280.
2. **Differential testing.** It feeds the same synthetic credentials and CRLs to
   several Matter implementations and reports where they disagree with each other or
   with the specification.

Built for the SafeIoT Hackathon 2026, Track 1 (IoT vulnerability detection).

> Disclosure: the SDK, matter.js and ledger findings were reported to the CSA, the affected
> vendor and the matter.js maintainers on 2026-12-13. The tool and its synthetic test cases
> are public; vendor names and vendor-specific ledger data are withheld until 2027-03-13.

## Quick start

```bash
git clone https://github.com/mikemoulder/revokecheck && cd revokecheck
./pipeline_harness/revokecheck/run.sh          # differential harness, offline after fetch, ~80 s
./pipeline_harness/revokecheck/run.sh ledger   # snapshot + audit + replay of the live DCL
```

The harness fetches connectedhomeip and rs-matter at pinned commits, installs pinned
dependencies (including matter.js 0.18.1), runs the self tests and 24 synthetic cases, and
writes a verdict matrix. See the [example matrix](4_analysis_output/revokecheck/example_matrix.md).

## SafeIoT pipeline layout

RevokeCheck follows the four-stage layout of the
[SafeIoT vulnerability pipeline](https://github.com/systemsecurity-uiuc/safeiot-vuln-pipeline),
so it can be added to a fork unchanged:

| Stage | RevokeCheck |
|---|---|
| [1_analysis_object](1_analysis_object/revokecheck/README.md) | The live DCL and its CRLs; implementations at pinned versions |
| [2_preprocess](2_preprocess/revokecheck/README.md) | Pinned environment; content-addressed ledger snapshot |
| [3_security_analysis](3_security_analysis/revokecheck/README.md) | Ledger audit, differential harness, ledger replay |
| [4_analysis_output](4_analysis_output/revokecheck/README.md) | Verdict matrix, findings, summaries |
| [pipeline_harness](pipeline_harness/revokecheck/README.md) | `run.sh`: clean checkout to result |

## Ledger commands

```bash
python3 -m pip install cryptography
python3 -m revokecheck snapshot data/snap-2026-12-13   # read-only network collection
python3 -m revokecheck audit data/snap-2026-12-13      # offline, deterministic
python3 -m revokecheck diff old/findings.json new/findings.json
```

Each finding names its rule, the requirement it comes from, and one of three verdicts:
`confirmed` (decided from saved evidence), `needs_review` (one observation cannot
settle it) or `unverifiable` (the evidence is not available).

## Responsible use

RevokeCheck reads only public ledger records and public CRLs. Every attack case uses a
synthetic test PKI generated locally. It never touches a real vendor's keys or devices.

## Validation

- `python3 -m unittest tests.test_checks tests.test_harness tests.test_history tests.test_audit`: 44 tests, including one that
  requires the auditor to detect the defect behind every harness case.
- `python3 -m harness.evaluate`: on 5 fresh synthetic PKIs the auditor detects 95 of 95
  planted defects with no other medium-or-higher finding.
- `python3 -m harness.crosscheck <snapshot>`: re-derives parsing, encoding, expiry and
  signatures with the OpenSSL command line and lists every disagreement with the auditor.

## AI assistance

This project was built with substantial help from an AI coding assistant (Claude), which
wrote much of the code and documentation under the author's direction. Every result the
project reports was produced by running the code in this repository, and the tests and
cross-checks above exist so that others can verify those results without trusting either of us.

## License

MIT. See [LICENSE](LICENSE).
