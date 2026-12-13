# RevokeCheck: Security Analysis

Two analyses share one defect vocabulary (rule IDs such as `RC-EXPIRED`), and a test enforces
that they agree.

**Ledger audit** (`revokecheck/checks.py`, `revokecheck/audit.py`). Each revocation point in a
snapshot is checked against the steps of the Matter revocation-set algorithm (Core spec
6.2.4.1 as cited by the SDK) and against RFC 5280 6.3 CRL validation. The algorithm's own
reference script leaves that RFC check as a TODO. There are 24 rules. Each finding carries one of
three verdicts: `confirmed`, `needs_review` (for example one failed fetch, which may be
transient) or `unverifiable` (no approved PAA to anchor it). Impact is joined from the
ledger's compliance records: certified models per vendor.

**Differential harness** (`harness/`). It builds a synthetic PKI and 24 cases, each a
small DCL world with ground truth stated as two facts: must the CRL be used, and does it list
the revoked DAC. A local HTTP server reproduces the DCL observer, including its 100-record
pages, and each implementation runs against it unmodified:

- connectedhomeip generator in its MainNet REST mode. The verdict comes from a line-by-line
  port of chip-tool's `IsEntityRevoked`. A generator crash means chip-tool has no data and
  admits every device.
- matter.js `DclCertificateService.isRevoked` over real HTTP, set up as in its own tests.
- rs-matter: a structural check that its commissioner still has no attestation verification.

Each case is graded PASS, WEAK (invalid data ignored but the revoked device admitted with no
warning), FAIL or INFO (the specification leaves it open). The report lists every case where
implementations disagree.

**Ledger replay** (`harness/replay.py`) serves a real snapshot through the same mock and
runs the SDK generator over the whole ledger offline. It joins each point's fate with the
audit's findings.

Commands: `python3 -m revokecheck audit <snapshot>`, `python3 -m harness.run --impl
chip-generator --impl matterjs`, `python3 -m harness.replay <snapshot>`.
