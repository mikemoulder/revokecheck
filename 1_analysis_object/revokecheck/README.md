# RevokeCheck: Analysis Object

RevokeCheck analyses Matter device-attestation revocation from two sides, so it has two
kinds of analysis object.

**The Distributed Compliance Ledger (DCL) MainNet** and the CRLs it points to: every
revocation distribution point (`/dcl/pki/revocation-points`), the approved PAA certificates,
and the CRL file behind each point's `dataURL`. These are public and change daily, so they are
not checked in. Stage 2 collects them into a content-addressed snapshot that later stages
read offline.

**Implementations that consume revocation data**, pinned to the commits our results were
produced with (`pins.env`):

| Implementation | What is analysed | Pin |
|---|---|---|
| connectedhomeip | `credentials/generate_revocation_set.py`, which builds the revocation set chip-tool loads, and `src/credentials/attestation_verifier/TestDACRevocationDelegateImpl.cpp`, the chip-tool lookup the harness ports | `3e201930b301` (2026-12-13) |
| matter.js | `DclCertificateService.isRevoked`, called by `DeviceAttestationValidator` | `@matter/protocol` 0.18.1, pinned in `harness/node/package-lock.json` |
| rs-matter | `rs-matter-onboard`, the commissioner's attestation step | `8d63df8e46c7` (2026-12-11) |

`fetch.sh` sparse-clones the two git objects into `objects/` (gitignored, about 20 MB) in a
few seconds. matter.js is installed from npm in stage 2.

The differential harness also generates its own analysis object for each run: a synthetic
PAA, PAI and DACs under the Matter test vendor ID 0xFFF1. No real vendor key or device is ever
used.
