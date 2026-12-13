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

> Status: early development. Findings are under coordinated disclosure and are not
> published here yet.

## Usage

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

## License

MIT. See [LICENSE](LICENSE).
