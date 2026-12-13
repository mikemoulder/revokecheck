# RevokeCheck: Pipeline Harness

RevokeCheck tests whether Matter device-attestation revocation protects anyone. When a
device's attestation key leaks, the vendor revokes it through a CRL listed in the Distributed
Compliance Ledger, and commissioners are supposed to refuse the device. RevokeCheck checks both
halves: whether the ledger's revocation data is usable, and whether implementations use it
correctly.

## Flow

| Stage | What happens |
|---|---|
| [1: Analysis object](../../1_analysis_object/revokecheck/README.md) | The live DCL and its CRLs; connectedhomeip, matter.js and rs-matter at pinned versions |
| [2: Preprocess](../../2_preprocess/revokecheck/README.md) | Pinned dependencies; a content-addressed snapshot of the ledger (ledger mode) |
| [3: Security analysis](../../3_security_analysis/revokecheck/README.md) | Ledger audit (25 rules) and history, differential harness (24 synthetic cases), ledger replay |
| [4: Analysis output](../../4_analysis_output/revokecheck/README.md) | Verdict matrix and disagreements; ledger findings and summary |

## Prerequisites

- Python 3.10+ with pip, and git
- Node.js 20+ and npm for the matter.js adapter (skipped if absent)
- Network access for stage 1 and for `ledger` mode. The default mode is offline after stage 1.

## Running

From the repository root:

```bash
./pipeline_harness/revokecheck/run.sh                 # differential harness, about 80 s
./pipeline_harness/revokecheck/run.sh ledger          # live ledger: snapshot, audit, replay
./pipeline_harness/revokecheck/run.sh replay <dir>    # replay a saved snapshot offline
./pipeline_harness/revokecheck/run.sh monitor <dir>   # add a snapshot to <dir>, audit, history
```

`monitor` is meant for a scheduler, for example a daily cron entry. Over time it confirms
persistent fetch failures and flags CRLs whose number or `thisUpdate` goes backwards, which
a single snapshot cannot show.

The default run fetches the pinned implementations, installs dependencies, runs the 41 self
tests, and writes the matrix to `4_analysis_output/revokecheck/last_run/harness/matrix.md`.
Every synthetic certificate uses test vendor ID 0xFFF1. Ledger mode only reads public data,
with 8 parallel connections and retries.
