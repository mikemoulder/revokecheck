# RevokeCheck: Analysis Output

A harness run writes a verdict matrix: for each case and implementation, the grade, what
happened to the revoked device, and whether the implementation flagged the CRL. The report
ends with every case where implementations disagree. A ledger run writes `findings.json` (one
finding per rule per point, with verdict and evidence) and `summary.md` (totals by rule,
vendors affected, certified models affected).

## Committed example

| File | What it is |
|---|---|
| [`example_matrix.md`](example_matrix.md) | The verdict matrix of a full harness run: 24 cases against the connectedhomeip generator and matter.js, plus the rs-matter structural result |
| `example_matrix.json` | The same run with every observation, log excerpt and timing |
| `example_run.log` | Console output of `./pipeline_harness/revokecheck/run.sh` |

What it shows: the SDK generator used CRLs that are expired, future-dated, missing nextUpdate,
signed by another key, from a foreign issuer, with an unknown critical extension or with a
digest mismatch, all without a warning. It lost every revocation point after the ledger's first
page and every delegated CRL signer. matter.js rejected all of those except the three time-based
ones, which it also used silently.

The ledger example (a snapshot audit naming vendors) is withheld until coordinated disclosure
completes. Runs through the harness write to `last_run/`, which is gitignored.
