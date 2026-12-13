# RevokeCheck: Preprocess

`setup.sh` prepares the environment. It installs the Python packages for RevokeCheck and for
the SDK generator into `pylib/`, pinned in `requirements.txt` (cryptography 46.0.5, and the
click and requests versions the generator was run with). It also installs the pinned matter.js
packages into `harness/node/node_modules`. Everything stays inside the checkout, temporary
build files included, so it works on machines with a small shared `/tmp`.

Collecting the ledger is also a preprocessing step:
`python3 -m revokecheck snapshot <dir>` downloads every revocation point, every approved
certificate and every CRL, with 8 workers and retries, in about four minutes. It writes them as:

| Path | Content |
|---|---|
| `dcl/*.json` | The ledger records as served by the REST observer |
| `crl/<sha256>.crl` | Each CRL's raw bytes, content-addressed |
| `fetch.json` | Per URL: status, HTTP code, size, hash, Last-Modified, timing |
| `meta.json` | Start and finish time and counts. The audit judges freshness at the finish time, so re-running it gives the same answer |

The harness runs this step only in `ledger` mode, because it is the one step that uses the
network. It only reads public data.
