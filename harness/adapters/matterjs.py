"""matter.js DclCertificateService.isRevoked, the check DeviceAttestationValidator runs for
the DAC and the PAI (validator step 5; it throws CertificateRevoked when this returns true).

Runs harness/node/probe.mjs against the mock DCL. The service fetches the revocation points
for the PAI's key identifier, downloads and authenticates the CRL itself, and answers.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile

from ..pki import GOOD_SERIAL, der, skid_hex
from ..verdict import HANG_BUDGET, Observation

NAME = "matter.js"


def _hex(serial: int) -> str:
    h = f"{serial:02X}"
    return h if len(h) % 2 == 0 else "0" + h


def _decision(v) -> str:
    return "revoked" if v is True else "accepted" if v is False else "error"


def run(node_dir: str, pki, case, mock) -> Observation:
    target = pki.pai if case.target == "pai" else pki.dac_revoked
    payload = {
        "base": mock.base,
        "paaDerHex": der(pki.paa).hex(),
        "akid": skid_hex(pki.paa if case.target == "pai" else pki.pai),
        "issuerDnHex": target.issuer.public_bytes().hex().upper(),
        "revokedSerial": _hex(target.serial_number),
        "goodSerial": _hex(GOOD_SERIAL),
        "goodAkid": skid_hex(pki.pai),
        "goodIssuerDnHex": pki.dac_good.issuer.public_bytes().hex().upper(),
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(payload, f)
        path = f.name
    try:
        r = subprocess.run(["node", os.path.join(node_dir, "probe.mjs"), path], capture_output=True,
                           text=True, cwd=node_dir, timeout=HANG_BUDGET)
    except subprocess.TimeoutExpired:
        return Observation(NAME, case.id, "hang", "hang", "error", f"killed after {HANG_BUDGET} s",
                           {"crl_fetches": sum(1 for p in mock.log if p.startswith("/crl/"))})
    finally:
        os.unlink(path)
    out = r.stdout.splitlines()
    res_line = next((l for l in reversed(out) if l.startswith("RESULT ")), None)
    if res_line is None:
        return Observation(NAME, case.id, "error", "error", "error", (r.stderr or r.stdout)[-400:], {"exit": r.returncode})
    res = json.loads(res_line[7:])
    logs = [l for l in out if not l.startswith("RESULT ")]
    flagged = [l for l in logs if re.search(r"\b(WARN|ERROR|NOTICE)\b", l) and re.search(r"(?i)crl|revoc|distribution", l)]
    signal = "error" if any(re.search(r"\bERROR\b", l) for l in flagged) else "warning" if flagged else "silent"
    return Observation(NAME, case.id, _decision(res["revoked"]), _decision(res["good"]), signal,
                       "\n".join(flagged[-3:])[:600],
                       {"exit": r.returncode, "errors": res.get("errors"),
                        "crl_fetches": sum(1 for p in mock.log if p.startswith("/crl/") and "filler" not in p),
                        "dcl_requests": [p for p in mock.log if p.startswith("/dcl/")][:6]})
