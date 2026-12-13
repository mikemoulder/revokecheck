"""connectedhomeip credentials/generate_revocation_set.py, run unmodified in its MainNet
REST mode (--use-main-net-http) against the mock DCL.

The only change is the module constant PRODUCTION_NODE_URL_REST, set to the mock's URL
before the CLI runs, so every request follows the same code path it takes against MainNet.
The generated revocation set is what chip-tool's TestDACRevocationDelegateImpl consumes:
a DAC is refused iff its serial appears under its issuer's entry, so the verdict is read
straight from the set.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile

from ..pki import GOOD_SERIAL, REVOKED_SERIAL, skid_hex
from ..verdict import Observation

NAME = "chip-generator"

WRAPPER = r"""
import importlib.util, sys
gen, base, out = sys.argv[1:4]
spec = importlib.util.spec_from_file_location("generate_revocation_set", gen)
m = importlib.util.module_from_spec(spec)
sys.modules["generate_revocation_set"] = m
spec.loader.exec_module(m)
m.PRODUCTION_NODE_URL_REST = base
m.cli(["from-dcl", "--use-main-net-http", "--output", out, "--log-level", "INFO"], standalone_mode=False)
"""


def _hex(serial: int) -> str:
    h = f"{serial:02X}"
    return h if len(h) % 2 == 0 else "0" + h


def run(generator: str, pythonpath: str, pki, case, mock) -> Observation:
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "set.json")
        env = dict(os.environ, PYTHONPATH=pythonpath, PYTHONWARNINGS="ignore")
        r = subprocess.run([sys.executable, "-c", WRAPPER, generator, mock.base, out],
                           capture_output=True, text=True, env=env, timeout=600)
        entries = json.load(open(out)) if os.path.exists(out) else None
    log = (r.stdout + r.stderr)
    lines = [l for l in log.splitlines() if re.search(r"\b(WARNING|ERROR|CRITICAL)\b|Traceback", l)]
    # attribute log lines to the case point, not to the filler points of C18
    case_lines = [l for l in lines if "Filler" not in l and "filler" not in l]
    if entries is None:
        return Observation(NAME, case.id, "error", "error", "error", "\n".join(lines[-5:]),
                           {"exit": r.returncode})
    akid = skid_hex(pki.pai)
    mine = [e for e in entries if e.get("issuer_subject_key_id", "").upper() == akid]
    serials = {s.upper() for e in mine for s in e.get("revoked_serial_numbers", [])}
    decision = "revoked" if _hex(REVOKED_SERIAL) in serials else "accepted"
    good = "revoked" if _hex(GOOD_SERIAL) in serials else "accepted"
    signal = "error" if any("ERROR" in l or "Traceback" in l for l in case_lines) else \
             "warning" if case_lines else "silent"
    return Observation(NAME, case.id, decision, good, signal, "\n".join(case_lines[-4:]),
                       {"exit": r.returncode, "entries_total": len(entries), "entries_for_issuer": len(mine),
                        "crl_fetches": sum(1 for p in mock.log if p.startswith("/crl/") and "filler" not in p)})
