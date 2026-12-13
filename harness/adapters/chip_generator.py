"""connectedhomeip credentials/generate_revocation_set.py, run unmodified in its MainNet
REST mode (--use-main-net-http) against the mock DCL.

The only change is the module constant PRODUCTION_NODE_URL_REST, set to the mock's URL
before the CLI runs, so every request follows the same code path it takes against MainNet.
The generated revocation set is what chip-tool consumes through
TestDACRevocationDelegateImpl (--dac-revocation-set-path). `chiptool_is_revoked` is a line
by line port of that delegate's IsEntityRevoked (src/credentials/attestation_verifier/
TestDACRevocationDelegateImpl.cpp at the pinned commit), including its early return when a
matching entry fails cross-validation. It is a port that was read, not chip-tool executed.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import tempfile

from cryptography import x509

from ..pki import skid_hex
from ..verdict import HANG_BUDGET, Observation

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


def _akid_hex(cert: x509.Certificate) -> str:
    return cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier.hex().upper()


def chiptool_is_revoked(entries: list, dac: x509.Certificate) -> bool:
    """Port of TestDACRevocationDelegateImpl::IsEntityRevoked for one certificate."""
    issuer_b64 = base64.b64encode(dac.issuer.public_bytes()).decode()
    akid = _akid_hex(dac)
    serial = _hex(dac.serial_number)
    for entry in entries:
        if entry.get("issuer_name") != issuer_b64:
            continue
        if entry.get("issuer_subject_key_id") != akid:
            continue
        # CrossValidateCert: signer (or delegator) subject and SKID must equal issuer and AKID,
        # otherwise the whole lookup returns false (VerifyOrReturnValue(..., false)).
        signer_b64 = entry.get("crl_signer_delegator") or entry.get("crl_signer_cert", "")
        try:
            signer = x509.load_der_x509_certificate(base64.b64decode(signer_b64))
        except ValueError:
            return False
        if not (skid_hex(signer) == akid and base64.b64encode(signer.subject.public_bytes()).decode() == issuer_b64):
            return False
        if serial in entry.get("revoked_serial_numbers", []):
            return True
    return False


def run(generator: str, pythonpath: str, pki, case, mock) -> Observation:
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "set.json")
        env = dict(os.environ, PYTHONPATH=pythonpath, PYTHONWARNINGS="ignore")
        try:
            r = subprocess.run([sys.executable, "-c", WRAPPER, generator, mock.base, out],
                               capture_output=True, text=True, env=env, timeout=HANG_BUDGET)
        except subprocess.TimeoutExpired:
            return Observation(NAME, case.id, "hang", "hang", "error", f"killed after {HANG_BUDGET} s",
                               {"crl_fetches": sum(1 for p in mock.log if p.startswith("/crl/") and "filler" not in p)})
        entries = json.load(open(out)) if os.path.exists(out) else None
    log = (r.stdout + r.stderr)
    lines = [l for l in log.splitlines() if re.search(r"\b(WARNING|ERROR|CRITICAL)\b|Traceback", l)]
    # attribute log lines to the case point, not to the filler points of C18
    case_lines = [l for l in lines if "Filler" not in l and "filler" not in l]
    if entries is None:
        # No revocation set was written. chip-tool then logs "No revocation data available" and
        # IsEntityRevoked returns false for every certificate, so the consumer admits both DACs.
        crash = next((l for l in reversed(log.splitlines()) if l and not l.startswith(" ")), "")
        return Observation(NAME, case.id, "accepted", "accepted", "error", crash[-300:],
                           {"exit": r.returncode, "crashed": True, "entries_total": None})
    akid = skid_hex(pki.pai)
    mine = [e for e in entries if e.get("issuer_subject_key_id", "").upper() == akid]
    target = pki.pai if case.target == "pai" else pki.dac_revoked
    decision = "revoked" if chiptool_is_revoked(entries, target) else "accepted"
    good = "revoked" if chiptool_is_revoked(entries, pki.dac_good) else "accepted"
    signal = "error" if any("ERROR" in l or "Traceback" in l for l in case_lines) else \
             "warning" if case_lines else "silent"
    return Observation(NAME, case.id, decision, good, signal, "\n".join(case_lines[-4:]),
                       {"exit": r.returncode, "entries_total": len(entries), "entries_for_issuer": len(mine),
                        "crl_fetches": sum(1 for p in mock.log if p.startswith("/crl/") and "filler" not in p)})
