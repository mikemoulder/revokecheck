"""rs-matter: a structural check, not a case replay.

rs-matter's commissioner (rs-matter-onboard) documents device attestation verification as
deferred: `verify_device_attestation` returns Ok only when `allow_test_attestation` is set
and fails otherwise, so revocation is never consulted. This adapter confirms that this is
still true at a given checkout, so the report states it per commit instead of from memory.
It reads source; it does not build or run rs-matter.
"""
from __future__ import annotations

import pathlib
import re
import subprocess

NAME = "rs-matter"


def inspect(repo: str) -> dict:
    root = pathlib.Path(repo)
    lib = root / "rs-matter-onboard/src/lib.rs"
    src = lib.read_text()
    m = re.search(r"async fn verify_device_attestation\(&self, opts: &CommissionOptions\)[^{]*\{(.*?)\n    \}", src, re.S)
    body = re.sub(r"\s+", " ", m.group(1)).strip() if m else ""
    placeholder = body == "if opts.allow_test_attestation { return Ok(()); } Err(ErrorCode::Failure.into())"
    crl_files = sorted(str(p.relative_to(root)) for p in root.rglob("*.rs")
                       if "target" not in p.parts and re.search(r"(?i)\bcrl\b|revocation", p.read_text(errors="ignore")))
    default_false = "allow_test_attestation: false" in src
    try:
        commit = subprocess.run(["git", "-C", repo, "log", "-1", "--format=%H %cs"], capture_output=True,
                                text=True).stdout.strip()
    except OSError:
        commit = "unknown"
    return {
        "impl": NAME,
        "commit": commit,
        "attestation_is_placeholder": placeholder,
        "default_fails_closed": default_false,
        "files_mentioning_crl_or_revocation": crl_files,
        "verdict": ("not applicable: device attestation is not implemented, so no CRL is ever consulted; "
                    "the default fails closed and the test flag accepts any device") if placeholder and default_false
                   else "changed: re-examine verify_device_attestation",
        "body": body,
    }
