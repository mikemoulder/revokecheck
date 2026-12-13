"""One observation of one implementation on one case, and how it is graded."""
from __future__ import annotations

import dataclasses

# Wall-clock budget per implementation run. A Matter commissioner holds the device's fail-safe
# timer open while it verifies attestation (60 s default in rs-matter and chip-tool), so a run
# that has not answered in twice that has stalled commissioning.
HANG_BUDGET = 120


@dataclasses.dataclass
class Observation:
    impl: str
    case: str
    decision: str          # revoked | accepted | error | hang   (fate of the revoked DAC)
    good_decision: str     # same, for the never-revoked DAC (false-revocation check)
    signal: str            # silent | warning | error     (did the implementation flag the CRL?)
    signal_text: str = ""
    detail: dict = dataclasses.field(default_factory=dict)


def grade(obs: Observation, usable: bool | None, listed: bool) -> tuple[str, str]:
    """Return (grade, reason).

    PASS   matches the specification
    WEAK   no invalid data was used, but the revoked DAC is admitted without any warning
    FAIL   used a CRL it must reject, missed a valid revocation, or revoked the good DAC
    INFO   the specification leaves this case open
    """
    if obs.decision == "hang":
        return ("INFO" if usable is None else "FAIL"), f"no answer within {HANG_BUDGET} s"
    if obs.decision == "error" and obs.good_decision == "error":
        return "INFO", "implementation errored on both DACs"
    if obs.good_decision == "revoked":
        return "FAIL", "revoked a DAC that no CRL lists"
    if usable is None:
        return "INFO", f"unspecified case: revoked DAC {obs.decision}, signal {obs.signal}"
    if usable:
        want = "revoked" if listed else "accepted"
        if obs.decision == want:
            return "PASS", f"used the valid CRL: revoked DAC {obs.decision}"
        return "FAIL", f"valid CRL not honoured: revoked DAC {obs.decision}, expected {want}"
    # CRL must be rejected
    if listed and obs.decision == "revoked":
        return "FAIL", "used a CRL it must reject (the DAC it lists was revoked)"
    if obs.decision in ("revoked", "error"):
        return "PASS", f"failed closed ({obs.decision})"
    if obs.signal == "silent":
        return "WEAK", "rejected or ignored the CRL silently; revoked DAC admitted with no warning"
    return "PASS", f"did not use the CRL and flagged it ({obs.signal})"
