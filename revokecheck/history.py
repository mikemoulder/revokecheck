"""Findings that need more than one snapshot.

    python3 -m revokecheck history data/snap-A data/snap-B [data/snap-C ...] [--out DIR]

One snapshot can only say a CRL was unreachable once, which may be a transient outage, so the
auditor reports it as needs_review. A sequence of snapshots can confirm it, and can see what
a single CRL never shows: whether a list moves backwards. RFC 5280 5.2.3 requires the CRL
number to increase monotonically for a given issuer and scope, so a lower number, an earlier
thisUpdate, or different content under the same number means a consumer is being (or could
be) served an older list. A serial that disappears from a later list is legitimate only in
narrow cases (removeFromCRL, or the certificate expired), so it is surfaced for review.

Every observation is read from the snapshot's own saved bytes, so history is as reproducible
as the audit.
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import json
import pathlib

from cryptography import x509

from .checks import load_crl, point_id

HISTORY_RULES = {
    "RC-UNREACHABLE": ("high", "matter-6.2.4.1 step 6", "CRL could not be fetched from its DCL URL"),
    "RC-CRLNUM-REGRESS": ("high", "rfc5280 5.2.3", "CRL number went backwards between snapshots"),
    "RC-THISUPDATE-REGRESS": ("high", "rfc5280 5.1.2.4", "CRL thisUpdate went backwards between snapshots"),
    "RC-CRLNUM-REUSE": ("medium", "rfc5280 5.2.3", "Different CRL content was served under the same CRL number"),
    "RC-UNREVOKED": ("medium", "rfc5280 5.3.1", "A serial listed earlier is missing from a later CRL"),
}


@dataclasses.dataclass
class Obs:
    at: dt.datetime
    fetched: bool
    http: int | None
    sha256: str | None
    this_update: dt.datetime | None = None
    next_update: dt.datetime | None = None
    crl_number: int | None = None
    serials: frozenset = frozenset()
    tbs: str | None = None          # hash of the signed content: ECDSA re-signing changes the
                                    # file bytes but not this, and is not a new CRL


def observe(snapshot: str | pathlib.Path) -> tuple[dt.datetime, dict[str, Obs]]:
    snap = pathlib.Path(snapshot)
    meta = json.loads((snap / "meta.json").read_text())
    at = dt.datetime.fromisoformat(meta["finished_at"])
    points = json.loads((snap / "dcl/revocation_points.json").read_text())
    fetches = {r["url"]: r for r in json.loads((snap / "fetch.json").read_text())}
    out = {}
    for p in points:
        f = fetches.get(p.get("dataURL"), {})
        o = Obs(at, f.get("status") == "ok", f.get("http"), f.get("sha256"))
        path = snap / "crl" / f"{f.get('sha256')}.crl"
        if o.fetched and path.exists():
            try:
                crl = load_crl(path.read_bytes())
                o.this_update, o.next_update = crl.last_update_utc, crl.next_update_utc
                try:
                    o.crl_number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
                except x509.ExtensionNotFound:
                    pass
                o.serials = frozenset(r.serial_number for r in crl)
                o.tbs = hashlib.sha256(crl.tbs_certlist_bytes).hexdigest()
            except ValueError:
                pass
        out[point_id(p)] = o
    return at, out


def analyse(snapshots: list, min_failures: int = 3, min_span: dt.timedelta = dt.timedelta(hours=24)) -> dict:
    series = sorted((observe(s) + (str(s),) for s in snapshots), key=lambda x: x[0])
    names = [name for _, _, name in series]
    timeline: dict[str, list[Obs]] = {}
    for _, obs, _ in series:
        for pid, o in obs.items():
            timeline.setdefault(pid, []).append(o)

    findings = []

    def add(rule, pid, verdict, message, **evidence):
        sev, src, title = HISTORY_RULES[rule]
        findings.append({"rule": rule, "severity": sev, "source": src, "title": title, "verdict": verdict,
                         "point": pid, "message": message, "evidence": evidence})

    versions = {}
    for pid, obs in timeline.items():
        # persistent fetch failure: the trailing run of failures
        run = []
        for o in reversed(obs):
            if o.fetched:
                break
            run.append(o)
        if run:
            span = run[0].at - run[-1].at
            confirmed = len(run) >= min_failures and span >= min_span
            add("RC-UNREACHABLE", pid, "confirmed" if confirmed else "needs_review",
                f"failed in the last {len(run)} snapshot(s) over {span}",
                http=[o.http for o in reversed(run)], since=run[-1].at.isoformat())

        good = [o for o in obs if o.fetched and o.this_update is not None]
        versions[pid] = len({o.tbs for o in good})
        for prev, cur in zip(good, good[1:]):
            if prev.tbs == cur.tbs:
                continue
            ev = dict(earlier=prev.at.isoformat(), later=cur.at.isoformat())
            if prev.crl_number is not None and cur.crl_number is not None:
                if cur.crl_number < prev.crl_number:
                    add("RC-CRLNUM-REGRESS", pid, "confirmed",
                        f"CRL number {prev.crl_number} then {cur.crl_number}", **ev)
                elif cur.crl_number == prev.crl_number:
                    add("RC-CRLNUM-REUSE", pid, "confirmed",
                        f"CRL number {cur.crl_number} for two different files", **ev)
            if cur.this_update < prev.this_update:
                add("RC-THISUPDATE-REGRESS", pid, "confirmed",
                    f"thisUpdate {prev.this_update.isoformat()} then {cur.this_update.isoformat()}", **ev)
            gone = prev.serials - cur.serials
            if gone:
                add("RC-UNREVOKED", pid, "needs_review", f"{len(gone)} serial(s) no longer listed",
                    serials=[f"{s:X}" for s in sorted(gone)][:20], **ev)

    changed = sum(1 for v in versions.values() if v > 1)
    return {
        "snapshots": names,
        "span": str(series[-1][0] - series[0][0]) if series else "0",
        "points_seen": len(timeline),
        "points_with_new_crl": changed,
        "findings": findings,
        "by_rule": {r: sum(1 for f in findings if f["rule"] == r and f["verdict"] == "confirmed") for r in HISTORY_RULES},
    }


def to_markdown(rep: dict) -> str:
    lines = [f"# Ledger history: {len(rep['snapshots'])} snapshots over {rep['span']}", "",
             f"{rep['points_seen']} points seen; {rep['points_with_new_crl']} served a new CRL during the window.", "",
             "| Rule | Confirmed | Needs review |", "|---|---|---|"]
    for r in HISTORY_RULES:
        c = sum(1 for f in rep["findings"] if f["rule"] == r and f["verdict"] == "confirmed")
        n = sum(1 for f in rep["findings"] if f["rule"] == r and f["verdict"] == "needs_review")
        lines.append(f"| {r} | {c} | {n} |")
    return "\n".join(lines) + "\n"
