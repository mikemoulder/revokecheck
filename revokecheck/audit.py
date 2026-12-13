"""Audit a snapshot directory offline and write findings.json + summary.md."""
from __future__ import annotations

import collections
import datetime as dt
import json
import pathlib

from .checks import RULES, Context, audit_point, point_id

SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _load(snap: pathlib.Path, name: str, default=None):
    f = snap / "dcl" / f"{name}.json"
    return json.loads(f.read_text()) if f.exists() else default


def run(snapshot: str | pathlib.Path, now: dt.datetime | None = None) -> dict:
    snap = pathlib.Path(snapshot)
    meta = json.loads((snap / "meta.json").read_text())
    if now is None:  # deterministic: judge freshness at the time the snapshot was taken
        now = dt.datetime.fromisoformat(meta["finished_at"])
    points = _load(snap, "revocation_points", [])
    ctx = Context(points, _load(snap, "approved_certificates", []), now)
    fetches = {r["url"]: r for r in json.loads((snap / "fetch.json").read_text())}

    findings = []
    for p in points:
        f = fetches.get(p.get("dataURL"))
        data = None
        if f and f.get("sha256"):
            path = snap / "crl" / f"{f['sha256']}.crl"
            data = path.read_bytes() if path.exists() else None
        findings += [x.as_dict() for x in audit_point(p, f, data, ctx)]

    # impact: certified products whose attestation chain falls under each failing point
    compliance = _load(snap, "compliance_info", []) or []
    vendors = {v["vendorID"]: v.get("vendorName") for v in (_load(snap, "vendors", []) or [])}
    models_by_vid: dict[int, set] = collections.defaultdict(set)
    for c in compliance:
        models_by_vid[c["vid"]].add((c["vid"], c["pid"]))

    report = {
        "meta": meta, "judged_at": now.isoformat(),
        "totals": {"points": len(points), "findings": len(findings)},
        "findings": findings,
    }
    report["summary"] = summarize(points, findings, models_by_vid, vendors)
    return report


def summarize(points, findings, models_by_vid, vendors) -> dict:
    by_rule = collections.Counter((f["rule"], f["verdict"]) for f in findings)
    points_with = collections.defaultdict(set)
    for f in findings:
        points_with[f["rule"]].add(f["point"])
    # a point "fails" if any finding at high/critical would make a spec-following consumer drop or misuse it
    failing_rules = {r.id for r in RULES.values() if r.severity in ("critical", "high") and r.id not in ("RC-HTTP",)}
    failing_points = {f["point"] for f in findings if f["rule"] in failing_rules}
    # confirmed if any failing finding on the point is confirmed; otherwise it awaits manual review
    confirmed_points = {f["point"] for f in findings if f["rule"] in failing_rules and f["verdict"] == "confirmed"}
    vid_of = {point_id(p): p.get("vid") for p in points}
    vids = collections.Counter(vid_of[pt] for pt in failing_points)
    return {
        "points": len(points),
        "points_failing_high": len(failing_points),
        "points_failing_high_by_verdict": {
            "confirmed": len(confirmed_points),
            "needs_review": len(failing_points - confirmed_points),
        },
        "by_rule": [
            {"rule": r, "verdict": v, "count": n, "points": len(points_with[r]),
             "severity": RULES[r].severity, "title": RULES[r].title}
            for (r, v), n in sorted(by_rule.items(), key=lambda kv: (SEV_ORDER.index(RULES[kv[0][0]].severity), -kv[1]))
        ],
        "failing_by_vendor": [
            {"vid": vid, "vendor": vendors.get(vid), "failing_points": n,
             "certified_models": len(models_by_vid.get(vid, ()))}
            for vid, n in sorted(vids.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
    }


def to_markdown(report: dict) -> str:
    s, m = report["summary"], report["meta"]
    lines = [
        "# RevokeCheck ledger audit", "",
        f"- Snapshot: {m['started_at']} → {m['finished_at']} from `{m['dcl']}`",
        f"- Judged at: {report['judged_at']}",
        f"- Revocation points: {s['points']}; CRL URLs fetched: {m['crl_fetched']}/{m['crl_urls']}",
        f"- Points with a high/critical finding: **{s['points_failing_high']}** of {s['points']}"
        f" ({s['points_failing_high_by_verdict']['confirmed']} confirmed,"
        f" {s['points_failing_high_by_verdict']['needs_review']} needing manual review)", "",
        "| Rule | Severity | Verdict | Points | Title |", "|---|---|---|---|---|",
    ]
    for r in s["by_rule"]:
        lines.append(f"| {r['rule']} | {r['severity']} | {r['verdict']} | {r['points']} | {r['title']} |")
    lines += ["", "## Vendors with failing points", "", "| VID | Vendor | Failing points | Certified models |", "|---|---|---|---|"]
    for v in s["failing_by_vendor"]:
        lines.append(f"| {v['vid']:#06x} | {v['vendor']} | {v['failing_points']} | {v['certified_models']} |")
    return "\n".join(lines) + "\n"


def diff(old: dict, new: dict) -> dict:
    key = lambda f: (f["rule"], f["point"])
    a, b = {key(f): f for f in old["findings"]}, {key(f): f for f in new["findings"]}
    return {
        "new": [b[k] for k in b.keys() - a.keys()],
        "resolved": [a[k] for k in a.keys() - b.keys()],
        "persisting": len(a.keys() & b.keys()),
    }
