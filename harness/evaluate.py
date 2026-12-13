"""Score the ledger auditor on the harness cases, which have known ground truth.

    python3 -m harness.evaluate --out results/eval

For every case the auditor sees exactly what a consumer would: the point record, the fetch
outcome and the CRL bytes. A case is a true positive when the auditor raises the case's rule,
a false negative when it does not, and any other finding at severity medium or above is a
false positive (on control cases that means any such finding at all). Low and info findings
(plain http, no pinned digest) are hygiene notes and not scored.

Runs several fresh PKIs so the result does not hinge on one set of random keys.
"""
from __future__ import annotations

import argparse
import collections
import json
import pathlib

from cryptography.hazmat.primitives.serialization import Encoding

from revokecheck.checks import RULES, Context, audit_point

from .cases import build
from .pki import Pki

SCORED = {"critical", "high", "medium"}
ROOT = pathlib.Path(__file__).resolve().parent.parent


def audit_case(pki: Pki, case) -> set[str]:
    approved = [{"certs": [{"pemCert": pki.paa.public_bytes(Encoding.PEM).decode(), "isRoot": True}]}]
    ctx = Context(case.points, approved, pki.now)
    point = case.points[0]
    served = {s.path: s for s in case.served}[point["dataURL"]]
    ok = served.body is not None and served.status == 200 and not served.stall
    fetch = {"status": "ok"} if ok else {"status": "http_error", "http": served.status}
    return {f.rule for f in audit_point(point, fetch, served.body if ok else None, ctx)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harness.evaluate")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--out", default="results/eval")
    args = ap.parse_args(argv)
    tp = fn = fp = 0
    rows = collections.OrderedDict()
    for _ in range(args.runs):
        pki = Pki.generate()
        for case in build(pki):
            found = audit_case(pki, case)
            scored = {r for r in found if RULES[r].severity in SCORED}
            hit = case.rule in found if case.rule else None
            extra = sorted(scored - {case.rule})
            tp += bool(hit)
            fn += hit is False
            fp += len(extra)
            row = rows.setdefault(case.id, {"case": case.id, "title": case.title, "rule": case.rule,
                                            "detected": 0, "runs": 0, "extra": collections.Counter()})
            row["runs"] += 1
            row["detected"] += bool(hit)
            row["extra"].update(extra)
    positives = sum(1 for r in rows.values() if r["rule"]) * args.runs
    result = {"runs": args.runs, "cases": len(rows), "planted_defects": positives, "tp": tp, "fn": fn, "fp": fp,
              "recall": tp / positives if positives else None,
              "precision": tp / (tp + fp) if tp + fp else None,
              "rows": [dict(r, extra=dict(r["extra"])) for r in rows.values()]}
    out = ROOT / args.out
    out.mkdir(parents=True, exist_ok=True)
    (out / "auditor_eval.json").write_text(json.dumps(result, indent=1))
    lines = [f"Auditor on planted cases: {args.runs} fresh PKIs x {len(rows)} cases.",
             f"Recall {tp}/{positives}, false positives {fp}, precision {result['precision']:.3f}.", "",
             "| Case | Planted rule | Detected | Other findings (medium+) |", "|---|---|---|---|"]
    for r in result["rows"]:
        det = f"{r['detected']}/{r['runs']}" if r["rule"] else "control"
        lines.append(f"| {r['case']} | {r['rule'] or '-'} | {det} | {', '.join(r['extra']) or '-'} |")
    (out / "auditor_eval.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines[:2]))
    for r in result["rows"]:
        if r["extra"] or (r["rule"] and r["detected"] < r["runs"]):
            print("  ", r["case"], r["rule"], r["detected"], r["extra"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
