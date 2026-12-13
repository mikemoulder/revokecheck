"""Command line: python -m revokecheck {snapshot,audit,diff,history}"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import sys

from . import audit, history, snapshot


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="revokecheck")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("snapshot", help="collect DCL records and every CRL into a directory")
    s.add_argument("out")
    s.add_argument("--dcl", default=None, help="DCL REST base URL (default: MainNet observer)")
    s.add_argument("--workers", type=int, default=8)
    s.add_argument("--no-compliance", action="store_true", help="skip compliance-info (impact numbers)")

    a = sub.add_parser("audit", help="audit a snapshot offline")
    a.add_argument("snapshot")
    a.add_argument("--now", help="judge freshness at this ISO time instead of the snapshot time")
    a.add_argument("--out", help="directory for findings.json and summary.md (default: the snapshot)")
    a.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"], default="never")

    d = sub.add_parser("diff", help="compare two findings.json files")
    d.add_argument("old")
    d.add_argument("new")

    h = sub.add_parser("history", help="findings that need several snapshots (persistence, rollback)")
    h.add_argument("snapshots", nargs="+")
    h.add_argument("--min-failures", type=int, default=3, help="failed fetches in a row to confirm (default 3)")
    h.add_argument("--min-span-hours", type=float, default=24, help="hours those failures must span (default 24)")
    h.add_argument("--out", help="directory for history.json and history.md")

    args = ap.parse_args(argv)
    if args.cmd == "history":
        rep = history.analyse(args.snapshots, args.min_failures, dt.timedelta(hours=args.min_span_hours))
        md = history.to_markdown(rep)
        if args.out:
            out = pathlib.Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / "history.json").write_text(json.dumps(rep, indent=1))
            (out / "history.md").write_text(md)
        print(md)
        return 0
    if args.cmd == "snapshot":
        out = snapshot.take(args.out, args.dcl, args.workers, not args.no_compliance)
        print(json.dumps(json.loads((out / "meta.json").read_text()), indent=1))
        return 0
    if args.cmd == "audit":
        now = dt.datetime.fromisoformat(args.now) if args.now else None
        rep = audit.run(args.snapshot, now)
        out = pathlib.Path(args.out or args.snapshot)
        out.mkdir(parents=True, exist_ok=True)
        (out / "findings.json").write_text(json.dumps(rep, indent=1))
        md = audit.to_markdown(rep)
        (out / "summary.md").write_text(md)
        print(md)
        if args.fail_on != "never":
            order = audit.SEV_ORDER
            limit = order.index(args.fail_on)
            if any(order.index(f["severity"]) <= limit and f["verdict"] == "confirmed" for f in rep["findings"]):
                return 1
        return 0
    if args.cmd == "diff":
        res = audit.diff(json.loads(pathlib.Path(args.old).read_text()), json.loads(pathlib.Path(args.new).read_text()))
        print(json.dumps({"new": len(res["new"]), "resolved": len(res["resolved"]), "persisting": res["persisting"]}))
        for f in res["new"]:
            print("NEW", f["rule"], f["point"], f["message"])
        for f in res["resolved"]:
            print("RESOLVED", f["rule"], f["point"])
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
