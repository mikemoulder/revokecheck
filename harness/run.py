"""Run the case matrix against the selected implementations and write the verdict matrix.

    python3 -m harness.run --impl chip-generator --impl matterjs --out results/harness
"""
from __future__ import annotations

import argparse
import collections
import dataclasses
import datetime as dt
import json
import os
import pathlib
import time

from . import cases as cases_mod
from .mockdcl import MockDcl, World
from .pki import Pki
from .verdict import grade

ROOT = pathlib.Path(__file__).resolve().parent.parent


def adapters(args):
    out = {}
    if "chip-generator" in args.impl:
        from .adapters import chip_generator
        out[chip_generator.NAME] = lambda pki, case, mock: chip_generator.run(
            args.chip_generator, args.chip_pythonpath, pki, case, mock)
    if "matterjs" in args.impl:
        from .adapters import matterjs
        out[matterjs.NAME] = lambda pki, case, mock: matterjs.run(args.matterjs_dir, pki, case, mock)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harness.run")
    ap.add_argument("--impl", action="append", required=True, choices=["chip-generator", "matterjs"])
    ap.add_argument("--case", action="append", help="run only these case ids")
    ap.add_argument("--out", default="results/harness")
    ap.add_argument("--chip-generator", default=str(ROOT / ".work/chip/credentials/generate_revocation_set.py"))
    ap.add_argument("--chip-pythonpath", default=str(ROOT / ".work/pylib"))
    ap.add_argument("--matterjs-dir", default=str(ROOT / "harness/node"))
    args = ap.parse_args(argv)

    pki = Pki.generate()
    all_cases = cases_mod.build(pki)
    if args.case:
        all_cases = [c for c in all_cases if c.id in args.case]
    runners = adapters(args)
    rows = []
    for impl, fn in runners.items():
        for case in all_cases:
            t0 = time.monotonic()
            with MockDcl(World(pki, case)) as mock:
                obs = fn(pki, case, mock)
            g, why = grade(obs, case.usable, case.listed)
            rows.append({"impl": impl, "case": case.id, "title": case.title, "rule": case.rule,
                         "expected": case.expected, "grade": g, "reason": why,
                         "seconds": round(time.monotonic() - t0, 2), **dataclasses.asdict(obs)})
            print(f"{impl:15} {case.id} {g:4} {obs.decision:8} {obs.signal:7} {case.title}")

    out = ROOT / args.out
    out.mkdir(parents=True, exist_ok=True)
    meta = {"generated_at": dt.datetime.now(dt.timezone.utc).isoformat(), "pki_now": pki.now.isoformat(),
            "impls": list(runners), "cases": len(all_cases)}
    (out / "matrix.json").write_text(json.dumps({"meta": meta, "rows": rows}, indent=1))
    (out / "matrix.md").write_text(to_markdown(rows, all_cases, list(runners)))
    tally = collections.Counter((r["impl"], r["grade"]) for r in rows)
    print(json.dumps({f"{i}:{g}": n for (i, g), n in sorted(tally.items())}))
    return 0


def to_markdown(rows, cases, impls) -> str:
    by = {(r["impl"], r["case"]): r for r in rows}
    head = "| Case | Defect | Expected | " + " | ".join(impls) + " |"
    lines = [head, "|" + "---|" * (3 + len(impls))]
    for c in cases:
        cells = []
        for i in impls:
            r = by.get((i, c.id))
            cells.append(f"**{r['grade']}** {r['decision']}, {r['signal']}" if r else "")
        lines.append(f"| {c.id} | {c.title} | {c.expected} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
