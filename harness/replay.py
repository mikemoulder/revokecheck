"""Replay a RevokeCheck snapshot of the real ledger through the SDK revocation-set generator.

    python3 -m harness.replay data/snap-2026-12-13 --out results/replay

Offline: the mock serves the snapshot's own records and CRL bytes, nothing is fetched.
The generator runs unmodified, twice:
  deployed        MainNet's default page of 100 records, which is what the script gets today
  counterfactual  every record on one page, i.e. with the pagination defect fixed
  counterfactual_without_delegated
                  the same, minus the points whose CRL is signed by a delegated signer (CRL AKID is
                  not the point's issuer key ID): those crash the generator at step 7b, so this is
                  the only way to see what it would do with the rest of the ledger
Each point's fate (entry produced or dropped) is joined with the ledger auditor's findings
for the same point, so the report says which defects the generator caught, which it let
into the revocation set, and which valid points it lost.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

from .adapters.chip_generator import WRAPPER
from .mockdcl import MockDcl, ReplayWorld

ROOT = pathlib.Path(__file__).resolve().parent.parent
HIGH = {"critical", "high", "medium"}


def drop_delegated(world: ReplayWorld) -> list[str]:
    from cryptography import x509
    kept, dropped = [], []
    for p in world.points:
        body = world.served[p["dataURL"]].body
        try:
            crl = x509.load_der_x509_crl(body) if body else None
            a = crl.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier.hex().upper() if crl is not None else None
        except (ValueError, x509.ExtensionNotFound):
            a = None
        (dropped if a and a != p["issuerSubjectKeyID"].upper() else kept).append(p)
    world.points = kept
    return [point_key(p) for p in dropped]


def run_generator(world: ReplayWorld, generator: str, pythonpath: str) -> tuple[list | None, str, float]:
    # Not /tmp: a revocation set for the whole ledger is several MB, and a full tmpfs truncates
    # it without the generator noticing.
    scratch = ROOT / ".work" / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with MockDcl(world) as mock, tempfile.TemporaryDirectory(dir=scratch) as d:
        out = os.path.join(d, "set.json")
        env = dict(os.environ, PYTHONPATH=pythonpath, PYTHONWARNINGS="ignore")
        t0 = time.monotonic()
        r = subprocess.run([sys.executable, "-c", WRAPPER, generator, mock.base, out],
                           capture_output=True, text=True, env=env, timeout=3600)
        secs = time.monotonic() - t0
        entries = json.load(open(out)) if os.path.exists(out) else None
    return entries, r.stdout + r.stderr, secs


def point_key(p: dict) -> str:
    return f"vid={p['vid']}/pid={p['pid']}/{p['label']}/{p['issuerSubjectKeyID']}"


def analyse(snapshot: pathlib.Path, entries: list) -> dict:
    from revokecheck.checks import RULES
    points = json.loads((snapshot / "dcl/revocation_points.json").read_text())
    findings = json.loads((snapshot / "findings.json").read_text())
    rows = findings["findings"] if isinstance(findings, dict) else findings
    by_point = collections.defaultdict(set)
    for f in rows:
        by_point[f["point"]].add(f["rule"])
    produced_for = {e["issuer_subject_key_id"].upper() for e in entries}
    out = collections.Counter()
    used_defects = collections.Counter()
    lost_clean = []
    for p in points:
        rules = by_point.get(point_key(p), set())
        bad = {r for r in rules if RULES[r].severity in HIGH}
        produced = p["issuerSubjectKeyID"].upper() in produced_for
        out[("produced" if produced else "dropped", "defective" if bad else "clean")] += 1
        if produced:
            for r in bad:
                used_defects[r] += 1
        elif not bad:
            lost_clean.append({"point": point_key(p), "vid": hex(p["vid"]), "delegated": bool(p.get("crlSignerDelegator"))})
    return {
        "points": len(points),
        "entries": len(entries),
        "revoked_serials": sum(len(e.get("revoked_serial_numbers", [])) for e in entries),
        "produced_clean": out[("produced", "clean")],
        "produced_defective": out[("produced", "defective")],
        "dropped_defective": out[("dropped", "defective")],
        "dropped_clean": out[("dropped", "clean")],
        "defects_admitted_by_rule": dict(used_defects.most_common()),
        "clean_points_lost": lost_clean,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harness.replay")
    ap.add_argument("snapshot")
    ap.add_argument("--out", default="results/replay")
    ap.add_argument("--chip-generator", default=str(ROOT / ".work/chip/credentials/generate_revocation_set.py"))
    ap.add_argument("--chip-pythonpath", default=str(ROOT / ".work/pylib"))
    args = ap.parse_args(argv)
    snap = pathlib.Path(args.snapshot)
    report = {"snapshot": str(snap), "meta": json.loads((snap / "meta.json").read_text())}
    for mode, page in (("deployed", 100), ("counterfactual", 1_000_000), ("counterfactual_without_delegated", 1_000_000)):
        world = ReplayWorld(str(snap), page)
        excluded = drop_delegated(world) if mode.endswith("without_delegated") else []
        entries, log, secs = run_generator(world, args.chip_generator, args.chip_pythonpath)
        res = analyse(snap, entries or [])
        res["crashed"] = entries is None
        res["crash"] = next((l for l in reversed(log.splitlines()) if l and not l.startswith(" ")), "") if entries is None else None
        res["excluded_points"] = excluded
        res["seconds"] = round(secs, 1)
        res["log_errors"] = sum(1 for l in log.splitlines() if " ERROR " in l)
        res["log_warnings"] = sum(1 for l in log.splitlines() if " WARNING " in l)
        report[mode] = res
        print(mode, json.dumps({k: v for k, v in res.items() if k not in ("clean_points_lost", "excluded_points")}))
        print("   clean points lost:", len(res["clean_points_lost"]), res["clean_points_lost"][:6])
    out = ROOT / args.out
    out.mkdir(parents=True, exist_ok=True)
    (out / "replay.json").write_text(json.dumps(report, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
