"""Summary invariants for revokecheck.audit: stable output and the confirmed / review split."""
import os
import subprocess
import sys
import unittest

from revokecheck.audit import summarize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _points_and_findings():
    # five vendors tied at one failing point each, plus one vendor with two
    points, findings = [], []
    for i, vid in enumerate([0x1005, 0x1001, 0x1004, 0x1002, 0x1003, 0x1006, 0x1006]):
        pid = f"p{i}"
        points.append({"vid": vid, "pid": i, "label": pid, "issuerSubjectKeyID": f"{i:040X}"})
        findings.append({"rule": "RC-EXPIRED", "verdict": "confirmed", "point": None, "_i": i})
    return points, findings


class SummaryTest(unittest.TestCase):
    def _summary(self, points, findings):
        from revokecheck.checks import point_id
        for f in findings:
            if f["point"] is None:
                f["point"] = point_id(points[f.pop("_i")])
        return summarize(points, findings, {}, {})

    def test_vendor_ranking_breaks_ties_by_vid(self):
        s = self._summary(*_points_and_findings())
        self.assertEqual([v["vid"] for v in s["failing_by_vendor"]],
                         [0x1006, 0x1001, 0x1002, 0x1003, 0x1004, 0x1005])

    def test_vendor_ranking_is_independent_of_hash_seed(self):
        # failing points are held in a set of strings, whose order depends on PYTHONHASHSEED
        code = ("import json,sys;sys.path.insert(0,'tests');import test_audit as t;"
                "s=t.SummaryTest()._summary(*t._points_and_findings());"
                "print(json.dumps(s['failing_by_vendor']))")
        outs = set()
        for seed in ("1", "2", "3", "4"):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            outs.add(subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env,
                                    capture_output=True, text=True, check=True).stdout)
        self.assertEqual(len(outs), 1, outs)

    def test_failing_points_split_by_verdict(self):
        points, findings = _points_and_findings()
        findings[0]["verdict"] = "needs_review"
        findings[0]["rule"] = "RC-UNREACHABLE"
        # a point with both a confirmed and a review finding counts as confirmed
        findings.append({"rule": "RC-UNREACHABLE", "verdict": "needs_review", "point": None, "_i": 1})
        s = self._summary(points, findings)
        self.assertEqual(s["points_failing_high"], 7)
        self.assertEqual(s["points_failing_high_by_verdict"], {"confirmed": 6, "needs_review": 1})


if __name__ == "__main__":
    unittest.main()
