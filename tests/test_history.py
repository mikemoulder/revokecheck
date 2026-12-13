"""History findings on synthetic snapshot sequences with known answers."""
import datetime as dt
import hashlib
import json
import pathlib
import tempfile
import unittest

from cryptography.hazmat.primitives.serialization import Encoding

from harness.cases import _point
from harness.pki import DAY, REVOKED_SERIAL, Pki
from revokecheck import history

PKI = Pki.generate(dt.datetime(2026, 12, 13, 12, tzinfo=dt.timezone.utc))
URL = "http://crl.lab.invalid/pai.crl"


def write_snapshot(root: pathlib.Path, name: str, at: dt.datetime, crl: bytes | None, http: int = 200) -> pathlib.Path:
    snap = root / name
    (snap / "dcl").mkdir(parents=True)
    (snap / "crl").mkdir()
    (snap / "dcl/revocation_points.json").write_text(json.dumps([_point(PKI, URL)]))
    (snap / "dcl/approved_certificates.json").write_text(json.dumps(
        [{"certs": [{"pemCert": PKI.paa.public_bytes(Encoding.PEM).decode(), "isRoot": True}]}]))
    fetch = {"url": URL, "status": "http_error", "http": http, "sha256": None}
    if crl is not None:
        sha = hashlib.sha256(crl).hexdigest()
        (snap / "crl" / f"{sha}.crl").write_bytes(crl)
        fetch = {"url": URL, "status": "ok", "http": 200, "sha256": sha}
    (snap / "fetch.json").write_text(json.dumps([fetch]))
    (snap / "meta.json").write_text(json.dumps({"started_at": at.isoformat(), "finished_at": at.isoformat()}))
    return snap


class History(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.t0 = PKI.now

    def tearDown(self):
        self.tmp.cleanup()

    def rules(self, rep, verdict=None):
        return sorted(f["rule"] for f in rep["findings"] if verdict is None or f["verdict"] == verdict)

    def test_monotonic_resigning_is_clean(self):
        snaps = [write_snapshot(self.root, f"s{i}", self.t0 + i * DAY,
                                PKI.crl(crl_number=i + 1, this_update=self.t0 + i * DAY - DAY)) for i in range(3)]
        rep = history.analyse(snaps)
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["points_with_new_crl"], 1)

    def test_rollback_to_an_older_list(self):
        new = PKI.crl(crl_number=5, this_update=self.t0 - DAY)
        old = PKI.crl(crl_number=4, this_update=self.t0 - 10 * DAY, serials=())
        rep = history.analyse([write_snapshot(self.root, "a", self.t0, new),
                               write_snapshot(self.root, "b", self.t0 + DAY, old)])
        self.assertEqual(self.rules(rep), ["RC-CRLNUM-REGRESS", "RC-THISUPDATE-REGRESS", "RC-UNREVOKED"])
        gone = next(f for f in rep["findings"] if f["rule"] == "RC-UNREVOKED")
        self.assertEqual(gone["evidence"]["serials"], [f"{REVOKED_SERIAL:X}"])

    def test_number_reused_for_different_content(self):
        a = PKI.crl(crl_number=7, serials=())
        b = PKI.crl(crl_number=7)
        rep = history.analyse([write_snapshot(self.root, "a", self.t0, a),
                               write_snapshot(self.root, "b", self.t0 + DAY, b)])
        self.assertEqual(self.rules(rep), ["RC-CRLNUM-REUSE"])

    def test_resigning_identical_content_is_not_a_new_crl(self):
        # ECDSA signatures are randomised: same list, different file bytes.
        a, b = PKI.crl(crl_number=3), PKI.crl(crl_number=3)
        self.assertNotEqual(a, b)
        rep = history.analyse([write_snapshot(self.root, "a", self.t0, a),
                               write_snapshot(self.root, "b", self.t0 + DAY, b)])
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["points_with_new_crl"], 0)

    def test_one_failure_stays_needs_review(self):
        rep = history.analyse([write_snapshot(self.root, "a", self.t0, PKI.crl()),
                               write_snapshot(self.root, "b", self.t0 + DAY, None, 403)])
        self.assertEqual(self.rules(rep, "needs_review"), ["RC-UNREACHABLE"])
        self.assertEqual(self.rules(rep, "confirmed"), [])

    def test_persistent_failure_is_confirmed(self):
        snaps = [write_snapshot(self.root, f"s{i}", self.t0 + i * 12 * dt.timedelta(hours=1), None, 404)
                 for i in range(3)]
        rep = history.analyse(snaps)   # 3 failures over 24 h
        self.assertEqual(self.rules(rep, "confirmed"), ["RC-UNREACHABLE"])
        self.assertEqual(rep["findings"][0]["evidence"]["http"], [404, 404, 404])

    def test_recovery_clears_the_failure(self):
        snaps = [write_snapshot(self.root, "a", self.t0, None, 403),
                 write_snapshot(self.root, "b", self.t0 + DAY, None, 403),
                 write_snapshot(self.root, "c", self.t0 + 2 * DAY, PKI.crl())]
        self.assertEqual(history.analyse(snaps)["findings"], [])


if __name__ == "__main__":
    unittest.main()
