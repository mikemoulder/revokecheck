"""Consistency between the two halves of RevokeCheck, and grading semantics.

1. Every harness case that names a ledger rule must be detected by that rule when the
   ledger auditor (revokecheck.checks) looks at the same point and CRL bytes; controls must
   raise no high/critical finding. The ledger audit and the differential harness therefore
   share one defect vocabulary and validate each other.
2. The mock DCL paginates like MainNet (100 records by default).
3. grade() maps observations to PASS/WEAK/FAIL/INFO as documented.
"""
import json
import unittest
import urllib.request

from harness.cases import build
from harness.mockdcl import DEFAULT_PAGE, MockDcl, World
from harness.pki import Pki, skid_hex
from harness.verdict import Observation, grade
from revokecheck.checks import RULES, Context, audit_point

PKI = Pki.generate()
CASES = build(PKI)


class AuditorAgreesWithCases(unittest.TestCase):
    def test_every_case_rule_is_detected(self):
        approved = [{"certs": [{"pemCert": PKI.paa.public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.PEM).decode(),
                                "isRoot": True}]}]
        for case in CASES:
            with self.subTest(case=case.id):
                point = case.points[0]
                served = {s.path: s for s in case.served}[point["dataURL"]]
                fetch = {"status": "ok"} if served.body is not None and served.status == 200 else {"status": "http_error", "http": served.status}
                ctx = Context(case.points, approved, PKI.now)
                found = {f.rule for f in audit_point(point, fetch, served.body if fetch["status"] == "ok" else None, ctx)}
                high = {r for r in found if RULES[r].severity in ("critical", "high", "medium")}
                if case.rule is None:
                    self.assertEqual(high, set(), f"control {case.id} raised {high}")
                else:
                    self.assertIn(case.rule, found, f"{case.id} expected {case.rule}, auditor found {found}")


class MockPaginatesLikeMainNet(unittest.TestCase):
    def test_default_page_and_continuation(self):
        c18 = next(c for c in CASES if c.id == "C18")
        with MockDcl(World(PKI, c18)) as m:
            first = json.load(urllib.request.urlopen(m.base + "/dcl/pki/revocation-points"))
            self.assertEqual(len(first["PkiRevocationDistributionPoint"]), DEFAULT_PAGE)
            self.assertEqual(first["pagination"]["total"], "151")
            key = first["pagination"]["next_key"]
            rest = json.load(urllib.request.urlopen(
                m.base + "/dcl/pki/revocation-points?pagination.limit=1000&pagination.key=" + urllib.parse.quote(key)))
            labels = [p["label"] for p in rest["PkiRevocationDistributionPoint"]]
            self.assertEqual(len(labels), 51)
            self.assertEqual(labels[-1], "harness")
            by_skid = json.load(urllib.request.urlopen(m.base + "/dcl/pki/revocation-points/" + skid_hex(PKI.pai)))
            self.assertEqual(len(by_skid["pkiRevocationDistributionPointsByIssuerSubjectKeyID"]["points"]), 1)


class ChipToolMatchingPort(unittest.TestCase):
    """The port of TestDACRevocationDelegateImpl::IsEntityRevoked."""

    def entry(self, serials, signer=None):
        import base64
        from cryptography.hazmat.primitives.serialization import Encoding
        return {"type": "revocation_set", "issuer_subject_key_id": skid_hex(PKI.pai),
                "issuer_name": base64.b64encode(PKI.pai.subject.public_bytes()).decode(),
                "revoked_serial_numbers": serials,
                "crl_signer_cert": base64.b64encode((signer or PKI.pai).public_bytes(Encoding.DER)).decode()}

    def test_listed_and_unlisted(self):
        from harness.adapters.chip_generator import chiptool_is_revoked
        e = [self.entry(["04D2"])]
        self.assertTrue(chiptool_is_revoked(e, PKI.dac_revoked))
        self.assertFalse(chiptool_is_revoked(e, PKI.dac_good))

    def test_failed_cross_validation_ends_the_lookup(self):
        # chip-tool returns false at the first matching entry whose signer does not
        # cross-validate, even when a later entry lists the serial.
        from harness.adapters.chip_generator import chiptool_is_revoked
        e = [self.entry([], signer=PKI.paa), self.entry(["04D2"])]
        e[0]["issuer_subject_key_id"] = skid_hex(PKI.pai)
        self.assertFalse(chiptool_is_revoked(e, PKI.dac_revoked))
        self.assertTrue(chiptool_is_revoked(e[1:], PKI.dac_revoked))


@unittest.skipUnless(__import__("shutil").which("openssl"), "openssl CLI not installed")
class CrosscheckSignaturePath(unittest.TestCase):
    """The independent OpenSSL signature check must reject a forged CRL, not only pass good ones."""

    def verify(self, crl_der):
        import pathlib, subprocess, tempfile
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from harness.crosscheck import split_crl
        tbs, sig = split_crl(crl_der)
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "pub.pem").write_bytes(PKI.pai.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
            (d / "tbs").write_bytes(tbs)
            (d / "sig").write_bytes(sig)
            return subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(d / "pub.pem"), "-signature",
                                   str(d / "sig"), str(d / "tbs")], capture_output=True).returncode == 0

    def test_genuine_and_forged(self):
        self.assertTrue(self.verify(PKI.crl()))
        self.assertFalse(self.verify(PKI.crl(signer_key=PKI.attacker_key)))


class Grading(unittest.TestCase):
    def obs(self, decision, signal="silent", good="accepted"):
        return Observation("x", "C", decision, good, signal)

    def test_valid_listed(self):
        self.assertEqual(grade(self.obs("revoked"), True, True)[0], "PASS")
        self.assertEqual(grade(self.obs("accepted"), True, True)[0], "FAIL")

    def test_invalid_listed_used(self):
        self.assertEqual(grade(self.obs("revoked"), False, True)[0], "FAIL")

    def test_invalid_ignored_silently_is_weak(self):
        self.assertEqual(grade(self.obs("accepted"), False, True)[0], "WEAK")
        self.assertEqual(grade(self.obs("accepted", "warning"), False, True)[0], "PASS")

    def test_fail_closed_passes(self):
        self.assertEqual(grade(self.obs("error", "error"), False, False)[0], "PASS")

    def test_false_revocation_fails(self):
        self.assertEqual(grade(self.obs("revoked", good="revoked"), True, True)[0], "FAIL")


if __name__ == "__main__":
    unittest.main()
