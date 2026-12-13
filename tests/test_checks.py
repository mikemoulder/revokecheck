"""Ground truth for the audit rules: one synthetic defect per rule, plus clean baselines.

Everything is generated in-process with the Matter test vendor ID 0xFFF1; no network,
no real vendor material. A clean point must produce zero findings, and each planted
defect must produce exactly the rule it targets (plus any rule it unavoidably implies).
"""
import base64
import datetime as dt
import hashlib
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from revokecheck.checks import OID_VID, Context, audit_point

NOW = dt.datetime(2026, 12, 13, 12, 0, tzinfo=dt.timezone.utc)
DAY = dt.timedelta(days=1)
URL = "https://crl.lab.invalid/pai.crl"


def key():
    return ec.generate_private_key(ec.SECP256R1())


def name(cn, vid="FFF1"):
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if vid:
        attrs.append(x509.NameAttribute(OID_VID, vid))
    return x509.Name(attrs)


def ca_cert(subject, issuer, k, ik, crl_sign=True, path_len=0, akid_from=None):
    ku = x509.KeyUsage(False, False, False, False, False, True, crl_sign, False, False)
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(k.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - 900 * DAY).not_valid_after(NOW + 3000 * DAY)
            .add_extension(x509.BasicConstraints(True, path_len), True)
            .add_extension(ku, True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key((akid_from or ik).public_key()), False)
            .sign(ik, hashes.SHA256()))


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM).decode()


def skid_hex(c):
    return c.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest.hex().upper()


class Lab:
    """A PAA -> PAI hierarchy, a revocation point for the PAI, and a CRL for it."""

    def __init__(self):
        self.paa_key, self.pai_key = key(), key()
        self.paa = ca_cert(name("Lab PAA"), name("Lab PAA"), self.paa_key, self.paa_key, path_len=1)
        self.pai = ca_cert(name("Lab PAI"), name("Lab PAA"), self.pai_key, self.paa_key)
        self.approved = [{"certs": [{"pemCert": pem(self.paa), "isRoot": True}]}]

    def point(self, **over):
        p = dict(vid=0xFFF1, pid=0, isPAA=False, label="lab", crlSignerCertificate=pem(self.pai),
                 issuerSubjectKeyID=skid_hex(self.pai), dataURL=URL, dataFileSize="0",
                 dataDigest="", dataDigestType=0, revocationType=1, schemaVersion=0,
                 crlSignerDelegator="")
        p.update(over)
        return p

    def crl(self, signer_key=None, issuer=None, last=NOW - DAY, nxt=NOW + 30 * DAY,
            akid_key=None, idp=None, serials=(0x4D2,), crl_number=1):
        b = (x509.CertificateRevocationListBuilder().issuer_name(issuer or self.pai.subject)
             .last_update(last).next_update(nxt)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key((akid_key or self.pai_key).public_key()), False))
        if crl_number is not None:
            b = b.add_extension(x509.CRLNumber(crl_number), False)
        if idp:
            b = b.add_extension(x509.IssuingDistributionPoint(
                full_name=[x509.UniformResourceIdentifier(idp)], relative_name=None, only_contains_user_certs=False,
                only_contains_ca_certs=False, only_some_reasons=None, indirect_crl=False,
                only_contains_attribute_certs=False), True)
        for s in serials:
            b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s).revocation_date(last).build())
        return b.sign(signer_key or self.pai_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def run(lab, point=None, data=None, fetch=None, points=None):
    point = point or lab.point()
    data = lab.crl() if data is None else data
    fetch = {"status": "ok"} if fetch is None else fetch
    ctx = Context(points or [point], lab.approved, NOW)
    return audit_point(point, fetch, data if fetch.get("status") == "ok" else None, ctx)


def rules(findings):
    # hygiene rules that a clean https point with a pinned digest would not raise
    return sorted({f.rule for f in findings})


class CleanBaselines(unittest.TestCase):
    def test_clean_pai_point_has_no_findings(self):
        lab = Lab()
        data = lab.crl()
        p = lab.point(dataDigest=base64.b64encode(hashlib.sha256(data).digest()).decode(),
                      dataFileSize=str(len(data)))
        self.assertEqual(rules(run(lab, p, data)), [])

    def test_clean_paa_point_has_no_findings(self):
        lab = Lab()
        data = (x509.CertificateRevocationListBuilder().issuer_name(lab.paa.subject)
                .last_update(NOW - DAY).next_update(NOW + 30 * DAY)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(lab.paa_key.public_key()), False)
                .add_extension(x509.CRLNumber(1), False)
                .sign(lab.paa_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
        p = lab.point(isPAA=True, crlSignerCertificate=pem(lab.paa), issuerSubjectKeyID=skid_hex(lab.paa),
                      dataDigest=base64.b64encode(hashlib.sha256(data).digest()).decode())
        self.assertEqual(rules(run(lab, p, data)), [])

    def test_no_expiry_signer_certificate(self):
        # RFC 5280 4.1.2.5: 99991231235959Z means "no well-defined expiration"; real DCL signers use it
        lab = Lab()
        lab.pai = (x509.CertificateBuilder().subject_name(lab.pai.subject).issuer_name(lab.paa.subject)
                   .public_key(lab.pai_key.public_key()).serial_number(1)
                   .not_valid_before(NOW - DAY).not_valid_after(dt.datetime(9999, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc))
                   .add_extension(x509.BasicConstraints(True, 0), True)
                   .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(lab.pai_key.public_key()), False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(lab.paa_key.public_key()), False)
                   .sign(lab.paa_key, hashes.SHA256()))
        self.assertEqual(set(rules(run(lab))) - {"RC-NO-DIGEST"}, set())

    def test_http_and_missing_digest_are_hygiene_only(self):
        lab = Lab()
        found = run(lab, lab.point(dataURL="http://crl.lab.invalid/pai.crl"))
        self.assertEqual(rules(found), ["RC-HTTP", "RC-NO-DIGEST"])
        self.assertTrue(all(f.as_dict()["severity"] in ("info", "low") for f in found))


class PlantedDefects(unittest.TestCase):
    def assertOnly(self, found, *expected):
        got = set(rules(found)) - {"RC-NO-DIGEST"}
        self.assertEqual(got, set(expected), [f.message for f in found])

    def test_expired(self):
        lab = Lab()
        found = run(lab, data=lab.crl(last=NOW - 400 * DAY, nxt=NOW - 365 * DAY))
        self.assertOnly(found, "RC-EXPIRED")
        self.assertEqual(next(f for f in found if f.rule == "RC-EXPIRED").evidence["days_expired"], 365)

    def test_future_dated(self):
        lab = Lab()
        self.assertOnly(run(lab, data=lab.crl(last=NOW + 100 * DAY, nxt=NOW + 200 * DAY)), "RC-FUTURE")

    def test_forged_signature(self):
        lab = Lab()
        # attacker signs with its own key but keeps the genuine issuer name and AKID
        self.assertOnly(run(lab, data=lab.crl(signer_key=key(), serials=())), "RC-SIG")

    def test_akid_mismatch(self):
        lab = Lab()
        self.assertOnly(run(lab, data=lab.crl(akid_key=key())), "RC-AKID")

    def test_issuer_mismatch(self):
        lab = Lab()
        self.assertOnly(run(lab, data=lab.crl(issuer=name("Someone Else"))), "RC-ISSUER")

    def test_issuer_differs_only_in_string_type(self):
        # seen in the live ledger: VID attribute PrintableString in the certificate, UTF8String in the CRL
        lab = Lab()
        pai_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lab PAI"),
                              x509.NameAttribute(OID_VID, "FFF1", x509.name._ASN1Type.PrintableString)])
        lab.pai = ca_cert(pai_name, name("Lab PAA"), lab.pai_key, lab.paa_key)
        found = run(lab, data=lab.crl(issuer=name("Lab PAI")))
        self.assertOnly(found, "RC-ISSUER-ENC")

    def test_signer_pem_with_blank_lines(self):
        lab = Lab()
        broken = pem(lab.pai).replace("\n", "\n\n")
        found = run(lab, lab.point(crlSignerCertificate=broken))
        self.assertOnly(found, "RC-SIGNER-PARSE")
        self.assertIn("blank lines", found[-1].message)

    def test_digest_mismatch(self):
        lab = Lab()
        p = lab.point(dataDigest=base64.b64encode(b"\0" * 32).decode())
        self.assertOnly(run(lab, p), "RC-DIGEST")

    def test_size_mismatch(self):
        lab = Lab()
        self.assertOnly(run(lab, lab.point(dataFileSize="7")), "RC-SIZE")

    def test_vid_mismatch(self):
        lab = Lab()
        self.assertOnly(run(lab, lab.point(vid=0xFFF2)), "RC-VIDPID")

    def test_signer_without_crlsign(self):
        lab = Lab()
        lab.pai = ca_cert(name("Lab PAI"), name("Lab PAA"), lab.pai_key, lab.paa_key, crl_sign=False)
        self.assertOnly(run(lab), "RC-KU")

    def test_paa_not_in_ledger_is_unverifiable(self):
        lab = Lab()
        lab.approved = []
        found = run(lab)
        self.assertOnly(found, "RC-PAA-MISSING")
        self.assertEqual(found[-1].verdict if found[-1].rule == "RC-PAA-MISSING"
                         else next(f for f in found if f.rule == "RC-PAA-MISSING").verdict, "unverifiable")

    def test_broken_chain(self):
        lab = Lab()
        # PAI claims the approved PAA as issuer (AKID) but is really signed by another key
        lab.pai = ca_cert(name("Lab PAI"), name("Lab PAA"), lab.pai_key, key(), akid_from=lab.paa_key)
        self.assertOnly(run(lab), "RC-CHAIN")

    def test_unreachable_needs_review(self):
        lab = Lab()
        found = run(lab, fetch={"status": "network_error", "error": "timeout"})
        self.assertOnly(found, "RC-UNREACHABLE")
        self.assertEqual(next(f for f in found if f.rule == "RC-UNREACHABLE").verdict, "needs_review")

    def test_unparseable(self):
        lab = Lab()
        self.assertOnly(run(lab, data=b"<html>not a crl</html>"), "RC-UNPARSEABLE")

    def test_missing_crl_number(self):
        lab = Lab()
        self.assertOnly(run(lab, data=lab.crl(crl_number=None)), "RC-NO-CRLNUM")

    def test_pem_encoded_crl(self):
        # Valid in every other respect; both reference consumers reject PEM (harness C24).
        from cryptography import x509 as _x
        from cryptography.hazmat.primitives.serialization import Encoding
        lab = Lab()
        pem_crl = _x.load_der_x509_crl(lab.crl()).public_bytes(Encoding.PEM)
        self.assertOnly(run(lab, data=pem_crl), "RC-PEM")

    def test_shared_issuer_without_idp(self):
        lab = Lab()
        a, b = lab.point(), lab.point(label="lab-2", dataURL="https://crl.lab.invalid/pai-2.crl")
        self.assertOnly(run(lab, a, points=[a, b]), "RC-IDP")

    def test_shared_issuer_with_matching_idp_is_clean(self):
        lab = Lab()
        a, b = lab.point(), lab.point(label="lab-2", dataURL="https://crl.lab.invalid/pai-2.crl")
        self.assertOnly(run(lab, a, data=lab.crl(idp=URL), points=[a, b]))

    def test_issuer_skid_mismatch(self):
        lab = Lab()
        self.assertOnly(run(lab, lab.point(issuerSubjectKeyID="00" * 20)), "RC-ASKID")


if __name__ == "__main__":
    unittest.main()
