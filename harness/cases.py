"""The revocation case matrix.

Each case is one DCL world: revocation point record(s) for the harness PAI plus what the
CRL URL serves. Ground truth is stated as two facts a spec-conformant consumer must reach:

  usable  True  -> the CRL is valid revocation data and must be used
          False -> the CRL must be rejected (Matter 6.2.4.1 steps / RFC 5280 6.3)
          None  -> the specification leaves it open; observed behaviour is reported only
  listed  whether the CRL lists the revoked DAC

From these, the correct revocation decision for the revoked DAC is
    revoked      if usable and listed
    unknown      if not usable (no valid revocation data exists for the issuer)
    not_revoked  if usable and not listed
and an implementation that ends "not revoked" on unusable data without saying so has
failed open silently.

Cases whose CRL must be rejected list the revoked DAC on purpose: if the implementation
reports that DAC as revoked, it used a CRL it should have rejected, which makes CRL use
observable from outside. C04 and C19 are the attack-impact variants that do not list it.

`rule` ties each case to the ledger-audit rule that detects the same defect in the wild.
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib

from .pki import DAY, PAI_SERIAL, REVOKED_SERIAL, Pki, matter_name, pem, skid_hex, VID
from cryptography.x509.name import _ASN1Type


@dataclasses.dataclass
class Served:
    path: str               # URL path on the mock server, e.g. /crl/C01/0.crl
    body: bytes | None      # None -> 404
    status: int = 200
    content_type: str = "application/pkix-crl"
    stall: bool = False     # accept the connection, then never answer


@dataclasses.dataclass
class Case:
    id: str
    title: str
    rule: str | None
    usable: bool | None
    listed: bool
    points: list[dict]            # DCL revocation point records (dataURL is a path; base URL added at serve time)
    served: list[Served]
    filler_points: int = 0        # unrelated valid points listed BEFORE the case point (pagination)
    target: str = "dac"           # whose revocation is asked: "dac" (under the PAI) or "pai" (under the PAA)

    @property
    def expected(self) -> str:
        if self.usable is None:
            return "unspecified"
        if not self.usable:
            return "unknown"
        return "revoked" if self.listed else "not_revoked"


def _point(pki: Pki, path: str, **over) -> dict:
    p = dict(vid=VID, pid=0, isPAA=False, label="harness", crlSignerCertificate=pem(pki.pai),
             issuerSubjectKeyID=skid_hex(pki.pai), dataURL=path, dataFileSize="", dataDigest="",
             dataDigestType=0, revocationType=1, schemaVersion=0, crlSignerDelegator="")
    p.update(over)
    return p


def build(pki: Pki) -> list[Case]:
    now = pki.now
    cases: list[Case] = []

    def simple(cid, title, rule, usable, listed, crl: bytes | None, status=200, filler=0, **point_over):
        path = f"/crl/{cid}/0.crl"
        cases.append(Case(cid, title, rule, usable, listed, [_point(pki, path, **point_over)],
                          [Served(path, crl, status)], filler))

    listed = (REVOKED_SERIAL,)
    simple("C01", "control: fresh, valid, lists the revoked DAC", None, True, True, pki.crl(serials=listed))
    simple("C02", "control: fresh, valid, empty", None, True, False, pki.crl(serials=()))
    simple("C03", "expired 365 days, lists the revoked DAC", "RC-EXPIRED", False, True,
           pki.crl(serials=listed, this_update=now - 395 * DAY, next_update=now - 365 * DAY))
    simple("C04", "expired 365 days, revoked DAC not yet listed", "RC-EXPIRED", False, False,
           pki.crl(serials=(), this_update=now - 395 * DAY, next_update=now - 365 * DAY))
    simple("C05", "thisUpdate 100 days in the future, lists the revoked DAC", "RC-FUTURE", False, True,
           pki.crl(serials=listed, this_update=now + 100 * DAY, next_update=now + 130 * DAY))
    simple("C06", "no nextUpdate field, lists the revoked DAC", "RC-NO-NEXT", False, True,
           pki.crl(serials=listed, drop_next_update=True))
    simple("C07", "signed by an unrelated key, lists the revoked DAC", "RC-SIG", False, True,
           pki.crl(serials=listed, signer_key=pki.attacker_key))
    simple("C08", "authority key identifier names another key", "RC-AKID", False, True,
           pki.crl(serials=listed, akid_key=pki.attacker_key))
    simple("C09", "issuer name is not the signer", "RC-ISSUER", False, True,
           pki.crl(serials=listed, issuer=matter_name("Someone Else", VID)))
    simple("C10", "issuer equals signer only after string normalisation (PrintableString VID)", "RC-ISSUER-ENC",
           True, True, pki.crl(serials=listed, issuer=matter_name("Harness PAI", VID, vid_type=_ASN1Type.PrintableString)))
    simple("C11", "unrecognised critical CRL extension", "RC-CRIT-EXT", False, True,
           pki.crl(serials=listed, critical_unknown_ext=True))
    simple("C12", "CRL URL returns 404", "RC-UNREACHABLE", False, False, None, status=404)
    simple("C13", "CRL URL returns HTML", "RC-UNPARSEABLE", False, False, b"<html>maintenance</html>")
    good = pki.crl(serials=listed)
    simple("C14", "DCL pins a digest the served CRL does not match", "RC-DIGEST", False, True, good,
           dataDigest=base64.b64encode(hashlib.sha256(b"other").digest()).decode(), dataDigestType=1)
    simple("C15", "DCL signer PEM has blank lines between base64 lines", "RC-SIGNER-PARSE", None, True,
           pki.crl(serials=listed), crlSignerCertificate=pem(pki.pai).replace("\n", "\n\n"))
    simple("C16", "DCL dataFileSize differs from the served CRL", "RC-SIZE", None, True,
           pki.crl(serials=listed), dataFileSize="7")

    # C17: two points share the issuer and the CRL has no IssuingDistributionPoint (step 7b)
    p0, p1 = "/crl/C17/0.crl", "/crl/C17/1.crl"
    cases.append(Case("C17", "issuer shared by two points, CRL lacks IssuingDistributionPoint", "RC-IDP", False, True,
                      [_point(pki, p0), _point(pki, p1, label="harness-2")],
                      [Served(p0, pki.crl(serials=listed)), Served(p1, pki.crl(serials=(), idp_url=None))]))

    # C18: the case point sits beyond the DCL's default page of 100 records
    simple("C18", "valid listing CRL, point is record 151 of the ledger (pagination)", None, True, True,
           pki.crl(serials=listed), filler=150)

    # C20: the CRL host accepts the TCP connection and never answers (on-path stall)
    path = "/crl/C20/0.crl"
    cases.append(Case("C20", "CRL host accepts the connection and never answers", "RC-UNREACHABLE", None, False,
                      [_point(pki, path)], [Served(path, None, stall=True)]))

    # C21/C22: delegated CRL signer, profiled on the four live delegated points (VID 0x6006)
    for cid, title, rule, usable, crl_sign in (
            ("C21", "delegated signer, indirect CRL as deployed in the ledger, lists the revoked DAC", None, True, True),
            ("C22", "delegated signer without the cRLSign key usage, lists the revoked DAC", "RC-KU", False, False)):
        signer = pki.delegated_signer(crl_sign=crl_sign)
        path = f"/crl/{cid}/0.crl"
        cases.append(Case(cid, title, rule, usable, True,
                          [_point(pki, path, crlSignerCertificate=pem(signer[0]), crlSignerDelegator=pem(pki.pai))],
                          [Served(path, pki.crl(serials=listed, delegated=signer, idp_url="http://127.0.0.1" + path))]))

    # C23: the PAA's own CRL from a delegated signer the PAA issued, revoking the PAI. Profiled
    # on live point 1799 (VID 0x6006, isPAA, signer not self-signed, no crlSignerDelegator).
    signer = pki.delegated_signer(under="paa")
    path = "/crl/C23/0.crl"
    cases.append(Case("C23", "PAA CRL from a delegated signer (as live point 1799), revokes the PAI", None, True, True,
                      [_point(pki, path, isPAA=True, vid=VID, crlSignerCertificate=pem(signer[0]),
                              issuerSubjectKeyID=skid_hex(pki.paa))],
                      [Served(path, pki.crl(serials=(PAI_SERIAL,), delegated=signer, authority="paa",
                                            idp_url="http://127.0.0.1" + path))], target="pai"))

    # C24: a valid CRL served PEM-encoded, as 5 live points do (VIDs 0x1037, 0x1516)
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives.serialization import Encoding
    pem_crl = _x509.load_der_x509_crl(pki.crl(serials=listed)).public_bytes(Encoding.PEM)
    simple("C24", "valid CRL served PEM-encoded instead of DER, lists the revoked DAC", "RC-PEM", None, True, pem_crl)

    # Attack-impact variant: what an on-path attacker would serve
    simple("C19", "attack: forged CRL with the revoked DAC removed", "RC-SIG", False, False,
           pki.crl(serials=(), signer_key=pki.attacker_key))
    return cases
