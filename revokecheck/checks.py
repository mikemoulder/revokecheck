"""Audit rules for one DCL revocation distribution point.

Rule sources:
  "matter-6.2.4.1 step N"  steps of the revocation-set algorithm, as implemented by
                           connectedhomeip credentials/generate_revocation_set.py
  "rfc5280 6.3"            CRL validation the reference script leaves as a TODO (its step 8)
  "hygiene"                operational properties that are not spec violations

Verdicts (Track 1 asks to keep these apart):
  confirmed     deterministic from the saved evidence (bytes, signatures, dates)
  needs_review  plausible problem that one observation cannot settle
  unverifiable  the evidence needed to decide is not available
"""
from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
from urllib.parse import urlparse

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import ExtensionOID, NameOID

OID_VID = x509.ObjectIdentifier("1.3.6.1.4.1.37244.2.1")
OID_PID = x509.ObjectIdentifier("1.3.6.1.4.1.37244.2.2")
CLOCK_SKEW = dt.timedelta(minutes=10)
KNOWN_CRL_EXTENSIONS = {
    ExtensionOID.AUTHORITY_KEY_IDENTIFIER, ExtensionOID.CRL_NUMBER,
    ExtensionOID.ISSUING_DISTRIBUTION_POINT, ExtensionOID.DELTA_CRL_INDICATOR,
}


@dataclasses.dataclass
class Rule:
    id: str
    severity: str  # critical | high | medium | low | info
    source: str
    title: str


RULES = {r.id: r for r in [
    Rule("RC-SIGNER-PARSE", "high", "matter-6.2.4.1 step 2", "CRL signer certificate cannot be parsed"),
    Rule("RC-TYPE", "info", "matter-6.2.4.1 step 1", "Revocation type is not CRL"),
    Rule("RC-VIDPID", "high", "matter-6.2.4.1 steps 3-4", "Signer VID/PID does not match the revocation point"),
    Rule("RC-PAA-MISSING", "medium", "matter-6.2.4.1 step 5", "No approved PAA in the DCL anchors the signer"),
    Rule("RC-CHAIN", "high", "matter-6.2.4.1 step 5", "Signer certificate chain does not verify to the PAA"),
    Rule("RC-UNREACHABLE", "high", "matter-6.2.4.1 step 6", "CRL could not be fetched from its DCL URL"),
    Rule("RC-UNPARSEABLE", "high", "matter-6.2.4.1 step 6", "Fetched bytes are not a CRL"),
    Rule("RC-PEM", "high", "interop (harness C24)", "CRL is PEM-encoded; the SDK generator and matter.js accept only DER, so its revocations are never applied"),
    Rule("RC-AKID", "high", "matter-6.2.4.1 step 7a", "CRL AKID does not equal the signer SKID"),
    Rule("RC-IDP", "high", "matter-6.2.4.1 step 7b", "Shared issuer but CRL IssuingDistributionPoint does not name this URL"),
    Rule("RC-SIG", "critical", "rfc5280 6.3", "CRL signature does not verify with the signer key"),
    Rule("RC-ISSUER", "high", "rfc5280 6.3", "CRL issuer name is not the signer subject"),
    Rule("RC-ISSUER-ENC", "medium", "rfc5280 7.1", "CRL issuer equals the signer subject only after string normalisation; byte-comparing consumers will not match it"),
    Rule("RC-EXPIRED", "high", "rfc5280 6.3", "CRL is past its nextUpdate"),
    Rule("RC-NO-NEXT", "medium", "rfc5280 6.3", "CRL has no nextUpdate"),
    Rule("RC-FUTURE", "medium", "rfc5280 6.3", "CRL thisUpdate is in the future"),
    Rule("RC-CRIT-EXT", "medium", "rfc5280 6.3", "CRL carries an unrecognised critical extension"),
    Rule("RC-NO-CRLNUM", "low", "rfc5280 5.2.3", "CRL has no CRL number, so consumers cannot tell a newer list from an older one"),
    Rule("RC-KU", "high", "rfc5280 6.3", "Signer certificate lacks the cRLSign key usage"),
    Rule("RC-SIGNER-EXPIRED", "medium", "rfc5280 6.3", "Signer certificate is outside its validity period"),
    Rule("RC-ASKID", "high", "matter-6.2.4.1 step 9", "Authority SKID does not equal the point's issuerSubjectKeyID"),
    Rule("RC-DIGEST", "high", "hygiene", "Served CRL does not match the digest pinned in the DCL"),
    Rule("RC-SIZE", "low", "hygiene", "Served CRL size differs from dataFileSize in the DCL"),
    Rule("RC-NO-DIGEST", "low", "hygiene", "DCL pins no digest, so integrity rests on the CRL signature alone"),
    Rule("RC-HTTP", "info", "hygiene", "CRL is served over plain HTTP"),
]}


@dataclasses.dataclass
class Finding:
    rule: str
    verdict: str
    point: str
    message: str
    evidence: dict

    def as_dict(self) -> dict:
        r = RULES[self.rule]
        return {"rule": self.rule, "severity": r.severity, "source": r.source, "title": r.title,
                "verdict": self.verdict, "point": self.point, "message": self.message,
                "evidence": self.evidence}


# --------------------------------------------------------------------------- helpers
def _hex_attr(name: x509.Name, oid) -> int | None:
    attrs = name.get_attributes_for_oid(oid)
    if len(attrs) == 1:
        try:
            return int(attrs[0].value, 16)
        except ValueError:
            return None
    return None


def vid_pid(name: x509.Name) -> tuple[int | None, int | None]:
    vid, pid = _hex_attr(name, OID_VID), _hex_attr(name, OID_PID)
    if vid is None and pid is None:  # fallback encoding "Mvid:FFF1 Mpid:8000" in the CN
        cns = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        cn = cns[0].value if cns else ""

        def tag(marker):
            i = cn.find(marker)
            v = cn[i + len(marker):i + len(marker) + 4] if i >= 0 else ""
            try:
                return int(v, 16) if len(v) == 4 else None
            except ValueError:
                return None
        vid, pid = tag("Mvid:"), tag("Mpid:")
    return vid, pid


def skid(cert: x509.Certificate) -> str | None:
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest.hex().upper()
    except x509.ExtensionNotFound:
        return None


def akid(obj) -> str | None:
    try:
        v = obj.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
        return v.hex().upper() if v else None
    except x509.ExtensionNotFound:
        return None


def self_signed(cert: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(cert)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    try:
        child.verify_directly_issued_by(parent)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def names_equivalent(a: x509.Name, b: x509.Name) -> bool:
    """RFC 5280 7.1 style comparison: same RDN sequence, values equal after case folding
    and whitespace collapsing, regardless of DirectoryString type (PrintableString vs UTF8String)."""
    def norm(name):
        return [sorted((attr.oid.dotted_string, " ".join(str(attr.value).split()).casefold()) for attr in rdn)
                for rdn in name.rdns]
    return norm(a) == norm(b)


def norm_skid(s: str | None) -> str:
    return (s or "").replace(":", "").upper()


def load_crl(data: bytes) -> x509.CertificateRevocationList:
    if data.lstrip().startswith(b"-----BEGIN"):
        return x509.load_pem_x509_crl(data)
    return x509.load_der_x509_crl(data)


def point_id(p: dict) -> str:
    return f"vid={p.get('vid')}/pid={p.get('pid')}/{p.get('label')}/{norm_skid(p.get('issuerSubjectKeyID'))}"


# --------------------------------------------------------------------------- context
class Context:
    """Ledger-wide data shared by every point's audit."""

    def __init__(self, points: list[dict], approved: list[dict], now: dt.datetime):
        self.now = now
        self.points = points
        self.paa_by_skid: dict[str, x509.Certificate] = {}
        for entry in approved:
            for c in entry.get("certs", []):
                if not c.get("isRoot"):
                    continue
                try:
                    cert = x509.load_pem_x509_certificate(c["pemCert"].encode())
                except ValueError:
                    continue
                k = skid(cert)
                if k:
                    self.paa_by_skid[k] = cert
        self.by_issuer: dict[str, list[dict]] = {}
        for p in points:
            self.by_issuer.setdefault(norm_skid(p.get("issuerSubjectKeyID")), []).append(p)


# --------------------------------------------------------------------------- the audit
def audit_point(p: dict, fetch: dict | None, crl_bytes: bytes | None, ctx: Context) -> list[Finding]:
    pid_ = point_id(p)
    out: list[Finding] = []

    def add(rule, verdict, msg, **ev):
        out.append(Finding(rule, verdict, pid_, msg, {"url": p.get("dataURL"), **ev}))

    url = p.get("dataURL") or ""
    if urlparse(url).scheme == "http":
        add("RC-HTTP", "confirmed", "served over http://")
    if not p.get("dataDigest"):
        add("RC-NO-DIGEST", "confirmed", "dataDigest is empty")

    # 1. revocation type
    if p.get("revocationType") != 1:
        add("RC-TYPE", "confirmed", f"revocationType={p.get('revocationType')}")
        return out

    # 2. signer (and optional delegator)
    try:
        signer = x509.load_pem_x509_certificate(p["crlSignerCertificate"].encode())
    except (KeyError, ValueError) as e:
        raw = p.get("crlSignerCertificate") or ""
        why = "PEM has blank lines between base64 lines" if "\n\n" in raw.strip() else str(e)[:120]
        add("RC-SIGNER-PARSE", "confirmed", f"rejected by pyca/cryptography (the SDK's parser): {why}")
        return out
    delegator = None
    if p.get("crlSignerDelegator"):
        try:
            delegator = x509.load_pem_x509_certificate(p["crlSignerDelegator"].encode())
        except ValueError as e:
            add("RC-SIGNER-PARSE", "confirmed", f"delegator: {e}"[:120])
            return out

    # 3-4. VID / PID
    s_vid, s_pid = vid_pid(signer.subject)
    if p.get("isPAA"):
        if s_vid is not None and s_vid != p.get("vid"):
            add("RC-VIDPID", "confirmed", f"signer VID {s_vid:#06x} != point VID {p.get('vid'):#06x}")
    else:
        m_vid, m_pid = vid_pid(delegator.subject) if delegator else (s_vid, s_pid)
        if m_vid is None or m_vid != p.get("vid"):
            add("RC-VIDPID", "confirmed", f"signer VID {m_vid} != point VID {p.get('vid')}")
        elif m_pid is not None and m_pid != p.get("pid"):
            add("RC-VIDPID", "confirmed", f"signer PID {m_pid} != point PID {p.get('pid')}")

    # 5. anchor to an approved PAA and verify the chain
    top = delegator or signer
    paa = None
    if self_signed(top):
        paa = ctx.paa_by_skid.get(skid(top) or "")
    else:
        paa = ctx.paa_by_skid.get(akid(top) or "")
    if paa is None:
        add("RC-PAA-MISSING", "unverifiable", "no approved PAA with a matching key identifier",
            signer_akid=akid(top), signer_skid=skid(top))
    else:
        chain_ok = (issued_by(signer, delegator) and (delegator is paa or issued_by(delegator, paa))) if delegator \
            else (signer is paa or skid(signer) == skid(paa) or issued_by(signer, paa))
        if not chain_ok:
            add("RC-CHAIN", "confirmed", "signer does not verify up to the PAA")

    # signer certificate properties (rfc5280)
    try:
        ku = signer.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.crl_sign:
            add("RC-KU", "confirmed", "KeyUsage present without cRLSign")
    except x509.ExtensionNotFound:
        add("RC-KU", "confirmed", "no KeyUsage extension")
    # Shift "now" rather than the certificate dates: Matter PKI uses the RFC 5280
    # no-expiry value 9999-12-31T23:59:59Z, and adding skew to it overflows.
    if not (signer.not_valid_before_utc <= ctx.now + CLOCK_SKEW and ctx.now - CLOCK_SKEW <= signer.not_valid_after_utc):
        add("RC-SIGNER-EXPIRED", "confirmed", "signer outside validity",
            not_after=signer.not_valid_after_utc.isoformat())

    # 6. obtain the CRL
    if fetch is None or fetch.get("status") != "ok" or crl_bytes is None:
        st = (fetch or {}).get("status", "not_fetched")
        add("RC-UNREACHABLE", "needs_review", f"fetch status {st}",
            http=(fetch or {}).get("http"), error=(fetch or {}).get("error"))
        return out
    sha = hashlib.sha256(crl_bytes).hexdigest()
    try:
        crl = load_crl(crl_bytes)
    except ValueError as e:
        add("RC-UNPARSEABLE", "confirmed", str(e)[:120], sha256=sha)
        return out
    if crl_bytes.lstrip().startswith(b"-----BEGIN"):
        add("RC-PEM", "confirmed", "served as PEM text; DER-only consumers reject it", sha256=sha)
    ev = {"sha256": sha, "revoked": len(crl),
          "this_update": crl.last_update_utc.isoformat(),
          "next_update": crl.next_update_utc.isoformat() if crl.next_update_utc else None}

    # pinned digest / size
    if p.get("dataDigest"):
        import base64
        try:
            want = base64.b64decode(p["dataDigest"])
            if hashlib.sha256(crl_bytes).digest() != want:
                add("RC-DIGEST", "confirmed", "sha256 of served bytes differs from dataDigest", **ev)
        except ValueError:
            add("RC-DIGEST", "needs_review", "dataDigest not base64", **ev)
    try:
        size = int(p.get("dataFileSize") or 0)
    except ValueError:
        size = 0
    if size and size != len(crl_bytes):
        add("RC-SIZE", "confirmed", f"served {len(crl_bytes)} bytes, DCL says {size}", **ev)

    # 7a. AKID == signer SKID
    if akid(crl) != skid(signer):
        add("RC-AKID", "confirmed", f"CRL AKID {akid(crl)} != signer SKID {skid(signer)}", **ev)

    # 7b. shared issuer -> IssuingDistributionPoint must name this URL
    same = [q for q in ctx.by_issuer.get(akid(crl) or "", []) if q.get("vid") == p.get("vid")]
    if len(same) > 1:
        try:
            idp = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
            names = [n.value for n in (idp.full_name or []) if isinstance(n, x509.UniformResourceIdentifier)]
            if names != [url]:
                add("RC-IDP", "confirmed", f"IDP names {names}", **ev)
        except x509.ExtensionNotFound:
            add("RC-IDP", "confirmed", f"{len(same)} points share this issuer but CRL has no IDP", **ev)

    # 8. RFC 5280 6.3 -- the step the reference script leaves as a TODO
    if not crl.is_signature_valid(signer.public_key()):
        add("RC-SIG", "confirmed", "signature invalid for crlSignerCertificate key", **ev)
    if crl.issuer.public_bytes() != signer.subject.public_bytes():
        if names_equivalent(crl.issuer, signer.subject):
            diffs = [f"{a.oid.dotted_string}: {a._type.name} vs {b._type.name}"
                     for a, b in zip(signer.subject, crl.issuer) if a._type != b._type]
            add("RC-ISSUER-ENC", "confirmed", "same name, different string types (signer vs CRL): " + "; ".join(diffs), **ev)
        else:
            add("RC-ISSUER", "confirmed", f"issuer {crl.issuer.rfc4514_string()} != signer {signer.subject.rfc4514_string()}", **ev)
    if crl.next_update_utc is None:
        add("RC-NO-NEXT", "confirmed", "no nextUpdate", **ev)
    elif crl.next_update_utc < ctx.now - CLOCK_SKEW:
        days = (ctx.now - crl.next_update_utc).days
        add("RC-EXPIRED", "confirmed", f"expired {days} days before the snapshot", days_expired=days, **ev)
    if crl.last_update_utc > ctx.now + CLOCK_SKEW:
        add("RC-FUTURE", "confirmed", "thisUpdate after snapshot time", **ev)
    for ext in crl.extensions:
        if ext.critical and ext.oid not in KNOWN_CRL_EXTENSIONS:
            add("RC-CRIT-EXT", "confirmed", f"critical {ext.oid.dotted_string}", **ev)
    try:
        crl.extensions.get_extension_for_class(x509.CRLNumber)
    except x509.ExtensionNotFound:
        add("RC-NO-CRLNUM", "confirmed", "no cRLNumber extension (RFC 5280: conforming issuers MUST include it)", **ev)

    # 9. authority SKID == point.issuerSubjectKeyID
    if p.get("isPAA") and not self_signed(signer) and paa is not None:
        authority = paa
    else:
        authority = delegator or signer
    if skid(authority) != norm_skid(p.get("issuerSubjectKeyID")):
        add("RC-ASKID", "confirmed", f"authority SKID {skid(authority)} != issuerSubjectKeyID", **ev)

    return out
