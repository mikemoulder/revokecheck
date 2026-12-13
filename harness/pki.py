"""Synthetic Matter device-attestation PKI and a CRL builder with every knob the cases need.

Hierarchy (Matter Core 6.2.2 profiles, test vendor 0xFFF1):
    PAA  self-signed, CA pathLen 1, keyCertSign + cRLSign
    PAI  issued by PAA, CA pathLen 0, keyCertSign + cRLSign, VID FFF1
    DAC  issued by PAI, end entity, digitalSignature, VID FFF1 / PID 8000
Two DACs are issued: GOOD_SERIAL (never revoked) and REVOKED_SERIAL (revoked in the
cases that list it).
"""
from __future__ import annotations

import dataclasses
import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import NameOID

OID_VID = x509.ObjectIdentifier("1.3.6.1.4.1.37244.2.1")
OID_PID = x509.ObjectIdentifier("1.3.6.1.4.1.37244.2.2")
VID, PID = 0xFFF1, 0x8000
GOOD_SERIAL = 0x1001
REVOKED_SERIAL = 0x04D2
PAI_SERIAL = 0x7A11
DAY = dt.timedelta(days=1)


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def matter_name(cn: str, vid: int | None = None, pid: int | None = None, vid_type=_ASN1Type.UTF8String) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if vid is not None:
        attrs.append(x509.NameAttribute(OID_VID, f"{vid:04X}", vid_type))
    if pid is not None:
        attrs.append(x509.NameAttribute(OID_PID, f"{pid:04X}"))
    return x509.Name(attrs)


def skid_hex(cert: x509.Certificate) -> str:
    return cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest.hex().upper()


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


@dataclasses.dataclass
class Pki:
    now: dt.datetime
    paa_key: ec.EllipticCurvePrivateKey
    pai_key: ec.EllipticCurvePrivateKey
    attacker_key: ec.EllipticCurvePrivateKey
    paa: x509.Certificate
    pai: x509.Certificate
    dac_good: x509.Certificate
    dac_revoked: x509.Certificate
    dac_keys: dict

    @classmethod
    def generate(cls, now: dt.datetime | None = None) -> "Pki":
        now = now or dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        paa_key, pai_key, attacker_key = _key(), _key(), _key()

        def build(subject, issuer, key, issuer_key, *, ca: bool, path_len=None, serial=None):
            ku = (x509.KeyUsage(False, False, False, False, False, True, True, False, False) if ca
                  else x509.KeyUsage(True, False, False, False, False, False, False, False, False))
            return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                    .public_key(key.public_key()).serial_number(serial or x509.random_serial_number())
                    .not_valid_before(now - 30 * DAY).not_valid_after(now + 3650 * DAY)
                    .add_extension(x509.BasicConstraints(ca, path_len if ca else None), True)
                    .add_extension(ku, True)
                    .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False)
                    .sign(issuer_key, hashes.SHA256()))

        paa_name = matter_name("Harness PAA")
        pai_name = matter_name("Harness PAI", VID)
        paa = build(paa_name, paa_name, paa_key, paa_key, ca=True, path_len=1)
        pai = build(pai_name, paa_name, pai_key, paa_key, ca=True, path_len=0, serial=PAI_SERIAL)
        keys = {GOOD_SERIAL: _key(), REVOKED_SERIAL: _key()}
        dac_name = lambda s: matter_name(f"Harness DAC {s:04X}", VID, PID)
        good = build(dac_name(GOOD_SERIAL), pai_name, keys[GOOD_SERIAL], pai_key, ca=False, serial=GOOD_SERIAL)
        revoked = build(dac_name(REVOKED_SERIAL), pai_name, keys[REVOKED_SERIAL], pai_key, ca=False, serial=REVOKED_SERIAL)
        return cls(now, paa_key, pai_key, attacker_key, paa, pai, good, revoked, keys)

    # ------------------------------------------------------------------ delegated signer
    def delegated_signer(self, *, crl_sign: bool = True, under: str = "pai"):
        """A non-CA CRL signer issued by the PAI, profiled on the delegated signers in the live
        ledger (VID 0x6006): CA false, keyUsage cRLSign, issued by the delegator (the PAI)."""
        key = _key()
        parent, parent_key = (self.paa, self.paa_key) if under == "paa" else (self.pai, self.pai_key)
        name = matter_name("Harness PAA CRL Signer") if under == "paa" else matter_name("Harness CRL Signer", VID)
        cert = (x509.CertificateBuilder().subject_name(name)
                .issuer_name(parent.subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(self.now - 30 * DAY).not_valid_after(self.now + 3650 * DAY)
                .add_extension(x509.BasicConstraints(False, None), True)
                .add_extension(x509.KeyUsage(not crl_sign, False, False, False, False, False, crl_sign, False, False), True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(parent_key.public_key()), False)
                .sign(parent_key, hashes.SHA256()))
        return cert, key

    # ------------------------------------------------------------------ CRLs
    def crl(self, *, serials=(REVOKED_SERIAL,), this_update=None, next_update=None, signer_key=None,
            issuer: x509.Name | None = None, akid_key=None, critical_unknown_ext=False,
            idp_url: str | None = None, drop_next_update=False, delegated=None, authority: str = "pai",
            crl_number: int = 1) -> bytes:
        """DER CRL for the PAI. Defaults: valid, fresh (issued yesterday, 30 days validity).

        delegated=(signer_cert, signer_key) builds an indirect CRL like the live delegated ones:
        issued and signed by the delegated signer, critical IssuingDistributionPoint with
        indirectCRL and onlyContainsUserCerts, and a certificateIssuer naming the PAI on each entry.
        authority="paa" makes it the PAA's CRL (entries are PAI serials, onlyContainsCACerts).
        """
        auth_cert = self.paa if authority == "paa" else self.pai
        this_update = this_update or self.now - DAY
        next_update = next_update or this_update + 30 * DAY
        if delegated:
            signer_cert, signer_key = delegated
            issuer = issuer or signer_cert.subject
            akid_key = akid_key or signer_key
        b = (x509.CertificateRevocationListBuilder()
             .issuer_name(issuer or self.pai.subject)
             .last_update(this_update).next_update(next_update)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key((akid_key or self.pai_key).public_key()), False)
             .add_extension(x509.CRLNumber(crl_number), False))
        if idp_url or delegated:
            b = b.add_extension(x509.IssuingDistributionPoint(
                full_name=[x509.UniformResourceIdentifier(idp_url or "http://crl.invalid/pai.crl")], relative_name=None,
                only_contains_user_certs=bool(delegated) and authority == "pai",
                only_contains_ca_certs=bool(delegated) and authority == "paa", only_some_reasons=None,
                indirect_crl=bool(delegated), only_contains_attribute_certs=False), True)
        if critical_unknown_ext:
            b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x05\x00"), True)
        for s in serials:
            rb = x509.RevokedCertificateBuilder().serial_number(s).revocation_date(this_update)
            if delegated:
                rb = rb.add_extension(x509.CertificateIssuer([x509.DirectoryName(auth_cert.subject)]), True)
            b = b.add_revoked_certificate(rb.build())
        key = signer_key or self.pai_key
        crl = b.sign(key, hashes.SHA256())
        data = crl.public_bytes(serialization.Encoding.DER)
        if drop_next_update:
            data = _resign_without_next_update(crl, key)
        return data


# ---------------------------------------------------------------------- DER surgery
def _tlv(buf: bytes, i: int) -> tuple[int, int, int]:
    """Return (tag_end, content_start, content_end) of the TLV at offset i."""
    j = i + 1
    first = buf[j]
    j += 1
    if first < 0x80:
        n = first
    else:
        k = first & 0x7F
        n = int.from_bytes(buf[j:j + k], "big")
        j += k
    return i + 1, j, j + n


def _children(buf: bytes) -> list[bytes]:
    out, i = [], 0
    while i < len(buf):
        _, cs, ce = _tlv(buf, i)
        out.append(buf[i:ce])
        i = ce
    return out


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _seq(*parts: bytes) -> bytes:
    body = b"".join(parts)
    return b"\x30" + _len(len(body)) + body


def _resign_without_next_update(crl: x509.CertificateRevocationList, key) -> bytes:
    """RFC 5280 makes nextUpdate optional in ASN.1 (Matter requires it); build that CRL."""
    tbs = crl.tbs_certlist_bytes
    _, cs, ce = _tlv(tbs, 0)
    kids = _children(tbs[cs:ce])
    # tbsCertList: version, signature, issuer, thisUpdate, nextUpdate, revokedCertificates?, [0] extensions
    time_tags = (0x17, 0x18)
    assert kids[3][0] in time_tags and kids[4][0] in time_tags, "unexpected tbsCertList layout"
    new_tbs = _seq(*(kids[:4] + kids[5:]))
    sig = key.sign(new_tbs, ec.ECDSA(hashes.SHA256()))
    sig_alg = _seq(bytes.fromhex("06082a8648ce3d040302"))  # ecdsa-with-SHA256
    bit = b"\x03" + _len(len(sig) + 1) + b"\x00" + sig
    return _seq(new_tbs, sig_alg, bit)
