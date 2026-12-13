"""A local stand-in for the DCL REST observer plus the CRL host, for one case at a time.

Serves the endpoints both the connectedhomeip generator and matter.js call, in the
response shapes of the real MainNet observer (checked against live responses):

  GET /dcl/pki/revocation-points                     paginated, default page 100 like MainNet
  GET /dcl/pki/revocation-points/{issuerSKID}
  GET /dcl/pki/root-certificates
  GET /dcl/pki/certificates/{subject_b64}/{skid}
  GET /dcl/pki/all-certificates?subjectKeyId=...
  GET <case CRL paths>

Every request is logged so the report can show which CRLs an implementation fetched.
"""
from __future__ import annotations

import base64
import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .cases import Case, Served
from .pki import DAY, Pki, matter_name, pem, skid_hex

DEFAULT_PAGE = 100
STALL_SECONDS = 600


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False


def colon_skid(hex_upper: str) -> str:
    return ":".join(hex_upper[i:i + 2] for i in range(0, len(hex_upper), 2))


def _b64name(name: x509.Name) -> str:
    return base64.b64encode(name.public_bytes()).decode()


class World:
    """Everything the mock serves for one case."""

    def __init__(self, pki: Pki, case: Case):
        self.pki = pki
        self.case = case
        self.points: list[dict] = []
        self.served: dict[str, Served] = {s.path: s for s in case.served}
        self.approved: dict[str, x509.Certificate] = {skid_hex(pki.paa): pki.paa}
        self.roots: set[str] = {skid_hex(pki.paa)}
        self.page = DEFAULT_PAGE
        for i in range(case.filler_points):
            self._add_filler(i)
        self.points.extend(case.points)

    def _add_filler(self, i: int) -> None:
        """An unrelated, fully valid PAI with a fresh empty CRL under the same PAA."""
        p = self.pki
        k = ec.generate_private_key(ec.SECP256R1())
        name = matter_name(f"Filler PAI {i}", 0xFFF1)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(p.paa.subject)
                .public_key(k.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(p.now - 30 * DAY).not_valid_after(p.now + 3650 * DAY)
                .add_extension(x509.BasicConstraints(True, 0), True)
                .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(p.paa_key.public_key()), False)
                .sign(p.paa_key, hashes.SHA256()))
        crl = (x509.CertificateRevocationListBuilder().issuer_name(name)
               .last_update(p.now - DAY).next_update(p.now + 30 * DAY)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(k.public_key()), False)
               .sign(k, hashes.SHA256()))
        from cryptography.hazmat.primitives import serialization
        path = f"/crl/filler/{i}.crl"
        self.served[path] = Served(path, crl.public_bytes(serialization.Encoding.DER))
        self.points.append(dict(vid=0xFFF1, pid=0, isPAA=False, label=f"filler-{i}", crlSignerCertificate=pem(cert),
                                issuerSubjectKeyID=skid_hex(cert), dataURL=path, dataFileSize="", dataDigest="",
                                dataDigestType=0, revocationType=1, schemaVersion=0, crlSignerDelegator=""))


class ReplayWorld(World):
    """The mock serves a RevokeCheck snapshot of the real ledger instead of a case: real point
    records, real approved certificates and the CRL bytes collected with them. Each dataURL is
    rewritten to the mock, so the implementation reads exactly what was fetched, offline."""

    def __init__(self, snapshot: str, page: int = DEFAULT_PAGE):
        import pathlib
        snap = pathlib.Path(snapshot)
        self.case = None
        self.page = page
        self.served = {}
        self.approved, self.roots = {}, set()
        for entry in json.loads((snap / "dcl/approved_certificates.json").read_text()):
            for c in entry.get("certs", []):
                try:
                    cert = x509.load_pem_x509_certificate(c["pemCert"].encode())
                except ValueError:
                    continue
                k = skid_hex(cert)
                self.approved[k] = cert
                if c.get("isRoot"):
                    self.roots.add(k)
        fetch = {f["url"]: f for f in json.loads((snap / "fetch.json").read_text())}
        self.points, self.original_urls = [], {}
        for i, p in enumerate(json.loads((snap / "dcl/revocation_points.json").read_text())):
            f = fetch.get(p["dataURL"], {})
            path = f"/replay/{i}.crl"
            body = (snap / "crl" / f"{f['sha256']}.crl").read_bytes() if f.get("status") == "ok" else None
            self.served[path] = Served(path, body, 200 if body is not None else (f.get("http") or 404))
            self.original_urls[path] = p["dataURL"]
            self.points.append(dict(p, dataURL=path))


class MockDcl:
    def __init__(self, world: World, host: str = "127.0.0.1"):
        self.world = world
        self.log: list[str] = []
        handler = self._handler()
        self.httpd = _Server((host, 0), handler)
        self.stop = threading.Event()
        self.base = f"http://{host}:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.httpd.shutdown()
        self.httpd.server_close()

    def point_records(self) -> list[dict]:
        """Point records with absolute dataURLs."""
        return [dict(p, dataURL=self.base + p["dataURL"]) for p in self.world.points]

    def _handler(self):
        mock = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # quiet
                pass

            def _json(self, obj, status=200):
                body = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _not_found(self):
                self._json({"code": 5, "message": "rpc error: code = NotFound desc = not found", "details": []}, 404)

            def do_GET(self):
                u = urllib.parse.urlsplit(self.path)
                q = urllib.parse.parse_qs(u.query)
                mock.log.append(u.path)
                w = mock.world
                path = urllib.parse.unquote(u.path)

                if path in w.served:
                    s = w.served[path]
                    if s.stall:
                        mock.stop.wait(STALL_SECONDS)
                        return
                    if s.body is None or s.status != 200:
                        self.send_response(s.status or 404)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", s.content_type)
                    self.send_header("Content-Length", str(len(s.body)))
                    self.end_headers()
                    self.wfile.write(s.body)
                    return

                if path == "/dcl/pki/revocation-points":
                    recs = mock.point_records()
                    limit = int(q.get("pagination.limit", [w.page])[0])
                    start = int(base64.b64decode(q["pagination.key"][0]).decode()) if "pagination.key" in q else 0
                    page = recs[start:start + limit]
                    nxt = start + limit
                    key = base64.b64encode(str(nxt).encode()).decode() if nxt < len(recs) else None
                    return self._json({"PkiRevocationDistributionPoint": page,
                                       "pagination": {"next_key": key, "total": str(len(recs))}})

                if path.startswith("/dcl/pki/revocation-points/"):
                    skid = path.rsplit("/", 1)[1].replace(":", "").upper()
                    pts = [p for p in mock.point_records() if p["issuerSubjectKeyID"].upper() == skid]
                    if not pts:
                        return self._not_found()
                    return self._json({"pkiRevocationDistributionPointsByIssuerSubjectKeyID":
                                       {"issuerSubjectKeyID": skid, "points": pts, "schemaVersion": 0}})

                if path == "/dcl/pki/root-certificates":
                    return self._json({"approvedRootCertificates": {"schemaVersion": 0, "certs": [
                        {"subject": _b64name(c.subject), "subjectKeyId": colon_skid(k)}
                        for k, c in w.approved.items() if k in w.roots]}})

                def cert_entry(c, key):
                    root = key in w.roots
                    return {"subject": _b64name(c.subject), "subjectKeyId": colon_skid(key), "certs": [{
                        "pemCert": pem(c), "serialNumber": str(c.serial_number), "issuer": _b64name(c.issuer),
                        "authorityKeyId": colon_skid(key) if root else "", "rootSubject": _b64name(c.subject),
                        "rootSubjectKeyId": colon_skid(key), "isRoot": root, "owner": "harness",
                        "subject": _b64name(c.subject), "subjectKeyId": colon_skid(key), "approvals": [],
                        "subjectAsText": c.subject.rfc4514_string(), "rejects": [], "vid": 0xFFF1,
                        "certificateType": 0, "schemaVersion": 0}], "schemaVersion": 0}

                if path in ("/dcl/pki/certificates", "/dcl/vendorinfo/vendors", "/dcl/compliance/compliance-info"):
                    # list endpoints, used by revokecheck's own collector (monitor mode tests)
                    if path == "/dcl/pki/certificates":
                        items, key = [cert_entry(c, k) for k, c in w.approved.items()], "approvedCertificates"
                    elif path == "/dcl/vendorinfo/vendors":
                        items, key = [{"vendorID": 0xFFF1, "vendorName": "Harness Test Vendor"}], "vendorInfo"
                    else:
                        items, key = [], "complianceInfo"
                    return self._json({key: items, "pagination": {"next_key": None, "total": str(len(items))}})

                if path.startswith("/dcl/pki/certificates/"):
                    skid = path.rsplit("/", 1)[1].replace(":", "").upper()
                    c = w.approved.get(skid)
                    return self._json({"approvedCertificates": cert_entry(c, skid)}) if c else self._not_found()

                if path == "/dcl/pki/all-certificates":
                    skid = q.get("subjectKeyId", [""])[0].replace(":", "").upper()
                    c = w.approved.get(skid)
                    if not c:
                        return self._not_found()
                    return self._json({"certificates": [cert_entry(c, skid)], "pagination": {"next_key": None, "total": "1"}})

                return self._not_found()

        return H
