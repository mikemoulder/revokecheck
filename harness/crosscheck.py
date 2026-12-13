"""Re-derive the auditor's main real-ledger verdicts with an independent implementation.

    python3 -m harness.crosscheck data/snap-2026-12-13 --out results/crosscheck

The auditor uses pyca/cryptography. This uses the OpenSSL command line on the same saved
bytes, offline, and compares, point by point:

  parse       openssl crl parses the bytes (as DER, or as PEM)       vs RC-UNPARSEABLE / RC-PEM
  expiry      openssl's nextUpdate, compared with the snapshot time  vs RC-EXPIRED
  signature   openssl crl -verify against the listed signer          vs RC-SIG

Every disagreement is listed. Points whose signer certificate OpenSSL itself cannot read
(RC-SIGNER-PARSE) are reported separately, since neither tool can check them.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def openssl(*args: str, data: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], input=data, capture_output=True, timeout=30)


def point_key(p: dict) -> str:
    return f"vid={p['vid']}/pid={p['pid']}/{p['label']}/{p['issuerSubjectKeyID']}"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harness.crosscheck")
    ap.add_argument("snapshot")
    ap.add_argument("--out", default="results/crosscheck")
    args = ap.parse_args(argv)
    snap = pathlib.Path(args.snapshot)
    meta = json.loads((snap / "meta.json").read_text())
    now = dt.datetime.fromisoformat(meta["finished_at"].replace("Z", "+00:00"))
    points = json.loads((snap / "dcl/revocation_points.json").read_text())
    fetch = {f["url"]: f for f in json.loads((snap / "fetch.json").read_text())}
    findings = json.loads((snap / "findings.json").read_text())["findings"]
    rules = collections.defaultdict(set)
    for f in findings:
        rules[f["point"]].add(f["rule"])

    tally = collections.Counter()
    disagreements = []
    scratch = ROOT / "2_preprocess/revokecheck/.tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as d:
        for p in points:
            key = point_key(p)
            r = rules.get(key, set())
            f = fetch.get(p["dataURL"], {})
            if f.get("status") != "ok":
                tally["not_fetched"] += 1
                continue
            crl_path = snap / "crl" / f"{f['sha256']}.crl"
            raw = crl_path.read_bytes()
            fmt = "PEM" if raw.lstrip().startswith(b"-----BEGIN") else "DER"
            parsed = openssl("crl", "-inform", fmt, "-in", str(crl_path), "-noout", "-nextupdate")
            ok_parse = parsed.returncode == 0
            tally["parsed" if ok_parse else "parse_failed"] += 1
            if ok_parse != ("RC-UNPARSEABLE" not in r):
                disagreements.append({"point": key, "check": "parse", "openssl": ok_parse, "auditor": sorted(r)})
            if fmt == "PEM":
                tally["pem"] += 1
                if "RC-PEM" not in r:
                    disagreements.append({"point": key, "check": "pem", "openssl": "PEM", "auditor": sorted(r)})
            if not ok_parse:
                continue
            line = parsed.stdout.decode().strip()            # nextUpdate=Oct 11 00:00:00 2026 GMT
            value = line.split("=", 1)[1] if "=" in line else "NONE"
            if value == "NONE":
                expired = None
            else:
                nu = dt.datetime.strptime(value, "%b %d %H:%M:%S %Y GMT").replace(tzinfo=dt.timezone.utc)
                expired = nu < now - dt.timedelta(minutes=10)
            tally["expired" if expired else "fresh" if expired is False else "no_next_update"] += 1
            if bool(expired) != ("RC-EXPIRED" in r):
                disagreements.append({"point": key, "check": "expiry", "openssl": value, "auditor": sorted(r)})
            # signature against the listed signer
            signer_pem = p["crlSignerCertificate"]
            sp = pathlib.Path(d) / "signer.pem"
            sp.write_text(signer_pem)
            if openssl("x509", "-in", str(sp), "-noout").returncode != 0:
                tally["signer_unreadable"] += 1
                if "RC-SIGNER-PARSE" not in r:
                    disagreements.append({"point": key, "check": "signer", "openssl": "unreadable", "auditor": sorted(r)})
                continue
            pub = openssl("x509", "-in", str(sp), "-noout", "-pubkey").stdout
            pk = pathlib.Path(d) / "pub.pem"
            pk.write_bytes(pub)
            # openssl crl -verify needs a CA file whose subject matches the CRL issuer; extract
            # the signed part and signature instead so a name mismatch cannot mask the result.
            der = raw if fmt == "DER" else openssl("crl", "-inform", "PEM", "-in", str(crl_path), "-outform", "DER").stdout
            tbs, sig = split_crl(der)
            tp, sg = pathlib.Path(d) / "tbs.der", pathlib.Path(d) / "sig.der"
            tp.write_bytes(tbs)
            sg.write_bytes(sig)
            v = openssl("dgst", "-sha256", "-verify", str(pk), "-signature", str(sg), str(tp))
            good = v.returncode == 0
            tally["sig_valid" if good else "sig_invalid"] += 1
            if good != ("RC-SIG" not in r):
                disagreements.append({"point": key, "check": "signature", "openssl": good, "auditor": sorted(r)})

    out = ROOT / args.out
    out.mkdir(parents=True, exist_ok=True)
    result = {"snapshot": str(snap), "judged_at": now.isoformat(), "points": len(points),
              "tally": dict(tally), "disagreements": disagreements}
    (out / "crosscheck.json").write_text(json.dumps(result, indent=1))
    print(json.dumps({"tally": dict(tally), "disagreements": len(disagreements)}))
    for x in disagreements[:10]:
        print("  ", x)
    return 0


def split_crl(der: bytes) -> tuple[bytes, bytes]:
    """CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue BIT STRING }"""
    def tlv(buf, i):
        n = buf[i + 1]
        j = i + 2
        if n & 0x80:
            k = n & 0x7F
            n = int.from_bytes(buf[j:j + k], "big")
            j += k
        return j, j + n
    cs, _ = tlv(der, 0)
    _, tbs_end = tlv(der, cs)
    tbs = der[cs:tbs_end]
    _, alg_end = tlv(der, tbs_end)
    bs, be = tlv(der, alg_end)
    return tbs, der[bs + 1:be]   # skip the unused-bits byte


if __name__ == "__main__":
    raise SystemExit(main())
