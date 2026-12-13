"""Collect a reproducible snapshot: DCL records plus the raw bytes of every CRL.

Layout of a snapshot directory:
    meta.json                 when, from where, tool version
    dcl/<name>.json           raw DCL responses
    crl/<sha256>.crl          raw CRL bytes as served (content-addressed)
    fetch.json                one record per CRL URL: status, http code, sha256, timing
The audit step reads only this directory, so a snapshot can be re-audited offline.
"""
from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import hashlib
import json
import pathlib
import time
import urllib.error
import urllib.request

from . import __version__
from .dcl import USER_AGENT, DclClient

MAX_CRL_BYTES = 32 * 1024 * 1024


def fetch_url(url: str, timeout: float = 25) -> tuple[dict, bytes | None]:
    rec: dict = {"url": url, "fetched_at": dt.datetime.now(dt.timezone.utc).isoformat()}
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(MAX_CRL_BYTES + 1)
            rec.update(status="ok", http=r.status, final_url=r.geturl(),
                       content_type=r.headers.get("Content-Type"),
                       last_modified=r.headers.get("Last-Modified"))
        if len(data) > MAX_CRL_BYTES:
            rec.update(status="too_large")
            data = None
    except urllib.error.HTTPError as e:
        rec.update(status="http_error", http=e.code)
        data = None
    except Exception as e:  # DNS, TLS, timeout, reset ...
        rec.update(status="network_error", error=f"{type(e).__name__}: {e}"[:200])
        data = None
    rec["elapsed_s"] = round(time.monotonic() - t0, 3)
    if data is not None:
        rec["sha256"] = hashlib.sha256(data).hexdigest()
        rec["size"] = len(data)
    return rec, data


def take(out_dir: str | pathlib.Path, base: str | None = None, workers: int = 8, with_compliance: bool = True) -> pathlib.Path:
    out = pathlib.Path(out_dir)
    (out / "dcl").mkdir(parents=True, exist_ok=True)
    (out / "crl").mkdir(exist_ok=True)
    client = DclClient(base) if base else DclClient()
    started = dt.datetime.now(dt.timezone.utc)

    def dump(name: str, data) -> None:
        (out / "dcl" / f"{name}.json").write_text(json.dumps(data))

    points = client.revocation_points()
    dump("revocation_points", points)
    dump("approved_certificates", client.approved_certificates())
    dump("vendors", client.vendors())
    if with_compliance:
        dump("compliance_info", client.compliance_info())

    urls = sorted({p["dataURL"] for p in points if p.get("dataURL")})
    records = []
    with cf.ThreadPoolExecutor(workers) as ex:
        for rec, data in ex.map(fetch_url, urls):
            if data is not None:
                path = out / "crl" / f"{rec['sha256']}.crl"
                if not path.exists():
                    path.write_bytes(data)
            records.append(rec)
    (out / "fetch.json").write_text(json.dumps(records, indent=1))
    meta = {
        "tool": "revokecheck", "version": __version__, "dcl": client.base,
        "started_at": started.isoformat(),
        "finished_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "revocation_points": len(points), "crl_urls": len(urls),
        "crl_fetched": sum(r["status"] == "ok" for r in records),
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=1))
    return out
