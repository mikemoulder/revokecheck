"""Minimal read-only client for the public DCL REST observer."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

MAINNET = "https://on.dcl.csa-iot.org"
TESTNET = "https://on.test-net.dcl.csa-iot.org"
USER_AGENT = "revokecheck/0.1 (research; read-only)"


class DclError(RuntimeError):
    pass


class DclClient:
    def __init__(self, base: str = MAINNET, timeout: float = 40, retries: int = 4, page: int = 500):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.retries = retries
        self.page = page

    def get(self, path: str, params: dict | None = None) -> dict:
        url = f"{self.base}/dcl/{path.lstrip('/')}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        last = None
        for attempt in range(self.retries):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return json.load(r)
            except urllib.error.HTTPError as e:
                if e.code in (400, 404, 501):
                    raise DclError(f"{url}: HTTP {e.code}") from e
                last = e
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
                last = e
            time.sleep(1 + 2 * attempt)
        raise DclError(f"{url}: {last}")

    def paginate(self, path: str, key: str) -> list[dict]:
        out: list[dict] = []
        next_key = None
        while True:
            params = {"pagination.limit": self.page}
            if next_key:
                params["pagination.key"] = next_key
            body = self.get(path, params)
            if key not in body:
                raise DclError(f"{path}: response has no '{key}'")
            out.extend(body[key])
            next_key = (body.get("pagination") or {}).get("next_key")
            if not next_key:
                return out

    # Endpoints used by the monitor -------------------------------------------------
    def revocation_points(self) -> list[dict]:
        return self.paginate("pki/revocation-points", "PkiRevocationDistributionPoint")

    def approved_certificates(self) -> list[dict]:
        return self.paginate("pki/certificates", "approvedCertificates")

    def compliance_info(self) -> list[dict]:
        return self.paginate("compliance/compliance-info", "complianceInfo")

    def vendors(self) -> list[dict]:
        return self.paginate("vendorinfo/vendors", "vendorInfo")
