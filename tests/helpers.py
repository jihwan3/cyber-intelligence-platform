"""Test doubles. Nothing here touches the network."""
from __future__ import annotations

import gzip
import io
import json
import urllib.error
from email.message import Message

from cip import db
from cip.http import HttpClient
from cip.runs import RunRecorder

PUBLIC = lambda host: ["93.184.216.34"]   # documentation-range public IP


class FakeResp:
    def __init__(self, status: int, body: bytes, headers: dict | None = None):
        self.status = status
        self._buf = io.BytesIO(body)
        m = Message()
        for k, v in (headers or {}).items():
            m[k] = v
        self.headers = m

    def read(self, n=-1):
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Router:
    """Maps URL substrings to a queue of responses (bytes | (status, bytes) | Exception)."""

    def __init__(self, routes: dict):
        self.routes = {k: list(v) if isinstance(v, list) else [v] for k, v in routes.items()}
        self.calls: list[str] = []

    def __call__(self, req, timeout):
        url = req.full_url
        self.calls.append(url)
        for key, queue in self.routes.items():
            if key in url:
                item = queue.pop(0) if len(queue) > 1 else queue[0]
                if isinstance(item, Exception):
                    raise item
                if isinstance(item, tuple):
                    status, body = item
                    if status >= 400:
                        hdrs = Message()
                        raise urllib.error.HTTPError(url, status, "err", hdrs, io.BytesIO(body))
                    return FakeResp(status, body)
                return FakeResp(200, item)
        raise AssertionError(f"unexpected URL {url}")


def http_error(code: int, retry_after: str | None = None):
    hdrs = Message()
    if retry_after:
        hdrs["Retry-After"] = retry_after
    return urllib.error.HTTPError("https://x", code, "err", hdrs, io.BytesIO(b""))


def client(router, **kw) -> HttpClient:
    return HttpClient(user_agent="test", opener=router, resolver=PUBLIC, sleep=lambda s: None, **kw)


def memdb():
    return db.connect(":memory:")


def recorder(con, source="nvd", mode="auto"):
    return RunRecorder(con, source, mode, "batch")


# ---- fixtures -------------------------------------------------------------

def nvd_item(cid, published="2026-12-01T10:00:00.000", modified="2026-12-02T10:00:00.000",
             v31=None, v40=None, v31_type="Secondary"):
    metrics = {}
    if v31 is not None:
        metrics["cvssMetricV31"] = [{"source": "cna@example", "type": v31_type, "cvssData": {
            "version": "3.1", "baseScore": v31, "baseSeverity": "CRITICAL" if v31 >= 9 else "HIGH",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "attackVector": "NETWORK",
            "attackComplexity": "LOW", "privilegesRequired": "NONE", "userInteraction": "NONE"}}]
    if v40 is not None:
        metrics["cvssMetricV40"] = [{"source": "cna@example", "type": "Secondary", "cvssData": {
            "version": "4.0", "baseScore": v40, "baseSeverity": "CRITICAL" if v40 >= 9 else "HIGH",
            "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "attackVector": "NETWORK", "attackComplexity": "LOW", "privilegesRequired": "NONE",
            "userInteraction": "NONE"}}]
    metrics["ssvcV203"] = [{"source": "cisa", "ssvcData": {"options": [
        {"exploitation": "none"}, {"automatable": "yes"}, {"technicalImpact": "total"}]}}]
    return {"cve": {"id": cid, "sourceIdentifier": "cna@example", "published": published,
                    "lastModified": modified, "vulnStatus": "Awaiting Analysis",
                    "descriptions": [{"lang": "en", "value": f"desc {cid}"}], "metrics": metrics,
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
                    "references": [{"url": "https://vendor.example/adv", "source": "cna"}]}}


def nvd_page(items, total, start=0):
    return json.dumps({"resultsPerPage": len(items), "startIndex": start, "totalResults": total,
                       "format": "NVD_CVE", "version": "2.0", "vulnerabilities": items}).encode()


def kev_doc(cves, version="2026.12.11", count=None):
    vulns = [{"cveID": c, "vendorProject": "Acme", "product": "Widget", "vulnerabilityName": f"{c} bug",
              "dateAdded": "2026-12-10", "shortDescription": "x", "requiredAction": "patch",
              "dueDate": "2026-12-31", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": [],
              "forensicTriage": "n/a"} for c in cves]
    return json.dumps({"title": "KEV", "catalogVersion": version, "dateReleased": "2026-12-11T20:18:40Z",
                       "count": len(vulns) if count is None else count, "vulnerabilities": vulns}).encode()


def epss_gz(score_date="2026-12-12", n=100_001, extra_rows=(), header=None):
    lines = [header or f"#model_version:v2026.06.15,score_date:{score_date}T12:00:23Z", "cve,epss,percentile"]
    lines += [f"CVE-2020-{i:05d},0.01000,0.50000" for i in range(n)]
    lines += list(extra_rows)
    return gzip.compress(("\n".join(lines) + "\n").encode())
