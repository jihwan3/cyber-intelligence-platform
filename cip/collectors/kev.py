"""CISA KEV collector: GitHub raw (primary) -> cisa.gov feed (official fallback).

The whole catalog is validated *before* anything is written. A catalog that
fails validation never replaces the stored one.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date
from typing import Any

from ..db import iso, transaction, utcnow
from ..http import FetchError, HttpClient
from ..runs import RunRecorder

PRIMARY = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
FALLBACK = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
KNOWN = {"cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
         "requiredAction", "dueDate", "knownRansomwareCampaignUse", "notes", "cwes"}
# A catalog that shrinks by more than this many entries is treated as suspect.
MAX_SHRINK = 5


class KevValidationError(ValueError):
    pass


def validate(doc: Any) -> list[dict[str, Any]]:
    if not isinstance(doc, dict):
        raise KevValidationError("root is not an object")
    for k in ("catalogVersion", "dateReleased", "count", "vulnerabilities"):
        if k not in doc:
            raise KevValidationError(f"missing field {k}")
    vulns = doc["vulnerabilities"]
    if not isinstance(vulns, list):
        raise KevValidationError("vulnerabilities is not a list")
    if doc["count"] != len(vulns):
        raise KevValidationError(f"declared count {doc['count']} != actual {len(vulns)}")
    ids = set()
    for v in vulns:
        cid = v.get("cveID")
        if not isinstance(cid, str) or not CVE_RE.match(cid):
            raise KevValidationError(f"invalid cveID {cid!r}")
        if cid in ids:
            raise KevValidationError(f"duplicate cveID {cid}")
        ids.add(cid)
        date.fromisoformat(v.get("dateAdded", ""))       # raises ValueError if malformed
        if v.get("dueDate"):
            date.fromisoformat(v["dueDate"])
    return vulns


def collect(con, http: HttpClient, rec: RunRecorder) -> str:
    doc = body = used = None
    for url, label in ((PRIMARY, None), (FALLBACK, "cisa.gov feed")):
        try:
            res = http.get(url, max_bytes=32 * 1024 * 1024)
            rec.stats.http_requests += 1
            rec.stats.attempts += res.attempts
            candidate = json.loads(res.body)
            validate(candidate)
            doc, body, used = candidate, res.body, url
            rec.stats.fallback_used = label
            break
        except (FetchError, ValueError) as e:   # JSONDecodeError and KevValidationError are ValueErrors
            rec.stats.http_requests += 1
            rec.error("fetch" if isinstance(e, FetchError) else "validate", e, url)
            rec.stats.notes.append(f"{url}: {e}")
    if doc is None:
        return "failed"

    vulns = doc["vulnerabilities"]
    rec.stats.expected_count = doc["count"]
    rec.stats.collected_count = rec.stats.validated_count = len(vulns)
    rec.stats.data_timestamp = doc["dateReleased"]
    version = doc["catalogVersion"]

    prev = con.execute("SELECT catalog_version, actual_count FROM kev_snapshots ORDER BY fetched_at DESC LIMIT 1").fetchone()
    if prev and prev["catalog_version"] == version:
        rec.stats.notes.append(f"catalogVersion {version} unchanged")
        return "no_change"
    if prev and len(vulns) < prev["actual_count"] - MAX_SHRINK:
        rec.error("validate", KevValidationError(
            f"catalog shrank from {prev['actual_count']} to {len(vulns)}; refusing to overwrite"), used)
        return "failed"

    now = iso(utcnow())
    current = {v["cveID"] for v in vulns}
    existing = {r[0] for r in con.execute("SELECT cve_id FROM kev_catalog WHERE removed_at IS NULL")}
    added = sorted(current - existing) if existing else []
    removed = sorted(existing - current)
    with transaction(con):
        for v in vulns:
            extra = {k: val for k, val in v.items() if k not in KNOWN}
            con.execute(
                """INSERT INTO kev_catalog (cve_id, vendor_project, product, vulnerability_name, date_added,
                     short_description, required_action, due_date, known_ransomware_use, notes, cwes, extra_json,
                     first_seen_at, last_seen_version, removed_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)
                   ON CONFLICT(cve_id) DO UPDATE SET vendor_project=excluded.vendor_project,
                     product=excluded.product, vulnerability_name=excluded.vulnerability_name,
                     date_added=excluded.date_added, short_description=excluded.short_description,
                     required_action=excluded.required_action, due_date=excluded.due_date,
                     known_ransomware_use=excluded.known_ransomware_use, notes=excluded.notes,
                     cwes=excluded.cwes, extra_json=excluded.extra_json,
                     last_seen_version=excluded.last_seen_version, removed_at=NULL""",
                (v["cveID"], v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"),
                 v["dateAdded"], v.get("shortDescription"), v.get("requiredAction"), v.get("dueDate"),
                 v.get("knownRansomwareCampaignUse"), v.get("notes"), json.dumps(v.get("cwes") or []),
                 json.dumps(extra) if extra else None, now, version))
        for cid in removed:
            con.execute("UPDATE kev_catalog SET removed_at=? WHERE cve_id=?", (now, cid))
        con.execute("INSERT OR REPLACE INTO kev_snapshots VALUES (?,?,?,?,?,?,?,?,?)",
                    (version, doc["dateReleased"], doc["count"], len(vulns), now, used,
                     hashlib.sha256(body).hexdigest(), json.dumps(added), json.dumps(removed)))
        con.execute("UPDATE source_state SET data_version=? WHERE source_id='kev'", (version,))
    rec.stats.written_count = len(vulns)
    rec.stats.notes.append(f"catalogVersion={version} added={len(added)} removed={len(removed)}"
                           + (" (initial load: additions not computed)" if not existing else ""))
    return "success"
