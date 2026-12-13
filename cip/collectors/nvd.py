"""NVD CVE API 2.0 collector.

Why client-side filtering: verified on 2026-12-13 that the server-side filter
`cvssV4Severity=CRITICAL` returned 0 results while v4.0 CRITICAL records
existed in the same window, and `cvssV3Severity=CRITICAL` returned far fewer
than the CNA-scored records. Watchlist A therefore pulls *every* CVE published
in the window and filters locally on all v3.x/v4.0 scores from all sources.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.parse
import zlib
from datetime import datetime, timedelta
from typing import Any

from ..db import iso, parse_iso, transaction, utcnow
from ..http import FetchError, HttpClient
from ..runs import RunRecorder
from ..watchlists import load_technologies, match, products_of

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
MAX_RANGE = timedelta(days=120)       # NVD API limit for date ranges
INCREMENTAL_OVERLAP = timedelta(hours=2)
FULL_EVERY = timedelta(hours=24)      # daily full-window re-verification
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
VERSION_ORDER = {"4.0": 4, "3.1": 3, "3.0": 2, "2.0": 1}


def _fmt(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%S.000Z")


# ---------------------------------------------------------------- parsing

def parse_cvss(metrics: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for key, entries in (metrics or {}).items():
        if not key.startswith("cvssMetric"):
            continue
        for m in entries or []:
            d = m.get("cvssData") or {}
            if "baseScore" not in d:
                continue
            ver = str(d.get("version") or {"cvssMetricV2": "2.0", "cvssMetricV30": "3.0",
                                             "cvssMetricV31": "3.1", "cvssMetricV40": "4.0"}.get(key, "?"))
            out.append({
                "version": ver,
                "source": m.get("source") or "unknown",
                "type": m.get("type"),
                "base_score": float(d["baseScore"]),
                "severity": d.get("baseSeverity") or m.get("baseSeverity"),
                "vector": d.get("vectorString"),
                "attack_vector": d.get("attackVector") or d.get("accessVector"),
                "attack_complexity": d.get("attackComplexity") or d.get("accessComplexity"),
                "privileges_required": d.get("privilegesRequired") or d.get("authentication"),
                "user_interaction": d.get("userInteraction"),
            })
    return out


def representative(scores: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Representative CVSS (docs/data-policy.md section 3):
    newest version first (4.0 > 3.1 > 3.0 > 2.0); within a version the NVD
    'Primary' assessment before CNA 'Secondary'; then the higher score; then
    source id (deterministic tie-break)."""
    if not scores:
        return None
    return sorted(scores, key=lambda s: (-VERSION_ORDER.get(s["version"], 0),
                                         0 if s.get("type") == "Primary" else 1,
                                         -s["base_score"], s["source"]))[0]


def parse_ssvc(metrics: dict[str, Any]) -> dict[str, str | None]:
    res = {"exploitation": None, "automatable": None, "technicalImpact": None}
    for key, entries in (metrics or {}).items():
        if not key.startswith("ssvc"):
            continue
        for m in entries or []:
            data = m.get("ssvcData") or {}
            for opt in data.get("options") or []:
                for k, v in opt.items():
                    if k in res and res[k] is None:
                        res[k] = v
    return res


def parse_record(item: dict[str, Any]) -> dict[str, Any]:
    """Raise ValueError on schema violations (record is then rejected, not guessed)."""
    cve = item.get("cve")
    if not isinstance(cve, dict):
        raise ValueError("missing 'cve' object")
    cid = cve.get("id")
    if not isinstance(cid, str) or not CVE_RE.match(cid):
        raise ValueError(f"invalid CVE id: {cid!r}")
    pub, mod = parse_iso(cve.get("published")), parse_iso(cve.get("lastModified"))
    if pub is None or mod is None:
        raise ValueError(f"{cid}: missing published/lastModified")
    metrics = cve.get("metrics") or {}
    scores = parse_cvss(metrics)
    rep = representative(scores)
    v3v4 = [s["base_score"] for s in scores if s["version"] in ("3.0", "3.1", "4.0")]
    desc = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), None)
    cwes = sorted({d.get("value") for w in cve.get("weaknesses") or [] for d in w.get("description") or []
                   if d.get("value")})
    cpes = sorted({m.get("criteria") for c in cve.get("configurations") or [] for n in c.get("nodes") or []
                   for m in n.get("cpeMatch") or [] if m.get("vulnerable") and m.get("criteria")})
    refs = [{"url": r.get("url"), "source": r.get("source"), "tags": r.get("tags") or []}
            for r in cve.get("references") or [] if r.get("url")]
    ssvc = parse_ssvc(metrics)
    raw = json.dumps(item, sort_keys=True, separators=(",", ":")).encode()
    return {
        "cve_id": cid, "source_identifier": cve.get("sourceIdentifier"),
        "nvd_published": iso(pub), "nvd_last_modified": iso(mod), "vuln_status": cve.get("vulnStatus"),
        "description_en": desc, "cwes": json.dumps(cwes), "cpes": json.dumps(cpes),
        "affected": json.dumps(cve["affected"]) if cve.get("affected") else None,
        "references_json": json.dumps(refs), "nvd_cisa_kev": 1 if cve.get("cisaExploitAdd") else 0,
        "ssvc_exploitation": ssvc["exploitation"], "ssvc_automatable": ssvc["automatable"],
        "ssvc_technical_impact": ssvc["technicalImpact"],
        "cvss_rep_score": rep["base_score"] if rep else None, "cvss_rep_version": rep["version"] if rep else None,
        "cvss_rep_source": rep["source"] if rep else None, "cvss_rep_vector": rep["vector"] if rep else None,
        "cvss_max_v3v4": max(v3v4) if v3v4 else None,
        "_scores": scores, "_raw": raw, "_sha": hashlib.sha256(raw).hexdigest(),
    }


# ---------------------------------------------------------------- storage

def store(con, rec: dict[str, Any], now: str) -> str:
    """Upsert one parsed record. Returns 'inserted' | 'updated' | 'unchanged' | 'stale'."""
    cur = con.execute("SELECT nvd_last_modified, raw_sha256, cvss_rep_score, cvss_rep_version "
                      "FROM vulnerabilities WHERE cve_id=?", (rec["cve_id"],)).fetchone()
    if cur is not None:
        if cur["raw_sha256"] == rec["_sha"]:
            return "unchanged"
        if parse_iso(cur["nvd_last_modified"]) > parse_iso(rec["nvd_last_modified"]):
            return "stale"   # never overwrite newer data with an older copy
        if (cur["cvss_rep_score"], cur["cvss_rep_version"]) != (rec["cvss_rep_score"], rec["cvss_rep_version"]):
            con.execute("INSERT OR REPLACE INTO cvss_changes VALUES (?,?,?,?,?,?)",
                        (rec["cve_id"], now, cur["cvss_rep_score"], rec["cvss_rep_score"],
                         cur["cvss_rep_version"], rec["cvss_rep_version"]))
    cols = [k for k in rec if not k.startswith("_")]
    vals = [rec[k] for k in cols]
    con.execute(
        f"INSERT INTO vulnerabilities ({','.join(cols)}, first_seen_at, updated_at, raw_sha256) "
        f"VALUES ({','.join('?' * len(cols))}, ?, ?, ?) ON CONFLICT(cve_id) DO UPDATE SET "
        + ",".join(f"{c}=excluded.{c}" for c in cols) + ", updated_at=excluded.updated_at, raw_sha256=excluded.raw_sha256",
        vals + [now, now, rec["_sha"]])
    con.execute("DELETE FROM cvss_scores WHERE cve_id=?", (rec["cve_id"],))
    for s in rec["_scores"]:
        con.execute("INSERT OR REPLACE INTO cvss_scores VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (rec["cve_id"], s["version"], s["source"], s["type"], s["base_score"], s["severity"],
                     s["vector"], s["attack_vector"], s["attack_complexity"], s["privileges_required"],
                     s["user_interaction"], now))
    con.execute("INSERT OR REPLACE INTO cve_raw VALUES (?,?,?,?)",
                (rec["cve_id"], now, rec["_sha"], zlib.compress(rec["_raw"], 6)))
    return "inserted" if cur is None else "updated"


def in_scope(con, r: dict[str, Any], now: datetime, window_days: int) -> bool:
    """Retention scope for records arriving via lastModified (incremental) queries.
    Kept: already tracked, published inside the rolling window, any v3/v4 >= 9.0,
    or known-exploited (NVD marker or present in the KEV table). Out-of-scope
    records are counted, not silently dropped (docs/data-policy.md section 4)."""
    if r["nvd_cisa_kev"] or (r["cvss_max_v3v4"] is not None and r["cvss_max_v3v4"] >= 9.0):
        return True
    if parse_iso(r["nvd_published"]) >= now - timedelta(days=window_days + 1):
        return True
    if r["cvss_max_v3v4"] is not None and r["cvss_max_v3v4"] >= 7.0:   # Watchlist B candidate
        _, techs = load_technologies()
        if match(*products_of(r["cpes"], r["affected"]), techs):
            return True
    if con.execute("SELECT 1 FROM vulnerabilities WHERE cve_id=?", (r["cve_id"],)).fetchone():
        return True
    return con.execute("SELECT 1 FROM kev_catalog WHERE cve_id=?", (r["cve_id"],)).fetchone() is not None


# ---------------------------------------------------------------- collector

def plan_window(con, mode: str, now: datetime, window_days: int) -> tuple[str, dict[str, str]]:
    st = con.execute("SELECT cursor, last_full_at FROM source_state WHERE source_id='nvd'").fetchone()
    cursor = parse_iso(st["cursor"]) if st else None
    last_full = parse_iso(st["last_full_at"]) if st else None
    if mode == "auto":
        if last_full is None or now - last_full >= FULL_EVERY or cursor is None or now - cursor > MAX_RANGE:
            mode = "full"
        else:
            mode = "incremental"
    if mode == "full":
        start = now - timedelta(days=window_days + 1)   # +1 day margin for timezone/edge effects
        return "full", {"pubStartDate": _fmt(start), "pubEndDate": _fmt(now)}
    if cursor is None:
        raise ValueError("incremental mode requested but no cursor exists; run full first")
    start = max(cursor - INCREMENTAL_OVERLAP, now - MAX_RANGE)
    return "incremental", {"lastModStartDate": _fmt(start), "lastModEndDate": _fmt(now)}


def _paged(con, http: HttpClient, rec: RunRecorder, params: dict[str, str], api_key: str | None,
           sleep, keep=None) -> tuple[bool, int]:
    """Fetch every page for `params`. Each page is stored in its own transaction.
    `keep(record) -> bool` filters what is stored (others counted as out_of_scope).
    Returns (complete, unique_count). Completeness is checked against totalResults."""
    headers = {"apiKey": api_key} if api_key else {}
    pause = 0.7 if api_key else 6.5          # NVD: 50 req/30s with key, 5 req/30s without
    seen: set[str] = set()
    start_index, expected, complete = 0, None, False
    counts = {"inserted": 0, "updated": 0, "unchanged": 0, "stale": 0, "out_of_scope": 0}
    while True:
        q = dict(params, startIndex=str(start_index), resultsPerPage=str(PAGE_SIZE))
        url = f"{API}?{urllib.parse.urlencode(q)}".replace("hasKev=", "hasKev")
        if rec.stats.http_requests:
            sleep(pause)
        try:
            res = http.get(url, headers=headers)
            rec.stats.http_requests += 1
            rec.stats.attempts += res.attempts
            page = json.loads(res.body)
            if not isinstance(page, dict) or not isinstance(page.get("vulnerabilities"), list) \
                    or not isinstance(page.get("totalResults"), int):
                raise ValueError("unexpected NVD response schema")
        except (FetchError, ValueError) as e:
            rec.stats.http_requests += 1
            rec.error("fetch" if isinstance(e, FetchError) else "parse", e, url)
            rec.stats.notes.append(f"page at startIndex={start_index} failed: {e}")
            break
        if expected is None:
            expected = page["totalResults"]
        elif page["totalResults"] != expected:
            rec.stats.notes.append(f"totalResults changed during paging: {expected} -> {page['totalResults']}")
            expected = max(expected, page["totalResults"])
        stamp = iso(utcnow())
        with transaction(con):
            for item in page["vulnerabilities"]:
                rec.stats.collected_count += 1
                try:
                    r = parse_record(item)
                except (ValueError, TypeError, KeyError) as e:
                    rec.stats.rejected_count += 1
                    rec.error("validate", ValueError(str(e)), url)
                    continue
                if r["cve_id"] in seen:
                    rec.stats.duplicate_count += 1
                    continue
                seen.add(r["cve_id"])
                rec.stats.validated_count += 1
                if keep is not None and not keep(r):
                    counts["out_of_scope"] += 1
                    continue
                counts[store(con, r, stamp)] += 1
        n = len(page["vulnerabilities"])
        start_index += n
        if n == 0 or start_index >= page["totalResults"]:
            complete = True
            break
    if expected is not None:
        rec.stats.expected_count = (rec.stats.expected_count or 0) + expected
    rec.stats.written_count += counts["inserted"] + counts["updated"]
    rec.stats.notes.append("store: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    if complete and expected is not None and len(seen) + rec.stats.rejected_count < expected:
        rec.stats.notes.append(f"coverage gap: unique={len(seen)} rejected={rec.stats.rejected_count} expected={expected}")
        complete = False
    return complete, len(seen)


def collect(con, http: HttpClient, rec: RunRecorder, mode: str = "auto", window_days: int = 30,
            api_key: str | None = None, sleep=time.sleep, now: datetime | None = None) -> str:
    now = now or utcnow()
    eff_mode, params = plan_window(con, mode, now, window_days)
    rec.stats.notes.append(f"effective_mode={eff_mode}")
    rec.stats.window_start, rec.stats.window_end = next(iter(params.values())), list(params.values())[1]
    keep = (lambda r: in_scope(con, r, now, window_days)) if eff_mode == "incremental" else None
    complete, unique = _paged(con, http, rec, params, api_key, sleep, keep)
    rec.stats.data_timestamp = rec.stats.window_end
    if not complete or rec.stats.rejected_count:
        return "partial" if rec.stats.validated_count else "failed"
    # Advance the cursor only after a complete, validated pass.
    with transaction(con):
        con.execute("UPDATE source_state SET cursor=?, data_version=? WHERE source_id='nvd'",
                    (rec.stats.window_end, rec.stats.window_end))
        if eff_mode == "full":
            con.execute("UPDATE source_state SET last_full_at=? WHERE source_id='nvd'", (iso(now),))
    return "no_change" if unique == 0 else "success"


MAX_SINGLE_LOOKUPS = 25


def collect_kev_details(con, http: HttpClient, rec: RunRecorder, api_key: str | None = None,
                        sleep=time.sleep, now: datetime | None = None) -> str:
    """NVD details for every KEV CVE (Watchlist C), regardless of publication date.

    Once per 24h: `hasKev` query (verified 2026-12-13: totalResults == KEV count,
    1 page). Between full passes: look up newly added KEV CVEs that have no NVD
    record yet, by cveId (capped per run)."""
    now = now or utcnow()
    st = con.execute("SELECT last_full_at FROM source_state WHERE source_id='nvd_kev'").fetchone()
    last_full = parse_iso(st["last_full_at"]) if st else None
    if last_full is None or now - last_full >= FULL_EVERY:
        rec.stats.notes.append("effective_mode=full (hasKev)")
        complete, unique = _paged(con, http, rec, {"hasKev": ""}, api_key, sleep)
        kev_n = con.execute("SELECT COUNT(*) FROM kev_catalog WHERE removed_at IS NULL").fetchone()[0]
        rec.stats.notes.append(f"NVD hasKev={unique}, KEV catalog={kev_n}")
        rec.stats.data_timestamp = iso(now)
        if not complete or rec.stats.rejected_count:
            return "partial" if rec.stats.validated_count else "failed"
        con.execute("UPDATE source_state SET last_full_at=?, data_version=? WHERE source_id='nvd_kev'",
                    (iso(now), iso(now)))
        return "success"
    missing = [r[0] for r in con.execute(
        """SELECT k.cve_id FROM kev_catalog k LEFT JOIN vulnerabilities v USING(cve_id)
           WHERE k.removed_at IS NULL AND v.cve_id IS NULL ORDER BY k.date_added DESC, k.cve_id""")]
    rec.stats.notes.append(f"effective_mode=gap-fill missing={len(missing)}")
    if not missing:
        return "no_change"
    ok = True
    for cid in missing[:MAX_SINGLE_LOOKUPS]:
        complete, _ = _paged(con, http, rec, {"cveId": cid}, api_key, sleep)
        ok = ok and complete
    if len(missing) > MAX_SINGLE_LOOKUPS:
        rec.stats.notes.append(f"{len(missing) - MAX_SINGLE_LOOKUPS} KEV CVEs left for next run")
        ok = False
    return "success" if ok else ("partial" if rec.stats.validated_count else "failed")


