"""FIRST EPSS collector.

EPSS is published once per day. Checking every 3h and finding the same
score_date is recorded as `no_change` (not a failure). Scores are updated only
when a new score_date is actually published.

Storage policy (docs/data-policy.md section 5):
- epss_scores: full universe for the latest KEEP_FULL_DATES score dates
  (day-over-day deltas for every CVE).
- epss_history: permanent daily history for tracked CVEs only.
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import re
import time
from datetime import date, timedelta
from pathlib import Path

from ..db import iso, transaction, utcnow
from ..http import FetchError, HttpClient
from ..runs import RunRecorder

CURRENT = "https://epss.cyentia.com/epss_scores-current.csv.gz"
DATED = "https://epss.cyentia.com/epss_scores-{d}.csv.gz"
API = "https://api.first.org/data/v1/epss"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
HEADER_RE = re.compile(r"#model_version:(?P<mv>[^,]+),score_date:(?P<sd>\S+)")
MIN_ROWS = 100_000            # sanity floor; the real file had ~426k rows on 2026-12-12
MAX_DECOMPRESSED = 256 * 1024 * 1024
KEEP_FULL_DATES = 3


class EpssValidationError(ValueError):
    pass


def parse_csv_gz(blob: bytes) -> tuple[str, str, list[tuple[str, float, float]]]:
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as gz:
        raw = gz.read(MAX_DECOMPRESSED + 1)
    if len(raw) > MAX_DECOMPRESSED:
        raise EpssValidationError("decompressed EPSS file exceeds size limit")
    text = raw.decode("utf-8")
    first, _, rest = text.partition("\n")
    m = HEADER_RE.match(first.strip())
    if not m:
        raise EpssValidationError(f"unexpected header line: {first[:120]!r}")
    score_date = m.group("sd")[:10]
    date.fromisoformat(score_date)
    reader = csv.reader(io.StringIO(rest))
    if next(reader, None) != ["cve", "epss", "percentile"]:
        raise EpssValidationError("unexpected column header")
    rows, seen = [], set()
    for line in reader:
        if not line:
            continue
        if len(line) != 3 or not CVE_RE.match(line[0]):
            raise EpssValidationError(f"malformed row: {line[:3]}")
        e, p = float(line[1]), float(line[2])
        if not (0.0 <= e <= 1.0 and 0.0 <= p <= 1.0):
            raise EpssValidationError(f"out-of-range value: {line}")
        if line[0] in seen:
            raise EpssValidationError(f"duplicate CVE {line[0]}")
        seen.add(line[0])
        rows.append((line[0], e, p))
    if len(rows) < MIN_ROWS:
        raise EpssValidationError(f"only {len(rows)} rows (< {MIN_ROWS}); refusing partial file")
    return m.group("mv"), score_date, rows


def tracked_cves(con) -> list[str]:
    q = """SELECT cve_id FROM kev_catalog WHERE removed_at IS NULL
           UNION SELECT cve_id FROM vulnerabilities WHERE cvss_max_v3v4 >= 9.0 OR nvd_cisa_kev = 1"""
    return [r[0] for r in con.execute(q)]


def _store_full(con, model: str, score_date: str, rows, url: str, sha: str) -> int:
    tracked = set(tracked_cves(con))
    now = iso(utcnow())
    with transaction(con):
        con.execute("DELETE FROM epss_scores WHERE score_date=?", (score_date,))
        con.executemany("INSERT INTO epss_scores VALUES (?,?,?,?)", ((score_date, c, e, p) for c, e, p in rows))
        con.executemany("INSERT OR REPLACE INTO epss_history VALUES (?,?,?,?,?)",
                        ((c, score_date, e, p, model) for c, e, p in rows if c in tracked))
        con.execute("INSERT OR REPLACE INTO epss_releases VALUES (?,?,?,?,?,?, 'full')",
                    (score_date, model, len(rows), now, url, sha))
        keep = [r[0] for r in con.execute(
            "SELECT score_date FROM epss_releases WHERE coverage='full' ORDER BY score_date DESC LIMIT ?",
            (KEEP_FULL_DATES,))]
        con.execute(f"DELETE FROM epss_scores WHERE score_date NOT IN ({','.join('?' * len(keep))})", keep)
    return len(rows)


def _save_raw(raw_dir: Path | None, score_date: str, blob: bytes, retention_days: int) -> None:
    if raw_dir is None:
        return
    d = raw_dir / "epss"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"epss_scores-{score_date}.csv.gz").write_bytes(blob)
    cutoff = date.fromisoformat(score_date) - timedelta(days=retention_days)
    for f in d.glob("epss_scores-*.csv.gz"):
        try:
            if date.fromisoformat(f.stem.split("-", 1)[1].removesuffix(".csv")) < cutoff:
                f.unlink()
        except ValueError:
            pass


def _api_fallback(con, http: HttpClient, rec: RunRecorder, sleep) -> str:
    cves = tracked_cves(con)
    if not cves:
        rec.stats.notes.append("API fallback skipped: no tracked CVEs yet")
        return "failed"
    got, score_dates = [], set()
    for i in range(0, len(cves), 100):
        url = f"{API}?cve={','.join(cves[i:i + 100])}"
        try:
            if i:
                sleep(1.0)
            res = http.get(url)
            rec.stats.http_requests += 1
            rec.stats.attempts += res.attempts
            j = json.loads(res.body)
            for d in j.get("data") or []:
                got.append((d["cve"], float(d["epss"]), float(d["percentile"]), d["date"]))
                score_dates.add(d["date"])
        except (FetchError, ValueError, KeyError) as e:
            rec.stats.http_requests += 1
            rec.error("fetch", e, url)
    if not got:
        return "failed"
    now = iso(utcnow())
    with transaction(con):
        con.executemany("INSERT OR REPLACE INTO epss_history VALUES (?,?,?,?,NULL)",
                        ((c, sd, e, p) for c, e, p, sd in got))
        for sd in score_dates:
            con.execute("INSERT OR IGNORE INTO epss_releases VALUES (?,?,?,?,?,?, 'tracked_only')",
                        (sd, None, sum(1 for g in got if g[3] == sd), now, API, "n/a"))
    rec.stats.collected_count = rec.stats.validated_count = rec.stats.written_count = len(got)
    rec.stats.expected_count = len(cves)
    rec.stats.data_timestamp = max(score_dates)
    rec.stats.fallback_used = "FIRST API (tracked CVEs only)"
    rec.stats.notes.append(f"API fallback: {len(got)}/{len(cves)} tracked CVEs; full universe NOT refreshed")
    return "partial"


def collect(con, http: HttpClient, rec: RunRecorder, raw_dir: Path | None = None,
            retention_days: int = 7, backfill: bool = True, sleep=time.sleep) -> str:
    try:
        res = http.get(CURRENT, max_bytes=64 * 1024 * 1024)
        rec.stats.http_requests += 1
        rec.stats.attempts += res.attempts
        model, score_date, rows = parse_csv_gz(res.body)
    except (FetchError, ValueError, OSError, EOFError) as e:   # OSError covers BadGzipFile
        rec.stats.http_requests += 1
        rec.error("fetch" if isinstance(e, FetchError) else "validate", e, CURRENT)
        rec.stats.notes.append(f"primary failed: {e}")
        return _api_fallback(con, http, rec, sleep)

    rec.stats.data_timestamp = score_date
    rec.stats.collected_count = rec.stats.validated_count = rec.stats.expected_count = len(rows)
    have = {r[0] for r in con.execute("SELECT score_date FROM epss_releases WHERE coverage='full'")}
    status = "no_change"
    if score_date in have:
        rec.stats.notes.append(f"score_date {score_date} already stored (model {model})")
    else:
        rec.stats.written_count = _store_full(con, model, score_date, rows, CURRENT, hashlib.sha256(res.body).hexdigest())
        _save_raw(raw_dir, score_date, res.body, retention_days)
        con.execute("UPDATE source_state SET data_version=? WHERE source_id='epss'", (score_date,))
        status = "success"

    # Ensure the previous day exists so day-over-day deltas can be computed.
    prev = (date.fromisoformat(score_date) - timedelta(days=1)).isoformat()
    if backfill and prev not in have:
        url = DATED.format(d=prev)
        try:
            r2 = http.get(url, max_bytes=64 * 1024 * 1024)
            rec.stats.http_requests += 1
            m2, sd2, rows2 = parse_csv_gz(r2.body)
            if sd2 != prev:
                raise EpssValidationError(f"backfill file declares score_date {sd2}, expected {prev}")
            _store_full(con, m2, sd2, rows2, url, hashlib.sha256(r2.body).hexdigest())
            _save_raw(raw_dir, sd2, r2.body, retention_days)
            rec.stats.notes.append(f"backfilled previous day {prev} ({len(rows2)} rows)")
        except (FetchError, ValueError, OSError, EOFError) as e:
            rec.stats.http_requests += 1
            rec.error("fetch", e, url)
            rec.stats.notes.append(f"previous-day backfill failed: {e}; deltas will show as unknown")
    return status
