"""SK 전략 인텔리전스: weekly import of the user's own brief from the original platform.

The original page embeds its issues as `const strategicReports=[...]`. Each issue is stored as-is
(one row per issue date), so earlier issues stay available here even if the original drops them.
This module never writes or edits analysis text.

The original is behind Vercel Deployment Protection. Access uses Vercel's "Protection Bypass for
Automation" secret from the environment (GitHub Actions secret); it is sent only to the configured
host, stripped on any cross-host redirect, and never logged. Without it the run is recorded as
skipped ("not configured"), not as a fabricated failure.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.parse
from datetime import date, datetime
from pathlib import Path

from ..config import ROOT
from ..db import iso, transaction, utcnow
from ..http import FetchError, HttpClient
from ..runs import RunRecorder
from ..weekly import NOT_CONFIGURED

MARKER = re.compile(r"(?:const|let|var)\s+strategicReports\s*=\s*")
MAX_ISSUES = 520                 # ten years of weekly issues; a guard against a runaway page


class StrategicError(ValueError):
    pass


def load_config(path: Path | None = None) -> dict:
    return json.loads((path or ROOT / "config" / "strategic.json").read_text(encoding="utf-8"))


def source_host(cfg: dict) -> str:
    return urllib.parse.urlsplit(cfg["source_url"]).hostname


def canonical(report: dict) -> str:
    return json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def valid_issue(r) -> str | None:
    """Reason the object is not a usable issue, or None."""
    if not isinstance(r, dict):
        return "not an object"
    try:
        date.fromisoformat(str(r.get("date")))
    except ValueError:
        return f"bad date {r.get('date')!r}"
    if not isinstance(r.get("edition"), str) or not r["edition"].strip():
        return "missing edition"
    if not isinstance(r.get("sections"), list) or not all(isinstance(s, dict) for s in r["sections"]):
        return "sections is not a list of objects"
    return None


def extract_reports(page: str) -> list:
    m = MARKER.search(page)
    if not m:
        low = page.lower()
        if "vercel" in low and any(w in low for w in ("log in", "login", "authentication", "sso")):
            raise StrategicError("원본이 로그인 화면을 반환함 (보호 우회 비밀값이 틀렸거나 만료됨)")
        raise StrategicError("원본 페이지에서 strategicReports 데이터를 찾지 못함 (구조 변경 가능성)")
    try:
        arr, _ = json.JSONDecoder().raw_decode(page, m.end())
    except ValueError as e:
        raise StrategicError(f"strategicReports를 JSON으로 읽지 못함: {e}") from e
    if not isinstance(arr, list):
        raise StrategicError("strategicReports가 배열이 아님")
    if len(arr) > MAX_ISSUES:
        raise StrategicError(f"회차 수가 비정상적으로 많음: {len(arr)}")
    return arr


def store(con, reports: list, now_s: str, st) -> None:
    with transaction(con):
        for r in reports:
            why = valid_issue(r)
            if why:
                st.rejected_count += 1
                st.notes.append(f"rejected issue: {why}")
                continue
            st.validated_count += 1
            body = canonical(r)
            h = hashlib.sha256(body.encode()).hexdigest()
            cur = con.execute("SELECT sha256 FROM strategic_reports WHERE issue_date=?", (r["date"],)).fetchone()
            if cur is None:
                con.execute("""INSERT INTO strategic_reports (issue_date, edition, payload, sha256, first_seen_at,
                               last_seen_at) VALUES (?,?,?,?,?,?)""", (r["date"], r["edition"], body, h, now_s, now_s))
                st.written_count += 1
                st.notes.append(f"new issue {r['date']} · {r['edition']}")
            elif cur["sha256"] != h:
                con.execute("""UPDATE strategic_reports SET edition=?, payload=?, sha256=?, last_seen_at=?, revised_at=?
                               WHERE issue_date=?""", (r["edition"], body, h, now_s, now_s, r["date"]))
                st.written_count += 1
                st.notes.append(f"revised issue {r['date']} · {r['edition']}")
            else:
                con.execute("UPDATE strategic_reports SET last_seen_at=? WHERE issue_date=?", (now_s, r["date"]))


def collect(con, http: HttpClient, rec: RunRecorder, cfg: dict, secret: str | None = None,
            now: datetime | None = None) -> str:
    now_s = iso(now or utcnow())
    st = rec.stats
    secret = secret if secret is not None else os.environ.get(cfg["secret_env"])
    if not secret:
        st.notes.append(f"{NOT_CONFIGURED}: {cfg['secret_env']} 비밀값이 없어 원본에 접근하지 않음")
        return "skipped"
    try:
        res = http.get(cfg["source_url"], headers={"x-vercel-protection-bypass": secret}, max_bytes=8 * 1024 * 1024)
        st.http_requests += 1
        st.attempts += res.attempts
        reports = extract_reports(res.body.decode("utf-8", "replace"))
    except FetchError as e:
        rec.error("fetch", e, cfg["source_url"])
        st.notes.append(f"error: {str(e)[:200]}")
        return "failed"
    except StrategicError as e:
        rec.error("parse", e, cfg["source_url"])
        st.notes.append(f"error: {e}")
        return "failed"
    st.expected_count = st.collected_count = len(reports)
    store(con, reports, now_s, st)
    if st.validated_count == 0:
        return "failed"
    newest = con.execute("SELECT MAX(issue_date) FROM strategic_reports").fetchone()[0]
    st.data_timestamp = newest
    if st.rejected_count:
        return "partial"
    return "success" if st.written_count else "no_change"
