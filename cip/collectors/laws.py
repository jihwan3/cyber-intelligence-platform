"""Weekly law-version check for the 법령·제도 menu.

Reads the public current-version page of each configured law on 국가법령정보센터
(https://www.law.go.kr/법령/<약칭>) and records what the page states: the 시행일, 법률 번호,
공포일 and 개정 구분. No API key is needed and no law text is stored. A page whose structure no
longer matches is an error, never an empty or guessed value.
"""
from __future__ import annotations

import html
import re
import time
import urllib.parse
from datetime import date, datetime

from ..db import iso, transaction, utcnow
from ..http import FetchError, HttpClient
from ..runs import RunRecorder

LAW_HOST = "www.law.go.kr"
TITLE = re.compile(r"<title>\s*(.+?)\s*&gt;\s*법령")
EFFECTIVE = re.compile(r"\[시행\s*(\d{4})\.\s*(\d{1,2})\.\s*(\d{1,2})\.\s*\]")
PROMULGATION = re.compile(r"법률\s*제(\d+)호,\s*(\d{4})\.\s*(\d{1,2})\.\s*(\d{1,2})\.,\s*([^\]<]+?)\s*\]")


class LawPageError(ValueError):
    pass


def law_url(lawpage: str) -> str:
    return f"https://{LAW_HOST}/" + urllib.parse.quote(f"법령/{lawpage}")


def _d(y: str, m: str, d: str) -> str:
    return date(int(y), int(m), int(d)).isoformat()


def parse_law_page(text: str) -> dict:
    t, e, p = TITLE.search(text), EFFECTIVE.search(text), PROMULGATION.search(text)
    if not (t and e and p):
        missing = [n for n, m in (("제목", t), ("시행일", e), ("법률 번호", p)) if not m]
        raise LawPageError(f"법령 페이지 구조를 인식하지 못함: {', '.join(missing)} 없음")
    return {"title": html.unescape(t.group(1)), "effective": _d(*e.groups()), "number": p.group(1),
            "promulgated": _d(*p.groups()[1:4]), "change": p.group(5).strip()}


def collect(con, http: HttpClient, rec: RunRecorder, cfg: dict, now: datetime | None = None,
            sleep=time.sleep) -> str:
    now_s = iso(now or utcnow())
    st = rec.stats
    laws = [l for l in cfg["laws"] if l.get("lawpage")]
    st.expected_count = len(laws)
    ok = changed = 0
    for i, law in enumerate(laws):
        if i:
            sleep(1.0)                                  # polite pacing; 4-5 requests a week
        url = law_url(law["lawpage"])
        try:
            res = http.get(url, max_bytes=6 * 1024 * 1024)
            st.http_requests += 1
            st.attempts += res.attempts
            got = parse_law_page(res.body.decode("utf-8", "replace"))
        except (FetchError, LawPageError) as e:
            rec.error("fetch" if isinstance(e, FetchError) else "parse", e, url)
            st.notes.append(f"{law['short']}: error: {str(e)[:160]}")
            with transaction(con):
                con.execute("""INSERT INTO legal_law_checks (law_key, checked_at, status, url, last_error)
                               VALUES (?,?, 'error', ?, ?)
                               ON CONFLICT(law_key) DO UPDATE SET checked_at=excluded.checked_at, status='error',
                                 url=excluded.url, last_error=excluded.last_error""",
                            (law["short"], now_s, url, str(e)[:500]))
            continue
        ok += 1
        st.collected_count += 1
        st.validated_count += 1
        prev = con.execute("SELECT number, effective FROM legal_law_checks WHERE law_key=? AND status='ok'",
                           (law["short"],)).fetchone()
        if prev is None or (prev["number"], prev["effective"]) != (got["number"], got["effective"]):
            st.written_count += 1
        if (got["number"], got["effective"]) != (law.get("number"), law.get("effective")):
            changed += 1
            st.notes.append(f"{law['short']}: 기준값과 다름 — 기준 제{law.get('number')}호/{law.get('effective')} "
                            f"→ 현행 제{got['number']}호/{got['effective']}")
        with transaction(con):
            con.execute("""INSERT INTO legal_law_checks (law_key, checked_at, status, url, title, effective, number,
                             promulgated, change, last_error) VALUES (?,?, 'ok', ?,?,?,?,?,?, NULL)
                           ON CONFLICT(law_key) DO UPDATE SET checked_at=excluded.checked_at, status='ok',
                             url=excluded.url, title=excluded.title, effective=excluded.effective,
                             number=excluded.number, promulgated=excluded.promulgated, change=excluded.change,
                             last_error=NULL""",
                        (law["short"], now_s, url, got["title"], got["effective"], got["number"],
                         got["promulgated"], got["change"]))
    st.data_timestamp = now_s
    if ok == 0:
        return "failed"
    if ok < len(laws):
        return "partial"
    return "success" if st.written_count else "no_change"
