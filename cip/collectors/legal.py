"""Agency guidance boards (KISA · PIPC · FSEC) for the 법령·제도 menu.

Each board is fetched independently; a board that fails is recorded with its real error and the
others continue (run status 'partial'). Only title, posting date and the original link are
stored: no body text, no attachments, no generated summaries.

A board is read in full (max_pages) until it has stored documents, then only its first
incremental_pages pages per run, which is enough for boards that post a few items a month.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.parse
from datetime import date, datetime
from pathlib import Path

from .. import intel
from ..config import ROOT
from ..db import iso, transaction, utcnow
from ..http import FetchError, HttpClient
from ..runs import RunRecorder


class BoardError(ValueError):
    """The page answered but its structure did not match (site redesign); never silently empty."""


def load_config(path: Path | None = None) -> dict:
    return json.loads((path or ROOT / "config" / "legal.json").read_text(encoding="utf-8"))


def board_hosts(cfg: dict) -> frozenset[str]:
    return frozenset(urllib.parse.urlsplit(b["url"]).hostname for b in cfg["boards"])


def _date(s: str | None) -> str | None:
    if not s:
        return None
    try:
        return date.fromisoformat(s.strip()[:10]).isoformat()
    except ValueError:
        return None


def _title(s: str) -> str:
    return intel.defang(intel.clean_text(s, intel.TITLE_MAX))


# ---------------------------------------------------------------- parsers (pure, unit-tested)

KISA_ROW = re.compile(
    r'<a href="(/20603\d{2}/form\?postSeq=\d+)[^"]*">\s*([^<]+?)\s*</a>\s*</td>\s*<td class="date">\s*([\d-]{10})',
    re.S)


def parse_kisa(html: str) -> list[dict]:
    out = []
    for path, title, d in KISA_ROW.findall(html):
        out.append({"url": "https://www.kisa.or.kr" + path, "title": _title(title), "published": _date(d)})
    if not out and "form?postSeq=" in html:
        raise BoardError("KISA: 게시물 행 구조를 인식하지 못함")
    return out


PIPC_ROW = re.compile(
    r"\$bbs\.view\('(\d+)'.*?<span class=\"qmaText[^\"]*\">\s*([^<]+?)\s*</span>.*?"
    r"<td class=\"ac oneMobileHide\">\s*(\d{4}-\d{2}-\d{2})\s*</td>", re.S)
PIPC_VIEW = "https://www.privacy.go.kr/front/bbs/bbsView.do?bbsNo=BBSMSTR_000000000049&bbscttNo="


def parse_pipc(html: str) -> list[dict]:
    out = [{"url": PIPC_VIEW + n, "title": _title(t), "published": _date(d)} for n, t, d in PIPC_ROW.findall(html)]
    if not out and "$bbs.view(" in html:
        raise BoardError("PIPC: 게시물 행 구조를 인식하지 못함")
    return out


def parse_fsec(body: bytes, menu_no: int) -> list[dict]:
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise BoardError(f"FSEC: JSON이 아닌 응답: {e}") from e
    if doc.get("resultCode") != "00" or not isinstance(doc.get("resultData"), list):
        msg = str(doc.get("resultMsg") or "")[:120]
        raise BoardError(f"FSEC: 예상과 다른 응답 resultCode={doc.get('resultCode')!r} resultMsg={msg!r}")
    out = []
    for it in doc["resultData"]:
        no = it.get("bbsNo")
        if not isinstance(no, int) or not it.get("title"):
            continue
        out.append({"url": f"https://www.fsec.or.kr/bbs/detail?bbsNo={no}&menuNo={menu_no}",
                    "title": _title(it["title"]), "published": _date(it.get("regDate"))})
    return out


# ---------------------------------------------------------------- fetch

def _fetch_page(http: HttpClient, b: dict, page: int) -> tuple[list[dict], int]:
    if b["kind"] == "kisa":
        res = http.get(f"{b['url']}?page={page}", max_bytes=4 * 1024 * 1024)
        return parse_kisa(res.body.decode("utf-8", "replace")), res.attempts
    if b["kind"] == "pipc":
        res = http.get(f"{b['url']}&pageIndex={page}", max_bytes=8 * 1024 * 1024)
        return parse_pipc(res.body.decode("utf-8", "replace")), res.attempts
    if b["kind"] == "fsec":
        res = http.post_json(b["url"], {"menuNo": str(b["menu_no"]),
                                        "pagingSearchDto": {"page": page, "pageSize": "10", "searchContents": ""}},
                             max_bytes=4 * 1024 * 1024)
        return parse_fsec(res.body, b["menu_no"]), res.attempts
    raise BoardError(f"unknown board kind {b['kind']!r}")


def _board_state(con, b: dict, now: str, **kw) -> None:
    con.execute("""INSERT INTO legal_boards (board_id, agency, name, url, home) VALUES (?,?,?,?,?)
                   ON CONFLICT(board_id) DO UPDATE SET agency=excluded.agency, name=excluded.name,
                     url=excluded.url, home=excluded.home""",
                (b["id"], b["agency"], b["name"], b["url"], b.get("home")))
    if kw:
        sets = ", ".join(f"{k}=?" for k in kw)     # keys are fixed column names from this module
        con.execute(f"UPDATE legal_boards SET last_attempt_at=?, {sets} WHERE board_id=?", (now, *kw.values(), b["id"]))


def collect(con, http: HttpClient, rec: RunRecorder, cfg: dict | None = None, now: datetime | None = None,
            sleep=time.sleep) -> str:
    cfg = cfg or load_config()
    now_s = iso(now or utcnow())
    st = rec.stats
    st.expected_count = 0
    ok = failed = 0
    newest: str | None = None
    for b in cfg["boards"]:
        with transaction(con):
            _board_state(con, b, now_s)
        have = con.execute("SELECT COUNT(*) FROM legal_documents WHERE board_id=?", (b["id"],)).fetchone()[0]
        pages = b["incremental_pages"] if have else b["max_pages"]
        items: list[dict] = []
        try:
            for p in range(1, pages + 1):
                if p > 1 and b.get("page_delay"):
                    sleep(float(b["page_delay"]))       # polite pacing for boards that throttle bursts
                try:
                    got, attempts = _fetch_page(http, b, p)
                except BoardError as e:
                    st.http_requests += 1
                    if p > 1 and items:
                        # Past the last page some boards answer with an error code instead of an
                        # empty list. Keep the pages already read; record what the board said.
                        st.notes.append(f"{b['id']}: page {p} ended the list: {str(e)[:160]}")
                        break
                    raise BoardError(f"page {p}: {e}") from e
                st.http_requests += 1
                st.attempts += attempts
                if not got:
                    break
                items += got
            if not items:
                raise BoardError("게시물이 0건으로 확인됨 (게시판 구조 변경 가능성)")
        except (FetchError, BoardError) as e:
            failed += 1
            rec.error("fetch" if isinstance(e, FetchError) else "parse", e, b["url"])
            with transaction(con):
                _board_state(con, b, now_s, status="error", last_error=str(e)[:500])
            st.notes.append(f"{b['id']}: error: {str(e)[:160]}")
            continue
        ok += 1
        st.expected_count += len(items)
        st.collected_count += len(items)
        seen: set[str] = set()
        with transaction(con):
            for it in items:
                url = intel.canonical_url(it["url"])
                if not url or not it["title"]:
                    st.rejected_count += 1
                    continue
                did = hashlib.sha256(url.encode()).hexdigest()[:20]
                if did in seen:
                    st.duplicate_count += 1
                    continue
                seen.add(did)
                st.validated_count += 1
                cur = con.execute("SELECT title, published FROM legal_documents WHERE doc_id=?", (did,)).fetchone()
                if cur is None:
                    con.execute("""INSERT INTO legal_documents (doc_id, board_id, url, title, published,
                                   first_seen_at, last_seen_at) VALUES (?,?,?,?,?,?,?)""",
                                (did, b["id"], url, it["title"], it["published"], now_s, now_s))
                    st.written_count += 1
                elif (cur["title"], cur["published"]) != (it["title"], it["published"]):
                    con.execute("UPDATE legal_documents SET title=?, published=?, last_seen_at=? WHERE doc_id=?",
                                (it["title"], it["published"], now_s, did))
                    st.written_count += 1
                else:
                    con.execute("UPDATE legal_documents SET last_seen_at=? WHERE doc_id=?", (now_s, did))
            total = con.execute("SELECT COUNT(*), MAX(published) FROM legal_documents WHERE board_id=?",
                                (b["id"],)).fetchone()
            _board_state(con, b, now_s, status="ok", last_error=None, last_success_at=now_s,
                         item_count=total[0], newest_item=total[1])
        if total[1] and (newest is None or total[1] > newest):
            newest = total[1]
    st.data_timestamp = newest
    if ok == 0:
        return "failed"
    if failed:
        return "partial"
    return "success" if st.written_count else "no_change"
