"""SK 주간 동향: SK-related headlines from public sources (official newsrooms + media RSS).

Only title, publication date and the original link are stored. Media feeds are filtered to titles
that name an SK company; official newsroom items are kept as-is. Company and topic labels come
from the keyword rules in config/sk_watch.json. Nothing here writes analysis or interpretation.
"""
from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import intel
from ..config import KST, ROOT
from ..db import iso, transaction, utcnow
from ..http import FetchError, HttpClient
from ..runs import RunRecorder


class SourceError(ValueError):
    """The page answered but its structure did not match; never silently empty."""


def load_config(path: Path | None = None) -> dict:
    return json.loads((path or ROOT / "config" / "sk_watch.json").read_text(encoding="utf-8"))


def source_hosts(cfg: dict) -> frozenset[str]:
    return frozenset(urllib.parse.urlsplit(s["url"]).hostname for s in cfg["sources"])


# ---------------------------------------------------------------- classification (pure)

def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s).upper()


def companies_in(title: str, cfg: dict) -> list[str]:
    t = _norm(title)
    out = []
    for c in cfg["companies"]:
        for a in c["aliases"]:
            na = _norm(a)
            # short Latin aliases (SKT, SKC) must not match inside longer tokens such as SKTelecom ads
            if re.fullmatch(r"[A-Z]{2,4}", na):
                if re.search(rf"(?<![A-Z]){na}(?![A-Z])", t):
                    out.append(c["key"])
                    break
            elif na in t:
                out.append(c["key"])
                break
    return out


def topics_in(title: str, cfg: dict) -> list[str]:
    t = title.upper()
    hits = []
    for tp in cfg["topics"]:
        for k in tp["keywords"]:
            ku = k.upper()
            if re.fullmatch(r"[A-Z]{2,4}", ku):
                if re.search(rf"(?<![A-Z]){ku}(?![A-Z])", t):
                    hits.append(tp["key"])
                    break
            elif ku in t:
                hits.append(tp["key"])
                break
    return hits or ["other"]


# ---------------------------------------------------------------- parsers (pure)

SKN_BLOCK = re.compile(r'<a href="/pr/news-room/(\w{8,32})"[^>]*>(.*?)</a>', re.S)
SKN_TITLE = re.compile(r'<h3 class="tit">\s*(.*?)\s*</h3>', re.S)
SKN_CATE = re.compile(r'<p class="cate">\s*(.*?)\s*</p>', re.S)
SKN_DATE = re.compile(r"(20\d\d)\.(\d\d)\.(\d\d)")


def parse_sknetworks(html: str) -> list[dict]:
    out, seen = [], set()
    for pid, block in SKN_BLOCK.findall(html):
        if pid in seen:
            continue
        t, d = SKN_TITLE.search(block), SKN_DATE.search(block)
        if not t:
            continue
        seen.add(pid)
        cate = SKN_CATE.search(block)
        pub = None
        if d:
            pub = datetime(int(d.group(1)), int(d.group(2)), int(d.group(3)), tzinfo=KST).astimezone(timezone.utc)
        out.append({"url": f"https://www.sknetworks.com/pr/news-room/{pid}", "title": intel.clean_text(t.group(1), intel.TITLE_MAX),
                    "published": pub, "hint": intel.clean_text(cate.group(1), 40) if cate else None})
    if not out and "/pr/news-room/" in html:
        raise SourceError("SK네트웍스 뉴스룸: 게시물 구조를 인식하지 못함")
    return out


def parse_rss(body: bytes) -> list[dict]:
    try:
        items = intel.parse_feed(body, naive_tz="+09:00")
    except intel.FeedError as e:
        raise SourceError(f"피드 해석 실패: {e}") from e
    return [{"url": it.url, "title": intel.clean_text(it.title, intel.TITLE_MAX), "published": it.published_at, "hint": None}
            for it in items if it.url and it.title]


# ---------------------------------------------------------------- collect

def _source_state(con, s: dict, now: str, **kw) -> None:
    con.execute("""INSERT INTO sk_sources (source_id, name, url) VALUES (?,?,?)
                   ON CONFLICT(source_id) DO UPDATE SET name=excluded.name, url=excluded.url""",
                (s["id"], s["name"], s["url"]))
    if kw:
        sets = ", ".join(f"{k}=?" for k in kw)       # keys are fixed column names from this module
        con.execute(f"UPDATE sk_sources SET last_attempt_at=?, {sets} WHERE source_id=?", (now, *kw.values(), s["id"]))


def collect(con, http: HttpClient, rec: RunRecorder, cfg: dict | None = None, now: datetime | None = None) -> str:
    cfg = cfg or load_config()
    now_dt = now or utcnow()
    now_s = iso(now_dt)
    st = rec.stats
    st.expected_count = 0
    ok = failed = 0
    for s in cfg["sources"]:
        with transaction(con):
            _source_state(con, s, now_s)
        try:
            res = http.get(s["url"], max_bytes=6 * 1024 * 1024)
            st.http_requests += 1
            st.attempts += res.attempts
            rows = parse_sknetworks(res.body.decode("utf-8", "replace")) if s["kind"] == "sknetworks_html" \
                else parse_rss(res.body)
            if not rows:
                raise SourceError("항목이 0건으로 확인됨 (구조 변경 가능성)")
        except (FetchError, SourceError) as e:
            failed += 1
            rec.error("fetch" if isinstance(e, FetchError) else "parse", e, s["url"])
            st.notes.append(f"{s['id']}: error: {str(e)[:160]}")
            with transaction(con):
                _source_state(con, s, now_s, status="error", last_error=str(e)[:500])
            continue
        ok += 1
        kept = 0
        with transaction(con):
            for r in rows:
                st.collected_count += 1
                url = intel.canonical_url(r["url"])
                if not url or not r["title"]:
                    st.rejected_count += 1
                    continue
                title = intel.defang(r["title"])
                comps = companies_in(title, cfg) or (companies_in(r["hint"], cfg) if r["hint"] else [])
                if s["filter"] and not comps:
                    continue                                   # media item not about SK
                if not comps and s.get("default_company"):
                    comps = [s["default_company"]]
                pub = r["published"]
                if pub is None or pub > now_dt + timedelta(days=1):
                    st.rejected_count += 1                     # undated or future-dated: not placeable in a week
                    continue
                kept += 1
                st.validated_count += 1
                iid = hashlib.sha256(url.encode()).hexdigest()[:20]
                day = pub.astimezone(KST).date().isoformat()
                cur = con.execute("SELECT 1 FROM sk_items WHERE item_id=? OR (source_id=? AND title=? AND published_kst_date=?)",
                                  (iid, s["id"], title, day)).fetchone()
                if cur is None:
                    con.execute("""INSERT INTO sk_items (item_id, source_id, url, title, published_at, published_kst_date,
                                   companies, topics, first_seen_at, last_seen_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                                (iid, s["id"], url, title, iso(pub), day, json.dumps(comps),
                                 json.dumps(topics_in(title, cfg)), now_s, now_s))
                    st.written_count += 1
                else:
                    st.duplicate_count += 1                    # same URL, or the same release posted twice
                    con.execute("UPDATE sk_items SET last_seen_at=? WHERE item_id=? OR (source_id=? AND title=? "
                                "AND published_kst_date=?)", (now_s, iid, s["id"], title, day))
            st.expected_count += kept
            n = con.execute("SELECT COUNT(*), MAX(published_kst_date) FROM sk_items WHERE source_id=?", (s["id"],)).fetchone()
            _source_state(con, s, now_s, status="ok", last_error=None, last_success_at=now_s, item_count=n[0], newest_item=n[1])
    newest = con.execute("SELECT MAX(published_kst_date) FROM sk_items").fetchone()[0]
    st.data_timestamp = newest
    if ok == 0:
        return "failed"
    if failed:
        return "partial"
    return "success" if st.written_count else "no_change"
