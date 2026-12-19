"""정보보호·개인정보 판례·정책: headlines from courts, regulators, law firms and media (KR/US/EU/JP).

Only title, publication date and the original link are stored. Each source has a filter mode
(config/privacy_watch.json): "all" for subject-specific sources, "privacy" when the title must
name a privacy/security term, "privacy_legal" when it must also name a legal term (general news).
Jurisdiction and category labels come from keyword rules; nothing here writes analysis. Foreign
items are shown with a machine-translation link on the page, not translated here.
"""
from __future__ import annotations

import hashlib
import html as _html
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

UTC = timezone.utc
ET = timezone(timedelta(hours=-5))      # SCOTUS list dates carry no zone; Eastern standard time, date-level only


class SourceError(ValueError):
    """The page answered but its structure did not match; never silently empty."""


def load_config(path: Path | None = None) -> dict:
    return json.loads((path or ROOT / "config" / "privacy_watch.json").read_text(encoding="utf-8"))


def source_urls(s: dict, now: datetime | None = None) -> list[str]:
    if s["kind"] == "scotus_html":
        # The Court's term starts in October; the list for term YY lives at /slipopinion/YY.
        d = (now or utcnow()).astimezone(ET)
        term = d.year if d.month >= 10 else d.year - 1
        base = s["url"].rsplit("/", 1)[0]
        return [f"{base}/{term % 100:02d}", f"{base}/{(term - 1) % 100:02d}"]
    return [s["url"], *s.get("extra_urls", [])]


def source_hosts(cfg: dict) -> frozenset[str]:
    return frozenset(urllib.parse.urlsplit(u).hostname for s in cfg["sources"] for u in source_urls(s))


# ---------------------------------------------------------------- keyword rules

def _has(title: str, words: list[str]) -> bool:
    """Case-insensitive keyword test. Latin terms of up to 3 letters (SEC, DPA, law, act) need a word
    boundary on both sides; 4-5 letter terms (fine, hack, court) need one on the left, so inflected
    forms (fined, hackers) still match but substrings inside other words (define, border) do not."""
    t = title.upper()
    for w in words:
        wu = w.upper()
        if re.fullmatch(r"[A-Z.]{1,3}", wu):
            if re.search(rf"(?<![A-Z]){re.escape(wu)}(?![A-Z])", t):
                return True
        elif re.fullmatch(r"[A-Z]{4,5}", wu):
            if re.search(rf"(?<![A-Z]){re.escape(wu)}", t):
                return True
        elif wu in t:
            return True
    return False


def relevant(title: str, mode: str, cfg: dict) -> bool:
    if mode == "all":
        return True
    if not _has(title, cfg["terms"]["privacy"]):
        return False
    return mode == "privacy" or _has(title, cfg["terms"]["legal"])


def jurisdiction_of(title: str, default: str, cfg: dict) -> str:
    """Title keywords win over the source default (a Korean outlet reporting an EU fine is EU)."""
    hits = [j["key"] for j in cfg["jurisdictions"] if _has(title, j["keywords"])]
    foreign = [h for h in hits if h != "KR"]
    if foreign:
        return foreign[0]
    if default == "GLOBAL":
        return hits[0] if hits else "OTHER"
    return default


def categories_of(title: str, cfg: dict) -> list[str]:
    return [c["key"] for c in cfg["categories"] if _has(title, c["keywords"])] or ["other"]


# ---------------------------------------------------------------- parsers

def _row(url, title, pub):
    return {"url": url, "title": intel.clean_text(_html.unescape(title), intel.TITLE_MAX), "published": pub}


def _kst_day(y, m, d):
    return datetime(int(y), int(m), int(d), tzinfo=KST).astimezone(UTC)


def parse_rss(body: bytes, tz: str = "+09:00") -> list[dict]:
    try:
        items = intel.parse_feed(body, naive_tz=tz)
    except intel.FeedError as e:
        raise SourceError(f"피드 해석 실패: {e}") from e
    return [_row(it.url, it.title, it.published_at) for it in items if it.url and it.title]


SCOURT = re.compile(r"<td class=\"tit\">\s*<a href='(/portal/news/NewsViewAction\.work\?[^']*seqnum=(\d+)[^']*)'\s*>\s*(.*?)\s*</a>"
                    r".*?<td>\s*(20\d\d)-(\d\d)-(\d\d)\s*</td>", re.S)


def parse_scourt(t: str) -> list[dict]:
    out = [_row(f"https://www.scourt.go.kr/portal/news/NewsViewAction.work?seqnum={sq}&gubun=4", ti, _kst_day(y, m, d))
           for _, sq, ti, y, m, d in SCOURT.findall(t)]
    if not out and "NewsViewAction" in t:
        raise SourceError("대법원 목록 구조를 인식하지 못함")
    return out


FSS = re.compile(r'<td class="title"><a href="(/fss/bbs/B0000188/view\.do\?nttId=(\d+)[^"]*)">(.*?)</a></td>\s*<td>[^<]*</td>\s*'
                 r'<td>\s*(20\d\d)-(\d\d)-(\d\d)\s*</td>', re.S)


def parse_fss(t: str) -> list[dict]:
    out = [_row(f"https://www.fss.or.kr/fss/bbs/B0000188/view.do?nttId={n}&menuNo=200218", ti, _kst_day(y, m, d))
           for _, n, ti, y, m, d in FSS.findall(t)]
    if not out and "B0000188/view.do" in t:
        raise SourceError("금융감독원 목록 구조를 인식하지 못함")
    return out


BKL = re.compile(r"goView\('(\d+)'\)\">.*?<div class=\"title\">(.*?)</div>.*?<div class=\"date\">(20\d\d)-(\d\d)-(\d\d)</div>", re.S)


def parse_bkl(t: str) -> list[dict]:
    out = [_row(f"https://www.bkl.co.kr/law/insight/informationView.do?infoNo={n}&lang=ko", ti, _kst_day(y, m, d))
           for n, ti, y, m, d in BKL.findall(t)]
    if not out and "goView(" in t:
        raise SourceError("태평양 목록 구조를 인식하지 못함")
    return out


JIPYONG = re.compile(r'<a href="/kr/board/news_view\.php\?seq=(\d+)[^"]*">.*?<p class="title">(.*?)</p>\s*'
                     r'<span class="date">\s*(20\d\d)\.\s*(\d{1,2})\.\s*(\d{1,2})', re.S)


def parse_jipyong(t: str) -> list[dict]:
    out = [_row(f"https://www.jipyong.com/kr/board/news_view.php?seq={n}", ti, _kst_day(y, m, d))
           for n, ti, y, m, d in JIPYONG.findall(t)]
    if not out and "news_view.php" in t:
        raise SourceError("지평 목록 구조를 인식하지 못함")
    return out


SHINKIM = re.compile(r'<a href="/kor/media/newsletter/(\d+)\?[^"]*" class="text">(.*?)(?:<img[^>]*>)?\s*</a>.*?'
                     r'<span class="foot-item posted">(20\d\d)\.(\d\d)\.(\d\d)</span>', re.S)


def parse_shinkim(t: str) -> list[dict]:
    out = [_row(f"https://www.shinkim.com/kor/media/newsletter/{n}", re.sub(r"<[^>]+>", "", ti), _kst_day(y, m, d))
           for n, ti, y, m, d in SHINKIM.findall(t)]
    if not out and "/kor/media/newsletter/" in t:
        raise SourceError("세종 목록 구조를 인식하지 못함")
    return out


PPC = re.compile(r'<time datetime="\s*(20\d\d)-(\d\d)-(\d\d)\s*"[^>]*>[^<]*</time>\s*<div class="news-text">\s*'
                 r'<a href="(/news/press/[^"]+)">(.*?)</a>', re.S)


def parse_ppc(t: str) -> list[dict]:
    jst = timezone(timedelta(hours=9))
    out = [_row(f"https://www.ppc.go.jp{href}", re.sub(r"<[^>]+>", "", ti),
                datetime(int(y), int(m), int(d), tzinfo=jst).astimezone(UTC))
           for y, m, d, href, ti in PPC.findall(t)]
    if not out and "/news/press/" in t:
        raise SourceError("PPC 목록 구조를 인식하지 못함")
    return out


IAPP = re.compile(r'href="(/news/a/[a-z0-9\-]+)"><h3[^>]*>(.*?)</h3></a>.*?<p class="css-[a-z0-9]+">(\d{1,2}) ([A-Z][a-z]{2})\.? (20\d\d)</p>', re.S)
MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def parse_iapp(t: str) -> list[dict]:
    out = []
    for href, ti, d, mon, y in IAPP.findall(t):
        if mon in MONTHS:
            out.append(_row(f"https://iapp.org{href}", re.sub(r"<[^>]+>", "", ti),
                            datetime(int(y), MONTHS[mon], int(d), 12, tzinfo=UTC)))
    if not out and "/news/a/" in t:
        raise SourceError("IAPP 목록 구조를 인식하지 못함")
    return out


SCOTUS = re.compile(r"<td[^>]*>(\d{1,2})/(\d{1,2})/(\d{2})</td>\s*<td[^>]*>[^<]*</td>\s*<td><a href='(/opinions/[^']+\.pdf)'[^>]*>(.*?)</a>", re.S)


def parse_scotus(t: str) -> list[dict]:
    out = [_row(f"https://www.supremecourt.gov{href}", name,
                datetime(2000 + int(y), int(m), int(d), 12, tzinfo=ET).astimezone(UTC))
           for m, d, y, href, name in SCOTUS.findall(t)]
    if not out and "/opinions/" in t and ".pdf" in t:
        raise SourceError("SCOTUS 목록 구조를 인식하지 못함")
    return out


def _text(b: bytes) -> str:
    for enc in ("utf-8", "euc-kr"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", "replace")


HTML_PARSERS = {"scourt_html": parse_scourt, "fss_html": parse_fss, "bkl_html": parse_bkl, "jipyong_html": parse_jipyong,
                "shinkim_html": parse_shinkim, "ppc_html": parse_ppc, "iapp_html": parse_iapp, "scotus_html": parse_scotus}


def parse(s: dict, body: bytes) -> list[dict]:
    if s["kind"] == "rss":
        return parse_rss(body, "+09:00" if s["lang"] == "ko" else "+00:00")
    if s["kind"] not in HTML_PARSERS:
        raise SourceError(f"알 수 없는 출처 형식: {s['kind']}")
    return HTML_PARSERS[s["kind"]](_text(body))


# ---------------------------------------------------------------- collect

def _source_state(con, s: dict, now: str, **kw) -> None:
    con.execute("""INSERT INTO priv_sources (source_id, name, url) VALUES (?,?,?)
                   ON CONFLICT(source_id) DO UPDATE SET name=excluded.name, url=excluded.url""",
                (s["id"], s["name"], s["url"]))
    if kw:
        sets = ", ".join(f"{k}=?" for k in kw)       # keys are fixed column names from this module
        con.execute(f"UPDATE priv_sources SET last_attempt_at=?, {sets} WHERE source_id=?", (now, *kw.values(), s["id"]))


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
        urls = source_urls(s, now_dt)
        try:
            rows, page_errors = [], []
            for u in urls:
                try:
                    res = http.get(u, max_bytes=8 * 1024 * 1024)
                    st.http_requests += 1
                    st.attempts += res.attempts
                    rows += parse(s, res.body)
                except (FetchError, SourceError) as e:
                    if len(urls) == 1:
                        raise
                    rec.error("fetch" if isinstance(e, FetchError) else "parse", e, u)
                    page_errors.append(f"{u}: {str(e)[:120]}")
            if page_errors and len(page_errors) == len(urls):
                raise SourceError("모든 목록 페이지 실패: " + " | ".join(page_errors))
            for pe in page_errors:
                st.notes.append(f"{s['id']}: page error (other pages kept): {pe}")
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
                if not relevant(title, s["filter"], cfg):
                    continue
                pub = r["published"]
                if pub is None or pub > now_dt + timedelta(days=1):
                    st.rejected_count += 1                     # undated or future-dated
                    continue
                kept += 1
                st.validated_count += 1
                iid = hashlib.sha256(url.encode()).hexdigest()[:20]
                day = pub.astimezone(KST).date().isoformat()
                cur = con.execute("SELECT 1 FROM priv_items WHERE item_id=? OR (source_id=? AND title=? AND published_kst_date=?)",
                                  (iid, s["id"], title, day)).fetchone()
                if cur is None:
                    con.execute("""INSERT INTO priv_items (item_id, source_id, url, title, published_at, published_kst_date,
                                   jurisdiction, lang, categories, first_seen_at, last_seen_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                                (iid, s["id"], url, title, iso(pub), day, jurisdiction_of(title, s["jurisdiction"], cfg),
                                 s["lang"], json.dumps(categories_of(title, cfg)), now_s, now_s))
                    st.written_count += 1
                else:
                    st.duplicate_count += 1
                    con.execute("UPDATE priv_items SET last_seen_at=? WHERE item_id=? OR (source_id=? AND title=? "
                                "AND published_kst_date=?)", (now_s, iid, s["id"], title, day))
            st.expected_count += kept
            n = con.execute("SELECT COUNT(*), MAX(published_kst_date) FROM priv_items WHERE source_id=?", (s["id"],)).fetchone()
            _source_state(con, s, now_s, status="ok", last_error=None, last_success_at=now_s, item_count=n[0], newest_item=n[1])
    st.data_timestamp = con.execute("SELECT MAX(published_kst_date) FROM priv_items").fetchone()[0]
    if ok == 0:
        return "failed"
    if failed:
        return "partial"
    return "success" if st.written_count else "no_change"
