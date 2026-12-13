"""Feed parsing, text normalisation, rule-based classification and event clustering (Phase 5).

Everything here is deterministic and dependency-free so it can be unit-tested without network.
Classification is keyword-based (config/intel_taxonomy.json): a match means an article
*mentions* a topic, not that the platform verified it.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from functools import lru_cache

from .config import ROOT

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
URL_RE = re.compile(r"\bhttps?://[^\s<>\"')\]]+", re.I)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
TRACKING = re.compile(r"^(utm_|fbclid$|gclid$|mc_|_hs|ref$|source$)", re.I)

TITLE_MAX = 300
SUMMARY_MAX = 300


class FeedError(ValueError):
    pass


@dataclass
class Item:
    title: str
    url: str
    summary: str
    published_raw: str | None
    published_at: datetime | None = None
    tz_assumed: bool = False
    guid: str | None = None


# ------------------------------------------------------------------ text

def clean_text(s: str | None, limit: int) -> str:
    """HTML -> plain text, whitespace collapsed, truncated on a word boundary."""
    if not s:
        return ""
    t = TAG_RE.sub(" ", s)
    t = html.unescape(html.unescape(t))          # some feeds double-encode
    t = WS_RE.sub(" ", t).strip()
    if len(t) > limit:
        cut = t[:limit]
        sp = cut.rfind(" ")
        t = (cut[:sp] if sp > limit * 0.6 else cut).rstrip(" ,.;:") + "…"
    return t


def defang(text: str) -> str:
    """Neutralise any URL that appears inside feed text (titles/summaries are shown as plain text)."""
    def repl(m: re.Match) -> str:
        u = m.group(0)
        u = re.sub(r"^http", "hxxp", u, flags=re.I)
        return u.replace(".", "[.]")
    return URL_RE.sub(repl, text)


def canonical_url(u: str) -> str | None:
    u = (u or "").strip()
    try:
        p = urllib.parse.urlsplit(u)
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.netloc:
        return None
    q = [(k, v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True) if not TRACKING.match(k)]
    return urllib.parse.urlunsplit(("https" if p.scheme == "https" else "http", p.netloc.lower(), p.path or "/",
                                    urllib.parse.urlencode(q), ""))


def article_id(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()[:20]


# ------------------------------------------------------------------ dates

def parse_date(raw: str | None, naive_tz: str | None = None) -> tuple[datetime | None, bool]:
    """Returns (UTC datetime or None, tz_assumed). Formats seen in the configured feeds:
    RFC 822 (most), ISO 8601 (Atom/ZDNET), 'YYYY-MM-DD HH:MM:SS' (데일리시큐), 'YYYY-MM-DD' (KISA),
    'DD Mon YYYY HH:MM:SS' without zone (Proofpoint)."""
    if not raw:
        return None, False
    s = raw.strip()
    d = None
    try:
        d = parsedate_to_datetime(s)
    except (TypeError, ValueError, IndexError):
        d = None
    if d is None:
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None, False
    assumed = False
    if d.tzinfo is None:
        assumed = True
        tz = timezone.utc
        if naive_tz:
            sign = 1 if naive_tz[0] == "+" else -1
            hh, mm = naive_tz[1:].split(":")
            tz = timezone(sign * timedelta(hours=int(hh), minutes=int(mm)))
        d = d.replace(tzinfo=tz)
    return d.astimezone(timezone.utc), assumed


# ------------------------------------------------------------------ feed parsing

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _child_text(el, *names) -> str | None:
    for c in el:
        if _local(c.tag) in names and (c.text or "").strip():
            return c.text.strip()
    return None


def parse_feed(body: bytes, naive_tz: str | None = None) -> list[Item]:
    """RSS 2.0 / RSS 1.0 / Atom. Rejects documents that declare entities (XXE / entity expansion)."""
    head = body[:4096].lower()
    if b"<!entity" in body.lower():
        raise FeedError("feed declares XML entities; refused")
    if b"<html" in head and b"<rss" not in head and b"<feed" not in head:
        raise FeedError("response is an HTML page, not a feed")
    try:
        root = ET.fromstring(body.strip())
    except ET.ParseError as e:
        raise FeedError(f"XML parse error: {e}") from e
    kind = _local(root.tag)
    if kind not in ("rss", "feed", "rdf"):
        raise FeedError(f"unexpected root element <{kind}>")
    entries = [el for el in root.iter() if _local(el.tag) in ("item", "entry")]
    out = []
    for el in entries:
        title = _child_text(el, "title")
        link = None
        for c in el:
            if _local(c.tag) == "link":
                if c.get("href") and c.get("rel", "alternate") == "alternate":
                    link = c.get("href")
                    break
                if (c.text or "").strip():
                    link = c.text.strip()
                    break
        if not link:
            g = _child_text(el, "guid", "id")
            if g and g.startswith("http"):
                link = g
        summary = _child_text(el, "description", "summary") or ""
        raw = _child_text(el, "pubdate", "published", "date", "updated", "issued")
        pub, assumed = parse_date(raw, naive_tz)
        out.append(Item(title=title or "", url=link or "", summary=summary, published_raw=raw,
                        published_at=pub, tz_assumed=assumed, guid=_child_text(el, "guid", "id")))
    return out


# ------------------------------------------------------------------ classification

@dataclass(frozen=True)
class Rule:
    key: str
    label: str
    en: re.Pattern | None
    ko: tuple[str, ...]
    group: str | None = None


def _compile(entries: list[str]) -> re.Pattern | None:
    if not entries:
        return None
    return re.compile(r"(?<![\w-])(?:" + "|".join(f"(?:{e})" for e in entries) + r")(?![\w-])", re.I)


@lru_cache(maxsize=4)
def load_taxonomy(path: str | None = None) -> dict:
    p = path or str(ROOT / "config" / "intel_taxonomy.json")
    with open(p, encoding="utf-8") as f:
        raw = json.load(f)

    def rules(section: str) -> tuple[Rule, ...]:
        return tuple(Rule(k, v.get("label", k), _compile(v.get("en", [])), tuple(v.get("ko", [])), v.get("group"))
                     for k, v in raw[section].items())
    return {"version": raw["version"], "incident": rules("incident_types"), "human": rules("human_types"),
            "services": rules("services"),
            "claim": Rule("claim", "", _compile(raw["attacker_claim"]["en"]), tuple(raw["attacker_claim"]["ko"])),
            "korea": Rule("korea", "", _compile(raw["korea"]["en"]), tuple(raw["korea"]["ko"]))}


def _hit(rule: Rule, text: str) -> bool:
    return bool((rule.en and rule.en.search(text)) or any(k in text for k in rule.ko))


@dataclass
class Classification:
    cves: list[str] = field(default_factory=list)
    incident_types: list[str] = field(default_factory=list)
    human_types: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    korea: bool = False
    attacker_claim: bool = False


def classify(title: str, summary: str, region: str, tax: dict | None = None) -> Classification:
    tax = tax or load_taxonomy()
    text = f"{title}\n{summary}"
    return Classification(
        cves=sorted({c.upper() for c in CVE_RE.findall(text)}),
        incident_types=[r.key for r in tax["incident"] if _hit(r, text)],
        human_types=[r.key for r in tax["human"] if _hit(r, text)],
        services=[r.key for r in tax["services"] if _hit(r, text)],
        korea=region == "kr" or _hit(tax["korea"], text),
        attacker_claim=_hit(tax["claim"], title),
    )


# ------------------------------------------------------------------ clustering

STOP = set("""a an the and or of to in on for with by from at as is are was were be been it its this that these those
new over after into about amid via vs than more most says said report reports reported warns warning update updates
how why what who when where which will could would may can now just still also first last week day days year years
data breach breaches attack attacks attacked hackers hacker hack hacked security cyber cyberattack vulnerability
vulnerabilities flaw flaws bug bugs exploit exploited exploits patch patches patched malware users million customers
company companies firm group threat threats actor actors campaign campaigns critical researchers research using used
target targets targeted targeting under active mass exploitation exploiting attempts allowing allows allow enabling
lets let could code execution remote unauthenticated authentication bypass rce zero day zero-day 0-day privilege
privileges escalation root server servers windows linux android flaw's systems system hosts impacting affecting
fixes fix releases released release issues issued urges confirms confirmed details reveals warns""".split())
YEAR_RE = re.compile(r"(19|20)\d\d")
KO_STOP = {"보안", "해킹", "공격", "유출", "개인정보", "취약점", "주의", "권고", "업데이트", "발표", "확인", "관련", "사고",
           "기업", "고객", "정보", "피해", "대상", "통해", "위해", "제품", "사이버"}
TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9.+-]{2,}|[가-힣]{2,}|\d{3,}")


def tokens(title: str) -> frozenset[str]:
    out = set()
    for t in TOKEN_RE.findall(title):
        tl = t.lower().strip(".-+")
        if re.fullmatch(r"[가-힣]+", tl):
            for suf in ("에서", "으로", "에게", "까지", "부터", "의", "가", "이", "은", "는", "을", "를", "에", "와", "과", "도", "로"):
                if tl.endswith(suf) and len(tl) - len(suf) >= 2:
                    tl = tl[: -len(suf)]
                    break
            if tl in KO_STOP:
                continue
        elif tl in STOP or YEAR_RE.fullmatch(tl):     # years appear in unrelated titles
            continue
        out.add(tl)
    return frozenset(out)


MATCH_WINDOW = timedelta(days=3)
CVE_WINDOW = timedelta(days=7)


def same_event(a_tokens: frozenset[str], a_cves: set[str], b_tokens: frozenset[str], b_cves: set[str]) -> bool:
    """Rule (docs/07): same CVE, or >=3 shared distinctive title words, or >=2 shared words covering
    at least 60% of the shorter title's distinctive words."""
    if a_cves and b_cves and a_cves & b_cves:
        return True
    shared = len(a_tokens & b_tokens)
    if shared >= 3:
        return True
    small = min(len(a_tokens), len(b_tokens))
    return shared >= 2 and small > 0 and shared / small >= 0.6


# ------------------------------------------------------------------ cluster scoring (rule-based, not a standard)

def importance(c: dict, kev_cves: set[str]) -> tuple[str, list[str]]:
    why = []
    if c["is_incident"]:
        if c["source_count"] >= 3:
            why.append(f"{c['source_count']}개 매체 보도")
        if set(c["cves"]) & kev_cves:
            why.append("CISA KEV 등재 CVE 연관")
        if "zero_day" in c["incident_types"]:
            why.append("제로데이·실제 악용 언급")
        if {"critical_infra", "ics"} & set(c["incident_types"]):
            why.append("중요 인프라·산업제어 관련")
        if c["korea"] and {"data_breach", "ransomware"} & set(c["incident_types"]):
            why.append("국내 매체 보도·한국 언급 유출/랜섬웨어")
    if c["is_human"]:
        if c["source_count"] >= 2:
            why.append(f"{c['source_count']}개 출처 보도")
        if c["korea"]:
            why.append("국내 매체 보도·한국 언급")
    if "agency" in c["kinds"]:
        why.append("관계기관 공지")
    return ("주요" if why else "일반"), why


def verification(kinds: set[str], claim: bool) -> str:
    if "agency" in kinds:
        v = "관계기관 공지"
    elif "research" in kinds and "media" not in kinds:
        v = "보안 연구기관 분석"
    elif "research" in kinds:
        v = "언론 보도 · 보안 연구기관 분석"
    else:
        v = "언론 보도"
    return v + (" · 공격자 주장 포함" if claim else "")
