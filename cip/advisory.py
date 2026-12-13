"""Employee security advisory candidates (master prompt §16, Phase 6).

Turns merged threat events (Phase 5) into advisory *candidates*: a suggested advisory level with
its reasons, and the playbooks (config/advisory_playbooks.json) the notice text is built from.
The notice text itself is produced in the browser so it can use the organisation settings the
user entered (company name, security team contact) without the platform ever inventing them.

Rules (deterministic, documented in docs/08-employee-advisory.md):
- Emergency Alert is never assigned automatically (it needs confirmed internal damage).
- Nothing is sent anywhere: candidates are displayed for a person to review, edit and copy.
"""
from __future__ import annotations

import json
from datetime import timedelta
from functools import lru_cache
from pathlib import Path

from .config import KST, ROOT
from .db import parse_iso, utcnow

PLAYBOOKS = ROOT / "config" / "advisory_playbooks.json"
WINDOW_DAYS = 30
LEVEL_ORDER = ["Emergency Alert", "Security Warning", "Security Advisory", "Security Awareness", "Monitoring"]


@lru_cache(maxsize=4)
def _load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_playbooks(path: Path = PLAYBOOKS) -> dict:
    pb = _load(str(path))
    missing = {v for v in pb["map"].values()} - set(pb["playbooks"])
    if missing:
        raise ValueError(f"advisory_playbooks.json maps to unknown playbooks: {sorted(missing)}")
    return pb


def _kst(ts: str | None) -> str | None:
    return parse_iso(ts).astimezone(KST).strftime("%Y-%m-%dT%H:%M+09:00") if ts else None


def level_for(c: dict) -> tuple[str, list[str]] | None:
    """Suggested level and the reasons for it, or None if the event needs no advisory."""
    human, inc = c["human_types"], c["incident_types"]
    agency = "관계기관" in c["verification"]
    major = c["importance"] == "주요"
    if human:
        why = [f"구성원 대상 공격 유형: {len(human)}종"]
        if major and (agency or c["korea"]):
            why += ["주요 이벤트"] + (["관계기관 공지"] if agency else []) + (["국내 관련"] if c["korea"] else [])
            return "Security Warning", why
        if major or c["source_count"] >= 2:
            why += (["주요 이벤트"] if major else []) + ([f"{c['source_count']}개 출처 보도"] if c["source_count"] >= 2 else [])
            return "Security Advisory", why
        return "Security Awareness", why + ["단일 출처·일반 이벤트"]
    if {"data_breach", "credential"} & set(inc) and c["services"]:
        why = [f"구성원이 쓰는 외부 서비스 관련 유출 보도: {', '.join(c['services'])}"]
        if c["korea"] and major:
            return "Security Advisory", why + ["국내 관련 주요 이벤트"]
        return "Monitoring", why
    return None


def playbooks_for(c: dict, pb: dict) -> list[str]:
    keys = [pb["map"][t] for t in c["human_types"] if t in pb["map"]]
    # For an attack on people, "credential" just restates the attack; only a real data breach at a
    # service adds the "change your password there" guidance.
    breach = {"data_breach"} if c["human_types"] else {"data_breach", "credential"}
    if breach & set(c["incident_types"]) and c["services"]:
        keys.append(pb["map"]["@data_breach_service"])
    if not keys:
        keys.append("email_phishing" if c["human_types"] else "service_breach")
    return list(dict.fromkeys(keys))      # de-duplicate, keep order (first = primary)


def candidates(con, labels: dict, days: int = WINDOW_DAYS) -> list[dict]:
    pb = load_playbooks()
    since = (utcnow() - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")
    out = []
    for r in con.execute("SELECT * FROM news_clusters WHERE COALESCE(last_published, first_seen_at) >= ? "
                         "ORDER BY COALESCE(last_published, first_seen_at) DESC", (since,)):
        c = {"human_types": json.loads(r["human_types"]), "incident_types": json.loads(r["incident_types"]),
             "services": json.loads(r["services"]), "verification": r["verification"],
             "importance": r["importance"], "korea": bool(r["korea"]), "source_count": r["source_count"]}
        lv = level_for(c)
        if not lv:
            continue
        level, why = lv
        arts = [{"feed": a["name"], "kind": a["kind"], "title": a["title"], "url": a["url"],
                 "publishedKst": _kst(a["published_at"])}
                for a in con.execute("SELECT a.title, a.url, a.published_at, f.name, f.kind FROM news_articles a "
                                     "JOIN news_feeds f USING(feed_id) WHERE cluster_id=? "
                                     "ORDER BY COALESCE(a.published_at, a.first_seen_at)", (r["cluster_id"],))]
        out.append({
            "id": f"adv-{r['cluster_id']}", "event": r["cluster_id"],
            "eventPage": "human-threat" if c["human_types"] else "incidents",
            "level": level, "levelWhy": why, "when": pb["levels"][level]["when"],
            "playbooks": playbooks_for(c, pb), "title": r["title"],
            "humanTypes": [labels["human"].get(t, t) for t in c["human_types"]],
            "incidentTypes": [labels["incident"].get(t, t) for t in c["incident_types"]],
            "services": c["services"], "korea": c["korea"], "verification": r["verification"],
            "importance": r["importance"], "sourceCount": r["source_count"], "sources": json.loads(r["sources"]),
            "firstPublishedKst": _kst(r["first_published"]), "lastPublishedKst": _kst(r["last_published"]),
            # Changes when the event gains/changes articles: the page offers a Follow-up Notice then.
            "basis": r["last_updated_at"], "articles": arts,
        })
    out.sort(key=lambda a: (LEVEL_ORDER.index(a["level"]), -(parse_iso(a["basis"]).timestamp())))
    return out


def bundle(con, labels: dict) -> dict:
    pb = load_playbooks()
    items = candidates(con, labels)
    return {
        "playbookVersion": pb["version"], "levels": pb["levels"], "levelOrder": LEVEL_ORDER,
        "playbooks": pb["playbooks"], "reportTemplate": pb["report_template"], "items": items,
        "counts": {lv: sum(1 for i in items if i["level"] == lv) for lv in LEVEL_ORDER},
        "note": ("안내문은 외부 공개 보도·관계기관 공지와 사전 정의 템플릿으로 만든 초안입니다. 회사 내부 피해를 전제하지 않으며, "
                 "긴급 경보(Emergency Alert)는 자동으로 부여하지 않습니다. 플랫폼은 어떤 안내문도 자동 발송하지 않습니다."),
    }
