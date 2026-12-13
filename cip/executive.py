"""Phase 7: CYBER INTELLIGENCE BRIEF (§19) and Weekly Security Management Insight (§20).

Both are built from data the platform has already collected and verified, with fixed rules and
the templates in config/executive_templates.json (no AI). Each is published at most once per KST
day as an immutable snapshot; the archive keeps every published report.

Principles carried over from the master prompt:
- internal asset ownership, exposure, damage and patch status are never assumed;
- a management task is created only when the last 7 days give enough evidence (otherwise none);
- facts (what was reported / catalogued) and inferences (what it may mean) are kept apart.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import datetime, time, timedelta, timezone
from functools import lru_cache
from pathlib import Path

from . import export, health, site
from .config import KST, ROOT
from .db import iso, parse_iso, transaction, utcnow
from .risk import GRADE_DEADLINE

TEMPLATES = ROOT / "config" / "executive_templates.json"
GENERATOR = "CIB-1.0"
KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


@lru_cache(maxsize=2)
def _load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def templates() -> dict:
    return _load(str(TEMPLATES))


def kst_date(now: datetime) -> str:
    return now.astimezone(KST).date().isoformat()


def scheduled_utc(day: str) -> datetime:
    hh, mm = map(int, templates()["brief"]["target_kst"].split(":"))
    return datetime.combine(datetime.fromisoformat(day).date(), time(hh, mm), KST).astimezone(timezone.utc)


def _kst(ts: str | None) -> str | None:
    return parse_iso(ts).astimezone(KST).strftime("%Y-%m-%dT%H:%M+09:00") if ts else None


def _hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


# ------------------------------------------------------------------ inputs

def recent_events(con, now: datetime, hours: int) -> list[dict]:
    """Merged events (Phase 5) whose latest report falls within the window, with raw type keys."""
    since = iso(now - timedelta(hours=hours))
    out = []
    for r in con.execute("SELECT * FROM news_clusters WHERE last_published >= ? AND last_published <= ? "
                         "ORDER BY importance='주요' DESC, source_count DESC, last_published DESC",
                         (since, iso(now + timedelta(hours=1)))):
        arts = con.execute("SELECT a.title, a.url, a.published_at, f.name FROM news_articles a JOIN news_feeds f "
                           "USING(feed_id) WHERE cluster_id=? ORDER BY COALESCE(a.published_at, a.first_seen_at) "
                           "LIMIT 3", (r["cluster_id"],)).fetchall()
        out.append({
            "id": r["cluster_id"], "title": r["title"], "importance": r["importance"],
            "why": json.loads(r["importance_why"]), "verification": r["verification"], "korea": bool(r["korea"]),
            "isIncident": bool(r["is_incident"]), "isHuman": bool(r["is_human"]),
            "incident": json.loads(r["incident_types"]), "human": json.loads(r["human_types"]),
            "services": json.loads(r["services"]), "cves": json.loads(r["cves"]),
            "sourceCount": r["source_count"], "lastPublishedKst": _kst(r["last_published"]),
            "links": [{"feed": a["name"], "title": a["title"], "url": a["url"], "publishedKst": _kst(a["published_at"])}
                      for a in arts],
        })
    return out


def kev_recent(con, now: datetime, days: int, items_by_id: dict) -> list[dict]:
    """KEV entries CISA dated within the last `days` calendar days (KST date, inclusive)."""
    since = (now.astimezone(KST).date() - timedelta(days=days - 1)).isoformat()
    out = []
    for r in con.execute("SELECT cve_id, vendor_project, product, vulnerability_name, date_added, due_date, "
                         "known_ransomware_use FROM kev_catalog WHERE removed_at IS NULL AND date_added >= ? "
                         "ORDER BY date_added DESC, cve_id", (since,)):
        it = items_by_id.get(r["cve_id"], {})
        out.append({"cve": r["cve_id"], "vendor": r["vendor_project"], "product": r["product"],
                    "name": r["vulnerability_name"], "added": r["date_added"], "due": r["due_date"],
                    "ransomware": (r["known_ransomware_use"] or "").lower() == "known",
                    "tech": it.get("tech", []), "rank": it.get("rank"), "grade": it.get("grade")})
    return out


def _labels():
    return site._labels()


# ------------------------------------------------------------------ Weekly Security Management Insight (§20)

def _ev_ref(e: dict) -> dict:
    return {"kind": "event", "id": e["id"], "title": e["title"], "importance": e["importance"],
            "page": "human-threat" if e["isHuman"] and not e["isIncident"] else "incidents",
            "verification": e["verification"], "date": (e["lastPublishedKst"] or "")[:10], "links": e["links"][:2]}


def _kev_ref(k: dict) -> dict:
    return {"kind": "cve", "id": k["cve"], "title": f"{k['vendor']} {k['product']} — {k['name']}",
            "date": k["added"], "links": [{"feed": "CISA KEV", "title": k["cve"], "url": KEV_URL, "publishedKst": None}]}


def insight_evidence(events7: list[dict], kev7: list[dict]) -> dict[str, list[dict]]:
    """Evidence per management theme from the last 7 days. Weight 2 for major events."""
    has = lambda e, key, kinds: bool(set(e[key]) & kinds)
    pick = {
        "patch_edge": [_kev_ref(k) for k in kev7 if k["tech"]],
        "phishing_response": [_ev_ref(e) for e in events7 if e["isHuman"]
                              and (e["importance"] == "주요" or "관계기관" in e["verification"])],
        "iam": [_ev_ref(e) for e in events7 if has(e, "human", {"mfa_fatigue", "session_hijack", "oauth_phishing",
                                                                  "account_takeover", "credential_theft"})
                or has(e, "incident", {"credential"})],
        "supply_chain": [_ev_ref(e) for e in events7 if has(e, "incident", {"supply_chain"})],
        "privacy": [_ev_ref(e) for e in events7 if e["korea"] and e["importance"] == "주요"
                    and has(e, "incident", {"data_breach"})],
        "ransomware_bcp": [_ev_ref(e) for e in events7 if has(e, "incident", {"ransomware"})],
        "ai_security": [_ev_ref(e) for e in events7 if has(e, "incident", {"ai_security"})],
        "cloud_api": [_ev_ref(e) for e in events7 if has(e, "incident", {"cloud_api"})],
    }
    return pick


def _score(refs: list[dict]) -> int:
    return sum(2 if r.get("importance") == "주요" or r["kind"] == "cve" else 1 for r in refs)


def build_insight(con, now: datetime) -> dict:
    t = templates()["insight"]
    run = site._latest_run(con)
    items_by_id = {v["id"]: v for v in site.vulns(con, run)}
    events7 = recent_events(con, now, 24 * t["window_days"])
    kev7 = kev_recent(con, now, t["window_days"], items_by_id)
    ev = insight_evidence(events7, kev7)
    ranked = sorted(((k, refs) for k, refs in ev.items() if len(refs) >= t["themes"][k]["min_evidence"]),
                    key=lambda kr: (-_score(kr[1]), kr[0]))
    items = []
    for prio, (key, refs) in enumerate(ranked[: t["max_items"]], 1):
        th = t["themes"][key]
        items.append({
            "key": key, "priority": prio, "area": th["area"], "title": th["title"],
            "facts": [f"최근 {t['window_days']}일 근거 {len(refs)}건 (가중 점수 {_score(refs)})"],
            "evidence": refs[:6], "inference": th["inference"], "structuralRisk": th["structural_risk"],
            "businessImpact": th["business_impact"], "questions": th["questions"], "targets": th["targets"],
            "passCriteria": th["pass_criteria"], "evidenceNeeded": th["evidence_needed"], "actions": th["actions"],
            "role": th["role"], "deadline": th["deadline"], "scope": th["scope"],
            "execDecision": th["exec_decision"] or None, "kpis": th["kpis"],
        })
    considered = {k: len(v) for k, v in ev.items()}
    return {
        "date": kst_date(now), "generatedAt": iso(now), "windowDays": t["window_days"],
        "basis": {"events": len(events7), "kevAdded": len(kev7)}, "items": items,
        "considered": considered,
        "noneReason": None if items else "최근 7일 근거가 어느 관리 과제의 기준에도 미치지 않아 과제를 만들지 않았습니다 (근거 불충분 시 생성하지 않음).",
        "disclaimer": "관리 과제는 공개된 사건·취약점에서 도출한 점검 제안입니다. 회사 내부 운영 현황과 조치 완료 여부는 추정하지 않으며, 내부 확인 질문으로 확인해야 합니다. 긴급 대응 조치(브리핑 Action Items)와 중복하지 않도록 구조적 개선 과제만 다룹니다.",
    }


# ------------------------------------------------------------------ CYBER INTELLIGENCE BRIEF (§19)

def _slim(e: dict, lab: dict) -> dict:
    return {"id": e["id"], "title": e["title"], "importance": e["importance"], "why": e["why"],
            "verification": e["verification"], "korea": e["korea"], "sourceCount": e["sourceCount"],
            "lastPublishedKst": e["lastPublishedKst"], "cves": e["cves"],
            "types": [lab["incident"].get(x, x) for x in e["incident"]] + [lab["human"].get(x, x) for x in e["human"]],
            "services": e["services"], "page": "human-threat" if e["isHuman"] and not e["isIncident"] else "incidents",
            "links": e["links"]}


def _incidents(con, now, korea: bool, n: int, lab) -> tuple[list[dict], int]:
    """Top events for the domestic/global sections: last 24 h, widened to 72 h if empty."""
    for hours in (24, 72):
        evs = [e for e in recent_events(con, now, hours) if e["isIncident"] and e["korea"] == korea]
        if evs:
            return [_slim(e, lab) for e in evs[:n]], hours
    return [], 72


def build_brief(con, now: datetime, insight: dict | None) -> dict:
    from . import advisory
    tb = templates()["brief"]
    lab = _labels()
    run = site._latest_run(con)
    items = site.vulns(con, run)
    by_id = {v["id"]: v for v in items}
    rr = export.risk_ranking(con)
    kpis = rr.get("kpis") or {}
    rep = health.report(con, now)
    news_ok = site._news_ran(con)

    domestic, dom_h = _incidents(con, now, True, tb["max_incidents"], lab) if news_ok else ([], 24)
    glob, glob_h = _incidents(con, now, False, tb["max_incidents"], lab) if news_ok else ([], 24)
    kev_new = kev_recent(con, now, 2, by_id)
    surges = [v for v in items if "epss_surge" in v["chg"]][:5]
    new_p1 = [v for v in items if v["grade"] == "P1" and ({"new_kev", "new_exploitation"} & set(v["chg"])
              or any(c == "grade_change" for c in v["chg"]))][:10]
    events24 = recent_events(con, now, 24) if news_ok else []
    events7 = recent_events(con, now, 24 * 7) if news_ok else []
    human24 = [e for e in events24 if e["isHuman"]]
    adv = [a for a in advisory.candidates(con, lab, days=2) if a["level"] in ("Security Warning", "Security Advisory")] if news_ok else []
    warnings = [a for a in adv if a["level"] == "Security Warning"]
    kr_breach = [e for e in events24 if e["korea"] and e["importance"] == "주요" and "data_breach" in e["incident"]]

    # 07. Today's Action Items — Top 3, most urgent first; only what the data supports.
    actions = []
    if kev_new:
        core = [k for k in kev_new if k["tech"]]
        actions.append({
            "title": f"신규 KEV 등재 {len(kev_new)}건의 패치·완화 적용 여부 확인",
            "why": f"CISA가 실제 악용을 확인해 등재 ({', '.join(k['cve'] for k in kev_new[:5])}{' 외' if len(kev_new) > 5 else ''})",
            "role": "인프라·서버 운영 / 보안 운영", "deadline": f"P1 권고 {GRADE_DEADLINE['P1']}",
            "propagate": bool(core),
            "propagateWhy": (f"핵심 기술({', '.join(sorted({t for k in core for t in k['tech']}))[:120]}) 관련 — 자회사·위탁사 동일 제품 사용 여부 확인 요청"
                             if core else "핵심 기술 목록과 일치하지 않음 — 사용 여부 확인 후 판단"),
            "refs": [k["cve"] for k in kev_new[:10]],
        })
    if warnings:
        actions.append({
            "title": f"전사 보안 안내 검토: {warnings[0]['title']}",
            "why": " · ".join(warnings[0]["levelWhy"]), "role": "정보보호팀",
            "deadline": "확인 후 3시간 이내 (보안 경고)", "propagate": True,
            "propagateWhy": "구성원 대상 공격은 그룹사 구성원에게도 같은 수법으로 시도될 수 있음",
            "refs": [warnings[0]["id"]],
        })
    if surges:
        actions.append({
            "title": f"EPSS 급등 취약점 {len(surges)}건의 노출 여부 확인",
            "why": "전일 대비 악용 가능성 점수가 +5%p 이상 상승", "role": "취약점 관리",
            "deadline": f"{surges[0]['grade']} 권고 {GRADE_DEADLINE[surges[0]['grade']]}", "propagate": False,
            "propagateWhy": "노출 확인 결과에 따라 판단", "refs": [v["id"] for v in surges],
        })
    if kr_breach:
        actions.append({
            "title": "국내 개인정보 유출 보도 관련 비밀번호 재사용·사칭 연락 주의 안내 검토",
            "why": kr_breach[0]["title"], "role": "정보보호팀 / 개인정보보호 담당", "deadline": "24시간 이내 검토",
            "propagate": False, "propagateWhy": "구성원 개인 계정 영향 — 전사 안내로 대응", "refs": [kr_breach[0]["id"]],
        })
    actions = actions[:3]

    # 06. Strategic Insights — correlations, at most 3, each with fact vs inference.
    strategic = []
    news_cves = Counter(c for e in events7 for c in e["cves"])
    linked = [c for c, _ in news_cves.most_common() if c in by_id and by_id[c]["kev"]]
    if linked:
        c = linked[0]
        strategic.append({"fact": f"{c}: CISA KEV 등재 + 최근 7일 보도 {news_cves[c]}건 (대응 순위 {by_id[c]['rank']}위)",
                          "inference": "보도된 공격 활동과 실제 악용 취약점이 연결됨 — 해당 제품 사용 시 패치·침해 흔적 점검을 우선해야 할 근거",
                          "refs": [c]})
    vendors = Counter(k["vendor"] for k in kev_recent(con, now, 7, by_id) if k["vendor"])
    top_vendor = [(v, n) for v, n in vendors.most_common(1) if n >= 2]
    if top_vendor:
        v, n = top_vendor[0]
        strategic.append({"fact": f"최근 7일 KEV 신규 등재 중 {v} 제품 {n}건",
                          "inference": "동일 제조사 제품군에 공격이 집중되는 양상 — 자산 목록에서 해당 제조사 제품 전체를 점검할 필요", "refs": []})
    groups = Counter(g for e in events7 if e["isHuman"] for g in {lab["service_group"].get(s) for s in e["services"]} if g)
    top_group = [(g, n) for g, n in groups.most_common(1) if n >= 2]
    if top_group:
        g, n = top_group[0]
        strategic.append({"fact": f"최근 7일 구성원 대상 공격 이벤트 중 {g} 서비스 관련 {n}건",
                          "inference": f"{g} 채널을 노린 사회공학이 반복됨 — 해당 채널의 신고 경로와 인증 설정 안내 필요", "refs": []})
    zd = [e for e in events7 if "zero_day" in e["incident"]]
    if len(strategic) < 3 and len(zd) >= 2:
        strategic.append({"fact": f"최근 7일 제로데이·실제 악용 관련 이벤트 {len(zd)}건",
                          "inference": "패치 공개 전후 짧은 기간에 공격이 집중 — 패치 전 완화 조치와 탐지 체계의 중요성 증가", "refs": []})
    strategic = strategic[:3]

    # 10. Executive Decision
    core_kev = [k for k in kev_new if k["tech"]]
    need_why = ([f"핵심 기술 관련 신규 KEV {len(core_kev)}건"] if core_kev else []) + \
               ([f"구성원 대상 보안 경고 {len(warnings)}건"] if warnings else []) + \
               ([f"국내 주요 개인정보 유출 보도 {len(kr_breach)}건"] if kr_breach else [])
    major24 = [e for e in events24 if e["isIncident"] and e["importance"] == "주요"]
    impact = []
    if core_kev:
        impact.append("해당 제품을 사용 중이면 외부 침입·서비스 중단 위험")
    if kr_breach or any("data_breach" in e["incident"] for e in major24):
        impact.append("유출 사고 확산 시 개인정보보호 규제·평판 영향 가능")
    if warnings:
        impact.append("구성원 계정 탈취 시 금전·정보 피해 가능")
    ceo = [
        f"핵심 위험 동향: 최근 24시간 주요 침해사고 보도 {len(major24)}건(국내 {sum(1 for e in major24 if e['korea'])}건), "
        f"신규 KEV {len(kev_new)}건(핵심 기술 {len(core_kev)}건), 구성원 대상 경고 {len(warnings)}건.",
        "사업·재무·규제·평판 영향: 회사 내부 영향은 확인되지 않았습니다(내부 자산·피해 정보 미반영). "
        + ("; ".join(impact) + "." if impact else "공개 정보 기준으로 즉시 경영 영향이 예상되는 사안은 확인되지 않았습니다."),
        "대응 및 경영진 결정사항: " + (" / ".join(a["title"] for a in actions) if actions else "긴급 조치 사항 없음")
        + (" — 경영진 확인 필요." if need_why else " — 별도 경영진 결정 사항 없음."),
    ]

    # 01. Executive Summary (30-second read)
    headline = []
    if kev_new:
        headline.append(f"실제 악용 확인 취약점(CISA KEV) {len(kev_new)}건이 최근 2일 사이 등재되었습니다" + (f" (핵심 기술 {len(core_kev)}건)." if core_kev else "."))
    if news_ok:
        headline.append(f"최근 24시간 주요 침해사고 보도 {len(major24)}건, 구성원 대상 공격 보도 {len(human24)}건이 확인되었습니다.")
    if warnings:
        headline.append(f"구성원 대상 보안 경고 {len(warnings)}건 — 전사 안내 검토가 필요합니다.")
    if kpis:
        headline.append(f"추적 중인 P1 취약점 {kpis.get('p1')}건 · 최근 30일 Critical {kpis.get('critical_30d')}건 (공개 인텔리전스 기준).")
    if not headline:
        headline.append("수집된 데이터가 부족해 요약을 만들 수 없습니다. 아래 품질 평가를 확인하세요.")

    sched = scheduled_utc(kst_date(now))
    delay = int((now - sched).total_seconds() // 60)
    problems = [f"{s['name']}: {s['status']} ({'; '.join(s['reasons'])})" for s in rep["sources"] if s["status"] != "Healthy"]
    feed_issues = [f"{f['name']}: {f['status_reason'] or f['status']}" for f in site.feeds(con)
                   if f["status"] not in (None, "ok")]
    return {
        "name": tb["name"], "tagline": tb["tagline"], "motto": tb["motto"], "date": kst_date(now),
        "generatedAt": iso(now), "generatedKst": _kst(iso(now)), "scheduledKst": _kst(iso(sched)),
        "delayMinutes": delay, "onSchedule": 0 <= delay <= 60,
        "inputs": {"assessment": run["assessment_id"] if run else None, "assessedKst": _kst(run["assessed_at"]) if run else None,
                   "epssDate": run["epss_date"] if run else None, "kevVersion": run["kev_version"] if run else None,
                   "newsCollected": news_ok},
        "summary": {"headline": headline, "priorities": [a["title"] for a in actions]},
        "domestic": {"items": domestic, "windowHours": dom_h},
        "global": {"items": glob, "windowHours": glob_h},
        "vulnerability": {"kpis": kpis, "top": [{k: v[k] for k in ("id", "rank", "grade", "tier", "cvss", "epss", "kev", "tech", "vp", "title", "chg")} for v in items[:10]],
                          "kevNew": kev_new, "epssSurge": [{k: v[k] for k in ("id", "rank", "grade", "epss", "dEpss", "title")} for v in surges],
                          "newP1": [{k: v[k] for k in ("id", "rank", "title", "chg")} for v in new_p1]},
        "human": {"items": [_slim(e, lab) for e in human24[:5]],
                  "advisories": [{"id": a["id"], "level": a["level"], "title": a["title"]} for a in adv[:5]]},
        "strategic": strategic,
        "actions": actions,
        "advisory": {"needed": bool(warnings),
                     "why": (" · ".join(warnings[0]["levelWhy"]) if warnings else
                             "최근 2일 보안 경고 수준의 구성원 대상 위협 없음 (공개 정보 기준)"),
                     "items": [{"id": a["id"], "level": a["level"], "title": a["title"]} for a in adv[:5]]},
        "response": tb["risk_based_response"],
        "decision": {"needed": bool(need_why), "why": need_why, "ceo": ceo},
        "weekly": ({"date": insight["date"], "items": [{"priority": i["priority"], "area": i["area"], "title": i["title"]} for i in insight["items"]],
                    "noneReason": insight["noneReason"]} if insight else None),
        "quality": {
            "overall": rep["overall"],
            "sources": [{"name": s["name"], "status": s["status"], "lastSuccessKst": _kst(s["last_success"]),
                         "dataVersion": s["data_version"]} for s in rep["sources"]],
            "problems": problems + feed_issues,
            "unknowns": ["회사 내부 자산 보유·외부 노출·패치 여부 미반영 (조건부 권고)",
                         "보도 내용의 사실 여부는 플랫폼이 검증하지 않음 (확인 수준으로 구분)",
                         "피해 규모·공격 주체·IOC는 자동 추출하지 않음 (원문 확인 필요)"],
            "coverage": f"취약점 추적 {len(items)}건 · 보안 매체 피드 {len(site.feeds(con))}개",
        },
    }


# ------------------------------------------------------------------ publishing

def _store(con, table: str, key_col: str, day: str, content: dict, version: str, extra: dict) -> None:
    cols = [key_col, "generated_at", "version", "content", "content_hash", *extra]
    vals = [day, content["generatedAt"], version, json.dumps(content, ensure_ascii=False), _hash(content), *extra.values()]
    with transaction(con):
        con.execute(f"INSERT OR REPLACE INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", vals)


def maybe_publish(con, now: datetime | None = None, force: bool = False) -> dict:
    """Publish today's insight and brief once the 06:30 KST target has passed (or later, when the
    scheduled run is delayed). Already published reports are left untouched unless `force`."""
    now = now or utcnow()
    day = kst_date(now)
    if now < scheduled_utc(day) and not force:
        return {"brief": "not_yet", "insight": "not_yet", "date": day}
    ver = f"{GENERATOR}/{templates()['version']}"
    res = {"date": day}
    row = con.execute("SELECT content FROM management_insights WHERE insight_date=?", (day,)).fetchone()
    if row and not force:
        insight, res["insight"] = json.loads(row[0]), "exists"
    else:
        insight = build_insight(con, now)
        _store(con, "management_insights", "insight_date", day, insight, ver, {})
        res["insight"] = "published"
    if con.execute("SELECT 1 FROM executive_briefs WHERE brief_date=?", (day,)).fetchone() and not force:
        res["brief"] = "exists"
    else:
        brief = build_brief(con, now, insight)
        _store(con, "executive_briefs", "brief_date", day, brief, ver, {"scheduled_for": iso(scheduled_utc(day))})
        res["brief"] = "published"
    res["pruned"] = prune(con, now)
    return res


def prune(con, now: datetime) -> int:
    """Apply config/retention.json reports_days (0 = keep forever)."""
    days = int(json.loads((ROOT / "config" / "retention.json").read_text(encoding="utf-8")).get("reports_days", 0))
    if days <= 0:
        return 0
    cut = (now.astimezone(KST).date() - timedelta(days=days)).isoformat()
    with transaction(con):
        n = con.execute("DELETE FROM executive_briefs WHERE brief_date < ?", (cut,)).rowcount
        n += con.execute("DELETE FROM management_insights WHERE insight_date < ?", (cut,)).rowcount
    return n
