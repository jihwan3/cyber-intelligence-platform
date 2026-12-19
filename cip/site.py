"""Static data bundle for the web UI (web/public/data).

Every number here comes from stored, validated data. Missing data is exported
as null (shown as "미확인/미수집" in the UI), never as 0.

Layout:
  summary.json   dashboard: health, KPIs, top 10, trends, latest alerts, quality notes
  vulns.json     compact ranked list (all watchlist CVEs) for tables/filters/search
  alerts.json    Threat Alert Center feed (last 14 days, deduplicated by construction)
  health.json    System Health: per-source status, recent runs and real errors
  cve/<ID>.json  detail page data
"""
from __future__ import annotations

import json
import shutil
import urllib.parse
from datetime import date as _date, timedelta
from pathlib import Path

from . import advisory, export, health
from .config import KST
from .db import iso, parse_iso, utcnow
from .risk import GRADE_DEADLINE, TIER_LABEL
from .watchlists import load_aliases

ALERT_TYPES = {
    "new_kev": ("Urgent", "신규 CISA KEV 등재"),
    "new_exploitation": ("Urgent", "신규 실제 악용 확인"),
    "epss_surge": ("High", "EPSS 급등"),
    "watchlist_enter_A": ("High", "신규 Critical 취약점 (최근 30일)"),
    "grade_change": ("High", "대응 등급 변경"),
}


def _kst(ts: str | None) -> str | None:
    d = parse_iso(ts)
    return d.astimezone(KST).isoformat(timespec="minutes") if d else None


def _title(r) -> str:
    if r["vulnerability_name"]:
        return r["vulnerability_name"]
    desc = (r["description_en"] or "").strip().replace("\n", " ")
    return (desc[:140] + "…") if len(desc) > 140 else (desc or "설명 미확인")


def _vendor_product(r) -> str | None:
    if r["vendor_project"] or r["product"]:
        return f"{r['vendor_project'] or ''} {r['product'] or ''}".strip()
    for c in json.loads(r["cpes"] or "[]"):
        p = c.split(":")
        if len(p) > 4:
            return f"{p[3]} {p[4]}".replace("_", " ")
    for blk in json.loads(r["affected"] or "[]") if r["affected"] else []:
        for a in blk.get("affectedData", []) if isinstance(blk, dict) else []:
            if a.get("vendor") or a.get("product"):
                return f"{a.get('vendor') or ''} {a.get('product') or ''}".strip()
    return None


def _latest_run(con):
    return con.execute("SELECT * FROM risk_runs WHERE assessment_id IN (SELECT DISTINCT assessment_id "
                       "FROM risk_assessments) ORDER BY assessed_at DESC LIMIT 1").fetchone()


def vulns(con, run) -> list[dict]:
    if run is None:
        return []
    day = {}
    for r in con.execute("SELECT cve_id, change_type FROM vulnerability_changes WHERE assessment_id=? "
                         "AND compare_to='previous_day'", (run["assessment_id"],)):
        day.setdefault(r[0], []).append(r[1])
    rows = con.execute(
        """SELECT a.*, v.nvd_published, v.description_en, v.cpes, v.affected,
                  k.date_added AS kev_date_added, k.due_date AS kev_due_date, k.vendor_project, k.product,
                  k.vulnerability_name
           FROM risk_assessments a LEFT JOIN vulnerabilities v USING(cve_id)
           LEFT JOIN kev_catalog k ON k.cve_id = a.cve_id AND k.removed_at IS NULL
           WHERE a.assessment_id=? ORDER BY a.rank""", (run["assessment_id"],)).fetchall()
    out = []
    for r in rows:
        out.append({
            "id": r["cve_id"], "rank": r["rank"], "tier": r["tier"], "grade": r["grade"],
            "wl": json.loads(r["watchlists"]), "cvss": r["cvss"], "cvssV": r["cvss_version"],
            "epss": r["epss"], "pct": r["epss_percentile"], "dEpss": r["epss_delta_pp"],
            "kev": bool(r["in_kev"]), "rw": bool(r["ransomware"]), "surface": r["surface"],
            "tech": json.loads(r["technologies"] or "[]"), "vp": _vendor_product(r),
            "pub": (r["nvd_published"] or "")[:10] or None, "kevAdded": r["kev_date_added"],
            "kevDue": r["kev_due_date"], "title": _title(r), "chg": day.get(r["cve_id"], []),
        })
    return out


def trends(con, days: int = 30) -> dict:
    now = utcnow()
    since = (now - timedelta(days=days)).astimezone(KST).date()
    labels = [(since + timedelta(days=i)).isoformat() for i in range(days + 1)]
    crit = dict.fromkeys(labels, 0)
    for (pub,) in con.execute("SELECT nvd_published FROM vulnerabilities WHERE cvss_max_v3v4 >= 9.0 AND nvd_published >= ?",
                              (iso(now - timedelta(days=days + 1)),)):
        d = parse_iso(pub).astimezone(KST).date().isoformat()
        if d in crit:
            crit[d] += 1
    kev = dict.fromkeys(labels, 0)
    for (d,) in con.execute("SELECT date_added FROM kev_catalog WHERE date_added >= ?", (labels[0],)):
        if d in kev:
            kev[d] += 1
    return {
        "labels": labels,
        "critical_by_nvd_published": [crit[x] for x in labels],
        "kev_added": [kev[x] for x in labels],
        "note": "플랫폼이 수집한 NVD 공개일(KST) 기준 집계이며 전 세계 실제 공격 건수가 아닙니다. 최근 며칠은 NVD 처리 지연으로 낮게 보일 수 있습니다.",
    }


def alerts(con, days: int = 14) -> list[dict]:
    since = iso(utcnow() - timedelta(days=days))
    out = []
    q = """SELECT c.assessment_id, c.cve_id, c.change_type, c.detail, r.assessed_at,
                  a.rank, a.grade, a.cvss, a.epss, a.watchlists, k.vulnerability_name, v.description_en
           FROM vulnerability_changes c JOIN risk_runs r USING(assessment_id)
           LEFT JOIN risk_assessments a ON a.assessment_id = c.assessment_id AND a.cve_id = c.cve_id
           LEFT JOIN kev_catalog k ON k.cve_id = c.cve_id
           LEFT JOIN vulnerabilities v ON v.cve_id = c.cve_id
           WHERE r.assessed_at >= ? ORDER BY r.assessed_at DESC, a.rank"""
    seen = set()
    for r in con.execute(q, (since,)):
        t = r["change_type"]
        # The same change is usually recorded against both baselines (previous run, previous KST day)
        # and may repeat across runs; one alert per CVE and change type, the most recent one.
        if (r["cve_id"], t) in seen:
            continue
        seen.add((r["cve_id"], t))
        if t not in ALERT_TYPES and not (t == "new_entry" and r["watchlists"] and "A" in json.loads(r["watchlists"])):
            continue
        if t == "grade_change" and not (r["detail"] or "").endswith("P1"):
            continue
        sev, label = ALERT_TYPES.get(t, ("High", "신규 Critical 취약점 (최근 30일)"))
        if r["grade"] == "P1" and sev == "High" and t != "epss_surge":
            sev = "Urgent"
        out.append({
            "id": f"{r['assessment_id'][:8]}-{r['cve_id']}-{t}", "type": t, "severity": sev, "label": label,
            "cve": r["cve_id"], "detail": r["detail"], "at": r["assessed_at"], "atKst": _kst(r["assessed_at"]),
            "rank": r["rank"], "grade": r["grade"], "cvss": r["cvss"], "epss": r["epss"],
            "title": r["vulnerability_name"] or ((r["description_en"] or "")[:120] or None),
            "category": "vulnerability",
        })
    for r in con.execute("SELECT * FROM collection_runs WHERE status IN ('failed','partial') AND started_at >= ? "
                         "ORDER BY started_at DESC", (since,)):
        out.append({
            "id": f"run-{r['run_id'][:12]}", "type": "collection_" + r["status"], "severity": "Unknown",
            "label": "데이터 수집 실패" if r["status"] == "failed" else "데이터 일부 수집",
            "cve": None, "detail": (r["error"] or r["notes"] or "")[:400], "at": r["started_at"],
            "atKst": _kst(r["started_at"]), "source": r["source_id"], "category": "system",
        })
    # Major incident / human-threat events first seen after the initial bulk load (the first run
    # would otherwise turn every recent headline into an "alert").
    t0 = con.execute("SELECT MIN(first_seen_at) FROM news_articles").fetchone()[0]
    if t0:
        cut = max(since, iso(parse_iso(t0) + timedelta(minutes=30)))
        for c in con.execute("SELECT * FROM news_clusters WHERE importance='주요' AND first_seen_at >= ? "
                             "ORDER BY first_seen_at DESC", (cut,)):
            human = c["is_human"] and not c["is_incident"]
            out.append({
                "id": f"ev-{c['cluster_id']}", "type": "human_threat" if human else "major_incident",
                "severity": "High", "label": "주요 구성원 대상 위협" if human else "주요 침해사고 보도",
                "cve": None, "detail": ", ".join(json.loads(c["importance_why"])), "at": c["first_seen_at"],
                "atKst": _kst(c["first_seen_at"]), "title": c["title"], "event": c["cluster_id"],
                "category": "human" if human else "incident",
            })
    out.sort(key=lambda a: a["at"], reverse=True)
    return out


# ------------------------------------------------------------------ Phase 5: incidents & human threats

def _labels() -> dict:
    from .intel import load_taxonomy
    t = load_taxonomy()
    return {"incident": {r.key: r.label for r in t["incident"]}, "human": {r.key: r.label for r in t["human"]},
            "service_group": {r.key: r.group for r in t["services"]}, "version": t["version"]}


def _news_ran(con) -> bool:
    r = con.execute("SELECT last_success_at FROM source_state WHERE source_id='news'").fetchone()
    return bool(r and r[0])


def events(con, kind: str, days: int = 30) -> list[dict]:
    """Merged events (one per incident/campaign) with their articles. Fields the platform cannot
    extract reliably from a headline (victim counts, records leaked, ...) are not guessed."""
    col = "is_incident" if kind == "incident" else "is_human"
    since = iso(utcnow() - timedelta(days=days))
    now = utcnow()
    lab = _labels()
    kev = {r[0] for r in con.execute("SELECT cve_id FROM kev_catalog WHERE removed_at IS NULL")}
    tracked = {r[0] for r in con.execute(
        "SELECT cve_id FROM risk_assessments WHERE assessment_id=(SELECT assessment_id FROM risk_runs "
        "WHERE assessment_id IN (SELECT DISTINCT assessment_id FROM risk_assessments) ORDER BY assessed_at DESC LIMIT 1)")}
    out = []
    for c in con.execute(f"SELECT * FROM news_clusters WHERE {col}=1 AND COALESCE(last_published, first_seen_at) >= ? "
                         "ORDER BY COALESCE(last_published, first_seen_at) DESC", (since,)):
        arts = [{"feed": a["feed_name"], "kind": a["kind"], "title": a["title"], "url": a["url"],
                 "summary": a["summary"] or None, "publishedKst": _kst(a["published_at"]),
                 "tzAssumed": bool(a["tz_assumed"]), "lang": a["lang"]}
                for a in con.execute(
                    "SELECT a.*, f.name AS feed_name, f.kind FROM news_articles a JOIN news_feeds f USING(feed_id) "
                    "WHERE cluster_id=? ORDER BY COALESCE(a.published_at, a.first_seen_at)", (c["cluster_id"],))]
        first_seen = parse_iso(c["first_seen_at"])
        updated = parse_iso(c["last_updated_at"])
        state = ("신규" if now - first_seen <= timedelta(hours=24)
                 else "업데이트" if updated > first_seen and now - updated <= timedelta(hours=24) else None)
        cves = json.loads(c["cves"])
        out.append({
            "id": c["cluster_id"], "title": c["title"], "importance": c["importance"],
            "why": json.loads(c["importance_why"]), "verification": c["verification"],
            "firstPublishedKst": _kst(c["first_published"]), "lastPublishedKst": _kst(c["last_published"]),
            "lastPublished": c["last_published"], "firstSeen": c["first_seen_at"], "state": state,
            "articleCount": c["article_count"], "sourceCount": c["source_count"],
            "sources": json.loads(c["sources"]), "korea": bool(c["korea"]),
            "incidentTypes": [lab["incident"].get(t, t) for t in json.loads(c["incident_types"])],
            "humanTypes": [lab["human"].get(t, t) for t in json.loads(c["human_types"])],
            "services": [{"name": s, "group": lab["service_group"].get(s)} for s in json.loads(c["services"])],
            "cves": [{"id": x, "kev": x in kev, "tracked": x in tracked} for x in cves],
            "articles": arts,
        })
    return out


def feeds(con) -> list[dict]:
    return [dict(r) | {"last_success_kst": _kst(r["last_success_at"]), "newest_kst": _kst(r["newest_item_at"])}
            for r in con.execute(
                "SELECT f.feed_id, f.name, f.kind, f.lang, f.region, f.required, f.home, s.status, s.status_reason, "
                "s.last_success_at, s.newest_item_at, s.item_count, s.last_http_status, s.last_error, "
                "s.consecutive_failures FROM news_feeds f LEFT JOIN feed_status s USING(feed_id) "
                "WHERE f.enabled=1 ORDER BY f.required DESC, f.region DESC, f.name")]


def news_by_cve(con) -> dict[str, list[dict]]:
    """CVE -> news articles that name it (newest first, at most 10)."""
    out: dict[str, list[dict]] = {}
    for a in con.execute("SELECT a.cves, a.title, a.url, a.published_at, a.cluster_id, f.name FROM news_articles a "
                         "JOIN news_feeds f USING(feed_id) WHERE a.cves != '[]' "
                         "ORDER BY COALESCE(a.published_at, a.first_seen_at) DESC"):
        for cve in json.loads(a["cves"]):
            lst = out.setdefault(cve, [])
            if len(lst) < 10:
                lst.append({"feed": a["name"], "title": a["title"], "url": a["url"],
                            "publishedKst": _kst(a["published_at"]), "event": a["cluster_id"]})
    return out


def news_kpis(con, inc: list[dict], hum: list[dict]) -> dict:
    if not _news_ran(con):
        return {"incidents_24h": None, "incidents_major_72h": None, "human_7d": None}
    now = utcnow()
    within = lambda e, h: e["lastPublished"] and now - parse_iso(e["lastPublished"]) <= timedelta(hours=h)
    return {"incidents_24h": sum(1 for e in inc if within(e, 24)),
            "incidents_major_72h": sum(1 for e in inc if e["importance"] == "주요" and within(e, 72)),
            "human_7d": sum(1 for e in hum if within(e, 24 * 7))}


# ------------------------------------------------------------------ Phase 7: reports & archive

def write_reports(con, tmp: Path) -> dict:
    """brief/<date>.json, insight/<date>.json (+ latest) and the archive index/partitions."""
    (tmp / "brief").mkdir()
    (tmp / "insight").mkdir()
    (tmp / "archive").mkdir()
    briefs, insights = [], []
    for r in con.execute("SELECT brief_date, content FROM executive_briefs ORDER BY brief_date DESC"):
        b = json.loads(r["content"])
        _dump(tmp / "brief" / f"{r['brief_date']}.json", b)
        briefs.append({"date": r["brief_date"], "generatedKst": b["generatedKst"], "headline": b["summary"]["headline"][:2],
                       "decision": b["decision"]["needed"], "actions": len(b["actions"])})
    for r in con.execute("SELECT insight_date, content FROM management_insights ORDER BY insight_date DESC"):
        i = json.loads(r["content"])
        _dump(tmp / "insight" / f"{r['insight_date']}.json", i)
        insights.append({"date": r["insight_date"], "titles": [f"{x['area']} — {x['title']}" for x in i["items"]],
                         "noneReason": i["noneReason"]})
    if briefs:
        _dump(tmp / "brief" / "latest.json", json.loads((tmp / "brief" / f"{briefs[0]['date']}.json").read_text(encoding="utf-8")))
    if insights:
        _dump(tmp / "insight" / "latest.json", json.loads((tmp / "insight" / f"{insights[0]['date']}.json").read_text(encoding="utf-8")))

    # Events by month (KST), so the archive page loads only the months it searches.
    lab = _labels()
    months: dict[str, list] = {}
    for c in con.execute("SELECT * FROM news_clusters ORDER BY COALESCE(last_published, first_seen_at) DESC"):
        ts = c["last_published"] or c["first_seen_at"]
        kst = _kst(ts)
        months.setdefault(kst[:7], []).append({
            "id": c["cluster_id"], "title": c["title"], "date": kst[:10], "importance": c["importance"],
            "verification": c["verification"], "korea": bool(c["korea"]), "incident": bool(c["is_incident"]),
            "human": bool(c["is_human"]),
            "types": [lab["incident"].get(t, t) for t in json.loads(c["incident_types"])]
                     + [lab["human"].get(t, t) for t in json.loads(c["human_types"])],
            "services": json.loads(c["services"]), "cves": json.loads(c["cves"]), "sources": json.loads(c["sources"]),
            "articles": c["article_count"],
        })
    for m, evs in months.items():
        _dump(tmp / "archive" / f"events-{m}.json", evs)
    kev = [{"cve": r[0], "vendor": r[1], "product": r[2], "name": r[3], "added": r[4], "ransomware": (r[5] or "").lower() == "known",
            "removed": r[6]}
           for r in con.execute("SELECT cve_id, vendor_project, product, vulnerability_name, date_added, "
                                "known_ransomware_use, removed_at FROM kev_catalog ORDER BY date_added DESC, cve_id")]
    _dump(tmp / "archive" / "kev.json", kev)
    urgent = [a for a in alerts(con, days=3650) if a["severity"] == "Urgent"]
    _dump(tmp / "archive" / "alerts.json", urgent)
    runs = [dict(r) for r in con.execute(
        "SELECT substr(datetime(replace(started_at,'Z',''), '+9 hours'),1,10) AS day, source_id, COUNT(*) AS runs, SUM(status IN ('success','no_change')) AS ok, "
        "SUM(status='partial') AS partial, SUM(status='failed') AS failed FROM collection_runs "
        "WHERE status != 'running' GROUP BY day, source_id ORDER BY day DESC, source_id")]
    _dump(tmp / "archive" / "runs.json", runs)
    _dump(tmp / "archive" / "index.json", {
        "briefs": briefs, "insights": insights, "months": sorted(months, reverse=True),
        "counts": {"briefs": len(briefs), "insights": len(insights), "events": sum(map(len, months.values())),
                   "kev": len(kev), "alerts": len(urgent), "runDays": len({r["day"] for r in runs})},
        "retention": json.loads((Path(__file__).resolve().parent.parent / "config" / "retention.json").read_text(encoding="utf-8")),
    })
    return {"briefs": len(briefs), "insights": len(insights)}


def health_bundle(con) -> dict:
    rep = health.report(con)
    for s in rep["sources"]:
        for k in ("last_attempt", "last_success", "next_scheduled_run"):
            s[k + "_kst"] = _kst(s.get(k))
    runs = [dict(r) for r in con.execute(
        "SELECT run_id, source_id, mode, started_at, finished_at, status, data_timestamp, expected_count, "
        "collected_count, validated_count, duplicate_count, rejected_count, written_count, http_requests, "
        "fallback_used, duration_sec, error FROM collection_runs ORDER BY started_at DESC LIMIT 80")]
    for r in runs:
        r["started_kst"] = _kst(r["started_at"])
    errors = [dict(r) for r in con.execute(
        "SELECT source_id, occurred_at, stage, url, http_status, error_class, message FROM collection_errors "
        "ORDER BY occurred_at DESC LIMIT 50")]
    assessments = [dict(r) for r in con.execute(
        "SELECT assessment_id, assessed_at, model_version, input_quality, population, notes, input_hash "
        "FROM risk_runs ORDER BY assessed_at DESC LIMIT 20")]
    return {**rep, "generated_at_kst": _kst(rep["generated_at"]), "runs": runs, "errors": errors,
            "assessments": assessments, "feeds": feeds(con),
            "schedule_note": "목표: 3시간 간격(00:30·03:30·…·21:30 KST). GitHub Actions 예약 실행은 지연·누락될 수 있으며 지연 시 Delayed로 표시됩니다."}


def cve_detail(con, cve_id: str, run, aliases) -> dict:
    v = con.execute("SELECT * FROM vulnerabilities WHERE cve_id=?", (cve_id,)).fetchone()
    k = con.execute("SELECT * FROM kev_catalog WHERE cve_id=?", (cve_id,)).fetchone()
    a = con.execute("SELECT * FROM risk_assessments WHERE assessment_id=? AND cve_id=?",
                    (run["assessment_id"], cve_id)).fetchone() if run else None
    d = {"id": cve_id, "aliases": aliases.get(cve_id, [])}
    if v:
        d["nvd"] = {
            "published": v["nvd_published"], "lastModified": v["nvd_last_modified"], "status": v["vuln_status"],
            "cvePublished": v["cve_published"], "description": v["description_en"],
            "cwes": json.loads(v["cwes"] or "[]"), "cpes": json.loads(v["cpes"] or "[]")[:60],
            "cpeTotal": len(json.loads(v["cpes"] or "[]")),
            "affected": json.loads(v["affected"]) if v["affected"] else None,
            "references": json.loads(v["references_json"] or "[]")[:40],
            "ssvc": {"exploitation": v["ssvc_exploitation"], "automatable": v["ssvc_automatable"],
                     "technicalImpact": v["ssvc_technical_impact"]},
            "repScore": {"score": v["cvss_rep_score"], "version": v["cvss_rep_version"],
                         "source": v["cvss_rep_source"], "vector": v["cvss_rep_vector"]},
        }
        d["cvss"] = [dict(r) for r in con.execute(
            "SELECT version, source, type, base_score, severity, vector, attack_vector, attack_complexity, "
            "privileges_required, user_interaction FROM cvss_scores WHERE cve_id=? ORDER BY version DESC, type",
            (cve_id,))]
        d["cvssChanges"] = [dict(r) for r in con.execute(
            "SELECT changed_at, old_score, new_score, old_version, new_version FROM cvss_changes WHERE cve_id=? "
            "ORDER BY changed_at", (cve_id,))]
    else:
        d["nvd"] = None
    if k:
        d["kev"] = {kk: k[kk] for kk in ("vendor_project", "product", "vulnerability_name", "date_added",
                                        "short_description", "required_action", "due_date",
                                        "known_ransomware_use", "notes", "removed_at")}
    else:
        d["kev"] = None
    hist = {r[0]: (r[1], r[2]) for r in con.execute(
        "SELECT score_date, epss, percentile FROM epss_history WHERE cve_id=?", (cve_id,))}
    for r in con.execute("SELECT score_date, epss, percentile FROM epss_scores WHERE cve_id=?", (cve_id,)):
        hist.setdefault(r[0], (r[1], r[2]))
    d["epssHistory"] = [{"date": x, "epss": hist[x][0], "pct": hist[x][1]} for x in sorted(hist)]
    if a:
        d["risk"] = {"rank": a["rank"], "tier": a["tier"], "tierLabel": TIER_LABEL[a["tier"]],
                     "grade": a["grade"], "gradeDeadline": GRADE_DEADLINE[a["grade"]],
                     "gradeBasis": "공개 인텔리전스 기준 조건부 권고 — 내부 자산 보유·외부 노출 여부 미확인",
                     "surface": a["surface"], "epssDeltaPp": a["epss_delta_pp"],
                     "exploitedBy": json.loads(a["exploited_by"] or "[]"), "watchlists": json.loads(a["watchlists"]),
                     "technologies": json.loads(a["technologies"] or "[]"), "reasons": json.loads(a["reasons"])}
    else:
        d["risk"] = None
    d["rankHistory"] = [{"at": r[0], "rank": r[1], "grade": r[2]} for r in con.execute(
        "SELECT r.assessed_at, a.rank, a.grade FROM risk_assessments a JOIN risk_runs r USING(assessment_id) "
        "WHERE a.cve_id=? ORDER BY r.assessed_at", (cve_id,))]
    d["changes"] = [{"at": r[0], "compare": r[1], "type": r[2], "detail": r[3]} for r in con.execute(
        "SELECT r.assessed_at, c.compare_to, c.change_type, c.detail FROM vulnerability_changes c "
        "JOIN risk_runs r USING(assessment_id) WHERE c.cve_id=? ORDER BY r.assessed_at DESC LIMIT 100", (cve_id,))]
    d["memberships"] = [dict(r) for r in con.execute(
        "SELECT watchlist, entered_at, exited_at FROM watchlist_memberships WHERE cve_id=? ORDER BY entered_at",
        (cve_id,))]
    return d


def _today_kst() -> str:
    return utcnow().astimezone(KST).date().isoformat()


def _source_run(con, source_id: str) -> dict:
    st = con.execute("SELECT last_attempt_at, last_success_at FROM source_state WHERE source_id=?", (source_id,)).fetchone()
    last = con.execute("SELECT status, notes FROM collection_runs WHERE source_id=? AND status!='running' "
                       "ORDER BY started_at DESC LIMIT 1", (source_id,)).fetchone()
    return {"lastAttemptKst": _kst(st["last_attempt_at"]) if st else None,
            "lastSuccessKst": _kst(st["last_success_at"]) if st else None,
            "lastStatus": last["status"] if last else None,
            "lastNote": (last["notes"] or "").splitlines()[0][:300] if last and last["notes"] else None}


def legal_bundle(con) -> dict:
    """법령·제도: curated config + weekly law-version checks + collected agency documents."""
    from .collectors import legal as legal_c
    from .weekly import next_turnover
    cfg = legal_c.load_config()
    names = {b["id"]: b["agency"] for b in cfg["boards"]}
    boards = []
    for b in cfg["boards"]:
        r = con.execute("SELECT * FROM legal_boards WHERE board_id=?", (b["id"],)).fetchone()
        boards.append({"id": b["id"], "agency": b["agency"], "name": b["name"], "home": b.get("home"),
                       "status": r["status"] if r else None, "lastError": r["last_error"] if r else None,
                       "lastAttemptKst": _kst(r["last_attempt_at"]) if r else None,
                       "lastSuccessKst": _kst(r["last_success_at"]) if r else None,
                       "count": r["item_count"] if r else None, "newest": r["newest_item"] if r else None})
    docs = [{"board": d["board_id"], "agency": names.get(d["board_id"], d["board_id"]), "url": d["url"],
             "title": d["title"], "published": d["published"], "firstSeenKst": _kst(d["first_seen_at"])}
            for d in con.execute("SELECT * FROM legal_documents ORDER BY published IS NULL, published DESC, title")]
    checks = {r["law_key"]: r for r in con.execute("SELECT * FROM legal_law_checks")}
    laws = []
    for l in cfg["laws"]:
        c = checks.get(l["short"])
        v = None
        if c is not None:
            v = {"status": c["status"], "checkedKst": _kst(c["checked_at"]), "url": c["url"], "error": c["last_error"]}
            if c["status"] == "ok":
                v.update({"title": c["title"], "effective": c["effective"], "number": c["number"],
                          "promulgated": c["promulgated"], "change": c["change"],
                          "changed": (c["number"], c["effective"]) != (l.get("number"), l.get("effective"))})
        laws.append({**l, "verified": v})
    today = _today_kst()
    milestones = []
    for m in cfg["milestones"]:
        c = checks.get(m.get("law", ""))
        current = c["number"] if c is not None and c["status"] == "ok" else None
        if m["effective"] > today:
            state = "시행 예정"
        elif current == m.get("number"):
            state = "시행 (현행 판본 확인)"
        elif current:
            state = "시행일 경과 (현행 판본 번호 상이 — 원문 확인 필요)"
        else:
            state = "시행일 경과"
        milestones.append({**m, "status": state})
    return {"version": cfg["version"], "baselineDate": cfg["baseline_date"], "baselineSource": cfg["baseline_source"],
            "milestones": milestones, "laws": laws, "programs": cfg["programs"],
            "lawCheck": {**_source_run(con, "legal_laws"), "schedule": "매주 (토요일 22:00 KST 이후 첫 수집)",
                         "nextKst": _kst(iso(next_turnover()))},
            "collected": any(b["status"] for b in boards), "boards": boards, "documents": docs,
            "note": "기관 게시판은 3시간마다 제목·게시일·원문 링크만 수집합니다(본문·첨부 미복제, AI 요약 미사용). "
                    "법령 판본(시행일·법률 번호·공포일)은 매주 국가법령정보센터 공개 페이지에서 자동 확인합니다. "
                    "법령 요약과 제도·인증 설명은 수동 큐레이션이므로 적용 판단은 공식 원문으로 하세요."}


def _week_saturday(d) -> "date":
    """Weeks run Sunday..Saturday (KST dates); an issue is named by its Saturday."""
    return d + timedelta(days=(5 - d.weekday()) % 7)


def strategic_bundle(con) -> tuple[dict, dict[str, dict]]:
    """SK 전략 인텔리전스: weekly SK digests built from collected public headlines, plus the one
    archived analysis issue (VOL. 001). Returns (index, {issue_id: payload})."""
    from .collectors import dart_fin, sk_news
    cfg = sk_news.load_config()
    comp = {c["key"]: c for c in cfg["companies"]}
    topic = {t["key"]: t["label"] for t in cfg["topics"]} | {"other": "기타"}
    src = {x["id"]: x for x in cfg["sources"]}
    rows = [dict(r) for r in con.execute("SELECT * FROM sk_items ORDER BY published_at DESC")]
    first_seen = min((r["first_seen_at"] for r in rows), default=None)
    start_day = parse_iso(first_seen).astimezone(KST).date() if first_seen else None
    today = utcnow().astimezone(KST).date()
    weeks: dict[str, list[dict]] = {}
    for r in rows:
        sat = _week_saturday(_date.fromisoformat(r["published_kst_date"]))
        weeks.setdefault(sat.isoformat(), []).append(r)
    if start_day:                                     # the running week appears even before its first item
        weeks.setdefault(_week_saturday(today).isoformat(), [])

    def items_of(rs):
        out = []
        for r in rs:
            # Re-classify at build time so rule changes in config/sk_watch.json apply to past weeks too;
            # the stored labels remain the fallback (official-feed default company, newsroom category).
            keys = sk_news.companies_in(r["title"], cfg) or json.loads(r["companies"])
            cs = [comp[k] for k in keys if k in comp]
            out.append({"title": r["title"], "url": r["url"], "date": r["published_kst_date"],
                        "source": src.get(r["source_id"], {}).get("name", r["source_id"]),
                        "official": bool(src.get(r["source_id"], {}).get("official")),
                        "companies": [c["label"] for c in cs],
                        "groups": sorted({c["group"] for c in cs}),
                        "topics": [topic.get(t, t) for t in sk_news.topics_in(r["title"], cfg)],
                        "perspectives": sk_news.perspectives_in(r["title"], cfg)})
        return out

    def perspectives(items, prev_items):
        """Rule-based grouping only: counts and the matching headlines, no interpretation."""
        out = []
        for p in cfg.get("perspectives", []):
            hit = [it for it in items if p["key"] in it["perspectives"]]
            comp_n: dict[str, int] = {}
            for it in hit:
                for c in it["companies"]:
                    comp_n[c] = comp_n.get(c, 0) + 1
            out.append({"key": p["key"], "label": p["label"], "desc": p["desc"], "n": len(hit),
                        "sknetworks": sum(1 for it in hit if "SK네트웍스 계열" in it["groups"]),
                        "group": sum(1 for it in hit if "SK네트웍스 계열" not in it["groups"]),
                        "previous": None if prev_items is None else
                        sum(1 for it in prev_items if p["key"] in it["perspectives"]),
                        "topCompanies": [{"label": k, "n": v} for k, v in
                                         sorted(comp_n.items(), key=lambda kv: (-kv[1], kv[0]))[:4]],
                        "items": hit[:8]})
        return out

    analysis_dir = Path(__file__).resolve().parent.parent / "config" / "sk_analysis"

    by_url = {r["url"]: r for r in rows}

    def analysis_for(sat: str) -> dict | None:
        """The Claude-written note for this week, if one was written; evidence links are resolved
        against collected items (any week) so the page can name each source."""
        f = analysis_dir / f"{sat}.json"
        if not f.is_file():
            return None
        a = json.loads(f.read_text(encoding="utf-8"))
        for blk in [g for s in a.get("sections", []) for g in s.get("groups", [])] + a.get("insights", []):
            for pt in blk.get("points", []):
                pt["refs"] = [{"url": u, "title": by_url[u]["title"], "date": by_url[u]["published_kst_date"],
                               "source": src.get(by_url[u]["source_id"], {}).get("name", by_url[u]["source_id"])}
                              if u in by_url else {"url": u} for u in pt.get("evidence", [])]
        return a

    def count(items, key, order=None):
        n: dict[str, int] = {}
        for it in items:
            for v in (it[key] if isinstance(it[key], list) else [it[key]]):
                n[v] = n.get(v, 0) + 1
        keys = order or sorted(n, key=lambda k: (-n[k], k))
        return [{"label": k, "n": n.get(k, 0)} for k in keys if n.get(k, 0) or order]

    payloads: dict[str, dict] = {}
    index = []
    sats = sorted(weeks, reverse=True)
    for i, sat in enumerate(sats):
        sat_d = _date.fromisoformat(sat)
        sun_d = sat_d - timedelta(days=6)
        its = items_of(weeks[sat])
        full = start_day is not None and start_day <= sun_d
        running = sat_d >= today
        prev = sats[i + 1] if i + 1 < len(sats) else None
        prev_full = prev is not None and start_day is not None and start_day <= _date.fromisoformat(prev) - timedelta(days=6)
        iid = f"w-{sat}"
        payloads[iid] = {
            "kind": "digest", "id": iid, "date": sat, "period": f"{sun_d.isoformat()} ~ {sat}",
            "status": "진행 중 (3시간마다 추가)" if running else "마감",
            "coverage": "전체 기간 수집" if full else
                        f"부분 수집 — 수집 시작({start_day}) 이전 기간은 피드·목록에 남아 있던 항목만 포함",
            "total": len(its), "official": sum(1 for x in its if x["official"]),
            "media": sum(1 for x in its if not x["official"]),
            "previousTotal": len(weeks[prev]) if prev and full and prev_full else None,
            "byGroup": count(its, "groups", ["SK네트웍스 계열", "SK그룹 주요 계열"]),
            "byCompany": count(its, "companies"), "byTopic": count(its, "topics"), "bySource": count(its, "source"),
            "perspectives": perspectives(its, items_of(weeks[prev]) if prev and full and prev_full else None),
            "analysis": analysis_for(sat),
            "items": its,
        }
        index.append({"id": iid, "kind": "digest", "date": sat, "edition": "SK 주간 동향",
                      "period": payloads[iid]["period"], "status": payloads[iid]["status"], "total": len(its),
                      "partial": not full, "analysis": payloads[iid]["analysis"] is not None})
    arch = json.loads((Path(__file__).resolve().parent.parent / "config" / "strategic.json").read_text(encoding="utf-8"))
    for r in arch["seed"]:
        iid = f"a-{r['date']}"
        payloads[iid] = {"kind": "archive", "id": iid, **r}
        index.append({"id": iid, "kind": "archive", "date": r["date"], "edition": f"{r['edition']} (분석 보관본)",
                      "period": r.get("period"), "status": "보관본 · 자동 갱신 안 됨", "total": None, "partial": False})
    index.sort(key=lambda x: (x["date"], x["kind"] == "digest"), reverse=True)
    sources = []
    for x in cfg["sources"]:
        r = con.execute("SELECT * FROM sk_sources WHERE source_id=?", (x["id"],)).fetchone()
        sources.append({"id": x["id"], "name": x["name"], "home": x["home"], "official": x["official"],
                        "status": r["status"] if r else None, "lastError": r["last_error"] if r else None,
                        "lastSuccessKst": _kst(r["last_success_at"]) if r else None,
                        "count": r["item_count"] if r else None, "newest": r["newest_item"] if r else None})
    meta = {"schedule": "3시간마다 수집 · 매주 토요일(일~토 기준) 회차 마감", "collectionStart": start_day.isoformat() if start_day else None,
            **_source_run(con, "sk_news"), "sources": sources,
            "financials": {**_source_run(con, "sk_financials"), "data": dart_fin.latest(con),
                           "company": cfg["financials"]["company"], "source": cfg["financials"]["source"],
                           "note": cfg["financials"]["note"]},
            "excluded": [{"name": x["name"], "url": x["url"], "reason": x["reason"]} for x in cfg.get("excluded_sources", [])],
            "groups": ["SK네트웍스 계열", "SK그룹 주요 계열"],
            "topics": [t["label"] for t in cfg["topics"]] + ["기타"],
            "note": "공식 뉴스룸·언론 RSS·공개 기사 목록에서 SK 관련 제목·발행일·원문 링크만 수집합니다(기사 본문 미복제). "
                    "회사·주제 분류는 제목 키워드 규칙이며, 분석이나 해석은 포함하지 않습니다(AI 미사용). "
                    "건수는 이 플랫폼이 수집한 출처 기준이며 전체 보도량이 아닙니다."}
    return {"meta": meta, "issues": index}, payloads


def _dump(path: Path, data) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str), encoding="utf-8")


PRIVACY_DAYS = 30


def translate_url(url: str) -> str:
    """Machine-translation view of a foreign article (opened by the reader; nothing is fetched here)."""
    return "https://translate.google.com/translate?sl=auto&tl=ko&u=" + urllib.parse.quote(url, safe="")


def privacy_bundle(con, now=None) -> tuple[dict, dict[str, dict]]:
    """정보보호·개인정보 판례·정책: daily issues (KST) of collected headlines by jurisdiction and
    category, plus — for days where one was written — the Claude-written analysis note."""
    from .collectors import legal as legal_c
    from .collectors import privacy_watch as pw
    cfg = pw.load_config()
    src = {x["id"]: x for x in cfg["sources"]}
    jl = {j["key"]: j["label"] for j in cfg["jurisdictions"]}
    cl = {c["key"]: c["label"] for c in cfg["categories"]} | {"other": "기타"}
    today = (now or utcnow()).astimezone(KST).date()
    since = (today - timedelta(days=PRIVACY_DAYS - 1)).isoformat()
    items = []
    for r in con.execute("SELECT * FROM priv_items WHERE published_kst_date>=? ORDER BY published_at DESC", (since,)):
        s = src.get(r["source_id"], {})
        # Re-classify at build time so rule changes apply to stored items too.
        items.append({"title": r["title"], "url": r["url"], "date": r["published_kst_date"],
                      "source": s.get("name", r["source_id"]), "official": bool(s.get("official")), "lang": r["lang"],
                      "jurisdiction": pw.jurisdiction_of(r["title"], s.get("jurisdiction", r["jurisdiction"]), cfg),
                      "categories": pw.categories_of(r["title"], cfg)})
    boards = {b["id"]: b for b in legal_c.load_config()["boards"]}
    for bid in cfg.get("also_from_legal", {}).get("boards", []):
        for r in con.execute("SELECT * FROM legal_documents WHERE board_id=? AND published>=? ORDER BY published DESC",
                             (bid, since)):
            items.append({"title": r["title"], "url": r["url"], "date": r["published"],
                          "source": boards.get(bid, {}).get("agency", bid) + " (법령·제도 수집)", "official": True,
                          "lang": "ko", "jurisdiction": "KR", "categories": pw.categories_of(r["title"], cfg)})
    adir = Path(__file__).resolve().parent.parent / "config" / "privacy_analysis"
    ko: dict[str, dict] = {}                      # Korean titles written in any analysis note apply on every day
    for f in sorted(adir.glob("*.json")):
        for t in json.loads(f.read_text(encoding="utf-8")).get("translations", []):
            ko[t["url"]] = t
    for it in items:
        t = ko.get(it["url"]) if it["lang"] != "ko" else None
        it["ko"] = t["ko"] if t else None
        it["koSummary"] = t.get("summary") if t else None
        it["jurisdictionLabel"] = jl.get(it["jurisdiction"], it["jurisdiction"])
        it["categoryLabels"] = [cl.get(c, c) for c in it["categories"]]
        it["translateUrl"] = translate_url(it["url"]) if it["lang"] != "ko" else None
    by_day: dict[str, list[dict]] = {}
    for it in items:
        by_day.setdefault(it["date"], []).append(it)
    by_day.setdefault(today.isoformat(), [])
    by_url = {it["url"]: it for it in items}

    def analysis_for(day: str) -> dict | None:
        f = adir / f"{day}.json"
        if not f.is_file():
            return None
        a = json.loads(f.read_text(encoding="utf-8"))
        blocks = [b for b in a.get("regions", [])] + a.get("insights", [])
        for blk in blocks:
            for pt in blk.get("points", []):
                pt["refs"] = [{k: by_url[u][k] for k in ("url", "title", "ko", "date", "source", "translateUrl")}
                              if u in by_url else {"url": u} for u in pt.get("evidence", [])]
        return a

    order = [j["key"] for j in cfg["jurisdictions"]]
    payloads, index = {}, []
    for day in sorted(by_day, reverse=True):
        its = sorted(by_day[day], key=lambda x: (order.index(x["jurisdiction"]) if x["jurisdiction"] in order else 99))
        count_j = {k: sum(1 for x in its if x["jurisdiction"] == k) for k in order}
        count_c = {k: sum(1 for x in its if k in x["categories"]) for k in [*cl]}
        did = f"d-{day}"
        a = analysis_for(day)
        payloads[did] = {"id": did, "date": day, "status": "진행 중 (3시간마다 추가)" if day == today.isoformat() else "마감",
                         "total": len(its), "byJurisdiction": [{"key": k, "label": jl[k], "n": count_j[k]} for k in order],
                         "byCategory": [{"key": k, "label": cl[k], "n": n} for k, n in count_c.items() if n],
                         "analysis": a, "items": its}
        index.append({"id": did, "date": day, "total": len(its), "analysis": a is not None,
                      "byJurisdiction": {k: v for k, v in count_j.items() if v}})
    sources = []
    for x in cfg["sources"]:
        r = con.execute("SELECT * FROM priv_sources WHERE source_id=?", (x["id"],)).fetchone()
        sources.append({"id": x["id"], "name": x["name"], "home": x["home"], "jurisdiction": x["jurisdiction"],
                        "status": r["status"] if r else None, "lastError": r["last_error"] if r else None,
                        "count": r["item_count"] if r else None, "newest": r["newest_item"] if r else None})
    meta = {**_source_run(con, "privacy_watch"), "schedule": "3시간마다 수집 · 날짜별(KST) 회차",
            "days": PRIVACY_DAYS, "sources": sources,
            "excluded": [{"name": x["name"], "url": x["url"], "reason": x["reason"]} for x in cfg["excluded_sources"]],
            "jurisdictions": [{"key": j["key"], "label": j["label"]} for j in cfg["jurisdictions"]],
            "categories": [{"key": k, "label": v} for k, v in cl.items()],
            "note": "법원·감독기관·로펌·언론의 공개 RSS와 목록에서 정보보호·개인정보 관련 제목·발행일·원문 링크만 수집합니다"
                    "(기사 본문 미복제). 국가·분류는 제목 키워드 규칙이며, 해외 기사는 '한국어로 보기'(Google 번역)로 엽니다. "
                    "건수는 이 플랫폼이 수집한 출처 기준이며 전체 판결·처분 건수가 아닙니다."}
    return {"meta": meta, "issues": index}, payloads


def write_site(con, site_dir: Path) -> dict:
    """Build the whole bundle in a temp dir, then swap it in (readers never see a half-written bundle)."""
    site_dir = Path(site_dir)
    tmp = site_dir.with_name(site_dir.name + ".tmp")
    if tmp.exists():
        shutil.rmtree(tmp)
    (tmp / "cve").mkdir(parents=True)
    run = _latest_run(con)
    rr = export.risk_ranking(con)
    wl = export.watchlist_a(con)
    items = vulns(con, run)
    al = alerts(con)
    hb = health_bundle(con)
    aliases = load_aliases()
    inc, hum = events(con, "incident"), events(con, "human")
    nk = news_kpis(con, inc, hum)
    summary = {
        "generated_at": iso(utcnow()), "generated_at_kst": _kst(iso(utcnow())),
        "overall": hb["overall"], "sources": [{k: s.get(k) for k in ("source_id", "name", "status", "is_core",
                                               "last_success_kst", "next_scheduled_run_kst", "data_version", "reasons")}
                                              for s in hb["sources"]],
        "assessment": {k: run[k] for k in run.keys()} if run else None,
        "kpis": rr.get("kpis"), "newsKpis": nk, "top": items[:10],
        "topIncidents": [{k: e[k] for k in ("id", "title", "importance", "verification", "lastPublishedKst",
                                            "sourceCount", "incidentTypes", "korea", "state")}
                         for e in inc if e["importance"] == "주요"][:5],
        # Counts come from the assessment (kpis) only, so every screen shows one number.
        "watchlistA": {k: wl[k] for k in ("coverage", "unscored_in_window", "epss_score_date",
                                          "epss_previous_date", "definition")},
        "trends": trends(con), "alerts": al[:8], "alertCounts": {
            "urgent": sum(1 for a in al if a["severity"] == "Urgent"),
            "high": sum(1 for a in al if a["severity"] == "High"),
            "system": sum(1 for a in al if a["category"] == "system")},
        "notice": rr.get("notice"),
        "phases": {
                   },
    }
    _dump(tmp / "summary.json", summary)
    _dump(tmp / "vulns.json", {"assessment_id": run["assessment_id"] if run else None, "items": items})
    _dump(tmp / "alerts.json", {"baseline": bool(run and run["baseline_previous"]), "items": al})
    _dump(tmp / "health.json", hb)
    news_meta = {"collected": _news_ran(con), "taxonomy": _labels()["version"], "feeds": hb["feeds"],
                 "note": "제목·피드 요약·발행일·링크만 수집합니다(기사 본문 미복제). 분류와 사건 통합은 키워드 규칙 기반이며, "
                         "피해 규모·유출 건수 등은 원문 확인이 필요합니다. 플랫폼은 보도 내용을 검증하지 않습니다."}
    _dump(tmp / "incidents.json", {**news_meta, "items": inc})
    _dump(tmp / "human.json", {**news_meta, "items": hum})
    adv = advisory.bundle(con, _labels()) | {"collected": _news_ran(con)}
    _dump(tmp / "advisories.json", adv)
    write_reports(con, tmp)
    from . import analytics
    _dump(tmp / "analytics.json", analytics.bundle(con, _labels()))
    _dump(tmp / "legal.json", legal_bundle(con))
    sidx, sreports = strategic_bundle(con)
    (tmp / "strategic").mkdir()
    _dump(tmp / "strategic" / "index.json", sidx)
    for iid, rep in sreports.items():
        _dump(tmp / "strategic" / f"{iid}.json", rep)     # iid is w-/a- + ISO date built here
    pidx, pdays = privacy_bundle(con)
    (tmp / "privacy").mkdir()
    _dump(tmp / "privacy" / "index.json", pidx)
    for did, rep in pdays.items():
        _dump(tmp / "privacy" / f"{did}.json", rep)       # did is d- + ISO date built here
    related = news_by_cve(con)
    for it in items:
        d = cve_detail(con, it["id"], run, aliases)
        d["news"] = related.get(it["id"], []) if _news_ran(con) else None
        _dump(tmp / "cve" / f"{it['id']}.json", d)
    if site_dir.exists():
        shutil.rmtree(site_dir)
    tmp.rename(site_dir)
    return {"items": len(items), "alerts": len(al)}
