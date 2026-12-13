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
from datetime import timedelta
from pathlib import Path

from . import export, health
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
    out.sort(key=lambda a: a["at"], reverse=True)
    return out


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
            "assessments": assessments,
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


def _dump(path: Path, data) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str), encoding="utf-8")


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
    summary = {
        "generated_at": iso(utcnow()), "generated_at_kst": _kst(iso(utcnow())),
        "overall": hb["overall"], "sources": [{k: s.get(k) for k in ("source_id", "name", "status", "is_core",
                                               "last_success_kst", "next_scheduled_run_kst", "data_version", "reasons")}
                                              for s in hb["sources"]],
        "assessment": {k: run[k] for k in run.keys()} if run else None,
        "kpis": rr.get("kpis"), "top": items[:10],
        # Counts come from the assessment (kpis) only, so every screen shows one number.
        "watchlistA": {k: wl[k] for k in ("coverage", "unscored_in_window", "epss_score_date",
                                          "epss_previous_date", "definition")},
        "trends": trends(con), "alerts": al[:8], "alertCounts": {
            "urgent": sum(1 for a in al if a["severity"] == "Urgent"),
            "high": sum(1 for a in al if a["severity"] == "High"),
            "system": sum(1 for a in al if a["category"] == "system")},
        "notice": rr.get("notice"),
        "phases": {"incidents": "Phase 5", "humanThreat": "Phase 5", "advisory": "Phase 6", "brief": "Phase 7",
                   "insight": "Phase 7", "analytics": "Phase 8"},
    }
    _dump(tmp / "summary.json", summary)
    _dump(tmp / "vulns.json", {"assessment_id": run["assessment_id"] if run else None, "items": items})
    _dump(tmp / "alerts.json", {"baseline": bool(run and run["baseline_previous"]), "items": al})
    _dump(tmp / "health.json", hb)
    for it in items:
        _dump(tmp / "cve" / f"{it['id']}.json", cve_detail(con, it["id"], run, aliases))
    if site_dir.exists():
        shutil.rmtree(site_dir)
    tmp.rename(site_dir)
    return {"items": len(items), "alerts": len(al)}
