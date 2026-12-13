"""Read-side queries and JSON exports (consumed later by the static web UI).

Watchlist A here is the *integration check* for Phase 1 (CVSS+EPSS+KEV joined
per CVE). Risk ranking is Phase 2 and is deliberately not computed here.
"""
from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

from . import health
from .config import KST
from .db import iso, parse_iso, utcnow
from .risk import GRADE_DEADLINE, TIER_LABEL, window_start
from .watchlists import load_aliases, load_policy


def epss_dates(con) -> list[str]:
    return [r[0] for r in con.execute(
        "SELECT score_date FROM epss_releases WHERE coverage='full' ORDER BY score_date DESC LIMIT 2")]


def watchlist_a(con, window_days: int = 30, threshold: float = 9.0) -> dict:
    now = utcnow()
    since = iso(window_start(now, window_days))   # same KST-day boundary as the risk engine
    dates = epss_dates(con)
    cur_d = dates[0] if dates else None
    prev_d = dates[1] if len(dates) > 1 else None
    rows = con.execute(
        """SELECT v.cve_id, v.nvd_published, v.nvd_last_modified, v.vuln_status, v.description_en,
                  v.cvss_rep_score, v.cvss_rep_version, v.cvss_rep_source, v.cvss_rep_vector, v.cvss_max_v3v4,
                  v.cwes, v.ssvc_exploitation, v.nvd_cisa_kev,
                  k.date_added AS kev_date_added, k.due_date AS kev_due_date,
                  k.known_ransomware_use AS kev_ransomware,
                  e1.epss AS epss, e1.percentile AS epss_percentile, e0.epss AS epss_prev
           FROM vulnerabilities v
           LEFT JOIN kev_catalog k ON k.cve_id = v.cve_id AND k.removed_at IS NULL
           LEFT JOIN epss_scores e1 ON e1.cve_id = v.cve_id AND e1.score_date = ?
           LEFT JOIN epss_scores e0 ON e0.cve_id = v.cve_id AND e0.score_date = ?
           WHERE v.nvd_published >= ? AND v.cvss_max_v3v4 >= ?
           ORDER BY v.nvd_published DESC, v.cve_id""", (cur_d, prev_d, since, threshold)).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["cwes"] = json.loads(d["cwes"] or "[]")
        d["in_kev"] = d["kev_date_added"] is not None
        d["epss_score_date"] = cur_d if d["epss"] is not None else None
        # Delta in percentage points; unknown (None) when either side is missing.
        d["epss_delta_pp"] = (round((d["epss"] - d["epss_prev"]) * 100, 3)
                              if d["epss"] is not None and d["epss_prev"] is not None else None)
        items.append(d)
    unscored = con.execute(
        """SELECT COUNT(*) FROM vulnerabilities WHERE nvd_published >= ? AND cvss_max_v3v4 IS NULL""",
        (since,)).fetchone()[0]
    last_full = con.execute(
        """SELECT status, finished_at, expected_count, validated_count, window_start, window_end
           FROM collection_runs WHERE source_id='nvd' AND notes LIKE 'effective_mode=full%'
           ORDER BY started_at DESC LIMIT 1""").fetchone()
    complete = bool(last_full and last_full["status"] == "success")
    return {
        "generated_at": iso(now), "generated_at_kst": now.astimezone(KST).isoformat(timespec="minutes"),
        "definition": f"NVD-published within last {window_days} days with any CVSS v3.x/v4.0 base score >= {threshold} "
                      f"(any assessing source; union of versions; one record per CVE)",
        "coverage": "complete" if complete else "PARTIAL - list contains only confirmed records",
        "last_full_scan": dict(last_full) if last_full else None,
        "epss_score_date": cur_d, "epss_previous_date": prev_d,
        "count": len(items), "kev_count": sum(1 for i in items if i["in_kev"]),
        "unscored_in_window": unscored,
        "items": items,
    }


def kev_summary(con, days: int = 30) -> dict:
    snap = con.execute("SELECT * FROM kev_snapshots ORDER BY fetched_at DESC LIMIT 1").fetchone()
    since = (utcnow() - timedelta(days=days)).date().isoformat()
    recent = [dict(r) for r in con.execute(
        "SELECT cve_id, vendor_project, product, vulnerability_name, date_added, due_date, known_ransomware_use "
        "FROM kev_catalog WHERE removed_at IS NULL AND date_added >= ? ORDER BY date_added DESC, cve_id", (since,))]
    return {"catalog": dict(snap) if snap else None, "added_last_days": days, "recent": recent}


def risk_ranking(con, top_n: int = 10) -> dict:
    """Latest assessment as the web UI will consume it. Nothing is computed here
    that is not stored in risk_assessments (single source of truth)."""
    run = con.execute("SELECT * FROM risk_runs WHERE assessment_id IN (SELECT DISTINCT assessment_id "
                      "FROM risk_assessments) ORDER BY assessed_at DESC LIMIT 1").fetchone()
    if run is None:
        return {"status": "no assessment yet", "items": []}
    aliases = load_aliases()
    pol, _ = load_policy()
    rows = con.execute(
        """SELECT a.*, v.nvd_published, v.description_en, v.vuln_status, k.date_added AS kev_date_added,
                  k.due_date AS kev_due_date, k.vendor_project, k.product, k.vulnerability_name
           FROM risk_assessments a LEFT JOIN vulnerabilities v USING(cve_id)
           LEFT JOIN kev_catalog k ON k.cve_id = a.cve_id AND k.removed_at IS NULL
           WHERE a.assessment_id = ? ORDER BY a.rank""", (run["assessment_id"],)).fetchall()
    ch = {}
    for label in ("previous", "previous_day"):
        for r in con.execute("SELECT cve_id, change_type, detail FROM vulnerability_changes "
                             "WHERE assessment_id=? AND compare_to=? AND change_type!='unchanged'",
                             (run["assessment_id"], label)):
            ch.setdefault(r["cve_id"], {}).setdefault(label, []).append(
                r["change_type"] + (f" ({r['detail']})" if r["detail"] else ""))
    items = []
    for r in rows:
        d = dict(r)
        for k in ("exploited_by", "watchlists", "technologies", "reasons"):
            d[k] = json.loads(d[k] or "[]")
        d["grade_deadline"] = GRADE_DEADLINE[d["grade"]]
        d["grade_basis"] = "공개 인텔리전스 기준 조건부 권고 — 내부 자산 보유·외부 노출 여부 미확인"
        d["tier_label"] = TIER_LABEL[d["tier"]]
        d["aliases"] = aliases.get(d["cve_id"], [])
        d["changes"] = ch.get(d["cve_id"], {})
        d.pop("assessment_id", None)
        items.append(d)
    surge = pol["epss_surge"]["min_delta_pp"]
    day_changes = [c for v in ch.values() for c in v.get("previous_day", [])]
    kev_new = con.execute("SELECT COUNT(*) FROM kev_catalog WHERE removed_at IS NULL AND date_added >= ?",
                          ((utcnow() - timedelta(days=1)).date().isoformat(),)).fetchone()[0]

    def unknown_if_none(base, value):
        return value if base else None      # no baseline -> unknown, never 0

    kpis = {
        "critical_30d": sum(1 for i in items if "A" in i["watchlists"]),
        "critical_30d_new_vs_previous_day": unknown_if_none(
            run["baseline_day"], sum(1 for c in day_changes if c.startswith("new_entry") or c.startswith("watchlist_enter_A"))),
        "exploited_tracked": sum(1 for i in items if i["tier"] == 1),
        "kev_added_since_yesterday": kev_new,
        "epss_surge_day_over_day": sum(1 for i in items if (i["epss_delta_pp"] or 0) >= surge),
        "core_technology": sum(1 for i in items if "B" in i["watchlists"]),
        "p1": sum(1 for i in items if i["grade"] == "P1"),
        "p2": sum(1 for i in items if i["grade"] == "P2"),
    }
    return {
        "assessment": dict(run), "policy": {k: v for k, v in pol.items() if not k.startswith("_")},
        "kpis": kpis, "top": items[:top_n], "items": items,
        "notice": "순위는 공개 위협 인텔리전스 기준이며 기업 내부 대응 우선순위와 다릅니다. P0은 내부 침해·자산 노출 확인 시에만 지정합니다.",
    }


def write_all(con, export_dir: Path, site_dir: Path | None = None) -> list[Path]:
    if site_dir is not None:
        from .site import write_site
        write_site(con, site_dir)
    export_dir.mkdir(parents=True, exist_ok=True)
    out = []
    for name, data in (("health.json", health.report(con)), ("watchlist_a.json", watchlist_a(con)),
                       ("kev_recent.json", kev_summary(con)), ("risk_ranking.json", risk_ranking(con))):
        p = export_dir / name
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
        tmp.replace(p)      # atomic swap: readers never see a half-written file
        out.append(p)
    return out
