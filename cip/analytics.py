"""Phase 8: Threat Analytics (§22) — long-term statistics from data the platform actually holds.

Every series carries its coverage: the period in which the platform's collection is complete for that
measure. Counts are what the platform observed in its sources (NVD, CISA KEV, FIRST EPSS, the listed
security media), never the number of attacks in the world. Days/weeks before coverage starts are
marked, not filled in.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta

from . import advisory
from .config import KST, ROOT
from .db import parse_iso, utcnow

CRITICAL = 9.0
TOP_N = 15


def _kst_day(ts: str | None) -> str | None:
    return parse_iso(ts).astimezone(KST).date().isoformat() if ts else None


def _days(start: date, end: date) -> list[str]:
    return [(start + timedelta(days=i)).isoformat() for i in range((end - start).days + 1)]


def _week(d: str) -> str:
    """Monday of the (KST) week containing d."""
    x = date.fromisoformat(d)
    return (x - timedelta(days=x.weekday())).isoformat()


def _top(counter: Counter, n: int = TOP_N) -> list[dict]:
    return [{"key": k, "n": v} for k, v in counter.most_common(n)]


# ------------------------------------------------------------------ vulnerabilities

def nvd_coverage(con) -> str | None:
    """First day (UTC) from which every CVE NVD published is held: start of the first full NVD window."""
    r = con.execute("SELECT MIN(window_start) FROM collection_runs WHERE source_id='nvd' AND window_start IS NOT NULL "
                    "AND status IN ('success','no_change','partial')").fetchone()
    if not r or not r[0]:
        return None
    d = parse_iso(r[0]).date()
    return (d + timedelta(days=1)).isoformat()      # the first day is cut mid-day: start from the next full day


def _vendor_product(cpe: str) -> tuple[str, str] | None:
    p = cpe.split(":")
    return (p[3], p[4]) if len(p) > 4 and p[3] not in ("*", "-") else None


def vulnerabilities(con, today: date) -> dict:
    cov = nvd_coverage(con)
    out: dict = {"coverageFrom": cov}
    if not cov:
        return out | {"note": "NVD 전체 수집 기록이 없어 취약점 통계를 만들 수 없습니다."}
    start = date.fromisoformat(cov)
    # Retention keeps every CVSS >= 9.0 CVE but prunes others after 38 days: totals are valid for 30 days only.
    total_from = max(start, today - timedelta(days=29))
    daily_total, daily_crit = Counter(), Counter()
    cvss_bins, vendors, products = Counter(), Counter(), Counter()
    unscored = 0
    for cve, pub, score, cpes in con.execute(
            "SELECT cve_id, substr(nvd_published,1,10), cvss_rep_score, cpes FROM vulnerabilities WHERE nvd_published >= ?",
            (cov,)):
        crit = score is not None and score >= CRITICAL
        if crit:
            daily_crit[pub] += 1
        if pub >= total_from.isoformat():
            daily_total[pub] += 1
            if score is None:
                unscored += 1
            else:
                cvss_bins[min(int(score), 9)] += 1
            seen = set()
            for c in json.loads(cpes or "[]"):
                vp = _vendor_product(c if isinstance(c, str) else c.get("criteria", ""))
                if vp and vp not in seen:
                    seen.add(vp)
            for v in {v for v, _ in seen}:
                vendors[v] += 1
            for v, p in seen:
                products[f"{v} {p}"] += 1
    days = _days(start, today)
    months = Counter()
    for d, n in daily_crit.items():
        months[d[:7]] += n
    out |= {
        "dailyCritical": [{"d": d, "n": daily_crit.get(d, 0)} for d in days],
        "dailyTotal": [{"d": d, "n": daily_total.get(d, 0)} for d in _days(total_from, today)],
        "monthlyCritical": [{"m": m, "n": months.get(m, 0), "partial": m == cov[:7] and cov[8:] != "01" or m == today.isoformat()[:7]}
                            for m in sorted({d[:7] for d in days})],
        "yearlyCritical": [{"y": y, "n": sum(n for m, n in months.items() if m[:4] == y)} for y in sorted({d[:4] for d in days})],
        "cvss": {"window": [total_from.isoformat(), today.isoformat()],
                 "bins": [{"k": f"{b}.0–{b}.9" if b < 9 else "9.0–10", "n": cvss_bins.get(b, 0)} for b in range(10)],
                 "unscored": unscored},
        "vendors": _top(vendors), "products": _top(products),
    }
    # Technology areas (Watchlist B) in the latest assessment.
    run = con.execute("SELECT assessment_id, kst_date FROM risk_runs ORDER BY assessed_at DESC LIMIT 1").fetchone()
    if run:
        tech, area = Counter(), Counter()
        cfg = json.loads((ROOT / "config" / "core_technologies.json").read_text(encoding="utf-8"))
        areas = {t["name"]: t["area"] for t in cfg["technologies"]}
        for (techs,) in con.execute("SELECT technologies FROM risk_assessments WHERE assessment_id=?", (run[0],)):
            names = json.loads(techs or "[]")
            for n in names:
                tech[n] += 1
            for a in {areas.get(n, "기타") for n in names}:
                area[a] += 1
        out["tech"] = {"assessment": run[0], "date": run[1], "areas": _top(area, 20), "technologies": _top(tech)}
        # Risk grade history: last assessment of each KST day.
        hist = []
        for aid, d in con.execute("SELECT assessment_id, kst_date FROM risk_runs r WHERE assessed_at = "
                                  "(SELECT MAX(assessed_at) FROM risk_runs WHERE kst_date=r.kst_date) ORDER BY kst_date"):
            row = con.execute("SELECT SUM(grade='P1'), SUM(grade='P2'), SUM(in_kev), COUNT(*) FROM risk_assessments "
                              "WHERE assessment_id=?", (aid,)).fetchone()
            hist.append({"d": d, "p1": row[0], "p2": row[1], "kev": row[2], "population": row[3]})
        out["riskHistory"] = hist
    return out


def kev(con, today: date) -> dict:
    """CISA KEV additions by month — the full catalog is held, so this series is complete."""
    months, ransom, vendors12 = Counter(), Counter(), Counter()
    first = None
    cut12 = (today - timedelta(days=365)).isoformat()
    for added, known, vendor in con.execute("SELECT date_added, known_ransomware_use, vendor_project FROM kev_catalog "
                                            "WHERE removed_at IS NULL"):
        m = added[:7]
        first = min(first or m, m)
        months[m] += 1
        if (known or "").lower() == "known":
            ransom[m] += 1
        if added >= cut12:
            vendors12[vendor] += 1
    if not first:
        return {"monthly": []}
    ms, y, mo = [], int(first[:4]), int(first[5:])
    while f"{y:04d}-{mo:02d}" <= today.isoformat()[:7]:
        k = f"{y:04d}-{mo:02d}"
        ms.append({"m": k, "n": months.get(k, 0), "ransomware": ransom.get(k, 0)})
        y, mo = (y + 1, 1) if mo == 12 else (y, mo + 1)
    yearly = Counter()
    for k, n in months.items():
        yearly[k[:4]] += n
    return {"monthly": ms, "yearly": [{"y": y, "n": n} for y, n in sorted(yearly.items())],
            "vendors12m": _top(vendors12), "total": sum(months.values()),
            "note": "2021-11은 카탈로그를 처음 공개하며 과거 악용 취약점을 일괄 등재한 달이라 많습니다. 카탈로그에서 제외된 항목은 뺐습니다."}


def epss(con) -> dict:
    """Tracked-population EPSS by score date (history starts when the platform started collecting)."""
    rows = con.execute("SELECT score_date, COUNT(*), SUM(epss >= 0.1), SUM(epss >= 0.5), AVG(epss) FROM epss_history "
                       "GROUP BY score_date ORDER BY score_date").fetchall()
    rel = {r[0]: r[1] for r in con.execute("SELECT score_date, row_count FROM epss_releases")}
    return {"daily": [{"d": d, "tracked": n, "ge10": a, "ge50": b, "mean": round(m, 5), "published": rel.get(d)}
                      for d, n, a, b, m in rows],
            "note": "추적 대상 취약점(위험 평가 모집단)의 EPSS입니다. 일별 이력은 플랫폼 수집 시작일부터 쌓입니다."}


# ------------------------------------------------------------------ incidents & human threats

def news_coverage(con) -> str | None:
    r = con.execute("SELECT MIN(started_at) FROM collection_runs WHERE source_id='news' "
                    "AND status IN ('success','no_change','partial')").fetchone()
    return _kst_day(r[0]) if r and r[0] else None


def events(con, labels: dict, today: date) -> dict:
    cov = news_coverage(con)
    if not cov:
        return {"coverageFrom": None, "note": "보안 매체 피드가 아직 수집되지 않았습니다."}
    rows = con.execute("SELECT * FROM news_clusters").fetchall()
    first = min((_kst_day(r["last_published"] or r["first_seen_at"]) for r in rows), default=cov)
    weeks = []
    w = date.fromisoformat(_week(first))
    while w <= today:
        weeks.append(w.isoformat())
        w += timedelta(days=7)
    inc = defaultdict(Counter)        # week -> {domestic, global}
    breach = defaultdict(Counter)
    human = defaultdict(Counter)      # week -> human type
    inc_types, inc_types30, svc, svc_group, human_all, imp = Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
    cut30 = (today - timedelta(days=29)).isoformat()
    for r in rows:
        d = _kst_day(r["last_published"] or r["first_seen_at"])
        wk = _week(d)
        it, ht, sv = json.loads(r["incident_types"]), json.loads(r["human_types"]), json.loads(r["services"])
        if r["is_incident"]:
            inc[wk]["domestic" if r["korea"] else "global"] += 1
            for t in it:
                inc_types[t] += 1
                if d >= cut30:
                    inc_types30[t] += 1
            if "data_breach" in it:
                breach[wk]["domestic" if r["korea"] else "global"] += 1
        if r["is_human"]:
            for t in ht:
                human[wk][t] += 1
                human_all[t] += 1
                if t in ("brand_impersonation", "ceo_fraud", "bec", "deepfake", "vishing"):
                    imp[t] += 1
            for s in sv:
                svc[s] += 1
                svc_group[labels["service_group"].get(s) or "기타"] += 1
    L = lambda kind, t: labels[kind].get(t, t)
    trend_types = ["phishing", "smishing", "account_takeover", "messenger"]
    return {
        "coverageFrom": cov,
        "weeks": [{"w": wk, "backlog": wk < _week(cov) or (wk == _week(cov) and cov > wk),
                   "domestic": inc[wk]["domestic"], "global": inc[wk]["global"],
                   "breachDomestic": breach[wk]["domestic"], "breachGlobal": breach[wk]["global"],
                   **{t: human[wk][t] for t in trend_types}} for wk in weeks],
        "humanTrendTypes": [{"key": t, "label": L("human", t)} for t in trend_types],
        "incidentTypes": [{"key": L("incident", x["key"]), "n": x["n"]} for x in _top(inc_types, 20)],
        "incidentTypes30d": [{"key": L("incident", x["key"]), "n": x["n"]} for x in _top(inc_types30, 20)],
        "humanTypes": [{"key": L("human", x["key"]), "n": x["n"]} for x in _top(human_all, 20)],
        "impersonation": [{"key": L("human", x["key"]), "n": x["n"]} for x in _top(imp)],
        "services": _top(svc), "serviceGroups": _top(svc_group),
        "region": {"domestic": sum(1 for r in rows if r["is_incident"] and r["korea"]),
                   "other": sum(1 for r in rows if r["is_incident"] and not r["korea"])},
        "totals": {"events": len(rows), "incidents": sum(1 for r in rows if r["is_incident"]),
                   "human": sum(1 for r in rows if r["is_human"])},
    }


def advisory_history(con, labels: dict) -> dict:
    """Suggested employee-advisory levels by week (Phase 6 rules) — a history of how often a company-wide
    notice would have been suggested, not of notices actually sent."""
    by = defaultdict(Counter)
    for a in advisory.candidates(con, labels, days=3650):
        wk = _week((a["firstPublishedKst"] or a["lastPublishedKst"])[:10])
        by[wk][a["level"]] += 1
    return {"weeks": [{"w": w, **{lv: c.get(lv, 0) for lv in advisory.LEVEL_ORDER}} for w, c in sorted(by.items())],
            "levels": advisory.LEVEL_ORDER}


def bundle(con, labels: dict, now: datetime | None = None) -> dict:
    now = now or utcnow()
    today = now.astimezone(KST).date()
    return {
        "generatedKst": now.astimezone(KST).strftime("%Y-%m-%dT%H:%M+09:00"),
        "vuln": vulnerabilities(con, today), "kev": kev(con, today), "epss": epss(con),
        "events": events(con, labels, today), "advisory": advisory_history(con, labels),
        "limits": [
            "모든 수치는 플랫폼이 수집한 출처(NVD, CISA KEV, FIRST EPSS, 등록된 보안 매체 17곳)에서 관측한 건수이며, 전 세계 실제 공격·사고 발생 건수가 아닙니다.",
            "침해사고·구성원 대상 위협은 등록 매체의 보도를 묶은 이벤트 수입니다. 보도되지 않거나 수집 매체 밖의 사건은 포함되지 않고, 매체 구성이 바뀌면 추세도 달라집니다.",
            "국가는 '국내 관련/그 외'만 구분하며, 산업군은 자동 분류하지 않아 통계를 제공하지 않습니다.",
            "수집 시작 이전 기간은 집계하지 않거나 '수집 이전(불완전)'으로 표시합니다.",
        ],
    }
