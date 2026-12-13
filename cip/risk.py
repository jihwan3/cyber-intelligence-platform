"""CIP Risk Priority Model (CIP-RPM) — explainable, deterministic ranking.

This is NOT a numeric score and is not presented as an international standard.
It is an ordered set of rules (docs/04-risk-model.md):

  1. Tier  — exploitation evidence first:
       T1 exploited (CISA KEV | CISA SSVC exploitation=active | NVD cisaExploitAdd)
       T2 exploitation likely (EPSS >= policy, or SSVC exploitation=poc)
       T3 everything else in the watchlists
  2. Inside a tier, lexicographic: ransomware use (KEV) > attack surface
     (remote+no-auth+no-UI) > EPSS > CVSS (max v3/v4) > newer evidence date > CVE id.

Grades are *public-intelligence, conditional* recommendations. P0 is never
assigned automatically because it requires confirmed internal compromise or
asset exposure, which this platform does not know.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import date, datetime, timedelta
from typing import Any

from . import health
from .config import KST
from .db import iso, parse_iso, transaction, utcnow
from .watchlists import load_aliases, load_policy, load_technologies, match_detail, products_of

GRADE_DEADLINE = {"P1": "24~72시간", "P2": "7~14일"}
TIER_LABEL = {1: "실제 악용 확인", 2: "악용 가능성 높음", 3: "주요 취약점"}


# ------------------------------------------------------------------ inputs

POPULATION_SQL = """
SELECT v.cve_id, v.nvd_published, v.cvss_max_v3v4, v.cvss_rep_score, v.cvss_rep_version,
       v.ssvc_exploitation, v.nvd_cisa_kev, v.cpes, v.affected,
       s.attack_vector, s.privileges_required, s.user_interaction,
       k.cve_id AS kev_id, k.date_added, k.due_date, k.known_ransomware_use, k.vendor_project, k.product,
       e1.epss, e1.percentile, e0.epss AS epss_prev
FROM vulnerabilities v
LEFT JOIN cvss_scores s ON s.cve_id = v.cve_id AND s.version = v.cvss_rep_version AND s.source = v.cvss_rep_source
LEFT JOIN kev_catalog k ON k.cve_id = v.cve_id AND k.removed_at IS NULL
LEFT JOIN epss_scores e1 ON e1.cve_id = v.cve_id AND e1.score_date = :d1
LEFT JOIN epss_scores e0 ON e0.cve_id = v.cve_id AND e0.score_date = :d0
UNION ALL
SELECT k.cve_id, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL,
       k.cve_id, k.date_added, k.due_date, k.known_ransomware_use, k.vendor_project, k.product,
       e1.epss, e1.percentile, e0.epss
FROM kev_catalog k
LEFT JOIN vulnerabilities v ON v.cve_id = k.cve_id
LEFT JOIN epss_scores e1 ON e1.cve_id = k.cve_id AND e1.score_date = :d1
LEFT JOIN epss_scores e0 ON e0.cve_id = k.cve_id AND e0.score_date = :d0
WHERE k.removed_at IS NULL AND v.cve_id IS NULL
"""


def surface_of(av: str | None, pr: str | None, ui: str | None) -> int | None:
    if not av:
        return None
    av = av.upper()
    if av == "NETWORK" and (pr or "").upper() == "NONE" and (ui or "").upper() == "NONE":
        return 2
    if av in ("NETWORK", "ADJACENT_NETWORK", "ADJACENT"):
        return 1
    return 0


def _ordinal(d: str | None) -> int:
    if not d:
        return 0
    return date.fromisoformat(d[:10]).toordinal()


def window_start(now: datetime, days: int) -> datetime:
    """Start of the 'last N days' window: 00:00 KST, N days before today's KST date.

    A calendar-day boundary keeps membership a function of (data, KST date), which the input hash
    records; a rolling to-the-second cutoff would change results between runs with identical hashes."""
    d = now.astimezone(KST).date() - timedelta(days=days)
    return datetime(d.year, d.month, d.day, tzinfo=KST)


def _pct(p: float) -> str:
    """Percent with 2 decimals; a value below 1 is never rounded up to 100% (EPSS 0.99999 is not certainty)."""
    s = f"{p * 100:.2f}"
    return ">99.99%" if p < 1 and float(s) >= 100 else f"{s}%"


def classify(row: dict[str, Any], policy: dict, techs, now: datetime) -> dict[str, Any] | None:
    """Return the assessment for one CVE, or None if it belongs to no watchlist."""
    pa, pb, p2 = policy["watchlist_a"], policy["watchlist_b"], policy["tier2"]
    cvss = row["cvss_max_v3v4"]
    epss = row["epss"]
    in_kev = row["kev_id"] is not None
    exploited_by = []
    if in_kev:
        exploited_by.append("CISA KEV")
    if row["ssvc_exploitation"] == "active":
        exploited_by.append("CISA SSVC (exploitation=active)")
    if row["nvd_cisa_kev"] and not in_kev:
        exploited_by.append("NVD cisaExploitAdd")
    exploited = bool(exploited_by)

    wl = []
    pub = parse_iso(row["nvd_published"])
    if pub and cvss is not None and cvss >= pa["min_cvss"] and pub >= window_start(now, pa["window_days"]):
        wl.append("A")
    tech_hits, tech_ev = [], []
    major = (cvss is not None and cvss >= pb["min_cvss"]) or (epss is not None and epss >= pb["min_epss"]) \
        or (pb.get("include_exploited") and exploited)
    if major:
        detail = match_detail(*products_of(row["cpes"], row["affected"], row["vendor_project"], row["product"]), techs)
        tech_hits = [t.name for t, _ in detail]
        tech_ev = [f"{t.name} ({ev})" for t, ev in detail]
        if tech_hits:
            wl.append("B")
    if exploited:
        wl.append("C")
    if not wl:
        return None

    tier = 1 if exploited else (2 if (epss is not None and epss >= p2["min_epss"])
                                or row["ssvc_exploitation"] in p2["ssvc_exploitation"] else 3)
    surface = surface_of(row["attack_vector"], row["privileges_required"], row["user_interaction"])
    ransomware = 1 if (row["known_ransomware_use"] or "").lower() == "known" else 0
    gp = policy["grade_p1"]
    grade = "P1" if tier == 1 or (tier == 2 and surface == gp["tier2_requires_surface"]
                                   and cvss is not None and cvss >= gp["tier2_min_cvss"]) else "P2"
    delta = round((epss - row["epss_prev"]) * 100, 3) if epss is not None and row["epss_prev"] is not None else None

    reasons = []
    if in_kev:
        reasons.append(f"CISA KEV 등재 ({row['date_added']}, 조치기한 {row['due_date'] or '미기재'})")
    for src in exploited_by[1 if in_kev else 0:]:
        reasons.append(f"실제 악용 근거: {src}")
    if ransomware:
        reasons.append("랜섬웨어 캠페인 사용 확인 (KEV knownRansomwareCampaignUse=Known)")
    if row["ssvc_exploitation"] == "poc":
        reasons.append("CISA SSVC exploitation=poc (공개 PoC)")
    reasons.append(f"EPSS {_pct(epss)} (백분위 {row['percentile'] * 100:.1f})" if epss is not None else "EPSS 미확인")
    if delta is not None and delta >= policy["epss_surge"]["min_delta_pp"]:
        reasons.append(f"EPSS 전일 대비 +{delta:.2f}%p (급등)")
    reasons.append(f"CVSS {row['cvss_rep_score']} (v{row['cvss_rep_version']}), v3/v4 최대 {cvss}" if cvss is not None
                   else "CVSS 미평가")
    reasons.append({2: "원격·인증 불필요·사용자 상호작용 불필요", 1: "원격 공격 가능(인증 또는 상호작용 필요)",
                    0: "로컬/물리 접근 필요", None: "공격 조건 미확인"}[surface])
    if tech_ev:
        reasons.append("핵심 기술(NVD 영향 제품 기준): " + "; ".join(tech_ev))

    evidence_date = row["date_added"] if tier == 1 and row["date_added"] else row["nvd_published"]
    sort_key = (tier, -ransomware, -(1 if surface is None else surface), -(epss if epss is not None else 0.0),
                -(cvss if cvss is not None else -1.0), -_ordinal(evidence_date), row["cve_id"])
    return {
        "cve_id": row["cve_id"], "tier": tier, "grade": grade, "surface": surface,
        "cvss": cvss, "cvss_version": row["cvss_rep_version"], "epss": epss,
        "epss_percentile": row["percentile"], "epss_delta_pp": delta, "in_kev": int(in_kev),
        "ransomware": ransomware, "exploited_by": exploited_by, "watchlists": wl,
        "technologies": tech_hits, "reasons": reasons, "_sort": sort_key,
    }


def rank(rows: list[dict[str, Any]], policy: dict, techs, now: datetime) -> list[dict[str, Any]]:
    out = [a for a in (classify(r, policy, techs, now) for r in rows) if a is not None]
    out.sort(key=lambda a: a["_sort"])
    for i, a in enumerate(out, 1):
        a["rank"] = i
    return out


def input_hash(rows: list[dict[str, Any]], policy_hash: str, tech_version: str, now: datetime,
               window_days: int) -> str:
    h = hashlib.sha256()
    # The 30-day window boundary is an input too (aging changes membership).
    h.update(f"{policy_hash}|{tech_version}|{window_start(now, window_days).isoformat()}".encode())
    for r in sorted(rows, key=lambda r: r["cve_id"]):
        h.update(json.dumps([r[k] for k in sorted(r)], default=str).encode())
    return h.hexdigest()


# ------------------------------------------------------------------ change detection

def diff(cur: dict[str, dict], base: dict[str, dict], policy: dict) -> list[tuple[str, str, str | None]]:
    surge, rising = policy["epss_surge"]["min_delta_pp"], policy["epss_surge"]["rising_min_delta_pp"]
    out = []
    # Rank movement is judged on relative order among CVEs present in both runs, so entries
    # leaving or joining the list do not mark everything below them as moved.
    common = [cid for cid in cur if cid in base]
    rel_c = {cid: i for i, cid in enumerate(sorted(common, key=lambda x: cur[x]["rank"]))}
    rel_b = {cid: i for i, cid in enumerate(sorted(common, key=lambda x: base[x]["rank"]))}
    for cid, c in cur.items():
        b = base.get(cid)
        if b is None:
            out.append((cid, "new_entry", f"rank {c['rank']}"))
            continue
        if rel_c[cid] < rel_b[cid]:
            out.append((cid, "rank_up", f"{b['rank']} -> {c['rank']}"))
        elif rel_c[cid] > rel_b[cid]:
            out.append((cid, "rank_down", f"{b['rank']} -> {c['rank']}"))
        else:
            out.append((cid, "unchanged", None))
        if c["in_kev"] and not b["in_kev"]:
            out.append((cid, "new_kev", None))
        new_src = set(c["exploited_by"]) - set(b["exploited_by"])
        if c["tier"] == 1 and b["tier"] != 1 or (new_src - {"CISA KEV"}):
            out.append((cid, "new_exploitation", ", ".join(sorted(new_src)) or None))
        if c["cvss"] != b["cvss"]:
            out.append((cid, "cvss_change", f"{b['cvss']} -> {c['cvss']}"))
        if c["grade"] != b["grade"]:
            out.append((cid, "grade_change", f"{b['grade']} -> {c['grade']}"))
        if c["epss"] is not None and b["epss"] is not None:
            d = round((c["epss"] - b["epss"]) * 100, 3)
            if d >= surge:
                out.append((cid, "epss_surge", f"+{d}%p"))
            elif d >= rising:
                out.append((cid, "epss_rising", f"+{d}%p"))
        for w in sorted(set(c["watchlists"]) - set(b["watchlists"])):
            out.append((cid, f"watchlist_enter_{w}", None))
        for w in sorted(set(b["watchlists"]) - set(c["watchlists"])):
            out.append((cid, "aged_out_30d" if w == "A" else f"watchlist_exit_{w}", "still tracked"))
    for cid, b in base.items():
        if cid not in cur:
            out.append((cid, "aged_out_30d" if b["watchlists"] == ["A"] else "tracking_ended",
                        f"last rank {b['rank']}"))
    return out


def _load_assessment(con, assessment_id: str | None) -> dict[str, dict]:
    if not assessment_id:
        return {}
    out = {}
    for r in con.execute("SELECT * FROM risk_assessments WHERE assessment_id=?", (assessment_id,)):
        d = dict(r)
        d["exploited_by"] = json.loads(d["exploited_by"] or "[]")
        d["watchlists"] = json.loads(d["watchlists"])
        out[d["cve_id"]] = d
    return out


# ------------------------------------------------------------------ assessment run

def _epss_dates(con) -> tuple[str | None, str | None]:
    d = [r[0] for r in con.execute(
        "SELECT score_date FROM epss_releases WHERE coverage='full' ORDER BY score_date DESC LIMIT 2")]
    return (d[0] if d else None), (d[1] if len(d) > 1 else None)


def assess(con, now: datetime | None = None, policy_path: str | None = None,
           tech_path: str | None = None) -> dict[str, Any]:
    now = now or utcnow()
    policy, policy_hash = load_policy(policy_path)
    tech_version, techs = load_technologies(tech_path)
    d1, d0 = _epss_dates(con)
    rows = [dict(r) for r in con.execute(POPULATION_SQL, {"d1": d1, "d0": d0})]
    ranked = rank(rows, policy, techs, now)
    ihash = input_hash(rows, policy_hash, tech_version, now, policy["watchlist_a"]["window_days"])

    # Quality gate: rank with the last good data, but say so when inputs are degraded.
    rep = health.report(con, now)
    bad = [f"{s['source_id']}={s['status']}" for s in rep["sources"] if s["is_core"] and s["status"] != "Healthy"]
    quality = "degraded" if bad else "complete"
    kst_date = now.astimezone(KST).date().isoformat()
    prev = con.execute("SELECT assessment_id FROM risk_runs ORDER BY assessed_at DESC LIMIT 1").fetchone()
    prev_day = con.execute("SELECT assessment_id FROM risk_runs WHERE kst_date < ? AND assessment_id IN "
                           "(SELECT DISTINCT assessment_id FROM risk_assessments) "
                           "ORDER BY assessed_at DESC LIMIT 1", (kst_date,)).fetchone()
    aid = uuid.uuid4().hex
    kev_v = con.execute("SELECT data_version FROM source_state WHERE source_id='kev'").fetchone()
    cursor = con.execute("SELECT cursor FROM source_state WHERE source_id='nvd'").fetchone()
    stamp = iso(now)
    with transaction(con):
        con.execute("INSERT INTO risk_runs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (aid, stamp, kst_date, policy["model_version"], policy_hash, tech_version, ihash, len(ranked),
                     d1, d0, kev_v[0] if kev_v else None, cursor[0] if cursor else None,
                     prev[0] if prev else None, prev_day[0] if prev_day else None, quality,
                     "; ".join(bad) or None))
        con.executemany(
            "INSERT INTO risk_assessments VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(aid, a["cve_id"], a["rank"], a["tier"], a["grade"], a["surface"], a["cvss"], a["cvss_version"],
              a["epss"], a["epss_percentile"], a["epss_delta_pp"], a["in_kev"], a["ransomware"],
              json.dumps(a["exploited_by"]), json.dumps(a["watchlists"]), json.dumps(a["technologies"]),
              json.dumps(a["reasons"], ensure_ascii=False)) for a in ranked])
        cur = {a["cve_id"]: a for a in ranked}
        n_changes = {}
        for label, base_id in (("previous", prev[0] if prev else None),
                               ("previous_day", prev_day[0] if prev_day else None)):
            if base_id is None:
                n_changes[label] = None          # no baseline -> changes unknown, not "all new"
                continue
            ch = diff(cur, _load_assessment(con, base_id), policy)
            # 'unchanged' is derivable (in both snapshots, no other change) and is not stored.
            con.executemany("INSERT OR IGNORE INTO vulnerability_changes VALUES (?,?,?,?,?)",
                            [(aid, label, c, t, d) for c, t, d in ch if t != "unchanged"])
            n_changes[label] = len([1 for _, t, _ in ch if t != "unchanged"])
        _update_memberships(con, cur, aid, stamp)
        # Newly tracked CVEs: seed their long-term EPSS history from the retained full dates.
        con.execute("""INSERT OR IGNORE INTO epss_history
                       SELECT s.cve_id, s.score_date, s.epss, s.percentile, r.model_version
                       FROM epss_scores s JOIN epss_releases r USING(score_date)
                       JOIN risk_assessments a ON a.cve_id = s.cve_id AND a.assessment_id = ?""", (aid,))
        pruned_snap = _prune_snapshots(con, now, policy["snapshots"])
        # Reason texts are only needed for the latest snapshot; older ones keep the structured fields.
        con.execute("UPDATE risk_assessments SET reasons='[]' WHERE assessment_id IN "
                    "(SELECT assessment_id FROM risk_runs WHERE assessment_id != ?) AND reasons != '[]'", (aid,))
        pruned_cve = _prune_vulnerabilities(con, now, policy["retention"], set(cur))
    return {"assessment_id": aid, "population": len(ranked), "input_hash": ihash, "quality": quality,
            "degraded_inputs": bad, "changes": n_changes, "pruned_snapshots": pruned_snap,
            "pruned_cves": pruned_cve, "policy_hash": policy_hash}


def _update_memberships(con, cur: dict[str, dict], aid: str, stamp: str) -> None:
    open_rows = {(r[0], r[1]) for r in con.execute(
        "SELECT cve_id, watchlist FROM watchlist_memberships WHERE exited_at IS NULL")}
    now_set = {(c, w) for c, a in cur.items() for w in a["watchlists"]}
    con.executemany("INSERT INTO watchlist_memberships VALUES (?,?,?,NULL,?,NULL)",
                    [(c, w, stamp, aid) for c, w in sorted(now_set - open_rows)])
    con.executemany("UPDATE watchlist_memberships SET exited_at=?, exit_assessment=? "
                    "WHERE cve_id=? AND watchlist=? AND exited_at IS NULL",
                    [(stamp, aid, c, w) for c, w in sorted(open_rows - now_set)])


def _prune_snapshots(con, now: datetime, pol: dict) -> int:
    """Snapshot rows: all runs for keep_all_days; then the last run of each KST day
    until keep_daily_days; after that only the last run of each ISO week.
    risk_runs rows and vulnerability_changes are never deleted (they are the history)."""
    keep: set[str] = set()
    all_cut = now - timedelta(days=pol["keep_all_days"])
    daily_cut = now - timedelta(days=pol.get("keep_daily_days", 90))
    last_of: dict[tuple, tuple[str, str]] = {}
    has_rows = {r[0] for r in con.execute("SELECT DISTINCT assessment_id FROM risk_assessments")}
    for aid, at, kd in con.execute("SELECT assessment_id, assessed_at, kst_date FROM risk_runs"):
        if aid not in has_rows:
            continue
        t = parse_iso(at)
        if t >= all_cut:
            keep.add(aid)
            continue
        d = date.fromisoformat(kd)
        bucket = ("d", kd) if t >= daily_cut else ("w",) + tuple(d.isocalendar()[:2])
        if bucket not in last_of or at > last_of[bucket][0]:
            last_of[bucket] = (at, aid)
    keep |= {aid for _, aid in last_of.values()}
    victims = sorted(has_rows - keep)
    for v in victims:
        con.execute("DELETE FROM risk_assessments WHERE assessment_id=?", (v,))
        con.execute("UPDATE risk_runs SET notes=COALESCE(notes||'; ','')||'snapshot rows pruned' WHERE assessment_id=?", (v,))
    return len(victims)


def _prune_vulnerabilities(con, now: datetime, ret: dict, tracked: set[str]) -> int:
    """Drop untracked, below-threshold CVEs that left the rolling window (+margin).
    Critical (>= keep_min_cvss) and KEV CVEs are always kept for the archive."""
    cutoff = iso(now - timedelta(days=ret["prune_after_days"]))
    cand = [r[0] for r in con.execute(
        """SELECT v.cve_id FROM vulnerabilities v LEFT JOIN kev_catalog k USING(cve_id)
           WHERE v.nvd_published < ? AND (v.cvss_max_v3v4 IS NULL OR v.cvss_max_v3v4 < ?)
             AND v.nvd_cisa_kev = 0 AND k.cve_id IS NULL""", (cutoff, ret["keep_min_cvss"]))]
    victims = [c for c in cand if c not in tracked]
    for c in victims:
        for t in ("cvss_scores", "cve_raw", "vulnerabilities"):
            con.execute(f"DELETE FROM {t} WHERE cve_id=?", (c,))
    return len(victims)


def aliases_for(cve_id: str, aliases: dict[str, list[dict]] | None = None) -> list[dict]:
    return (aliases if aliases is not None else load_aliases()).get(cve_id, [])
