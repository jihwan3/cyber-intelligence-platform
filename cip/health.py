"""System Health evaluation. Criteria are documented in docs/data-policy.md section 7.

Program completion and data success are evaluated separately: a run that
finished (finished_at set) with status 'failed' is a data failure.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta

from .db import iso, parse_iso, utcnow
from .weekly import NOT_CONFIGURED, WEEKLY_SOURCES, next_turnover

SCHEDULE = timedelta(hours=3)
GRACE = timedelta(minutes=45)          # GitHub Actions cron commonly starts late
STALE_AFTER = timedelta(hours=12)
EPSS_MAX_AGE_DAYS = 2                  # EPSS score_date older than this -> stale data
WEEKLY = timedelta(days=7)
WEEKLY_GRACE = timedelta(days=1)
# A weekly source whose credential is not set up yet: shown, but not counted as an outage.
NOT_CONFIGURED_STATUS = "Not configured"


def source_health(con, source_id: str, now: datetime | None = None) -> dict:
    now = now or utcnow()
    src = con.execute("SELECT * FROM intelligence_sources WHERE source_id=?", (source_id,)).fetchone()
    st = con.execute("SELECT * FROM source_state WHERE source_id=?", (source_id,)).fetchone()
    last = con.execute("SELECT * FROM collection_runs WHERE source_id=? AND status!='running' "
                       "ORDER BY started_at DESC LIMIT 1", (source_id,)).fetchone()
    running = con.execute("SELECT run_id, started_at FROM collection_runs WHERE source_id=? AND status='running' "
                          "ORDER BY started_at DESC LIMIT 1", (source_id,)).fetchone()
    out = {
        "source_id": source_id, "name": src["name"] if src else source_id, "is_core": bool(src and src["is_core"]),
        "last_attempt": st["last_attempt_at"] if st else None,
        "last_success": st["last_success_at"] if st else None,
        "data_version": st["data_version"] if st else None,
        "next_scheduled_run": None, "last_run": dict(last) if last else None, "reasons": [],
    }
    if last is None:
        out["status"] = "Unknown"
        out["reasons"].append("no completed collection run recorded")
        return out
    last_ok = parse_iso(out["last_success"])
    weekly = source_id in WEEKLY_SOURCES
    schedule, grace = (WEEKLY, WEEKLY_GRACE) if weekly else (SCHEDULE, GRACE)
    out["schedule"] = "weekly" if weekly else "3h"
    out["next_scheduled_run"] = iso(next_turnover(now) if weekly else parse_iso(last["started_at"]) + SCHEDULE)
    reasons = out["reasons"]
    if last["status"] == "skipped" and (last["notes"] or "").startswith(NOT_CONFIGURED):
        out["status"] = NOT_CONFIGURED_STATUS
        reasons.append(last["notes"].splitlines()[0][:300])
        return out
    if last["status"] == "failed":
        status = "Failed"
        reasons.append(f"latest run failed: {last['error'] or 'see collection_errors'}")
    elif last["status"] == "partial" or last["fallback_used"]:
        status = "Degraded"
        reasons.append("latest run partial" if last["status"] == "partial" else f"fallback used: {last['fallback_used']}")
    else:
        status = "Healthy"
    if last_ok is None:
        status = "Failed" if status != "Unknown" else status
        reasons.append("never succeeded")
    elif now - last_ok > schedule + grace and status == "Healthy":
        status = "Delayed"
        reasons.append(f"last success {now - last_ok} ago exceeds {schedule + grace}")
    if last_ok and now - last_ok > (schedule + grace if weekly else STALE_AFTER):
        reasons.append(f"data stale: last success {now - last_ok} ago")
    if source_id == "epss" and out["data_version"]:
        age = (now.date() - date.fromisoformat(out["data_version"][:10])).days
        out["data_age_days"] = age
        if age > EPSS_MAX_AGE_DAYS:
            reasons.append(f"EPSS score_date {out['data_version']} is {age} days old")
            if status == "Healthy":
                status = "Delayed"
    if running:
        reasons.append(f"run in progress since {running['started_at']}")
    out["status"] = status
    return out


def overall(sources: list[dict]) -> str:
    sources = [s for s in sources if s["status"] != NOT_CONFIGURED_STATUS]
    st = [s["status"] for s in sources]
    if any(s["status"] == "Failed" and s["is_core"] for s in sources):
        return "Failed"
    if "Failed" in st or "Degraded" in st:
        return "Degraded"
    if "Delayed" in st:
        return "Delayed"
    if "Unknown" in st:
        return "Unknown"
    return "Healthy"


def report(con, now: datetime | None = None) -> dict:
    ids = [r[0] for r in con.execute("SELECT source_id FROM intelligence_sources WHERE enabled=1 ORDER BY source_id")]
    srcs = [source_health(con, i, now) for i in ids]
    return {"generated_at": iso(now or utcnow()), "overall": overall(srcs), "sources": srcs}
