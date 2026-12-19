"""Weekly cadence for sources that change slowly (law versions, the weekly strategic brief).

The week turns over on Saturday 22:00 KST, one hour after the original brief's Saturday 21:00 KST
publication. A weekly source is due when it has not succeeded since the last turnover. A failed
check is retried on the next 3-hourly run; a check skipped because it is not configured is
recorded once per week, not every 3 hours.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from .config import KST
from .db import parse_iso, utcnow

WEEKLY_SOURCES = frozenset({"legal_laws", "strategic"})
TURNOVER_WEEKDAY = 5          # Saturday
TURNOVER_HOUR_KST = 22
PERIOD = timedelta(days=7)
NOT_CONFIGURED = "not configured"


def last_turnover(now: datetime | None = None) -> datetime:
    k = (now or utcnow()).astimezone(KST)
    b = (k - timedelta(days=(k.weekday() - TURNOVER_WEEKDAY) % 7)).replace(
        hour=TURNOVER_HOUR_KST, minute=0, second=0, microsecond=0)
    if b > k:
        b -= PERIOD
    return b


def next_turnover(now: datetime | None = None) -> datetime:
    return last_turnover(now) + PERIOD


def is_due(con, source_id: str, now: datetime | None = None) -> tuple[bool, str]:
    b = last_turnover(now)
    st = con.execute("SELECT last_success_at FROM source_state WHERE source_id=?", (source_id,)).fetchone()
    ok = parse_iso(st["last_success_at"]) if st else None
    if ok and ok >= b:
        return False, f"checked this week (last success {st['last_success_at']})"
    last = con.execute("SELECT status, started_at, notes FROM collection_runs WHERE source_id=? AND status!='running' "
                       "ORDER BY started_at DESC LIMIT 1", (source_id,)).fetchone()
    if last and last["status"] == "skipped" and (last["notes"] or "").startswith(NOT_CONFIGURED) \
            and parse_iso(last["started_at"]) >= b:
        return False, "not configured; already recorded this week"
    return True, "due"
