"""Collection run bookkeeping: every attempt is recorded with its real outcome."""
from __future__ import annotations

import sqlite3
import time
import traceback
import uuid
from dataclasses import dataclass, field

from .db import iso, utcnow
from .http import FetchError

# Status vocabulary (docs/data-policy.md):
#   success    - complete data collected and validated
#   no_change  - source reachable, nothing new published (NOT a failure)
#   partial    - some data collected; known gaps recorded; cursor not advanced
#   failed     - no usable data; existing data left untouched
#   skipped    - not executed (e.g. another run holds the lock)
STATUSES = {"success", "no_change", "partial", "failed", "skipped"}


@dataclass
class RunStats:
    expected_count: int | None = None
    collected_count: int = 0
    validated_count: int = 0
    duplicate_count: int = 0
    rejected_count: int = 0
    written_count: int = 0
    http_requests: int = 0
    attempts: int = 0
    data_timestamp: str | None = None
    window_start: str | None = None
    window_end: str | None = None
    fallback_used: str | None = None
    notes: list[str] = field(default_factory=list)


class RunRecorder:
    def __init__(self, con: sqlite3.Connection, source_id: str, mode: str, batch_id: str):
        self.con = con
        self.source_id = source_id
        self.mode = mode
        self.batch_id = batch_id
        self.run_id = uuid.uuid4().hex
        self.stats = RunStats()
        self._t0 = time.monotonic()
        con.execute("INSERT INTO collection_runs (run_id, batch_id, source_id, mode, started_at, status) "
                    "VALUES (?,?,?,?,?, 'running')", (self.run_id, batch_id, source_id, mode, iso(utcnow())))
        con.execute("INSERT INTO source_state (source_id, last_attempt_at) VALUES (?, ?) "
                    "ON CONFLICT(source_id) DO UPDATE SET last_attempt_at=excluded.last_attempt_at",
                    (source_id, iso(utcnow())))

    def error(self, stage: str, exc: BaseException, url: str | None = None) -> None:
        status = exc.status if isinstance(exc, FetchError) else None
        url = url or (exc.url if isinstance(exc, FetchError) else None)
        self.con.execute(
            "INSERT INTO collection_errors (run_id, source_id, occurred_at, stage, url, http_status, error_class, message)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (self.run_id, self.source_id, iso(utcnow()), stage, url, status, type(exc).__name__, str(exc)[:4000]))

    def finish(self, status: str, error: str | None = None) -> str:
        assert status in STATUSES, status
        s = self.stats
        self.con.execute(
            """UPDATE collection_runs SET finished_at=?, status=?, data_timestamp=?, window_start=?, window_end=?,
               expected_count=?, collected_count=?, validated_count=?, duplicate_count=?, rejected_count=?,
               written_count=?, http_requests=?, attempts=?, fallback_used=?, duration_sec=?, error=?, notes=?
               WHERE run_id=?""",
            (iso(utcnow()), status, s.data_timestamp, s.window_start, s.window_end, s.expected_count,
             s.collected_count, s.validated_count, s.duplicate_count, s.rejected_count, s.written_count,
             s.http_requests, s.attempts, s.fallback_used, round(time.monotonic() - self._t0, 3),
             error[:4000] if error else None, "\n".join(s.notes) or None, self.run_id))
        if status in ("success", "no_change"):
            self.con.execute("UPDATE source_state SET last_success_at=? WHERE source_id=?",
                             (iso(utcnow()), self.source_id))
        return status


def run_collector(con, source_id: str, mode: str, batch_id: str, fn) -> tuple[str, RunRecorder]:
    """Execute one collector in isolation. Any exception becomes a recorded failure."""
    rec = RunRecorder(con, source_id, mode, batch_id)
    try:
        status = fn(rec)
        return rec.finish(status), rec
    except Exception as e:  # isolation: one source failing must not stop others
        try:
            if con.in_transaction:
                con.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        rec.error("collector", e)
        rec.stats.notes.append(traceback.format_exc(limit=3)[-1500:])
        return rec.finish("failed", f"{type(e).__name__}: {e}"), rec
