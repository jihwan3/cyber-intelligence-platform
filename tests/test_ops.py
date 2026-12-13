import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from cip import db, export, health
from cip.collectors import kev, nvd
from cip.runs import run_collector
from tests.helpers import Router, client, http_error, kev_doc, memdb, nvd_item, nvd_page


class LockTests(unittest.TestCase):
    def test_concurrent_run_blocked(self):   # failure test 11: duplicate scheduled run
        con = memdb()
        h = db.acquire_lock(con, "collect")
        with self.assertRaises(db.LockHeld):
            db.acquire_lock(con, "collect")
        db.release_lock(con, "collect", h)
        db.acquire_lock(con, "collect")

    def test_stale_lock_taken_over(self):
        con = memdb()
        db.acquire_lock(con, "collect", ttl=timedelta(seconds=-1))
        db.acquire_lock(con, "collect")   # does not raise


class IsolationTests(unittest.TestCase):
    def test_one_source_failing_does_not_stop_others(self):   # failure tests 1/3/18 isolation
        con = memdb()
        bad = client(Router({"raw": http_error(500), "www.cisa.gov": http_error(500)}), max_attempts=1)
        good = client(Router({"nvd": nvd_page([nvd_item("CVE-2026-0001", v31=9.8)], 1)}))
        s1, _ = run_collector(con, "kev", "auto", "b", lambda r: kev.collect(con, bad, r))
        s2, _ = run_collector(con, "nvd", "auto", "b", lambda r: nvd.collect(con, good, r, sleep=lambda s: None))
        self.assertEqual((s1, s2), ("failed", "success"))
        rep = health.report(con)
        by = {s["source_id"]: s["status"] for s in rep["sources"]}
        self.assertEqual(by["kev"], "Failed")
        self.assertEqual(by["nvd"], "Healthy")
        self.assertEqual(by["epss"], "Unknown")     # never run -> Unknown, not 0 / not healthy
        self.assertEqual(rep["overall"], "Failed")

    def test_db_write_failure_rolls_back(self):   # failure test 12
        con = memdb()
        page = nvd_page([nvd_item("CVE-2026-0001", v31=9.8), nvd_item("CVE-2026-0002", v31=9.1)], 2)
        real = nvd.store
        calls = {"n": 0}

        def flaky(c, rec, now):
            calls["n"] += 1
            if calls["n"] == 2:
                raise sqlite3.OperationalError("disk I/O error")
            return real(c, rec, now)
        with mock.patch.object(nvd, "store", flaky):
            status, rec = run_collector(con, "nvd", "auto", "b",
                                        lambda r: nvd.collect(con, client(Router({"nvd": page})), r, sleep=lambda s: None))
        self.assertEqual(status, "failed")
        # page transaction rolled back as a unit: no half-written page
        self.assertEqual(con.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0], 0)
        self.assertIn("disk I/O error", con.execute("SELECT error FROM collection_runs").fetchone()[0])


class HealthTests(unittest.TestCase):
    def test_delayed_when_schedule_missed(self):   # failure test 10: missed scheduled run
        con = memdb()
        run_collector(con, "nvd", "auto", "b", lambda r: nvd.collect(
            con, client(Router({"nvd": nvd_page([nvd_item("CVE-2026-0001", v31=9.8)], 1)})), r, sleep=lambda s: None))
        later = datetime.now(timezone.utc) + timedelta(hours=5)
        self.assertEqual(health.source_health(con, "nvd", later)["status"], "Delayed")


class ExportTests(unittest.TestCase):
    def test_watchlist_partial_flag_and_unknown_delta(self):
        con = memdb()
        recent = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.000")
        items = [nvd_item("CVE-2026-0001", published=recent, modified=recent, v31=9.8),
                 nvd_item("CVE-2026-0002", published=recent, modified=recent)]
        run_collector(con, "nvd", "auto", "b", lambda r: nvd.collect(
            con, client(Router({"nvd": nvd_page(items, 2)})), r, sleep=lambda s: None))
        wl = export.watchlist_a(con)
        self.assertEqual(wl["coverage"], "complete")
        self.assertEqual(wl["count"], 1)
        self.assertEqual(wl["unscored_in_window"], 1)
        self.assertIsNone(wl["items"][0]["epss_delta_pp"])    # no EPSS data -> unknown, not 0


if __name__ == "__main__":
    unittest.main()
