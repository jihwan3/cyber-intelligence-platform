import json
import unittest
from datetime import datetime, timezone
from unittest import mock

from cip.collectors import nvd
from cip.runs import run_collector
from tests.helpers import Router, client, http_error, memdb, nvd_item, nvd_page

NOW = datetime(2026, 12, 13, 3, 0, tzinfo=timezone.utc)


def run(con, router, mode="auto", now=NOW):
    http = client(router, max_attempts=2)
    return run_collector(con, "nvd", mode, "b", lambda rec: nvd.collect(con, http, rec, mode=mode,
                                                                         sleep=lambda s: None, now=now))


class ParseTests(unittest.TestCase):
    def test_representative_prefers_newest_version_then_primary(self):
        scores = [
            {"version": "3.1", "source": "nvd", "type": "Primary", "base_score": 9.8, "vector": None},
            {"version": "4.0", "source": "cna", "type": "Secondary", "base_score": 8.7, "vector": None},
            {"version": "4.0", "source": "nvd", "type": "Primary", "base_score": 9.1, "vector": None},
        ]
        rep = nvd.representative(scores)
        self.assertEqual((rep["version"], rep["source"]), ("4.0", "nvd"))

    def test_union_max_v3v4(self):
        r = nvd.parse_record(nvd_item("CVE-2026-0001", v31=7.5, v40=9.3))
        self.assertEqual(r["cvss_max_v3v4"], 9.3)
        self.assertEqual(r["cvss_rep_version"], "4.0")
        self.assertEqual(r["ssvc_exploitation"], "none")
        self.assertEqual(json.loads(r["cwes"]), ["CWE-787"])

    def test_unscored_keeps_null_not_zero(self):
        r = nvd.parse_record(nvd_item("CVE-2026-0002"))
        self.assertIsNone(r["cvss_max_v3v4"])
        self.assertIsNone(r["cvss_rep_score"])

    def test_invalid_schema_rejected(self):   # failure test 6
        for bad in ({}, {"cve": {"id": "NOT-A-CVE"}}, {"cve": {"id": "CVE-2026-1234"}}):
            with self.assertRaises(ValueError):
                nvd.parse_record(bad)


class CollectTests(unittest.TestCase):
    def test_full_pagination_and_dedup(self):   # failure test 7: duplicate CVE received
        with mock.patch.object(nvd, "PAGE_SIZE", 2):
            p1 = nvd_page([nvd_item("CVE-2026-0001", v31=9.8), nvd_item("CVE-2026-0002", v31=5.0)], 4)
            p2 = nvd_page([nvd_item("CVE-2026-0002", v31=5.0), nvd_item("CVE-2026-0003", v40=9.5)], 4, 2)
            con = memdb()
            r = Router({"startIndex=0": p1, "startIndex=2": p2})
            status, rec = run(con, r)
        # 4 slots, 3 unique, 1 duplicate -> coverage gap is detected, not hidden
        self.assertEqual(rec.stats.duplicate_count, 1)
        self.assertEqual(con.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0], 3)
        self.assertEqual(status, "partial")

    def test_complete_run_advances_cursor(self):
        con = memdb()
        r = Router({"startIndex=0": nvd_page([nvd_item("CVE-2026-0001", v31=9.8)], 1)})
        status, _ = run(con, r)
        self.assertEqual(status, "success")
        st = con.execute("SELECT cursor, last_full_at FROM source_state WHERE source_id='nvd'").fetchone()
        self.assertIsNotNone(st["cursor"])
        self.assertIsNotNone(st["last_full_at"])
        self.assertIn("pubStartDate", r.calls[0])

    def test_partial_pages_do_not_advance_cursor(self):   # failure test 8
        with mock.patch.object(nvd, "PAGE_SIZE", 1):
            con = memdb()
            r = Router({"startIndex=0": nvd_page([nvd_item("CVE-2026-0001", v31=9.8)], 3),
                        "startIndex=1": http_error(503)})
            status, rec = run(con, r)
        self.assertEqual(status, "partial")
        self.assertIsNone(con.execute("SELECT cursor FROM source_state WHERE source_id='nvd'").fetchone()[0])
        errs = con.execute("SELECT http_status FROM collection_errors").fetchall()
        self.assertEqual(errs[0][0], 503)    # the real status, as received

    def test_total_failure_keeps_existing_data(self):   # failure tests 1 + "기존 정상 데이터 보존"
        con = memdb()
        run(con, Router({"startIndex=0": nvd_page([nvd_item("CVE-2026-0001", v31=9.8)], 1)}))
        status, _ = run(con, Router({"nvd": http_error(500)}), mode="full")
        self.assertEqual(status, "failed")
        self.assertEqual(con.execute("SELECT cvss_rep_score FROM vulnerabilities").fetchone()[0], 9.8)

    def test_malformed_json_page(self):   # failure test 6
        status, _ = run(memdb(), Router({"nvd": b"{not json"}))
        self.assertEqual(status, "failed")

    def test_incremental_after_full_and_change_history(self):
        con = memdb()
        run(con, Router({"nvd": nvd_page([nvd_item("CVE-2026-0001", v31=8.0)], 1)}))
        upd = nvd_item("CVE-2026-0001", v31=9.8, modified="2026-12-12T10:00:00.000")
        r = Router({"nvd": nvd_page([upd], 1)})
        status, _ = run(con, r, now=datetime(2026, 12, 13, 6, 0, tzinfo=timezone.utc))
        self.assertEqual(status, "success")
        self.assertIn("lastModStartDate", r.calls[0])
        ch = con.execute("SELECT old_score, new_score FROM cvss_changes").fetchone()
        self.assertEqual(tuple(ch), (8.0, 9.8))

    def test_stale_copy_never_overwrites_newer(self):
        con = memdb()
        new = nvd_item("CVE-2026-0001", v31=9.8, modified="2026-12-12T10:00:00.000")
        old = nvd_item("CVE-2026-0001", v31=5.0, modified="2026-12-01T10:00:00.000")
        run(con, Router({"nvd": nvd_page([new], 1)}))
        run(con, Router({"nvd": nvd_page([old], 1)}), mode="full")
        self.assertEqual(con.execute("SELECT cvss_rep_score FROM vulnerabilities").fetchone()[0], 9.8)

    def test_rerun_is_idempotent(self):
        con = memdb()
        page = nvd_page([nvd_item("CVE-2026-0001", v31=9.8)], 1)
        run(con, Router({"nvd": page}))
        _, rec = run(con, Router({"nvd": page}), mode="full")
        self.assertEqual(rec.stats.written_count, 0)
        self.assertEqual(con.execute("SELECT COUNT(*) FROM cvss_scores").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
