import unittest

from cip.collectors import epss, kev
from cip.runs import run_collector
from tests.helpers import Router, client, epss_gz, http_error, kev_doc, memdb


def run_kev(con, router):
    http = client(router, max_attempts=1)
    return run_collector(con, "kev", "auto", "b", lambda rec: kev.collect(con, http, rec))


def run_epss(con, router, backfill=True):
    http = client(router, max_attempts=1)
    return run_collector(con, "epss", "auto", "b",
                         lambda rec: epss.collect(con, http, rec, raw_dir=None, backfill=backfill,
                                                  sleep=lambda s: None))


class KevTests(unittest.TestCase):
    def test_load_and_no_change(self):
        con = memdb()
        status, _ = run_kev(con, Router({"raw.githubusercontent": kev_doc(["CVE-2026-0001", "CVE-2026-0002"])}))
        self.assertEqual(status, "success")
        status, _ = run_kev(con, Router({"raw.githubusercontent": kev_doc(["CVE-2026-0001", "CVE-2026-0002"])}))
        self.assertEqual(status, "no_change")
        extra = con.execute("SELECT extra_json FROM kev_catalog LIMIT 1").fetchone()[0]
        self.assertIn("forensicTriage", extra)     # new upstream fields preserved

    def test_new_additions_detected(self):
        con = memdb()
        run_kev(con, Router({"raw.githubusercontent": kev_doc(["CVE-2026-0001"], "v1")}))
        run_kev(con, Router({"raw.githubusercontent": kev_doc(["CVE-2026-0001", "CVE-2026-0009"], "v2")}))
        added = con.execute("SELECT added_cves FROM kev_snapshots WHERE catalog_version='v2'").fetchone()[0]
        self.assertEqual(added, '["CVE-2026-0009"]')

    def test_primary_down_uses_official_fallback(self):   # failure test 3
        con = memdb()
        status, rec = run_kev(con, Router({"raw.githubusercontent": http_error(503),
                                           "www.cisa.gov": kev_doc(["CVE-2026-0001"])}))
        self.assertEqual(status, "success")
        self.assertEqual(rec.stats.fallback_used, "cisa.gov feed")

    def test_both_down_fails_and_keeps_data(self):
        con = memdb()
        run_kev(con, Router({"raw.githubusercontent": kev_doc(["CVE-2026-0001"], "v1")}))
        status, _ = run_kev(con, Router({"raw": http_error(500), "www.cisa.gov": http_error(500)}))
        self.assertEqual(status, "failed")
        self.assertEqual(con.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0], 1)

    def test_count_mismatch_rejected(self):   # failure test 6 / 8
        con = memdb()
        bad = kev_doc(["CVE-2026-0001"], count=5)
        status, _ = run_kev(con, Router({"raw": bad, "www.cisa.gov": bad}))
        self.assertEqual(status, "failed")
        self.assertEqual(con.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0], 0)

    def test_suspicious_shrink_refused(self):
        con = memdb()
        run_kev(con, Router({"raw": kev_doc([f"CVE-2026-{i:04d}" for i in range(20)], "v1")}))
        status, _ = run_kev(con, Router({"raw": kev_doc(["CVE-2026-0001"], "v2")}))
        self.assertEqual(status, "failed")
        self.assertEqual(con.execute("SELECT COUNT(*) FROM kev_catalog WHERE removed_at IS NULL").fetchone()[0], 20)


class EpssTests(unittest.TestCase):
    def test_new_day_then_no_change(self):
        con = memdb()
        r = Router({"current": epss_gz("2026-12-12"), "2026-12-11": epss_gz("2026-12-11")})
        status, rec = run_epss(con, r)
        self.assertEqual(status, "success")
        self.assertEqual(rec.stats.data_timestamp, "2026-12-12")
        dates = [x[0] for x in con.execute("SELECT score_date FROM epss_releases ORDER BY 1")]
        self.assertEqual(dates, ["2026-12-11", "2026-12-12"])     # previous day backfilled
        status, _ = run_epss(con, Router({"current": epss_gz("2026-12-12")}))
        self.assertEqual(status, "no_change")                     # same day is NOT a failure

    def test_backfill_missing_marks_note_not_failure(self):   # failure test 16: no prior-day data
        con = memdb()
        status, rec = run_epss(con, Router({"current": epss_gz("2026-12-12"), "2026-12-11": http_error(404)}))
        self.assertEqual(status, "success")
        self.assertTrue(any("deltas will show as unknown" in n for n in rec.stats.notes))

    def test_truncated_file_refused(self):   # failure test 2 / 8
        con = memdb()
        status, _ = run_epss(con, Router({"current": epss_gz(n=10), "api.first.org": b'{"data":[]}'}), backfill=False)
        self.assertEqual(status, "failed")
        self.assertEqual(con.execute("SELECT COUNT(*) FROM epss_scores").fetchone()[0], 0)

    def test_out_of_range_value_refused(self):
        con = memdb()
        blob = epss_gz(extra_rows=["CVE-2026-9999,1.5,0.9"])
        status, _ = run_epss(con, Router({"current": blob, "api.first.org": b'{"data":[]}'}), backfill=False)
        self.assertEqual(status, "failed")

    def test_corrupt_gzip_falls_back_to_api_partial(self):
        con = memdb()
        run_kev(con, Router({"raw": kev_doc(["CVE-2026-0001"])}))
        api = b'{"data":[{"cve":"CVE-2026-0001","epss":"0.5","percentile":"0.9","date":"2026-12-12"}]}'
        status, rec = run_epss(con, Router({"current": b"not gzip", "api.first.org": api}), backfill=False)
        self.assertEqual(status, "partial")
        self.assertIn("tracked CVEs only", rec.stats.fallback_used)
        self.assertEqual(con.execute("SELECT epss FROM epss_history").fetchone()[0], 0.5)

    def test_bad_header(self):
        with self.assertRaises(ValueError):
            epss.parse_csv_gz(epss_gz(header="garbage"))


if __name__ == "__main__":
    unittest.main()
