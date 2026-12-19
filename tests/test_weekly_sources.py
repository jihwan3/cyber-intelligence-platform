import json
import unittest
from datetime import datetime, timezone

from cip import db, health, site, weekly
from cip.collectors import laws, strategic
from cip.http import SENSITIVE_HEADERS, HttpClient
from cip.runs import run_collector
from tests.helpers import PUBLIC, Router

LAW_HTML = """<html><head><title>개인정보 보호법 &gt; 법령 &gt; 본문 | 국가법령정보센터</title></head>
<div class="ct_sub">[시행 2026. 9. 11.]</div><div>[법률 제21445호, 2026. 3. 10., 일부개정]</div></html>"""
LAW_CFG = {"laws": [{"short": "개인정보보호법", "lawpage": "개인정보보호법", "number": "21445", "effective": "2026-09-11"},
                    {"short": "위치정보법", "lawpage": "위치정보법", "number": "21066", "effective": "2025-10-01"}]}

ISSUE = {"date": "2026-12-19", "edition": "VOL. 002", "headline": "h", "sections": [{"title": "Executive Summary"}]}
S_CFG = {"source_url": "https://orig.example.app/", "secret_env": "X_SECRET_NOT_SET", "seed": [], "seed_imported_at": "x",
         "source_name": "orig"}


def page(reports):
    return ("<html><script>const legalData={}; const strategicReports=" + json.dumps(reports, ensure_ascii=False)
            + ";\n\nlet strategicSelected='';</script></html>").encode()


class HeaderRouter(Router):
    def __call__(self, req, timeout):
        self.headers = dict(req.header_items())
        return super().__call__(req, timeout)


def client(router, host):
    return HttpClient(user_agent="t", opener=router, resolver=PUBLIC, sleep=lambda s: None, max_attempts=1,
                      allowed_hosts=frozenset({host}))


class WeeklyScheduleTests(unittest.TestCase):
    def test_turnover_is_saturday_22_kst(self):
        sat_2230_kst = datetime(2026, 12, 19, 13, 30, tzinfo=timezone.utc)
        sat_2130_kst = datetime(2026, 12, 19, 12, 30, tzinfo=timezone.utc)
        self.assertEqual(weekly.last_turnover(sat_2230_kst).isoformat(), "2026-12-19T22:00:00+09:00")
        self.assertEqual(weekly.last_turnover(sat_2130_kst).isoformat(), "2026-12-12T22:00:00+09:00")

    def test_due_until_success_then_not_due_for_the_week(self):
        con = db.connect(":memory:")
        now = datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc)
        self.assertTrue(weekly.is_due(con, "legal_laws", now)[0])
        run_collector(con, "legal_laws", "auto", "b", lambda rec: "failed")
        self.assertTrue(weekly.is_due(con, "legal_laws", now)[0])          # failures retry next run
        run_collector(con, "legal_laws", "auto", "b", lambda rec: "success")
        self.assertFalse(weekly.is_due(con, "legal_laws")[0])


class LawTests(unittest.TestCase):
    def test_parse_reads_version_metadata_only(self):
        self.assertEqual(laws.parse_law_page(LAW_HTML), {"title": "개인정보 보호법", "effective": "2026-09-11",
                         "number": "21445", "promulgated": "2026-03-10", "change": "일부개정"})

    def test_changed_structure_is_an_error(self):
        with self.assertRaises(laws.LawPageError):
            laws.parse_law_page("<title>개인정보 보호법 &gt; 법령</title> 시행일 없음")

    def test_collect_partial_when_one_page_fails_and_flags_changes(self):
        con = db.connect(":memory:")
        moved = LAW_HTML.replace("21445", "21910").replace("2026. 9. 11.", "2027. 3. 9.")
        r = Router({"%EA%B0%9C%EC%9D%B8": moved.encode(), "%EC%9C%84%EC%B9%98": (500, b"")})
        status, rec = run_collector(con, "legal_laws", "auto", "b",
                                    lambda rec: laws.collect(con, client(r, laws.LAW_HOST), rec, LAW_CFG, sleep=lambda s: None))
        self.assertEqual(status, "partial")
        self.assertTrue(any("기준값과 다름" in n for n in rec.stats.notes))
        rows = {x["law_key"]: x for x in con.execute("SELECT * FROM legal_law_checks")}
        self.assertEqual((rows["개인정보보호법"]["number"], rows["개인정보보호법"]["effective"]), ("21910", "2027-03-09"))
        self.assertEqual(rows["위치정보법"]["status"], "error")


class StrategicTests(unittest.TestCase):
    def run_s(self, con, router, secret="s3cret"):
        http = client(router, "orig.example.app")
        return run_collector(con, "strategic", "auto", "b", lambda rec: strategic.collect(con, http, rec, S_CFG, secret=secret))

    def test_not_configured_is_skipped_and_not_an_outage(self):
        con = db.connect(":memory:")
        r = Router({})
        status, _ = self.run_s(con, r, secret="")
        self.assertEqual(status, "skipped")
        self.assertEqual(r.calls, [])                                    # no request without the secret
        h = health.source_health(con, "strategic")
        self.assertEqual(h["status"], health.NOT_CONFIGURED_STATUS)
        self.assertEqual(health.overall([h, {"status": "Healthy", "is_core": True}]), "Healthy")  # not counted
        self.assertFalse(weekly.is_due(con, "strategic")[0])             # recorded once per week

    def test_imports_issues_sends_bypass_header_and_keeps_them(self):
        con = db.connect(":memory:")
        r = HeaderRouter({"orig.example.app": page([ISSUE])})
        self.assertEqual(self.run_s(con, r)[0], "success")
        self.assertEqual(r.headers.get("X-vercel-protection-bypass"), "s3cret")
        self.assertIn("x-vercel-protection-bypass", SENSITIVE_HEADERS)  # stripped on cross-host redirect
        self.assertEqual(self.run_s(con, Router({"orig.example.app": page([ISSUE])}))[0], "no_change")
        revised = {**ISSUE, "headline": "h2"}
        self.assertEqual(self.run_s(con, Router({"orig.example.app": page([revised])}))[0], "success")
        row = con.execute("SELECT revised_at, payload FROM strategic_reports").fetchone()
        self.assertIsNotNone(row["revised_at"])
        self.assertEqual(json.loads(row["payload"])["headline"], "h2")
        # the original dropping an issue does not delete our copy
        self.assertEqual(self.run_s(con, Router({"orig.example.app": page([{**ISSUE, "date": "2026-12-26"}])}))[0], "success")
        self.assertEqual(con.execute("SELECT COUNT(*) FROM strategic_reports").fetchone()[0], 2)

    def test_login_page_or_bad_issue(self):
        con = db.connect(":memory:")
        status, rec = self.run_s(con, Router({"orig.example.app": b"<html>Vercel Authentication - Log in</html>"}))
        self.assertEqual(status, "failed")
        self.assertIn("로그인", rec.stats.notes[0])
        status, _ = self.run_s(con, Router({"orig.example.app": page([ISSUE, {"date": "nope", "edition": "x", "sections": []}])}))
        self.assertEqual(status, "partial")

    def test_site_bundle_lists_seed_and_imports_newest_first(self):
        con = db.connect(":memory:")
        self.run_s(con, Router({"orig.example.app": page([ISSUE])}))
        idx, reports = site.strategic_bundle(con)
        self.assertEqual(idx["issues"][0]["date"], "2026-12-19")
        self.assertEqual(idx["issues"][-1]["origin"], "seed")             # bundled VOL. 001
        self.assertIn("2026-12-12", reports)


if __name__ == "__main__":
    unittest.main()
