import json
import unittest
from datetime import datetime, timezone

from cip import db, weekly
from cip.collectors import laws
from cip.http import HttpClient
from cip.runs import run_collector
from tests.helpers import PUBLIC, Router

LAW_HTML = """<html><head><title>개인정보 보호법 &gt; 법령 &gt; 본문 | 국가법령정보센터</title></head>
<div class="ct_sub">[시행 2026. 9. 11.]</div><div>[법률 제21445호, 2026. 3. 10., 일부개정]</div></html>"""
LAW_CFG = {"laws": [{"short": "개인정보보호법", "lawpage": "개인정보보호법", "number": "21445", "effective": "2026-09-11"},
                    {"short": "위치정보법", "lawpage": "위치정보법", "number": "21066", "effective": "2025-10-01"}]}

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


if __name__ == "__main__":
    unittest.main()
