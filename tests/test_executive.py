import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cip import db, executive
from cip.config import ROOT


def ev(**kw):
    e = {"id": "c1", "title": "t", "importance": "일반", "verification": "언론 보도", "korea": False,
         "isIncident": True, "isHuman": False, "incident": [], "human": [], "services": [], "cves": [],
         "lastPublishedKst": "2026-12-13T09:00+09:00", "links": []}
    e.update(kw)
    return e


def kev(cve, tech=()):
    return {"cve": cve, "vendor": "V", "product": "P", "name": "n", "added": "2026-12-12", "tech": list(tech)}


class ScheduleTests(unittest.TestCase):
    def test_target_is_0630_kst(self):
        self.assertEqual(executive.scheduled_utc("2026-12-13"), datetime(2026, 12, 12, 21, 30, tzinfo=timezone.utc))
        # 23:00 UTC on the 12th is already the 13th in KST
        self.assertEqual(executive.kst_date(datetime(2026, 12, 12, 23, 0, tzinfo=timezone.utc)), "2026-12-13")


class InsightEvidenceTests(unittest.TestCase):
    def test_theme_triggers(self):
        evs = [ev(id="a", korea=True, importance="주요", incident=["data_breach"]),
               ev(id="b", korea=False, importance="주요", incident=["data_breach"]),   # not domestic
               ev(id="c", incident=["ransomware"]),
               ev(id="d", isHuman=True, isIncident=False, human=["mfa_fatigue"])]
        got = executive.insight_evidence(evs, [kev("CVE-1", ["Fortinet"]), kev("CVE-2")])
        self.assertEqual([r["id"] for r in got["privacy"]], ["a"])
        self.assertEqual([r["id"] for r in got["patch_edge"]], ["CVE-1"])   # only core-technology KEV
        self.assertEqual([r["id"] for r in got["ransomware_bcp"]], ["c"])
        self.assertEqual([r["id"] for r in got["iam"]], ["d"])
        self.assertEqual(got["phishing_response"], [])                       # ordinary human event: not enough

    def test_every_theme_template_is_complete(self):
        t = json.loads((ROOT / "config" / "executive_templates.json").read_text(encoding="utf-8"))
        need = ["area", "title", "min_evidence", "inference", "structural_risk", "business_impact", "questions",
                "targets", "pass_criteria", "evidence_needed", "actions", "role", "deadline", "scope", "kpis"]
        self.assertEqual(set(t["insight"]["themes"]), set(executive.insight_evidence([], [])))
        for k, th in t["insight"]["themes"].items():
            for f in need:
                self.assertTrue(th.get(f), f"{k}.{f} empty")
            self.assertGreaterEqual(th["min_evidence"], 2)                  # no task from a single report
        self.assertEqual(len(t["brief"]["risk_based_response"]["measures"]), 5)


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.con = db.connect(Path(self.tmp.name) / "t.db")

    def tearDown(self):
        self.con.close()
        self.tmp.cleanup()

    def test_not_before_target_then_once_per_day(self):
        early = datetime(2026, 12, 12, 21, 0, tzinfo=timezone.utc)            # 06:00 KST
        self.assertEqual(executive.maybe_publish(self.con, early)["brief"], "not_yet")
        now = datetime(2026, 12, 12, 21, 45, tzinfo=timezone.utc)             # 06:45 KST
        r = executive.maybe_publish(self.con, now)
        self.assertEqual((r["brief"], r["insight"]), ("published", "published"))
        first = self.con.execute("SELECT content_hash FROM executive_briefs").fetchone()[0]
        later = datetime(2026, 12, 13, 3, 0, tzinfo=timezone.utc)
        self.assertEqual(executive.maybe_publish(self.con, later)["brief"], "exists")
        self.assertEqual(self.con.execute("SELECT content_hash FROM executive_briefs").fetchone()[0], first)

    def test_empty_data_is_reported_not_invented(self):
        now = datetime(2026, 12, 12, 21, 45, tzinfo=timezone.utc)
        executive.maybe_publish(self.con, now)
        b = json.loads(self.con.execute("SELECT content FROM executive_briefs").fetchone()[0])
        i = json.loads(self.con.execute("SELECT content FROM management_insights").fetchone()[0])
        self.assertEqual(i["items"], [])
        self.assertTrue(i["noneReason"])
        self.assertEqual(b["actions"], [])
        self.assertFalse(b["inputs"]["newsCollected"])
        self.assertFalse(b["decision"]["needed"])
        self.assertIn("회사 내부 영향은 확인되지 않았습니다", b["decision"]["ceo"][1])
        self.assertTrue(b["onSchedule"])


if __name__ == "__main__":
    unittest.main()
