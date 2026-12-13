import json
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path

from cip import analytics, db, site

NOW = datetime(2026, 12, 13, 3, 0, tzinfo=timezone.utc)      # 12:00 KST
TODAY = date(2026, 12, 13)


class Helpers(unittest.TestCase):
    def test_week_and_cpe(self):
        self.assertEqual(analytics._week("2026-12-13"), "2026-12-07")      # Sunday -> that week's Monday
        self.assertEqual(analytics._week("2026-12-07"), "2026-12-07")
        self.assertEqual(analytics._vendor_product("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"), ("google", "chrome"))
        self.assertIsNone(analytics._vendor_product("cpe:2.3:a:*:x"))


class FromDb(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.con = db.connect(Path(self.tmp.name) / "t.db")
        c = self.con
        with db.transaction(c):
            c.execute("INSERT INTO collection_runs (run_id, batch_id, source_id, mode, started_at, status, window_start) "
                      "VALUES ('r1','b','nvd','auto','2026-12-10T00:00:00Z','success','2026-12-10T05:00:00.000Z')")
            c.execute("INSERT INTO collection_runs (run_id, batch_id, source_id, mode, started_at, status) "
                      "VALUES ('r2','b','news','auto','2026-12-12T16:00:00Z','success')")   # 12-13 01:00 KST
            for cve, pub, score, cpes in [
                ("CVE-1", "2026-12-11T01:00:00.000", 9.8, ["cpe:2.3:a:acme:gw:1:*:*:*:*:*:*:*", "cpe:2.3:a:acme:gw:2:*:*:*:*:*:*:*"]),
                ("CVE-2", "2026-12-11T09:00:00.000", 5.0, ["cpe:2.3:a:acme:portal:*:*:*:*:*:*:*:*"]),
                ("CVE-3", "2026-12-12T09:00:00.000", None, []),
                ("CVE-0", "2026-12-10T09:00:00.000", 10.0, []),        # before full coverage (first day cut)
                ("CVE-OLD", "2019-01-01T00:00:00.000", 9.8, []),         # KEV-only historical CVE
            ]:
                c.execute("INSERT INTO vulnerabilities (cve_id, nvd_published, nvd_last_modified, cvss_rep_score, cpes, "
                          "first_seen_at, updated_at, raw_sha256) VALUES (?,?,?,?,?,?,?,?)",
                          (cve, pub, pub, score, json.dumps(cpes), "x", "x", "x"))
            for cve, added, ransom, removed in [("CVE-A", "2026-10-02", "Known", None), ("CVE-B", "2026-12-01", "Unknown", None),
                                                ("CVE-C", "2026-12-02", "Unknown", "2026-12-05T00:00:00Z")]:
                c.execute("INSERT INTO kev_catalog (cve_id, vendor_project, date_added, known_ransomware_use, first_seen_at, "
                          "last_seen_version, removed_at) VALUES (?,?,?,?,?,?,?)", (cve, "Acme", added, ransom, "x", "v", removed))
            for cid, pub, korea, inc, hum, it, ht, sv in [
                ("c1", "2026-12-12T02:00:00Z", 1, 1, 0, ["data_breach"], [], []),
                ("c2", "2026-11-20T02:00:00Z", 0, 1, 0, ["ransomware"], [], []),
                ("c3", "2026-12-13T01:00:00Z", 0, 0, 1, [], ["smishing"], ["KakaoTalk"]),
            ]:
                c.execute("INSERT INTO news_clusters (cluster_id, is_incident, is_human, title, last_published, first_seen_at, "
                          "last_updated_at, article_count, source_count, sources, cves, incident_types, human_types, services, "
                          "korea, importance, importance_why, verification) VALUES (?,?,?,?,?,?,?,1,1,'[]','[]',?,?,?,?,'일반','[]','언론 보도')",
                          (cid, inc, hum, cid, pub, pub, pub, json.dumps(it), json.dumps(ht), json.dumps(sv), korea))

    def tearDown(self):
        self.con.close()
        self.tmp.cleanup()

    def test_vulnerability_coverage_and_counts(self):
        v = analytics.vulnerabilities(self.con, TODAY)
        self.assertEqual(v["coverageFrom"], "2026-12-11")
        self.assertEqual([(x["d"], x["n"]) for x in v["dailyCritical"]], [("2026-12-11", 1), ("2026-12-12", 0), ("2026-12-13", 0)])
        self.assertEqual(sum(x["n"] for x in v["dailyTotal"]), 3)          # pre-coverage and historical CVEs excluded
        self.assertEqual(v["cvss"]["unscored"], 1)
        self.assertEqual({b["k"]: b["n"] for b in v["cvss"]["bins"]}["9.0–10"], 1)
        self.assertEqual(v["vendors"], [{"key": "acme", "n": 2}])         # one count per CVE, not per CPE
        self.assertEqual(v["yearlyCritical"], [{"y": "2026", "n": 1}])

    def test_kev_months_are_contiguous_and_exclude_removed(self):
        k = analytics.kev(self.con, TODAY)
        self.assertEqual([(m["m"], m["n"], m["ransomware"]) for m in k["monthly"]],
                         [("2026-10", 1, 1), ("2026-11", 0, 0), ("2026-12", 1, 0)])
        self.assertEqual(k["total"], 2)

    def test_events_mark_precollection_weeks(self):
        e = analytics.events(self.con, site._labels(), TODAY)
        self.assertEqual(e["coverageFrom"], "2026-12-13")
        weeks = {w["w"]: w for w in e["weeks"]}
        self.assertTrue(weeks["2026-11-16"]["backlog"])
        self.assertEqual(weeks["2026-11-16"]["global"], 1)
        self.assertEqual(weeks["2026-12-07"]["breachDomestic"], 1)
        self.assertEqual(weeks["2026-12-07"]["smishing"], 1)
        self.assertEqual(e["region"], {"domestic": 1, "other": 1})

    def test_no_data_says_so(self):
        con = db.connect(Path(self.tmp.name) / "empty.db")
        b = analytics.bundle(con, site._labels(), NOW)
        self.assertIsNone(b["vuln"]["coverageFrom"])
        self.assertIsNone(b["events"]["coverageFrom"])
        self.assertEqual(b["kev"]["monthly"], [])
        self.assertTrue(any("실제 공격" in l for l in b["limits"]))
        con.close()


if __name__ == "__main__":
    unittest.main()
