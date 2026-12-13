import json
import tempfile
import unittest
from pathlib import Path

from cip import risk, site
from cip.collectors import kev
from cip.runs import run_collector
from tests.helpers import Router, client, kev_doc, memdb, nvd_item
from tests.test_risk import recent, seed


class SiteBundleTests(unittest.TestCase):
    def build(self, con):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        out = Path(d.name) / "data"
        stats = site.write_site(con, out)
        load = lambda p: json.loads((out / p).read_text(encoding="utf-8"))
        return out, stats, load

    def test_bundle_contents_and_unknowns_stay_null(self):
        con = memdb()
        seed(con, [nvd_item("CVE-2026-0001", published=recent(2), modified=recent(2), v31=9.8),
                   nvd_item("CVE-2026-0002", published=recent(3), modified=recent(3), v40=9.3)])
        risk.assess(con)
        out, stats, load = self.build(con)
        self.assertEqual(stats["items"], 2)
        for f in ("summary.json", "vulns.json", "alerts.json", "health.json",
                  "cve/CVE-2026-0001.json", "cve/CVE-2026-0002.json"):
            self.assertTrue((out / f).is_file(), f)
        s = load("summary.json")
        self.assertIsNone(s["kpis"]["critical_30d_new_vs_previous_day"])   # no baseline -> null, not 0
        items = {x["id"]: x for x in load("vulns.json")["items"]}
        self.assertIsNone(items["CVE-2026-0001"]["epss"])                # EPSS never collected -> null
        self.assertEqual(len(s["trends"]["labels"]), 31)
        self.assertEqual(s["kpis"]["critical_30d"], 2)
        d = load("cve/CVE-2026-0001.json")
        self.assertEqual(d["risk"]["rank"], items["CVE-2026-0001"]["rank"])   # list and detail agree
        self.assertEqual(d["epssHistory"], [])
        self.assertFalse((out.parent / "data.tmp").exists())             # temp dir swapped away
        # News never collected -> "uncollected" (null), never 0, and no related-news list.
        self.assertEqual(s["newsKpis"], {"incidents_24h": None, "incidents_major_72h": None, "human_7d": None})
        self.assertFalse(load("incidents.json")["collected"])
        self.assertEqual(load("human.json")["items"], [])
        self.assertIsNone(d["news"])
        adv = load("advisories.json")
        self.assertEqual((adv["collected"], adv["items"]), (False, []))
        self.assertEqual(adv["counts"]["Emergency Alert"], 0)

    def test_alerts_from_real_changes_only_and_deduplicated(self):
        con = memdb()
        seed(con, [nvd_item("CVE-2026-0002", published=recent(3), modified=recent(3), v40=9.3)])
        risk.assess(con)
        _, _, load = self.build(con)
        a = load("alerts.json")
        self.assertFalse(a["baseline"])
        self.assertEqual(a["items"], [])                                  # first run: nothing to compare
        run_collector(con, "kev", "auto", "b", lambda r: kev.collect(
            con, client(Router({"raw": kev_doc(["CVE-2026-0002"], "v9")})), r))
        risk.assess(con)
        risk.assess(con)                                                  # no change -> no repeat
        _, _, load = self.build(con)
        items = load("alerts.json")["items"]
        kinds = [(x["cve"], x["type"]) for x in items]
        self.assertIn(("CVE-2026-0002", "new_kev"), kinds)
        self.assertEqual(len(kinds), len(set(kinds)))
        self.assertEqual(next(x for x in items if x["type"] == "new_kev")["severity"], "Urgent")


if __name__ == "__main__":
    unittest.main()
