import json
import random
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cip import db, risk
from cip.__main__ import main as cli
from cip.collectors import kev, nvd
from cip.runs import run_collector
from cip.watchlists import load_aliases, load_policy, load_technologies, match, products_of
from tests.helpers import Router, client, kev_doc, memdb, nvd_item, nvd_page

NOW = datetime(2026, 12, 13, 3, 0, tzinfo=timezone.utc)
POLICY, _ = load_policy()
_, TECHS = load_technologies()


def row(cid, cvss=9.8, epss=0.01, kev=False, ssvc=None, ransom=None, av="NETWORK", pr="NONE", ui="NONE",
        days_ago=2, cpes=(), epss_prev=None, affected=None):
    return {"cve_id": cid, "nvd_published": db.iso(NOW - timedelta(days=days_ago)), "cvss_max_v3v4": cvss,
            "cvss_rep_score": cvss, "cvss_rep_version": "3.1", "ssvc_exploitation": ssvc, "nvd_cisa_kev": 0,
            "cpes": json.dumps(list(cpes)), "affected": affected, "attack_vector": av, "privileges_required": pr,
            "user_interaction": ui, "kev_id": cid if kev else None, "date_added": "2026-12-10" if kev else None,
            "due_date": "2026-12-31" if kev else None, "known_ransomware_use": ransom,
            "vendor_project": None, "product": None, "epss": epss, "percentile": 0.5 if epss is not None else None,
            "epss_prev": epss_prev}


def classify(r):
    return risk.classify(r, POLICY, TECHS, NOW)


class ClassifyTests(unittest.TestCase):
    def test_surface(self):
        self.assertEqual(risk.surface_of("NETWORK", "NONE", "NONE"), 2)
        self.assertEqual(risk.surface_of("NETWORK", "LOW", "NONE"), 1)
        self.assertEqual(risk.surface_of("LOCAL", "NONE", "NONE"), 0)
        self.assertIsNone(risk.surface_of(None, None, None))

    def test_kev_is_tier1_p1_watchlist_c(self):
        a = classify(row("CVE-2026-0001", cvss=6.5, kev=True, days_ago=400))
        self.assertEqual((a["tier"], a["grade"]), (1, "P1"))
        self.assertEqual(a["watchlists"], ["C"])          # old + low CVSS: still tracked because exploited

    def test_ssvc_active_counts_as_exploited(self):
        a = classify(row("CVE-2026-0002", ssvc="active"))
        self.assertEqual(a["tier"], 1)
        self.assertIn("CISA SSVC (exploitation=active)", a["exploited_by"])

    def test_tier2_p1_needs_surface_and_cvss(self):
        self.assertEqual(classify(row("CVE-2026-0003", epss=0.2))["grade"], "P1")
        self.assertEqual(classify(row("CVE-2026-0004", epss=0.2, pr="LOW"))["grade"], "P2")
        self.assertEqual(classify(row("CVE-2026-0005", epss=0.2, cvss=9.0, ui="REQUIRED"))["tier"], 2)

    def test_plain_critical_tier3_p2_and_never_p0(self):
        a = classify(row("CVE-2026-0006"))
        self.assertEqual((a["tier"], a["grade"], a["watchlists"]), (3, "P2", ["A"]))
        for r in (row("CVE-2026-0007", kev=True, ransom="Known"), row("CVE-2026-0008", epss=0.9)):
            self.assertNotEqual(classify(r)["grade"], "P0")

    def test_outside_all_watchlists(self):
        self.assertIsNone(classify(row("CVE-2026-0009", cvss=9.8, days_ago=45)))   # aged out, not core/kev
        self.assertIsNone(classify(row("CVE-2026-0010", cvss=7.5)))

    def test_missing_epss_and_cvss_are_unknown_not_zero(self):
        a = classify(row("CVE-2026-0011", cvss=None, epss=None, kev=True, av=None))
        self.assertIn("EPSS 미확인", a["reasons"])
        self.assertIn("CVSS 미평가", a["reasons"])
        self.assertIsNone(a["surface"])
        self.assertIsNone(a["epss_delta_pp"])

    def test_epss_surge_reason(self):
        a = classify(row("CVE-2026-0012", epss=0.30, epss_prev=0.10))
        self.assertEqual(a["epss_delta_pp"], 20.0)
        self.assertTrue(any("급등" in x for x in a["reasons"]))


class WatchlistBTests(unittest.TestCase):
    def test_cpe_match(self):
        hits = match(*products_of(json.dumps(["cpe:2.3:a:f5:nginx:1.25.0:*:*:*:*:*:*:*"]), None), TECHS)
        self.assertEqual([t.name for t in hits], ["NGINX"])

    def test_cna_affected_match(self):
        aff = json.dumps([{"source": "x", "affectedData": [{"vendor": "Citrix", "product": "NetScaler ADC"}]}])
        self.assertIn("Citrix NetScaler ADC / Gateway", [t.name for t in match(*products_of("[]", aff), TECHS)])

    def test_old_core_tech_cve_tracked_in_b(self):
        a = classify(row("CVE-2020-0001", cvss=8.1, days_ago=900, cpes=["cpe:2.3:a:apache:tomcat:9.0:*:*:*:*:*:*:*"]))
        self.assertEqual(a["watchlists"], ["B"])
        self.assertEqual(a["technologies"], ["Tomcat"])

    def test_ivanti_epmm_not_network_management(self):   # regression: found in real data 2026-12-13
        cpes = json.dumps(["cpe:2.3:a:ivanti:endpoint_manager_mobile:11.10:*:*:*:*:*:*:*"])
        self.assertEqual(match(*products_of(cpes, None), TECHS), [])

    def test_unrelated_product_not_matched(self):
        self.assertEqual(match(*products_of(json.dumps(["cpe:2.3:a:acme:widget:1:*:*:*:*:*:*:*"]), None), TECHS), [])

    def test_unverified_alias_not_linked(self):
        al = load_aliases()
        self.assertEqual(al["CVE-2021-44228"][0]["alias"], "Log4Shell")
        self.assertFalse(any(a["alias"] in ("Java4Shell", "Spring4Shell") for v in al.values() for a in v))


class RankTests(unittest.TestCase):
    def rows(self):
        return [row("CVE-2026-0100", cvss=10.0, epss=0.05), row("CVE-2026-0101", cvss=7.0, kev=True),
                row("CVE-2026-0102", cvss=8.0, kev=True, ransom="Known"), row("CVE-2026-0103", epss=0.5),
                row("CVE-2026-0104", cvss=9.8, epss=0.05), row("CVE-2026-0105", cvss=9.8, epss=0.05)]

    def test_exploitation_outranks_cvss(self):
        ids = [a["cve_id"] for a in risk.rank(self.rows(), POLICY, TECHS, NOW)]
        self.assertEqual(ids[:3], ["CVE-2026-0102", "CVE-2026-0101", "CVE-2026-0103"])
        self.assertEqual(ids[3], "CVE-2026-0100")              # CVSS 10 > 9.8 in tier 3
        self.assertEqual(ids[4:], ["CVE-2026-0104", "CVE-2026-0105"])   # full tie -> CVE id

    def test_deterministic_under_shuffle(self):
        base = [a["cve_id"] for a in risk.rank(self.rows(), POLICY, TECHS, NOW)]
        for seed in range(5):
            rs = self.rows()
            random.Random(seed).shuffle(rs)
            self.assertEqual([a["cve_id"] for a in risk.rank(rs, POLICY, TECHS, NOW)], base)
        h1 = risk.input_hash(self.rows(), "p", "t", NOW, 30)
        rs = self.rows()
        rs.reverse()
        self.assertEqual(h1, risk.input_hash(rs, "p", "t", NOW, 30))


class DiffTests(unittest.TestCase):
    def a(self, cid, rank, **kw):
        d = {"cve_id": cid, "rank": rank, "tier": 3, "grade": "P2", "cvss": 9.8, "epss": 0.01, "in_kev": 0,
             "exploited_by": [], "watchlists": ["A"]}
        d.update(kw)
        return d

    def test_change_types(self):
        base = {"X1": self.a("X1", 1), "X2": self.a("X2", 2), "X3": self.a("X3", 3), "X4": self.a("X4", 4),
                "X5": self.a("X5", 5, watchlists=["A", "C"], tier=1, in_kev=1, exploited_by=["CISA KEV"])}
        cur = {"X2": self.a("X2", 1, in_kev=1, tier=1, grade="P1", exploited_by=["CISA KEV"],
                            watchlists=["A", "C"], epss=0.2),
               "X1": self.a("X1", 2), "X3": self.a("X3", 3, cvss=10.0), "X6": self.a("X6", 4),
               "X5": self.a("X5", 5, watchlists=["C"], tier=1, in_kev=1, exploited_by=["CISA KEV"])}
        got = {(c, t) for c, t, _ in risk.diff(cur, base, POLICY)}
        for exp in [("X2", "rank_up"), ("X2", "new_kev"), ("X2", "new_exploitation"), ("X2", "epss_surge"),
                    ("X2", "grade_change"), ("X2", "watchlist_enter_C"), ("X1", "rank_down"),
                    ("X3", "cvss_change"), ("X3", "unchanged"), ("X6", "new_entry"),
                    ("X4", "aged_out_30d"), ("X5", "aged_out_30d")]:
            self.assertIn(exp, got)

    def test_removal_does_not_mark_rest_as_moved(self):
        # Regression (real data): 7 CVEs aged out of the 30-day window and 2,200 below them were
        # recorded as rank_up although their relative order never changed.
        base = {f"X{i}": self.a(f"X{i}", i) for i in range(1, 7)}
        cur = {f"X{i}": self.a(f"X{i}", i - 2) for i in range(3, 7)}
        got = [(c, t) for c, t, _ in risk.diff(cur, base, POLICY) if t in ("rank_up", "rank_down")]
        self.assertEqual(got, [])
        cur["X5"], cur["X6"] = self.a("X5", 4), self.a("X6", 3)       # a real swap is still reported
        got = {(c, t) for c, t, _ in risk.diff(cur, base, POLICY)}
        self.assertIn(("X6", "rank_up"), got)
        self.assertIn(("X5", "rank_down"), got)


class WindowTests(unittest.TestCase):
    def test_boundary_is_kst_calendar_day(self):
        # 2026-12-13 03:00Z = 12:00 KST -> window starts 2026-11-13 00:00 KST.
        self.assertEqual(risk.window_start(NOW, 30).isoformat(), "2026-11-13T00:00:00+09:00")
        # Same KST day, later run -> identical boundary (membership cannot drift under one input hash).
        self.assertEqual(risk.window_start(NOW + timedelta(hours=11), 30), risk.window_start(NOW, 30))
        # 15:00Z = 00:00 KST next day -> boundary moves by one day, and so does the input hash.
        self.assertEqual(risk.window_start(NOW + timedelta(hours=12), 30).isoformat(), "2026-11-14T00:00:00+09:00")
        self.assertNotEqual(risk.input_hash([], "p", "t", NOW, 30),
                            risk.input_hash([], "p", "t", NOW + timedelta(hours=12), 30))

    def test_epss_reason_never_rounds_to_certainty(self):
        self.assertEqual(risk._pct(0.99999), ">99.99%")
        self.assertEqual(risk._pct(1.0), "100.00%")
        self.assertEqual(risk._pct(0.1234), "12.34%")


def seed(con, items, kev_cves=()):
    if kev_cves:
        run_collector(con, "kev", "auto", "b", lambda r: kev.collect(con, client(Router({"raw": kev_doc(list(kev_cves))})), r))
    run_collector(con, "nvd", "full", "b", lambda r: nvd.collect(
        con, client(Router({"nvd": nvd_page(items, len(items))})), r, mode="full", sleep=lambda s: None))


def recent(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000")


class AssessTests(unittest.TestCase):
    def test_first_run_has_unknown_changes_then_real_changes(self):
        con = memdb()
        seed(con, [nvd_item("CVE-2026-0001", published=recent(2), modified=recent(2), v31=9.8),
                   nvd_item("CVE-2026-0002", published=recent(3), modified=recent(3), v40=9.3)])
        r1 = risk.assess(con)
        self.assertEqual(r1["changes"], {"previous": None, "previous_day": None})
        self.assertEqual(r1["population"], 2)
        r2 = risk.assess(con)
        self.assertEqual(r1["input_hash"], r2["input_hash"])      # same input -> same hash
        self.assertEqual(r2["changes"]["previous"], 0)
        ranks = lambda aid: [x[0] for x in con.execute(
            "SELECT cve_id FROM risk_assessments WHERE assessment_id=? ORDER BY rank", (aid,))]
        self.assertEqual(ranks(r1["assessment_id"]), ranks(r2["assessment_id"]))
        # KEV listing for CVE-0002 -> new_kev change and membership C opened
        run_collector(con, "kev", "auto", "b", lambda r: kev.collect(
            con, client(Router({"raw": kev_doc(["CVE-2026-0002"], "v9")})), r))
        r3 = risk.assess(con)
        types = {x[0] for x in con.execute("SELECT change_type FROM vulnerability_changes WHERE assessment_id=? "
                                           "AND cve_id='CVE-2026-0002'", (r3["assessment_id"],))}
        self.assertTrue({"new_kev", "rank_up", "watchlist_enter_C"} <= types)
        self.assertEqual(con.execute("SELECT COUNT(*) FROM watchlist_memberships WHERE watchlist='C' "
                                     "AND exited_at IS NULL").fetchone()[0], 1)

    def test_degraded_inputs_are_flagged(self):
        con = memdb()
        seed(con, [nvd_item("CVE-2026-0001", published=recent(2), modified=recent(2), v31=9.8)])
        res = risk.assess(con)        # kev/epss never ran -> Unknown -> degraded
        self.assertEqual(res["quality"], "degraded")
        self.assertTrue(any(x.startswith("kev=") for x in res["degraded_inputs"]))

    def test_kev_without_nvd_record_still_ranked(self):
        con = memdb()
        seed(con, [nvd_item("CVE-2026-0001", published=recent(2), modified=recent(2), v31=9.8)],
             kev_cves=["CVE-2019-9999"])
        risk.assess(con)
        r = con.execute("SELECT tier, rank, watchlists FROM risk_assessments WHERE cve_id='CVE-2019-9999'").fetchone()
        self.assertEqual((r[0], r[1], r[2]), (1, 1, '["C"]'))

    def test_retention_prunes_only_untracked_low_cvss(self):
        con = memdb()
        seed(con, [nvd_item("CVE-2026-0001", published=recent(60), modified=recent(1), v31=5.0),
                   nvd_item("CVE-2026-0002", published=recent(60), modified=recent(1), v31=9.8),
                   nvd_item("CVE-2026-0003", published=recent(5), modified=recent(1), v31=5.0)])
        res = risk.assess(con)
        left = {r[0] for r in con.execute("SELECT cve_id FROM vulnerabilities")}
        self.assertEqual(res["pruned_cves"], 1)
        self.assertEqual(left, {"CVE-2026-0002", "CVE-2026-0003"})

    def test_snapshot_retention_keeps_last_per_day(self):
        con = memdb()
        seed(con, [nvd_item("CVE-2026-0001", published=recent(2), modified=recent(2), v31=9.8)])
        # noon KST (03:00 UTC), so the two runs 30 minutes apart always fall on the same KST day
        old = (datetime.now(timezone.utc) - timedelta(days=10)).replace(hour=3, minute=0, second=0, microsecond=0)
        a1 = risk.assess(con, now=old)["assessment_id"]
        a2 = risk.assess(con, now=old + timedelta(minutes=30))["assessment_id"]
        risk.assess(con)
        has = lambda a: con.execute("SELECT COUNT(*) FROM risk_assessments WHERE assessment_id=?", (a,)).fetchone()[0]
        self.assertEqual(has(a1), 0)      # older than 7 days and not the day's last run
        self.assertEqual(has(a2), 1)
        self.assertEqual(con.execute("SELECT COUNT(*) FROM risk_runs").fetchone()[0], 3)   # run history kept
        self.assertEqual(con.execute("SELECT COUNT(*) FROM vulnerability_changes "
                                     "WHERE change_type='unchanged'").fetchone()[0], 0)
        self.assertEqual(con.execute("SELECT COUNT(*) FROM risk_assessments WHERE assessment_id=? "
                                     "AND reasons != '[]'", (a2,)).fetchone()[0], 0)   # old reasons compacted

    def test_weekly_thinning_after_daily_window(self):
        con = memdb()
        seed(con, [nvd_item("CVE-2026-0001", published=recent(2), modified=recent(2), v31=9.8)])
        base = datetime(2026, 6, 1, 3, 0, tzinfo=timezone.utc)          # a Monday, >90 days old
        ids = [risk.assess(con, now=base + timedelta(days=d))["assessment_id"] for d in range(7)]
        risk.assess(con)
        kept = [a for a in ids if con.execute("SELECT 1 FROM risk_assessments WHERE assessment_id=?", (a,)).fetchone()]
        self.assertEqual(kept, [ids[-1]])   # one per ISO week (the week's last run)


class NvdKevTests(unittest.TestCase):
    def test_haskev_full_then_gap_fill(self):
        con = memdb()
        run_collector(con, "kev", "auto", "b", lambda r: kev.collect(
            con, client(Router({"raw": kev_doc(["CVE-2019-0001", "CVE-2019-0002"])})), r))
        router = Router({"hasKev&": nvd_page([nvd_item("CVE-2019-0001", published="2019-03-01T00:00:00.000",
                                                       modified="2026-01-01T00:00:00.000", v31=9.8)], 1),
                         "cveId=CVE-2019-0002": nvd_page([], 0)})
        s1, rec = run_collector(con, "nvd_kev", "auto", "b", lambda r: nvd.collect_kev_details(
            con, client(router), r, sleep=lambda s: None))
        self.assertEqual(s1, "success")
        self.assertIn("hasKev&startIndex=0", router.calls[0])     # bare flag, as NVD expects
        s2, rec = run_collector(con, "nvd_kev", "auto", "b", lambda r: nvd.collect_kev_details(
            con, client(router), r, sleep=lambda s: None))
        self.assertEqual(s2, "success")
        self.assertIn("cveId=CVE-2019-0002", router.calls[-1])


class DbCheckTests(unittest.TestCase):
    def test_refuses_shrunk_append_only_table(self):
        with tempfile.TemporaryDirectory() as d:
            old, new = Path(d) / "old.db", Path(d) / "new.db"
            for p, n in ((old, 3), (new, 1)):
                c = db.connect(p)
                for i in range(n):
                    run_collector(c, "kev", "auto", "b", lambda r: "skipped")
                c.close()
            import os
            os.environ["CIP_DB_PATH"] = str(new)
            try:
                self.assertEqual(cli(["dbcheck", "--baseline", str(old)]), 1)
                os.environ["CIP_DB_PATH"] = str(old)
                self.assertEqual(cli(["dbcheck", "--baseline", str(new)]), 0)
            finally:
                del os.environ["CIP_DB_PATH"]


if __name__ == "__main__":
    unittest.main()
