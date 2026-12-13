import json
import unittest
from datetime import datetime, timedelta, timezone

from cip import intel
from cip.collectors import news
from cip.runs import run_collector
from tests.helpers import Router, client, memdb

NOW = datetime(2026, 12, 13, 3, 0, tzinfo=timezone.utc)


def rss(items, decl=True):
    body = "".join(
        f"<item><title><![CDATA[{t}]]></title><link>{l}</link><description><![CDATA[{d}]]></description>"
        f"<pubDate>{p}</pubDate></item>" for t, l, d, p in items)
    head = '<?xml version="1.0" encoding="UTF-8"?>' if decl else "\r\n\r\n"
    return f"{head}<rss version=\"2.0\"><channel><title>x</title>{body}</channel></rss>".encode()


def atom(entries):
    body = "".join(f'<entry><title>{t}</title><link rel="alternate" href="{l}"/><summary>{d}</summary>'
                   f"<published>{p}</published></entry>" for t, l, d, p in entries)
    return f'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">{body}</feed>'.encode()


def cfg(*sources, stale=14, disc=180):
    return {"version": "t", "stale_days": stale, "discontinued_days": disc, "max_items_per_feed": 100,
            "sources": [dict({"kind": "media", "lang": "en", "region": "global", "required": True}, **s)
                        for s in sources]}


RFC = "Sat, 12 Dec 2026 10:00:00 +0000"


class ParseTests(unittest.TestCase):
    def test_rss_atom_and_kisa_formats(self):
        items = intel.parse_feed(rss([("A &amp; B", "https://e.com/a?utm_source=x&amp;id=1", "<p>sum</p>", RFC)]))
        self.assertEqual((items[0].title, items[0].published_at.isoformat()), ("A &amp; B", "2026-12-12T10:00:00+00:00"))
        self.assertEqual(intel.canonical_url(items[0].url), "https://e.com/a?id=1")      # tracking param dropped
        a = intel.parse_feed(atom([("T", "https://e.com/t", "s", "2026-12-11T22:35:08Z")]))
        self.assertEqual(a[0].url, "https://e.com/t")
        # KISA: leading blank lines, no XML declaration, CDATA with spaces, date-only -> 00:00 KST
        k = intel.parse_feed(rss([(" 피싱 주의 ", " https://www.boho.or.kr/x ", "", " 2026-12-12 ")], decl=False), "+09:00")
        self.assertEqual(k[0].published_at.isoformat(), "2026-12-11T15:00:00+00:00")
        self.assertTrue(k[0].tz_assumed)
        self.assertEqual(intel.canonical_url(k[0].url), "https://www.boho.or.kr/x")

    def test_unsafe_or_wrong_documents_refused(self):
        bomb = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><rss><channel></channel></rss>'
        with self.assertRaises(intel.FeedError):
            intel.parse_feed(bomb)
        with self.assertRaises(intel.FeedError):
            intel.parse_feed(b"<!doctype html><html><body>not a feed</body></html>")
        with self.assertRaises(intel.FeedError):
            intel.parse_feed(b"<rss><channel><item>")

    def test_text_cleaning_defang_and_truncation(self):
        self.assertEqual(intel.clean_text("<b>Hi</b>&amp;amp; there", 50), "Hi & there")
        self.assertEqual(intel.defang("visit https://evil.example.com/login now"),
                         "visit hxxps://evil[.]example[.]com/login now")
        long = intel.clean_text("word " * 200, intel.SUMMARY_MAX)
        self.assertLessEqual(len(long), intel.SUMMARY_MAX + 1)
        self.assertTrue(long.endswith("…"))
        self.assertIsNone(intel.canonical_url("javascript:alert(1)"))

    def test_dates(self):
        self.assertEqual(intel.parse_date("2026-12-13 11:49:52", "+09:00")[0].isoformat(), "2026-12-13T02:49:52+00:00")
        self.assertEqual(intel.parse_date("03 Dec 2026 11:13:24", "+00:00")[0].isoformat(), "2026-12-03T11:13:24+00:00")
        self.assertEqual(intel.parse_date("Sun, 13 Dec 2026 11:44:43 +0530")[0].isoformat(), "2026-12-13T06:14:43+00:00")
        self.assertEqual(intel.parse_date("garbage"), (None, False))


class ClassifyTests(unittest.TestCase):
    def test_incident_human_services_cves(self):
        c = intel.classify("Ransomware gang claims data breach at Acme, CVE-2026-1234 exploited",
                           "Attackers used phishing emails impersonating Microsoft 365 login pages.", "global")
        self.assertIn("ransomware", c.incident_types)
        self.assertIn("data_breach", c.incident_types)
        self.assertIn("phishing", c.human_types)
        self.assertIn("Microsoft 365", c.services)
        self.assertEqual(c.cves, ["CVE-2026-1234"])
        self.assertTrue(c.attacker_claim)
        k = intel.classify("텔레그램 Mini App 악용 계정탈취 피싱 주의 권고", "", "kr")
        self.assertIn("phishing", k.human_types)
        self.assertIn("account_takeover", k.human_types)
        self.assertIn("Telegram", k.services)
        self.assertTrue(k.korea)

    def test_patch_news_is_not_an_incident(self):
        c = intel.classify("Citrix Patches Six Critical NetScaler Flaws That Could Allow RCE", "", "global")
        self.assertEqual((c.incident_types, c.human_types), ([], []))

    def test_no_substring_false_positives(self):
        c = intel.classify("Supercharged ICSE conference talks about phishingless design", "", "global")
        self.assertNotIn("regulation", c.incident_types)   # 'charged' inside 'Supercharged'
        self.assertNotIn("ics", c.incident_types)          # 'ICS' inside 'ICSE'
        k = intel.classify("레드햇, 리더 선정", "시장조사기관 포레스터 리서치가 발표한 보고서", "kr")
        self.assertEqual(k.human_types, [])                # '사기' inside '조사기관' (real-data regression)


class SameEventTests(unittest.TestCase):
    def same(self, a, b, ca=(), cb=()):
        return intel.same_event(intel.tokens(a), set(ca), intel.tokens(b), set(cb))

    def test_rules(self):
        self.assertTrue(self.same("GitHub says hackers breached 4,300 internal repos in May incident",
                                  "GitHub Confirms Enterprise Customer Data Exposure in Breach of About 4,300 Internal Repositories"))
        self.assertTrue(self.same("Vendor fixes bug", "Other headline", ["CVE-2026-1"], ["CVE-2026-1"]))
        # Regression (real data): generic exploitation vocabulary must not merge different products.
        self.assertFalse(self.same("Critical Fortinet Flaw Allowing Unauthenticated Code Execution Under Active Exploitation",
                                   "Critical Microsoft 'NemesIIS' Flaw Under Active Exploitation"))
        self.assertFalse(self.same("Microsoft Patch Tuesday 2026 review", "Apple security update 2026 review"))


class CollectTests(unittest.TestCase):
    def run_news(self, con, routes, c):
        http = client(Router(routes), allowed_hosts=news.feed_hosts(c), max_attempts=1)
        return run_collector(con, "news", "auto", "b", lambda rec: news.collect(con, http, rec, c, now=NOW))

    def test_partial_failure_stale_and_discontinued(self):
        con = memdb()
        c = cfg({"id": "good", "name": "Good", "url": "https://good.test/feed"},
                {"id": "dead", "name": "Dead", "url": "https://dead.test/feed"},
                {"id": "old", "name": "Old", "url": "https://old.test/feed"},
                {"id": "slow", "name": "Slow", "url": "https://slow.test/feed"})
        old = (NOW - timedelta(days=300)).strftime("%a, %d %b %Y %H:%M:%S +0000")
        slow = (NOW - timedelta(days=20)).strftime("%a, %d %b %Y %H:%M:%S +0000")
        status, rec = self.run_news(con, {
            "good.test": rss([("Hackers breach Acme, steal data", "https://good.test/1", "s", RFC)]),
            "dead.test": (404, b"nope"),
            "old.test": rss([("Ransomware hits Foo", "https://old.test/1", "", old)]),
            "slow.test": rss([("Something", "https://slow.test/1", "", slow)])}, c)
        self.assertEqual(status, "partial")
        st = {r[0]: r[1] for r in con.execute("SELECT feed_id, status FROM feed_status")}
        self.assertEqual(st, {"good": "ok", "dead": "unreachable", "old": "discontinued", "slow": "stale"})
        err = con.execute("SELECT http_status FROM collection_errors WHERE source_id='news'").fetchone()
        self.assertEqual(err[0], 404)                       # the real status, not an invented one

    def test_dedupe_update_cluster_and_rerun_stability(self):
        con = memdb()
        c = cfg({"id": "a", "name": "A", "url": "https://a.test/feed"},
                {"id": "b", "name": "B", "url": "https://b.test/feed"},
                {"id": "k", "name": "KISA", "url": "https://k.test/feed", "kind": "agency", "lang": "ko",
                 "region": "kr", "naive_tz": "+09:00"})
        feeds = {"a.test": rss([("GitHub says hackers breached 4,300 internal repos", "https://a.test/1", "", RFC),
                                ("GitHub says hackers breached 4,300 internal repos", "https://a.test/1?utm_medium=x", "", RFC)]),
                 "b.test": rss([("GitHub Confirms Customer Data Stolen in Cyberattack on internal repos", "https://b.test/9", "", RFC)]),
                 "k.test": rss([("텔레그램 계정탈취 피싱 주의 권고", "https://k.test/1", "", "2026-12-12")])}
        status, rec = self.run_news(con, feeds, c)
        self.assertEqual(status, "success")
        self.assertEqual(rec.stats.duplicate_count, 1)          # same canonical URL twice
        clusters = con.execute("SELECT * FROM news_clusters ORDER BY article_count DESC").fetchall()
        self.assertEqual(len(clusters), 2)
        top = clusters[0]
        self.assertEqual((top["article_count"], top["source_count"], top["is_incident"]), (2, 2, 1))
        kisa = clusters[1]
        self.assertEqual((kisa["is_human"], kisa["importance"], kisa["verification"]), (1, "주요", "관계기관 공지"))
        # Rerun with identical feeds -> nothing new, nothing re-clustered.
        status2, rec2 = self.run_news(con, feeds, c)
        self.assertEqual((status2, rec2.stats.written_count), ("no_change", 0))
        # Publisher edits a title -> counted as updated, stays in its event.
        feeds["b.test"] = rss([("GitHub Confirms Customer Data Stolen in Cyberattack on internal repos (updated)",
                                "https://b.test/9", "", RFC)])
        status3, rec3 = self.run_news(con, feeds, c)
        self.assertEqual(rec3.stats.written_count, 1)
        row = con.execute("SELECT updated_at, cluster_id FROM news_articles WHERE url='https://b.test/9'").fetchone()
        self.assertIsNotNone(row[0])
        self.assertEqual(row[1], top["cluster_id"])

    def test_rules_change_rebuilds_deterministically(self):
        con = memdb()
        c = cfg({"id": "a", "name": "A", "url": "https://a.test/feed"})
        feeds = {"a.test": rss([("Ransomware hits Acme hospital", "https://a.test/1", "", RFC)])}
        self.run_news(con, feeds, c)
        before = [tuple(r) for r in con.execute("SELECT cluster_id, title FROM news_clusters")]
        con.execute("UPDATE news_articles SET taxonomy_version='old', incident_types='[]'")
        self.run_news(con, feeds, c)
        after = [tuple(r) for r in con.execute("SELECT cluster_id, title FROM news_clusters")]
        self.assertEqual(before, after)                     # same ids, same events
        self.assertIn("ransomware", json.loads(con.execute("SELECT incident_types FROM news_articles").fetchone()[0]))

    def test_redirect_to_unlisted_host_is_an_error_not_followed(self):
        con = memdb()
        c = cfg({"id": "a", "name": "A", "url": "https://a.test/feed"})
        status, _ = self.run_news(con, {"a.test": (200, b"<html>moved</html>")}, c)
        self.assertEqual(status, "failed")
        self.assertEqual(con.execute("SELECT status FROM feed_status").fetchone()[0], "error")


if __name__ == "__main__":
    unittest.main()
