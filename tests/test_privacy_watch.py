import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cip import db, site
from cip.collectors import privacy_watch as pw
from cip.http import HttpClient
from cip.runs import run_collector
from tests.helpers import PUBLIC, Router

CFG = pw.load_config()
NOW = datetime(2026, 12, 19, 13, 0, tzinfo=timezone.utc)


def rss(items):
    body = "".join(f"<item><title>{t}</title><link>{u}</link><pubDate>{d}</pubDate></item>" for t, u, d in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>{body}</channel></rss>'.encode()


NEWS = rss([("동성제약, 개인정보 유출... 랜섬웨어 감염 확인", "https://www.boannews.com/news/articleView.html?idxno=1",
             "Fri, 18 Dec 2026 06:00:00 +0000"),
            ("개인정보위, 쿠팡에 과징금 부과", "https://www.boannews.com/news/articleView.html?idxno=2", "Fri, 18 Dec 2026 07:00:00 +0000"),
            ("신제품 출시 행사", "https://www.boannews.com/news/articleView.html?idxno=3", "Fri, 18 Dec 2026 08:00:00 +0000")])
EDPB = rss([("Polish DPA fines courier company EUR 2 728 232 for GDPR breach", "https://www.edpb.europa.eu/news/a_en",
             "Thu, 17 Dec 2026 10:00:00 +0000"),
            ("End of year message from EDPB Chair", "https://www.edpb.europa.eu/news/b_en", "Fri, 18 Dec 2026 10:00:00 +0000")])
PPC = """<ul class="news-list"><li><time datetime=" 2026-12-16 " class="news-date">令和8年12月16日</time>
<div class="news-text"><a href="/news/press/2026/261216_houdou">パーク24株式会社に対する個人情報の保護に関する法律に基づく行政上の対応について</a></div></li></ul>"""
ONE = {**CFG, "sources": [
    {"id": "boannews", "name": "보안뉴스", "kind": "rss", "url": "https://www.boannews.com/rss/allArticle.xml", "jurisdiction": "KR",
     "lang": "ko", "filter": "privacy_legal", "home": "h", "official": False},
    {"id": "edpb", "name": "EDPB", "kind": "rss", "url": "https://www.edpb.europa.eu/feed/news_en", "jurisdiction": "EU",
     "lang": "en", "filter": "all", "home": "h", "official": True},
    {"id": "ppc_jp", "name": "PPC", "kind": "ppc_html", "url": "https://www.ppc.go.jp/news/press/", "jurisdiction": "JP",
     "lang": "ja", "filter": "all", "home": "h", "official": True}]}


def run(con, routes):
    http = HttpClient(user_agent="t", opener=Router(routes), resolver=PUBLIC, sleep=lambda s: None, max_attempts=1,
                      allowed_hosts=pw.source_hosts(ONE))
    return run_collector(con, "privacy_watch", "auto", "b", lambda rec: pw.collect(con, http, rec, ONE, now=NOW))


class RuleTests(unittest.TestCase):
    def test_filter_modes(self):
        self.assertTrue(pw.relevant("아무 제목", "all", CFG))
        self.assertTrue(pw.relevant("개인정보 유출 사고 발생", "privacy", CFG))
        self.assertFalse(pw.relevant("개인정보 유출 사고 발생", "privacy_legal", CFG))   # no legal term
        self.assertTrue(pw.relevant("개인정보위, 쿠팡에 과징금 부과", "privacy_legal", CFG))
        self.assertTrue(pw.relevant("SEC charges company over misleading cybersecurity disclosures", "privacy", CFG))
        self.assertFalse(pw.relevant("Court defines the border of the river", "privacy", CFG))  # "define" is not "fine"

    def test_short_terms_need_word_boundaries(self):
        self.assertFalse(pw._has("Second quarter results", ["SEC"]))
        self.assertTrue(pw._has("SEC fines broker", ["SEC"]))
        self.assertTrue(pw._has("Company fined for leak", ["fine"]))             # inflected form still counts

    def test_jurisdiction_title_beats_source_default(self):
        self.assertEqual(pw.jurisdiction_of("美 FTC, 아동 개인정보 위반 기업에 벌금", "KR", CFG), "US")
        self.assertEqual(pw.jurisdiction_of("개인정보위, 과징금 부과", "KR", CFG), "KR")
        self.assertEqual(pw.jurisdiction_of("Vietnam data law explained", "GLOBAL", CFG), "OTHER")
        self.assertEqual(pw.jurisdiction_of("A view from Brussels: AI Act", "GLOBAL", CFG), "EU")

    def test_categories_multi_label_and_other(self):
        self.assertEqual(pw.categories_of("Polish DPA fines courier company for GDPR breach", CFG), ["sanction", "incident"])
        self.assertEqual(pw.categories_of("대법원 개인정보 손해배상 판결", CFG)[0], "ruling")
        self.assertEqual(pw.categories_of("End of year message", CFG), ["other"])


class ParserTests(unittest.TestCase):
    def test_ppc_list(self):
        rows = pw.parse_ppc(PPC)
        self.assertEqual(rows[0]["url"], "https://www.ppc.go.jp/news/press/2026/261216_houdou")
        self.assertEqual(rows[0]["published"].isoformat(), "2026-12-15T15:00:00+00:00")   # 12-16 JST

    def test_scourt_list(self):
        t = ("<td class=\"tit\"><a href='/portal/news/NewsViewAction.work?pageIndex=1&seqnum=10388&gubun=4&searchOption=&searchWord='>"
             "대법원 2026. 12. 14. 선고 중요판결 요지</a></td><td>법원도서관</td><td> 2026-12-16 </td>")
        rows = pw.parse_scourt(t)
        self.assertEqual(rows[0]["url"], "https://www.scourt.go.kr/portal/news/NewsViewAction.work?seqnum=10388&gubun=4")
        self.assertEqual(rows[0]["title"], "대법원 2026. 12. 14. 선고 중요판결 요지")

    def test_fss_list(self):
        t = ('<td class="title"><a href="/fss/bbs/B0000188/view.do?nttId=250554&menuNo=200218&pageIndex=1">’26년도 금융정보보호협의회 '
             '정기총회 개최</a></td>\n<td>IT감독국</td>\n<td> 2026-12-18 </td>')
        self.assertEqual(pw.parse_fss(t)[0]["url"], "https://www.fss.or.kr/fss/bbs/B0000188/view.do?nttId=250554&menuNo=200218")

    def test_scotus_list_and_term(self):
        t = ("<tr><td style=\"text-align: center;\">73</td><td style=\"text-align: center;\">9/25/26</td>"
             "<td style=\"text-align: center;\">26A388</td><td><a href='/opinions/25pdf/609us2r73_k5fm.pdf' target='_blank' "
             "title=\"x\">People v. Onder</a></td></tr>")
        r = pw.parse_scotus(t)[0]
        self.assertEqual(r["url"], "https://www.supremecourt.gov/opinions/25pdf/609us2r73_k5fm.pdf")
        s = {"kind": "scotus_html", "url": "https://www.supremecourt.gov/opinions/slipopinion/25"}
        self.assertEqual(pw.source_urls(s, datetime(2026, 12, 1, tzinfo=timezone.utc))[0][-2:], "26")
        self.assertEqual(pw.source_urls(s, datetime(2026, 6, 1, tzinfo=timezone.utc))[0][-2:], "25")

    def test_changed_structure_is_an_error_not_empty(self):
        with self.assertRaises(pw.SourceError):
            pw.parse_ppc('<a href="/news/press/2026/x">changed</a>')


class ConfigTests(unittest.TestCase):
    def test_sources_and_exclusions_are_documented(self):
        ids = [s["id"] for s in CFG["sources"]]
        self.assertEqual(len(ids), len(set(ids)))
        for s in CFG["sources"]:
            self.assertTrue(s["url"].startswith("https://"), s["id"])
            self.assertIn(s["filter"], CFG["filter_modes"])
            self.assertIn(s["jurisdiction"], {"KR", "US", "EU", "JP", "GLOBAL"})
        hosts = {s["url"].split("/")[2] for s in CFG["sources"]}
        for x in CFG["excluded_sources"]:
            self.assertTrue(x["reason"])
            self.assertNotIn(x["url"].split("/")[2], hosts)                   # an excluded site is never fetched
        for blocked in ("www.ccourt.go.kr", "gdprhub.eu"):                    # robots.txt Disallow: /
            self.assertIn(blocked, {x["url"].split("/")[2] for x in CFG["excluded_sources"]})


class CollectTests(unittest.TestCase):
    def test_filters_classifies_and_builds_daily_issues(self):
        con = db.connect(":memory:")
        status, _ = run(con, {"boannews.com": NEWS, "edpb.europa.eu": (503, b""), "ppc.go.jp": PPC.encode()})
        self.assertEqual(status, "partial")
        status, _ = run(con, {"boannews.com": NEWS, "edpb.europa.eu": EDPB, "ppc.go.jp": PPC.encode()})
        self.assertEqual(status, "success")
        titles = [r[0] for r in con.execute("SELECT title FROM priv_items")]
        self.assertNotIn("신제품 출시 행사", titles)                               # off-topic media item dropped
        self.assertNotIn("동성제약, 개인정보 유출... 랜섬웨어 감염 확인", titles)  # privacy term but no legal term
        self.assertIn("개인정보위, 쿠팡에 과징금 부과", titles)
        idx, days = site.privacy_bundle(con, now=NOW)
        self.assertEqual(idx["issues"][0]["date"], "2026-12-19")                  # today's issue exists even if empty
        d = days["d-2026-12-17"]
        it = next(x for x in d["items"] if x["lang"] == "en")
        self.assertEqual(it["jurisdiction"], "EU")
        self.assertTrue(it["translateUrl"].startswith("https://translate.google.com/translate?sl=auto&tl=ko&u=https%3A%2F%2F"))
        kr = next(x for x in days["d-2026-12-18"]["items"] if x["lang"] == "ko")
        self.assertIsNone(kr["translateUrl"])                                    # Korean items need no translation
        self.assertTrue(idx["meta"]["excluded"])


class AnalysisNoteTests(unittest.TestCase):
    """config/privacy_analysis/*.json: Claude-written notes carry author, date, limits and https evidence."""

    def test_notes_are_labelled_and_sourced(self):
        files = sorted((Path(__file__).resolve().parent.parent / "config" / "privacy_analysis").glob("*.json"))
        self.assertTrue(files)
        keys = {j["key"] for j in CFG["jurisdictions"]}
        for f in files:
            a = json.loads(f.read_text(encoding="utf-8"))
            self.assertEqual(f.stem, a["date"])
            self.assertTrue(a["author"] and a["writtenKst"] and a["limits"] and a["method"] and a["headline"])
            self.assertTrue({r["key"] for r in a["regions"]} <= keys)
            self.assertEqual([i["key"] for i in a["insights"]], ["top", "ciso"])
            for blk in a["regions"] + a["insights"]:
                for p in blk["points"]:
                    self.assertTrue(p["text"])
                    for u in p.get("evidence", []):
                        self.assertTrue(u.startswith("https://"), u)
            for t in a.get("translations", []):
                self.assertTrue(t["url"].startswith("https://") and t["ko"])


if __name__ == "__main__":
    unittest.main()
