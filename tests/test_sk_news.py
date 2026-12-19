import json
import unittest
from datetime import datetime, timezone

from cip import db, site
from cip.collectors import sk_news
from cip.http import HttpClient
from cip.runs import run_collector
from tests.helpers import PUBLIC, Router

CFG = sk_news.load_config()
SKN_HTML = """<li class="swiper-slide"><a href="/pr/news-room/AyJ7cLdOSn1wRuBm" target="_self">
<div class="slide-head"><p class="cate"> SK인텔릭스 </p><h3 class="tit">SK인텔릭스, ‘나무엑스’ AI 기술 고도화</h3></div>
<div class="slide-foot"><span class="date">2026.12.17</span></div></a></li>
<li><a href="/pr/news-room/C42otWHdgIOvQrCH"><p class="cate"> 엔코아 </p><h3 class="tit">인크로스, 에이전시 어워즈 수상</h3>
<span>2026.12.18</span></a></li>"""


def rss(items):
    body = "".join(f"<item><title>{t}</title><link>{u}</link><pubDate>{d}</pubDate></item>" for t, u, d in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>{body}</channel></rss>'.encode()


MEDIA = rss([("SK네트웍스, 지분 1천280억원에 취득", "https://www.yna.co.kr/view/A1", "Fri, 18 Dec 2026 06:41:38 +0000"),
             ("삼성전자, D램 1위 탈환 전망", "https://www.yna.co.kr/view/A2", "Fri, 18 Dec 2026 06:00:00 +0000"),
             ("SKC 신소재 공장 착공", "https://www.yna.co.kr/view/A3", "Thu, 17 Dec 2026 01:00:00 +0000")])
SKT = rss([("에이닷 서비스 출시", "https://news.sktelecom.com/1", "Mon, 14 Dec 2026 05:02:26 +0000"),
           ("에이닷 서비스 출시", "https://news.sktelecom.com/2", "Mon, 14 Dec 2026 05:00:06 +0000")])
ONE = {"sources": [
    {"id": "sknetworks", "name": "SK네트웍스 뉴스룸", "kind": "sknetworks_html", "official": True, "filter": False,
     "url": "https://www.sknetworks.com/pr/news-room", "home": "h"},
    {"id": "sktelecom", "name": "SK텔레콤 뉴스룸", "kind": "rss", "official": True, "filter": False,
     "url": "https://news.sktelecom.com/feed", "home": "h", "default_company": "skt"},
    {"id": "yna_economy", "name": "연합뉴스 경제", "kind": "rss", "official": False, "filter": True,
     "url": "https://www.yna.co.kr/rss/economy.xml", "home": "h"}],
    "companies": CFG["companies"], "topics": CFG["topics"], "perspectives": CFG["perspectives"]}
NOW = datetime(2026, 12, 19, 13, 0, tzinfo=timezone.utc)


def run(con, routes):
    http = HttpClient(user_agent="t", opener=Router(routes), resolver=PUBLIC, sleep=lambda s: None, max_attempts=1,
                      allowed_hosts=sk_news.source_hosts(ONE))
    return run_collector(con, "sk_news", "auto", "b", lambda rec: sk_news.collect(con, http, rec, ONE, now=NOW))


class ClassifyTests(unittest.TestCase):
    def test_company_rules(self):
        self.assertEqual(sk_news.companies_in("SK네트웍스서비스, 서버 수주", CFG), ["sknetworks"])
        self.assertEqual(sk_news.companies_in("SKT, 요금제 출시", CFG), ["skt"])
        self.assertEqual(sk_news.companies_in("SKTelecom 아님 SKTX", CFG), [])     # short alias needs a boundary
        self.assertEqual(sk_news.companies_in("삼성전자 실적", CFG), [])

    def test_topic_rules_multi_label_and_other(self):
        self.assertEqual(sk_news.topics_in("SK하이닉스, 탄소제거 업무협약", CFG), ["partner", "esg"])
        self.assertEqual(sk_news.topics_in("SK하이닉스 용인팹", CFG), ["other"])

    def test_sknetworks_list_uses_title_company_before_category(self):
        rows = sk_news.parse_sknetworks(SKN_HTML)
        self.assertEqual([r["url"][-16:] for r in rows], ["AyJ7cLdOSn1wRuBm", "C42otWHdgIOvQrCH"])
        self.assertEqual(rows[0]["published"].isoformat(), "2026-12-16T15:00:00+00:00")   # 12-17 KST
        with self.assertRaises(sk_news.SourceError):
            sk_news.parse_sknetworks('<a href="/pr/news-room/abcdefghij">no title</a>')

    def test_hankyung_free_list_takes_date_from_article_id(self):
        html = ('<ul class="news-list"><li><h3 class="news-tit"><a href="https://marketinsight.hankyung.com/article/'
                '202612188381r">SK이노, 인천석화 지분 매각</a></h3><p class="lead">본문 요약</p></li></ul>')
        r = sk_news.parse_hankyung(html)
        self.assertEqual(len(r), 1)
        self.assertEqual(r[0]["url"], "https://marketinsight.hankyung.com/article/202612188381r")
        self.assertEqual(r[0]["published"], datetime(2026, 12, 17, 15, 0, tzinfo=timezone.utc))  # 12-18 00:00 KST
        with self.assertRaises(sk_news.SourceError):
            sk_news.parse_hankyung('<a href="/article/123">x</a>')

    def test_edaily_list_pairs_title_with_its_date_and_time(self):
        html = ('<h4><a href="/News/Read?newsId=0111"><span class=""></span>SK스퀘어 지분 매각</a></h4>'
                '<span><a href="/News/Read?newsId=0111">요약</a></span><ul class="date_area"><li>기자</li>'
                '<li>2026.12.18</li><li>오후 01:05</li></ul>'
                '<a href="/News/Read?newsId=0222">다른 기사</a><ul><li>2026.12.17</li></ul>')
        r = sk_news.parse_edaily(html)
        self.assertEqual([x["url"][-4:] for x in r], ["0111", "0222"])
        self.assertEqual(r[0]["title"], "SK스퀘어 지분 매각")
        self.assertEqual(r[0]["published"], datetime(2026, 12, 18, 4, 5, tzinfo=timezone.utc))   # 13:05 KST
        self.assertEqual(r[1]["published"], datetime(2026, 12, 16, 15, 0, tzinfo=timezone.utc))

    def test_english_newsroom_aliases(self):
        cfg = sk_news.load_config()
        self.assertEqual(sk_news.companies_in("SK hynix Wins Major Honor at GSA Awards", cfg), ["skhynix"])
        self.assertIn("award", sk_news.topics_in("SK hynix Wins Major Honor at GSA Awards", cfg))

    def test_config_excludes_robots_disallowed_sites(self):
        cfg = sk_news.load_config()
        hosts = sk_news.source_hosts(cfg)
        for h in ("www.thebell.co.kr", "dealsiteplus.co.kr", "news.skhynix.co.kr"):
            self.assertNotIn(h, hosts)
        self.assertEqual({x["url"] for x in cfg["excluded_sources"]} >= {"https://www.thebell.co.kr/",
                         "https://dealsiteplus.co.kr/"}, True)

    def test_ceoscore_and_sk_group_lists(self):
        ceo = ('<p class="title"> <a href="/page/view/2026121810514977257">SK스퀘어, 자회사 매각</a> </p>'
               '<p class="title"><a href="/page/view/2026121810514977257">SK스퀘어, 자회사 매각</a></p>')
        r = sk_news.parse_ceoscore(ceo)
        self.assertEqual(len(r), 1)
        self.assertEqual(r[0]["published"], datetime(2026, 12, 18, 1, 51, tzinfo=timezone.utc))   # 10:51 KST
        skg = ('<dl><dd class="tbl_cate" title="계열사  : SK">SK</dd><dd class="tbl_date only_mobile" '
               'title="등록일 : 2026.12.03">2026.12.03</dd><dd class="tbl_title"><a href="javascript:;" '
               'onclick="goView(1786)" title="SK그룹, 2027년 조직 개편 및 임원 인사 시행">x</a></dd></dl>')
        r = sk_news.parse_skgroup(skg)
        self.assertEqual(r[0]["url"], "https://www.sk.co.kr/ko/media/news_view.jsp?idx=1786")
        self.assertEqual(r[0]["title"], "SK그룹, 2027년 조직 개편 및 임원 인사 시행")

    def test_perspective_rules(self):
        cfg = sk_news.load_config()
        self.assertEqual(sk_news.perspectives_in("SK그룹, 2027년 조직 개편 및 임원 인사 시행", cfg), ["org"])
        self.assertIn("security", sk_news.perspectives_in("SKT 유심 해킹 과징금", cfg))
        self.assertEqual(set(sk_news.perspectives_in("SK스퀘어, FSK L&S 지분 768억원에 매각", cfg)),
                         {"strategy", "finance"})
        self.assertEqual(sk_news.perspectives_in("SK, 취약계층에 김치 전달", cfg), [])


class CollectTests(unittest.TestCase):
    def test_filters_media_dedupes_and_is_partial_on_failure(self):
        con = db.connect(":memory:")
        status, rec = run(con, {"sknetworks.com": SKN_HTML.encode(), "sktelecom.com": SKT, "yna.co.kr": (503, b"")})
        self.assertEqual(status, "partial")
        status, rec = run(con, {"sknetworks.com": SKN_HTML.encode(), "sktelecom.com": SKT, "yna.co.kr": MEDIA})
        self.assertEqual(status, "success")
        titles = [r[0] for r in con.execute("SELECT title FROM sk_items ORDER BY title")]
        self.assertNotIn("삼성전자, D램 1위 탈환 전망", titles)                 # media item not about SK dropped
        self.assertEqual(titles.count("에이닷 서비스 출시"), 1)                 # same release posted twice
        enc = con.execute("SELECT companies FROM sk_items WHERE title LIKE '인크로스%'").fetchone()[0]
        self.assertEqual(json.loads(enc), ["incross"])                          # title wins over wrong category
        skt = con.execute("SELECT companies FROM sk_items WHERE source_id='sktelecom'").fetchone()[0]
        self.assertEqual(json.loads(skt), ["skt"])                              # official feed default company

    def test_site_builds_weekly_digests_and_keeps_archive(self):
        con = db.connect(":memory:")
        run(con, {"sknetworks.com": SKN_HTML.encode(), "sktelecom.com": SKT, "yna.co.kr": MEDIA})
        idx, payloads = site.strategic_bundle(con)
        ids = [x["id"] for x in idx["issues"]]
        self.assertIn("w-2026-12-19", ids)                                      # Sun 12-13 .. Sat 12-19
        self.assertIn("a-2026-12-12", ids)                                      # VOL. 001 archive stays
        w = payloads["w-2026-12-19"]
        self.assertEqual(w["period"], "2026-12-13 ~ 2026-12-19")
        self.assertEqual(w["total"], 5)
        self.assertTrue(w["coverage"].startswith("부분 수집"))                  # collection started inside the week
        self.assertIsNone(w["previousTotal"])
        self.assertEqual(payloads["a-2026-12-12"]["kind"], "archive")


if __name__ == "__main__":
    unittest.main()


class AnalysisNoteTests(unittest.TestCase):
    """config/sk_analysis/*.json: Claude-written notes must carry author, date, limits and https evidence."""

    def test_notes_are_labelled_and_sourced(self):
        from pathlib import Path
        files = sorted((Path(__file__).resolve().parent.parent / "config" / "sk_analysis").glob("*.json"))
        self.assertTrue(files)
        for f in files:
            a = json.loads(f.read_text(encoding="utf-8"))
            self.assertEqual(f.stem, a["week"])
            self.assertTrue(a["author"] and a["writtenKst"] and a["limits"] and a["method"])
            self.assertEqual({s["key"] for s in a["sections"]}, {"strategy", "org", "finance", "ai", "security"})
            self.assertEqual([i["key"] for i in a["insights"]], ["top", "ciso"])
            for blk in [g for s in a["sections"] for g in s["groups"]] + a["insights"]:
                for p in blk["points"]:
                    self.assertTrue(p["text"])
                    for u in p.get("evidence", []):
                        self.assertTrue(u.startswith("https://"), u)
