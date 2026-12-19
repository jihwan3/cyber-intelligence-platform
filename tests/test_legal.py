import json
import unittest

from cip import db
from cip.collectors import legal
from cip.http import HttpClient
from cip.runs import run_collector
from tests.helpers import PUBLIC, Router

KISA_HTML = """<tr><td class="num">41</td>
<td class="sbj txtL">
  <a href="/2060305/form?postSeq=15&page=1">민간 양자내성암호 전환 가이드(초안)</a>
</td>
<td class="date">2026-12-09</td><td class="count">3781</td></tr>
<tr><td class="sbj txtL"><a href="/2060301/form?postSeq=64&page=1">(수정) 영향평가 &amp; 안내서</a>
</td>
<td class="date">2025-12-31</td></tr>"""

PIPC_HTML = """<tr><td class="ac oneMobileHide">86</td><td class="al oneColTitle ">
<a href="#" onclick="$bbs.view('20919','/front/bbs/bbsView.do?bbsNo=BBSMSTR_000000000049', 'listForm');return false;" class="" ><span class="qmaText ellipsis">과징금 투자감경제도 안내서</span>
</a></td><td class="ac">관리자</td>
<td class="ac oneMobileHide">2026-09-14</td></tr>"""

FSEC_JSON = json.dumps({"resultCode": "00", "resultMsg": "list", "resultData": [
    {"bbsNo": 12158, "title": "토큰증권 분산원장 표준요건 보안기준 안내서", "regDate": "2026-12-07", "contents": "<p>본문</p>"},
    {"bbsNo": 12056, "title": "클라우드 보안 안내서 (&#39;26년 개정판)", "regDate": "2026-08-28"},
]}).encode()
FSEC_EMPTY = json.dumps({"resultCode": "00", "resultMsg": "list", "resultData": []}).encode()

CFG = {"boards": [
    {"id": "kisa", "agency": "KISA", "name": "k", "kind": "kisa", "url": "https://www.kisa.or.kr/2060307",
     "max_pages": 3, "incremental_pages": 1},
    {"id": "fsec", "agency": "금융보안원", "name": "f", "kind": "fsec", "url": "https://www.fsec.or.kr/bbs/list",
     "menu_no": 222, "max_pages": 3, "incremental_pages": 1},
]}


def mem():
    con = db.connect(":memory:")
    return con


class ParserTests(unittest.TestCase):
    def test_kisa_rows(self):
        rows = legal.parse_kisa(KISA_HTML)
        self.assertEqual(rows[0], {"url": "https://www.kisa.or.kr/2060305/form?postSeq=15",
                                   "title": "민간 양자내성암호 전환 가이드(초안)", "published": "2026-12-09"})
        self.assertEqual(rows[1]["title"], "(수정) 영향평가 & 안내서")

    def test_pipc_rows(self):
        rows = legal.parse_pipc(PIPC_HTML)
        self.assertEqual(rows, [{"url": legal.PIPC_VIEW + "20919", "title": "과징금 투자감경제도 안내서",
                                 "published": "2026-09-14"}])

    def test_fsec_rows_title_only_no_body(self):
        rows = legal.parse_fsec(FSEC_JSON, 222)
        self.assertEqual(rows[0]["url"], "https://www.fsec.or.kr/bbs/detail?bbsNo=12158&menuNo=222")
        self.assertEqual(rows[1]["title"], "클라우드 보안 안내서 ('26년 개정판)")
        self.assertNotIn("contents", rows[0])

    def test_structure_change_is_an_error_not_empty(self):
        with self.assertRaises(legal.BoardError):
            legal.parse_kisa('<a href="/x/form?postSeq=1">no date cell</a>')
        with self.assertRaises(legal.BoardError):
            legal.parse_fsec(b"<html>maintenance</html>", 222)


class CollectTests(unittest.TestCase):
    def run_legal(self, con, router):
        http = HttpClient(user_agent="t", opener=router, resolver=PUBLIC, sleep=lambda s: None, max_attempts=1,
                          allowed_hosts=legal.board_hosts(CFG))
        return run_collector(con, "legal", "auto", "b", lambda rec: legal.collect(con, http, rec, CFG))

    def test_one_board_failing_is_partial_and_keeps_others(self):
        con = mem()
        r = Router({"kisa.or.kr/2060307?page=1": KISA_HTML.encode(), "kisa.or.kr/2060307?page=2": b"<html></html>",
                    "fsec.or.kr": (503, b"")})
        status, rec = self.run_legal(con, r)
        self.assertEqual(status, "partial")
        self.assertEqual(con.execute("SELECT COUNT(*) FROM legal_documents").fetchone()[0], 2)
        fs = con.execute("SELECT status, last_error FROM legal_boards WHERE board_id='fsec'").fetchone()
        self.assertEqual(fs["status"], "error")
        self.assertIn("503", fs["last_error"])

    def test_second_run_reads_incremental_pages_and_reports_no_change(self):
        con = mem()
        routes = {"kisa.or.kr/2060307?page=1": KISA_HTML.encode(), "kisa.or.kr/2060307?page=2": b"<html></html>",
                  "fsec.or.kr": [FSEC_JSON, FSEC_EMPTY]}
        self.assertEqual(self.run_legal(con, Router(routes))[0], "success")
        r2 = Router({"kisa.or.kr/2060307?page=1": KISA_HTML.encode(), "fsec.or.kr": FSEC_JSON})
        self.assertEqual(self.run_legal(con, r2)[0], "no_change")
        self.assertEqual(len(r2.calls), 2)          # one page per board once documents exist
        self.assertEqual(con.execute("SELECT COUNT(*) FROM legal_documents").fetchone()[0], 4)

    def test_error_code_past_last_page_keeps_pages_already_read(self):
        con = mem()
        end = json.dumps({"resultCode": "40", "resultMsg": "no data"}).encode()
        r = Router({"kisa.or.kr/2060307?page=1": KISA_HTML.encode(), "kisa.or.kr/2060307?page=2": b"<html></html>",
                    "fsec.or.kr": [FSEC_JSON, end]})
        status, _ = self.run_legal(con, r)
        self.assertEqual(status, "success")
        fs = con.execute("SELECT status, item_count FROM legal_boards WHERE board_id='fsec'").fetchone()
        self.assertEqual((fs["status"], fs["item_count"]), ("ok", 2))

    def test_error_code_on_first_page_is_still_an_error(self):
        con = mem()
        end = json.dumps({"resultCode": "40", "resultMsg": "denied"}).encode()
        r = Router({"kisa.or.kr/2060307?page=1": KISA_HTML.encode(), "kisa.or.kr/2060307?page=2": b"<html></html>",
                    "fsec.or.kr": end})
        status, _ = self.run_legal(con, r)
        self.assertEqual(status, "partial")
        fs = con.execute("SELECT status, last_error FROM legal_boards WHERE board_id='fsec'").fetchone()
        self.assertEqual(fs["status"], "error")
        self.assertIn("page 1", fs["last_error"])
        self.assertIn("denied", fs["last_error"])

    def test_board_hosts_are_the_allowlist(self):
        self.assertEqual(legal.board_hosts(CFG), frozenset({"www.kisa.or.kr", "www.fsec.or.kr"}))


if __name__ == "__main__":
    unittest.main()
