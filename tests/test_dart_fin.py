import io
import json
import unittest
import zipfile
from datetime import datetime, timezone

from cip import db, site
from cip.collectors import dart_fin
from cip.http import FetchError, HttpClient, redact_url
from cip.runs import run_collector
from tests.helpers import PUBLIC, Router

KEY = "a" * 40
CFG = {"financials": {"company": "SK네트웍스", "stock_code": "001740"}}
NOW = datetime(2026, 12, 19, 13, 0, tzinfo=timezone.utc)


def corp_zip():
    xml = ("<result><list><corp_code>00999999</corp_code><corp_name>다른회사</corp_name><stock_code>000001</stock_code></list>"
           "<list><corp_code>00131780</corp_code><corp_name>SK네트웍스</corp_name><stock_code>001740</stock_code></list></result>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("CORPCODE.xml", xml)
    return buf.getvalue()


def row(fs, name, add, prev_add, amount="1"):
    return {"rcept_no": "20261113000123", "fs_div": fs, "account_nm": name, "thstrm_dt": "2026.01.01 ~ 2026.09.30",
            "thstrm_amount": amount, "thstrm_add_amount": add, "frmtrm_amount": "1", "frmtrm_add_amount": prev_add}


Q3 = json.dumps({"status": "000", "message": "정상", "list": [
    row("CFS", "매출액", "5,000,000,000,000", "5,500,000,000,000"), row("CFS", "영업이익", "100,000,000,000", "90,000,000,000"),
    row("OFS", "매출액", "3,000,000,000,000", "3,100,000,000,000"), row("OFS", "영업이익(손실)", "-5,000,000,000", "20,000,000,000"),
]}).encode()
NODATA = json.dumps({"status": "013", "message": "조회된 데이타가 없습니다."}).encode()


def run(con, routes, key=KEY):
    router = Router(routes)
    http = HttpClient(user_agent="t", opener=router, resolver=PUBLIC, sleep=lambda s: None, max_attempts=1,
                      allowed_hosts=frozenset({dart_fin.HOST}))
    status, rec = run_collector(con, "sk_financials", "auto", "b",
                                lambda rec: dart_fin.collect(con, http, rec, CFG, now=NOW, key=key))
    return status, rec, router


class DartTests(unittest.TestCase):
    def test_without_key_is_not_configured_and_calls_nothing(self):
        con = db.connect(":memory:")
        status, rec, router = run(con, {}, key="")
        self.assertEqual(status, "skipped")
        self.assertEqual(router.calls, [])
        self.assertTrue(rec.stats.notes[0].startswith("not configured"))

    def test_latest_report_of_the_year_cumulative_cfs_and_ofs(self):
        con = db.connect(":memory:")
        status, rec, router = run(con, {"corpCode.xml": corp_zip(), "reprt_code=11011": NODATA, "reprt_code=11014": Q3})
        self.assertEqual(status, "success")
        self.assertIn("corp_code=00131780", router.calls[-1])
        d = dart_fin.latest(con)
        self.assertEqual((d["year"], d["label"], d["rceptNo"]), (2026, "3분기 누적", "20261113000123"))
        self.assertEqual(d["values"]["CFS"]["revenue"]["cum"], 5_000_000_000_000)
        self.assertEqual(d["values"]["OFS"]["operating_income"]["cum"], -5_000_000_000)
        self.assertEqual(d["values"]["CFS"]["operating_income"]["prev_cum"], 90_000_000_000)
        status, *_ = run(con, {"reprt_code=11011": NODATA, "reprt_code=11014": Q3})   # corp code cached
        self.assertEqual(status, "no_change")

    def test_api_error_fails_and_key_never_stored(self):
        con = db.connect(":memory:")
        status, rec, _ = run(con, {"corpCode.xml": corp_zip(), "fnlttSinglAcnt": (500, b"x")})
        self.assertEqual(status, "failed")
        dump = "\n".join(str(tuple(r)) for t in ("collection_errors", "collection_runs")
                         for r in con.execute(f"SELECT * FROM {t}"))
        self.assertNotIn(KEY, dump)
        self.assertNotIn(KEY, "\n".join(rec.stats.notes))
        status, *_ = run(con, {"corpCode.xml": corp_zip(), "fnlttSinglAcnt":
                               json.dumps({"status": "010", "message": "등록되지 않은 인증키입니다."}).encode()})
        self.assertEqual(status, "failed")

    def test_redact_url(self):
        u = redact_url(f"https://opendart.fss.or.kr/api/x.json?crtfc_key={KEY}&corp_code=1")
        self.assertNotIn(KEY, u)
        self.assertIn("corp_code=1", u)
        self.assertNotIn(KEY, str(FetchError(f"https://h/?crtfc_key={KEY}", "boom")))

    def test_site_meta_shows_financials_or_not_configured(self):
        con = db.connect(":memory:")
        run(con, {}, key="")
        idx, _ = site.strategic_bundle(con)
        f = idx["meta"]["financials"]
        self.assertIsNone(f["data"])
        self.assertEqual(f["lastStatus"], "skipped")
        run(con, {"corpCode.xml": corp_zip(), "reprt_code=11011": NODATA, "reprt_code=11014": Q3})
        idx, _ = site.strategic_bundle(con)
        self.assertEqual(idx["meta"]["financials"]["data"]["company"], "SK네트웍스")


if __name__ == "__main__":
    unittest.main()
