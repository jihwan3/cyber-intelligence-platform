"""SK네트웍스 재무 요약: 연결/별도 매출액·영업이익 from the FSS OpenDART API (fnlttSinglAcnt).

The API needs a free certification key, read only from the DART_API_KEY environment variable
(GitHub Actions secret). Without it the run is recorded as skipped ("not configured"); nothing
is guessed. The key travels in the query string, so every URL that may reach a log or the DB is
redacted by cip.http.redact_url.

Figures are the latest periodic report filed for the current year (Q1, half-year, Q3 or annual),
cumulative from January, with the same period of the previous year as filed in that report.
"""
from __future__ import annotations

import io
import json
import os
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime

from ..config import KST
from ..db import iso, transaction, utcnow
from ..http import FetchError, HttpClient
from ..runs import RunRecorder
from ..weekly import NOT_CONFIGURED

HOST = "opendart.fss.or.kr"
API = f"https://{HOST}/api"
KEY_ENV = "DART_API_KEY"
# Newest first: 사업보고서, 3분기, 반기, 1분기.
REPORTS = [("11011", "연간", "1~12월"), ("11014", "3분기 누적", "1~9월"),
           ("11012", "반기 누적", "1~6월"), ("11013", "1분기", "1~3월")]
ACCOUNTS = {"revenue": ("매출액", "수익(매출액)", "영업수익", "매출"), "operating_income": ("영업이익", "영업이익(손실)")}


class DartError(ValueError):
    """OpenDART answered with a status other than 000/013, or an unreadable body."""


def _amount(s: str | None) -> int | None:
    s = (s or "").replace(",", "").strip()
    if not s or s == "-":
        return None
    try:
        return int(s)
    except ValueError:
        return None


def _call(http: HttpClient, rec: RunRecorder, path: str, params: dict) -> dict:
    url = f"{API}/{path}?" + urllib.parse.urlencode(params)
    res = http.get(url, max_bytes=8 * 1024 * 1024)
    rec.stats.http_requests += 1
    rec.stats.attempts += res.attempts
    try:
        return json.loads(res.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise DartError(f"OpenDART {path}: JSON이 아닌 응답") from e


def resolve_corp_code(con, http: HttpClient, rec: RunRecorder, key: str, stock_code: str) -> tuple[str, str]:
    r = con.execute("SELECT corp_code, corp_name FROM dart_corps WHERE stock_code=?", (stock_code,)).fetchone()
    if r:
        return r["corp_code"], r["corp_name"]
    res = http.get(f"{API}/corpCode.xml?" + urllib.parse.urlencode({"crtfc_key": key}), max_bytes=64 * 1024 * 1024)
    rec.stats.http_requests += 1
    rec.stats.attempts += res.attempts
    try:
        zf = zipfile.ZipFile(io.BytesIO(res.body))
    except zipfile.BadZipFile:
        try:
            msg = json.loads(res.body.decode("utf-8")).get("message")
        except Exception:     # noqa: BLE001 - only used to word the error
            msg = None
        raise DartError(f"OpenDART corpCode: 압축 파일이 아닌 응답 ({msg or '본문 해석 불가'})")
    with zf.open(zf.namelist()[0]) as f:
        for _, el in ET.iterparse(f):
            if el.tag == "list":
                if (el.findtext("stock_code") or "").strip() == stock_code:
                    code, name = el.findtext("corp_code").strip(), el.findtext("corp_name").strip()
                    con.execute("INSERT OR REPLACE INTO dart_corps VALUES (?,?,?,?)", (stock_code, code, name, iso(utcnow())))
                    return code, name
                el.clear()
    raise DartError(f"OpenDART corpCode: 종목코드 {stock_code}를 찾지 못함")


def pick(rows: list[dict]) -> dict:
    """{fs_div: {metric: {cum, prev_cum, account}}} from fnlttSinglAcnt rows."""
    out: dict = {}
    for r in rows:
        name = (r.get("account_nm") or "").replace(" ", "")
        for metric, names in ACCOUNTS.items():
            if name in names and r.get("fs_div") in ("CFS", "OFS"):
                slot = out.setdefault(r["fs_div"], {})
                if metric in slot:
                    continue
                cum = _amount(r.get("thstrm_add_amount")) if _amount(r.get("thstrm_add_amount")) is not None \
                    else _amount(r.get("thstrm_amount"))
                prev = _amount(r.get("frmtrm_add_amount")) if _amount(r.get("frmtrm_add_amount")) is not None \
                    else _amount(r.get("frmtrm_amount"))
                slot[metric] = {"cum": cum, "prev_cum": prev, "account": r.get("account_nm"),
                                "period": r.get("thstrm_dt") or r.get("thstrm_nm")}
    return out


def collect(con, http: HttpClient, rec: RunRecorder, cfg: dict, now: datetime | None = None,
            key: str | None = None) -> str:
    st = rec.stats
    key = key if key is not None else (os.environ.get(KEY_ENV) or "").strip()
    if not key:
        st.notes.append(f"{NOT_CONFIGURED}: {KEY_ENV} 비밀값이 없어 OpenDART를 호출하지 않음")
        return "skipped"
    fin = cfg["financials"]
    now = now or utcnow()
    try:
        corp_code, corp_name = resolve_corp_code(con, http, rec, key, fin["stock_code"])
        found = None
        for year in (now.astimezone(KST).year, now.astimezone(KST).year - 1):
            for code, label, span in REPORTS:
                data = _call(http, rec, "fnlttSinglAcnt.json",
                             {"crtfc_key": key, "corp_code": corp_code, "bsns_year": str(year), "reprt_code": code})
                status = data.get("status")
                if status == "013":              # no data for this report (not filed yet)
                    continue
                if status != "000":
                    raise DartError(f"OpenDART fnlttSinglAcnt: status {status} {data.get('message', '')}")
                found = (year, code, label, span, data.get("list") or [])
                break
            if found:
                break
    except (FetchError, DartError) as e:
        rec.error("fetch" if isinstance(e, FetchError) else "parse", e)
        st.notes.append(f"opendart: {str(e)[:300]}")
        return "failed"
    if not found:
        st.notes.append("opendart: 올해·전년 정기보고서 재무 데이터가 아직 없음(013)")
        return "no_change"
    year, code, label, span, rows = found
    picked = pick(rows)
    st.collected_count = len(rows)
    st.validated_count = sum(len(v) for v in picked.values())
    st.expected_count = 4
    if st.validated_count == 0:
        st.notes.append("opendart: 매출액·영업이익 계정을 찾지 못함")
        return "failed"
    rcept = next((r.get("rcept_no") for r in rows if r.get("rcept_no")), None)
    payload = json.dumps({"company": corp_name, "corpCode": corp_code, "year": year, "reportCode": code,
                          "label": label, "span": span, "rceptNo": rcept, "values": picked}, ensure_ascii=False,
                         sort_keys=True)
    st.data_timestamp = rcept
    with transaction(con):
        prev = con.execute("SELECT payload FROM sk_financials WHERE corp_code=? AND bsns_year=? AND reprt_code=?",
                           (corp_code, year, code)).fetchone()
        con.execute("INSERT INTO sk_financials (corp_code, bsns_year, reprt_code, rcept_no, payload, fetched_at) "
                    "VALUES (?,?,?,?,?,?) ON CONFLICT(corp_code, bsns_year, reprt_code) DO UPDATE SET "
                    "rcept_no=excluded.rcept_no, payload=excluded.payload, fetched_at=excluded.fetched_at",
                    (corp_code, year, code, rcept, payload, iso(now)))
    changed = not prev or prev["payload"] != payload
    st.written_count = 1 if changed else 0
    if st.validated_count < 4:
        st.notes.append(f"opendart: 4개 중 {st.validated_count}개 값만 확인됨")
        return "partial"
    return "success" if changed else "no_change"


def latest(con) -> dict | None:
    r = con.execute("SELECT payload, fetched_at FROM sk_financials ORDER BY bsns_year DESC, "
                    "CASE reprt_code WHEN '11011' THEN 4 WHEN '11014' THEN 3 WHEN '11012' THEN 2 ELSE 1 END DESC "
                    "LIMIT 1").fetchone()
    if not r:
        return None
    return {**json.loads(r["payload"]), "fetchedAt": r["fetched_at"]}
