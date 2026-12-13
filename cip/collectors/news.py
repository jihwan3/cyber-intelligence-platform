"""Security media / agency / research feeds -> articles -> events (Phase 5).

One collector run fetches every configured feed independently: a feed that fails is recorded
with its real error and the others continue (run status 'partial'). A feed that answers but has
published nothing for weeks is NOT a failure; it is reported as stale/discontinued per feed.
"""
from __future__ import annotations

import hashlib
import json
import urllib.parse
from datetime import datetime, timedelta
from pathlib import Path

from .. import intel
from ..config import KST, ROOT
from ..db import iso, parse_iso, transaction, utcnow
from ..http import FetchError, HttpClient
from ..runs import RunRecorder

RETENTION_DAYS = int(json.loads((ROOT / "config" / "retention.json").read_text(encoding="utf-8")).get("news_days", 400)) or 36500


def load_sources(path: Path | None = None) -> dict:
    return json.loads((path or ROOT / "config" / "news_sources.json").read_text(encoding="utf-8"))


def feed_hosts(cfg: dict) -> frozenset[str]:
    return frozenset(urllib.parse.urlsplit(s["url"]).hostname for s in cfg["sources"])


def _sync_feeds(con, cfg: dict) -> None:
    ids = []
    for s in cfg["sources"]:
        ids.append(s["id"])
        con.execute("""INSERT INTO news_feeds (feed_id, name, kind, lang, region, required, url, home, note, enabled)
                       VALUES (?,?,?,?,?,?,?,?,?,1)
                       ON CONFLICT(feed_id) DO UPDATE SET name=excluded.name, kind=excluded.kind, lang=excluded.lang,
                         region=excluded.region, required=excluded.required, url=excluded.url, home=excluded.home,
                         note=excluded.note, enabled=1""",
                    (s["id"], s["name"], s["kind"], s["lang"], s["region"], int(s.get("required", False)),
                     s["url"], s.get("home"), s.get("note")))
    con.execute(f"UPDATE news_feeds SET enabled=0 WHERE feed_id NOT IN ({','.join('?' * len(ids))})", ids)


def _feed_state(con, fid: str, now: str, **kw) -> None:
    con.execute("INSERT INTO feed_status (feed_id) VALUES (?) ON CONFLICT(feed_id) DO NOTHING", (fid,))
    sets = ", ".join(f"{k}=?" for k in kw)
    con.execute(f"UPDATE feed_status SET last_attempt_at=?, {sets} WHERE feed_id=?", (now, *kw.values(), fid))


def freshness(newest: datetime | None, now: datetime, cfg: dict) -> tuple[str, str]:
    if newest is None:
        return "empty", "피드에 날짜가 있는 항목이 없음"
    age = now - newest
    d = newest.astimezone(KST).date()          # dates shown to users are KST
    if age > timedelta(days=cfg["discontinued_days"]):
        return "discontinued", f"최근 글 {d} — {age.days}일간 새 글 없음 (발행 중단 추정)"
    if age > timedelta(days=cfg["stale_days"]):
        return "stale", f"최근 글 {d} — {age.days}일간 새 글 없음"
    return "ok", f"최근 글 {d}"


def collect(con, http: HttpClient, rec: RunRecorder, cfg: dict | None = None, now: datetime | None = None) -> str:
    cfg = cfg or load_sources()
    tax = intel.load_taxonomy()
    now = now or utcnow()
    now_s = iso(now)
    with transaction(con):
        _sync_feeds(con, cfg)
    ok_feeds = failed = 0
    new_ids: list[str] = []
    seen_run: set[str] = set()
    st = rec.stats
    st.expected_count = 0
    for src in cfg["sources"]:
        fid = src["id"]
        try:
            res = http.get(src["url"], max_bytes=16 * 1024 * 1024)
            st.http_requests += 1
            st.attempts += res.attempts
            items = intel.parse_feed(res.body, src.get("naive_tz"))
        except (FetchError, intel.FeedError) as e:
            st.http_requests += 1 if isinstance(e, FetchError) else 0
            failed += 1
            status = getattr(e, "status", None)
            kind = "unreachable" if status in (404, 410) or "DNS" in str(e) else "error"
            rec.error("fetch" if isinstance(e, FetchError) else "parse", e, src["url"])
            with transaction(con):
                prev = con.execute("SELECT consecutive_failures FROM feed_status WHERE feed_id=?", (fid,)).fetchone()
                _feed_state(con, fid, now_s, last_http_status=status, last_error=str(e)[:500], status=kind,
                            status_reason=str(e)[:300],
                            consecutive_failures=(prev[0] if prev else 0) + 1)
            st.notes.append(f"{fid}: {kind}: {str(e)[:160]}")
            continue
        ok_feeds += 1
        items = items[: cfg["max_items_per_feed"]]
        st.expected_count += len(items)
        st.collected_count += len(items)
        dated = [i.published_at for i in items if i.published_at and i.published_at <= now + timedelta(days=1)]
        newest = max(dated) if dated else None
        fstatus, reason = freshness(newest, now, cfg)
        with transaction(con):
            for it in items:
                url = intel.canonical_url(it.url)
                title = intel.defang(intel.clean_text(it.title, intel.TITLE_MAX))
                if not url or not title:
                    st.rejected_count += 1
                    continue
                aid = intel.article_id(url)
                if aid in seen_run:
                    st.duplicate_count += 1
                    continue
                seen_run.add(aid)
                st.validated_count += 1
                summary = intel.defang(intel.clean_text(it.summary, intel.SUMMARY_MAX))
                pub = it.published_at if it.published_at and it.published_at <= now + timedelta(days=1) else None
                if pub and pub < now - timedelta(days=RETENTION_DAYS):
                    continue                 # older than retention (e.g. a discontinued feed's last items)
                chash = hashlib.sha256(f"{title}\n{summary}".encode()).hexdigest()[:16]
                row = con.execute("SELECT content_hash FROM news_articles WHERE article_id=?", (aid,)).fetchone()
                if row and row[0] == chash:
                    con.execute("UPDATE news_articles SET last_seen_at=? WHERE article_id=?", (now_s, aid))
                    continue
                c = intel.classify(title, summary, src["region"], tax)
                vals = (title, summary, iso(pub), it.published_raw, int(it.tz_assumed and pub is not None), now_s,
                        chash, json.dumps(c.cves), json.dumps(c.incident_types), json.dumps(c.human_types),
                        json.dumps(c.services, ensure_ascii=False), int(c.korea), int(c.attacker_claim), tax["version"])
                if row:
                    con.execute("""UPDATE news_articles SET title=?, summary=?, published_at=?, published_raw=?,
                                   tz_assumed=?, last_seen_at=?, content_hash=?, cves=?, incident_types=?,
                                   human_types=?, services=?, korea=?, attacker_claim=?, taxonomy_version=?,
                                   updated_at=? WHERE article_id=?""", (*vals, now_s, aid))
                else:
                    con.execute("""INSERT INTO news_articles (title, summary, published_at, published_raw, tz_assumed,
                                   last_seen_at, content_hash, cves, incident_types, human_types, services, korea,
                                   attacker_claim, taxonomy_version, article_id, feed_id, url, first_seen_at, lang, region)
                                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                                (*vals, aid, fid, url, now_s, src["lang"], src["region"]))
                new_ids.append(aid)
                st.written_count += 1
            _feed_state(con, fid, now_s, last_success_at=now_s, last_http_status=res.status, last_error=None,
                        item_count=len(items), newest_item_at=iso(newest), status=fstatus, status_reason=reason,
                        consecutive_failures=0)
    rebuilt = rebuild_if_rules_changed(con, tax, now)
    n_clusters = cluster_new(con, new_ids, now) if not rebuilt else rebuilt
    pruned = prune(con, now)
    st.data_timestamp = now_s
    st.notes.append(f"feeds ok={ok_feeds} failed={failed}; new/updated articles={len(new_ids)}; "
                    f"clusters touched={n_clusters}; pruned articles={pruned}")
    if ok_feeds == 0:
        return "failed"
    if failed:
        return "partial"
    return "success" if new_ids else "no_change"


# ------------------------------------------------------------------ clustering

def rebuild_if_rules_changed(con, tax: dict, now: datetime) -> int:
    """When config/intel_taxonomy.json changes, reclassify every stored article and rebuild all
    events from scratch, so old and new articles are judged by the same rules. Returns the number
    of events rebuilt (0 if nothing to do)."""
    stale = con.execute("SELECT COUNT(*) FROM news_articles WHERE taxonomy_version IS NOT ?",
                        (tax["version"],)).fetchone()[0]
    if not stale:
        return 0
    rows = con.execute("SELECT article_id, title, summary, region FROM news_articles").fetchall()
    with transaction(con):
        for r in rows:
            c = intel.classify(r["title"], r["summary"] or "", r["region"], tax)
            con.execute("""UPDATE news_articles SET cves=?, incident_types=?, human_types=?, services=?, korea=?,
                           attacker_claim=?, taxonomy_version=?, cluster_id=NULL WHERE article_id=?""",
                        (json.dumps(c.cves), json.dumps(c.incident_types), json.dumps(c.human_types),
                         json.dumps(c.services, ensure_ascii=False), int(c.korea), int(c.attacker_claim),
                         tax["version"], r["article_id"]))
    n = cluster_new(con, [r["article_id"] for r in rows], now)
    with transaction(con):        # events no article points to any more
        con.execute("DELETE FROM news_clusters WHERE cluster_id NOT IN "
                    "(SELECT DISTINCT cluster_id FROM news_articles WHERE cluster_id IS NOT NULL)")
    return n or 1

def _relevant(r) -> bool:
    return r["incident_types"] != "[]" or r["human_types"] != "[]"


def cluster_new(con, article_ids: list[str], now: datetime) -> int:
    """Assign new/updated relevant articles to an existing event in a +-3 day window (7 days when a
    CVE is shared) or open a new one. Earlier assignments are never re-shuffled."""
    if not article_ids:
        return 0
    rows = []
    for i in range(0, len(article_ids), 500):           # stay far below SQLite's bound-parameter limit
        chunk = article_ids[i:i + 500]
        rows += con.execute(f"""SELECT a.*, f.kind FROM news_articles a JOIN news_feeds f USING(feed_id)
                                WHERE article_id IN ({','.join('?' * len(chunk))})""", chunk).fetchall()
    rows = sorted((r for r in rows if _relevant(r)),
                  key=lambda r: (r["published_at"] or r["first_seen_at"], r["article_id"]))
    touched = set()
    with transaction(con):
        for r in rows:
            if r["cluster_id"]:
                touched.add(r["cluster_id"])
                continue
            when = parse_iso(r["published_at"] or r["first_seen_at"])
            toks, cves = intel.tokens(r["title"]), set(json.loads(r["cves"]))
            cands = con.execute(
                """SELECT a.cluster_id, a.title, a.cves, COALESCE(a.published_at, a.first_seen_at) AS t
                   FROM news_articles a WHERE a.cluster_id IS NOT NULL
                   AND COALESCE(a.published_at, a.first_seen_at) BETWEEN ? AND ?""",
                (iso(when - intel.CVE_WINDOW), iso(when + intel.CVE_WINDOW))).fetchall()
            best = None
            for c in sorted(cands, key=lambda c: (c["t"], c["cluster_id"])):
                close = abs(parse_iso(c["t"]) - when) <= intel.MATCH_WINDOW
                c_cves = set(json.loads(c["cves"]))
                if intel.same_event(toks, cves, intel.tokens(c["title"]), c_cves) and (close or (cves & c_cves)):
                    best = c["cluster_id"]
                    break
            cid = best or "c" + r["article_id"][:15]      # deterministic: named after its first article
            con.execute("UPDATE news_articles SET cluster_id=? WHERE article_id=?", (cid, r["article_id"]))
            touched.add(cid)
        for cid in touched:
            refresh_cluster(con, cid, now)
    return len(touched)


def refresh_cluster(con, cid: str, now: datetime) -> None:
    arts = con.execute("""SELECT a.*, f.kind, f.name AS feed_name FROM news_articles a JOIN news_feeds f USING(feed_id)
                          WHERE cluster_id=? ORDER BY COALESCE(a.published_at, a.first_seen_at), a.article_id""",
                       (cid,)).fetchall()
    if not arts:
        con.execute("DELETE FROM news_clusters WHERE cluster_id=?", (cid,))
        return
    u = lambda col: sorted({x for a in arts for x in json.loads(a[col])})
    kinds = {a["kind"] for a in arts}
    pubs = [a["published_at"] for a in arts if a["published_at"]]
    # Primary article: agency notice first, then earliest.
    primary = next((a for a in arts if a["kind"] == "agency"), arts[0])
    c = {"is_incident": any(a["incident_types"] != "[]" for a in arts),
         "is_human": any(a["human_types"] != "[]" for a in arts),
         "source_count": len({a["feed_id"] for a in arts}), "cves": u("cves"),
         "incident_types": u("incident_types"), "human_types": u("human_types"),
         "korea": any(a["korea"] for a in arts), "kinds": kinds}
    kev = {r[0] for r in con.execute(
        f"SELECT cve_id FROM kev_catalog WHERE removed_at IS NULL AND cve_id IN ({','.join('?' * len(c['cves']))})",
        c["cves"])} if c["cves"] else set()
    imp, why = intel.importance(c, kev)
    ver = intel.verification(kinds, any(a["attacker_claim"] for a in arts))
    # Derived from the articles, so rebuilding events (rule changes) keeps the original times.
    first_seen = min(a["first_seen_at"] for a in arts)
    last_change = max([a["first_seen_at"] for a in arts] + [a["updated_at"] for a in arts if a["updated_at"]])
    con.execute("""INSERT INTO news_clusters (cluster_id, is_incident, is_human, title, primary_article, first_published,
                     last_published, first_seen_at, last_updated_at, article_count, source_count, sources, cves,
                     incident_types, human_types, services, korea, importance, importance_why, verification)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(cluster_id) DO UPDATE SET is_incident=excluded.is_incident, is_human=excluded.is_human,
                     title=excluded.title, primary_article=excluded.primary_article,
                     first_published=excluded.first_published, last_published=excluded.last_published,
                     first_seen_at=excluded.first_seen_at, last_updated_at=excluded.last_updated_at,
                     article_count=excluded.article_count, source_count=excluded.source_count,
                     sources=excluded.sources, cves=excluded.cves, incident_types=excluded.incident_types,
                     human_types=excluded.human_types, services=excluded.services, korea=excluded.korea,
                     importance=excluded.importance, importance_why=excluded.importance_why,
                     verification=excluded.verification""",
                (cid, int(c["is_incident"]), int(c["is_human"]), primary["title"], primary["article_id"],
                 min(pubs) if pubs else None, max(pubs) if pubs else None,
                 first_seen, last_change, len(arts), c["source_count"],
                 json.dumps(sorted({a["feed_name"] for a in arts}), ensure_ascii=False), json.dumps(c["cves"]),
                 json.dumps(c["incident_types"]), json.dumps(c["human_types"]),
                 json.dumps(u("services"), ensure_ascii=False), int(c["korea"]), imp,
                 json.dumps(why, ensure_ascii=False), ver))


def prune(con, now: datetime) -> int:
    cut = iso(now - timedelta(days=RETENTION_DAYS))
    with transaction(con):
        cids = [r[0] for r in con.execute(
            "SELECT DISTINCT cluster_id FROM news_articles WHERE COALESCE(published_at, first_seen_at) < ? "
            "AND cluster_id IS NOT NULL", (cut,))]
        n = con.execute("DELETE FROM news_articles WHERE COALESCE(published_at, first_seen_at) < ?", (cut,)).rowcount
        for cid in cids:
            refresh_cluster(con, cid, now)
    return n
