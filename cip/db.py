"""SQLite storage, schema migrations and the run lock.

The schema is written in portable SQL (TEXT ISO-8601 UTC timestamps, REAL
scores) so it can be moved to PostgreSQL later without redesign.
"""
from __future__ import annotations

import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

MIGRATIONS: list[tuple[int, str]] = [
    (1, """
    CREATE TABLE intelligence_sources (
        source_id     TEXT PRIMARY KEY,
        name          TEXT NOT NULL,
        category      TEXT NOT NULL,           -- vulnerability | exploitation | news | phishing ...
        primary_url   TEXT NOT NULL,
        fallback_url  TEXT,
        license_note  TEXT,
        schedule      TEXT NOT NULL,           -- e.g. '3h'
        is_core       INTEGER NOT NULL DEFAULT 0,
        enabled       INTEGER NOT NULL DEFAULT 1,
        status_note   TEXT                     -- e.g. 'publication stopped 2022-08-31'
    );

    -- One row per collector execution. "Program finished" and "data collected"
    -- are separate facts: finished_at vs status/coverage.
    CREATE TABLE collection_runs (
        run_id          TEXT PRIMARY KEY,
        batch_id        TEXT NOT NULL,
        source_id       TEXT NOT NULL REFERENCES intelligence_sources(source_id),
        mode            TEXT NOT NULL,          -- full | incremental | auto
        started_at      TEXT NOT NULL,
        finished_at     TEXT,
        status          TEXT NOT NULL,          -- running | success | no_change | partial | failed | skipped
        data_timestamp  TEXT,                   -- source's own as-of time (e.g. EPSS score_date)
        window_start    TEXT,
        window_end      TEXT,
        expected_count  INTEGER,
        collected_count INTEGER,
        validated_count INTEGER,
        duplicate_count INTEGER,
        rejected_count  INTEGER,
        written_count   INTEGER,
        http_requests   INTEGER,
        attempts        INTEGER,
        fallback_used   TEXT,
        duration_sec    REAL,
        error           TEXT,                   -- actual error text, never synthesised
        notes           TEXT
    );
    CREATE INDEX ix_runs_source_time ON collection_runs(source_id, started_at);

    CREATE TABLE collection_errors (
        error_id     INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id       TEXT NOT NULL REFERENCES collection_runs(run_id),
        source_id    TEXT NOT NULL,
        occurred_at  TEXT NOT NULL,
        stage        TEXT NOT NULL,             -- fetch | parse | validate | store
        url          TEXT,
        http_status  INTEGER,
        error_class  TEXT NOT NULL,
        message      TEXT NOT NULL
    );

    -- Per-source cursors for incremental collection.
    CREATE TABLE source_state (
        source_id        TEXT PRIMARY KEY,
        last_attempt_at  TEXT,
        last_success_at  TEXT,
        cursor           TEXT,                  -- e.g. NVD lastModified high-water mark
        data_version     TEXT,                  -- e.g. KEV catalogVersion, EPSS score_date
        last_full_at     TEXT
    );

    CREATE TABLE run_lock (
        name        TEXT PRIMARY KEY,
        holder      TEXT NOT NULL,
        acquired_at TEXT NOT NULL,
        expires_at  TEXT NOT NULL
    );

    -- ---------------- Vulnerabilities (NVD) ----------------
    CREATE TABLE vulnerabilities (
        cve_id           TEXT PRIMARY KEY,
        source_identifier TEXT,
        nvd_published    TEXT NOT NULL,
        nvd_last_modified TEXT NOT NULL,
        cve_published    TEXT,                  -- CVE.org first publication (not yet collected -> NULL)
        vuln_status      TEXT,
        description_en   TEXT,
        cwes             TEXT,                  -- JSON array
        cpes             TEXT,                  -- JSON array (vulnerable criteria only)
        affected         TEXT,                  -- JSON (CNA 'affected' block when provided)
        references_json  TEXT,                  -- JSON array of {url, source, tags}
        nvd_cisa_kev     INTEGER NOT NULL DEFAULT 0,  -- NVD's own cisaExploitAdd marker
        ssvc_exploitation TEXT,                 -- CISA SSVC 'exploitation' option, if present
        ssvc_automatable TEXT,
        ssvc_technical_impact TEXT,
        cvss_rep_score   REAL,                  -- representative score (policy in docs/data-policy.md)
        cvss_rep_version TEXT,
        cvss_rep_source  TEXT,
        cvss_rep_vector  TEXT,
        cvss_max_v3v4    REAL,                  -- max of all v3.x/v4.0 scores, any source
        first_seen_at    TEXT NOT NULL,
        updated_at       TEXT NOT NULL,
        raw_sha256       TEXT NOT NULL
    );
    CREATE INDEX ix_vuln_pub ON vulnerabilities(nvd_published);
    CREATE INDEX ix_vuln_max ON vulnerabilities(cvss_max_v3v4);

    CREATE TABLE cvss_scores (
        cve_id     TEXT NOT NULL REFERENCES vulnerabilities(cve_id),
        version    TEXT NOT NULL,               -- 2.0 | 3.0 | 3.1 | 4.0
        source     TEXT NOT NULL,
        type       TEXT,                        -- Primary | Secondary
        base_score REAL NOT NULL,
        severity   TEXT,
        vector     TEXT,
        attack_vector TEXT,
        attack_complexity TEXT,
        privileges_required TEXT,
        user_interaction TEXT,
        observed_at TEXT NOT NULL,
        PRIMARY KEY (cve_id, version, source)
    );

    -- History of representative-score changes (CVSS change detection).
    CREATE TABLE cvss_changes (
        cve_id      TEXT NOT NULL,
        changed_at  TEXT NOT NULL,
        old_score   REAL,
        new_score   REAL,
        old_version TEXT,
        new_version TEXT,
        PRIMARY KEY (cve_id, changed_at)
    );

    -- Latest raw NVD record (zlib-compressed JSON) for provenance/reprocessing.
    CREATE TABLE cve_raw (
        cve_id       TEXT PRIMARY KEY,
        fetched_at   TEXT NOT NULL,
        sha256       TEXT NOT NULL,
        payload_zlib BLOB NOT NULL
    );

    -- ---------------- CISA KEV ----------------
    CREATE TABLE kev_catalog (
        cve_id          TEXT PRIMARY KEY,
        vendor_project  TEXT,
        product         TEXT,
        vulnerability_name TEXT,
        date_added      TEXT NOT NULL,
        short_description TEXT,
        required_action TEXT,
        due_date        TEXT,
        known_ransomware_use TEXT,
        notes           TEXT,
        cwes            TEXT,
        extra_json      TEXT,                   -- unknown/new fields preserved (e.g. forensicTriage)
        first_seen_at   TEXT NOT NULL,
        last_seen_version TEXT NOT NULL,
        removed_at      TEXT
    );
    CREATE TABLE kev_snapshots (
        catalog_version TEXT PRIMARY KEY,
        date_released   TEXT NOT NULL,
        declared_count  INTEGER NOT NULL,
        actual_count    INTEGER NOT NULL,
        fetched_at      TEXT NOT NULL,
        source_url      TEXT NOT NULL,
        sha256          TEXT NOT NULL,
        added_cves      TEXT,                   -- JSON array vs previous snapshot
        removed_cves    TEXT
    );

    -- ---------------- FIRST EPSS ----------------
    -- Full daily scores, kept only for the most recent few score dates
    -- (enough for day-over-day deltas across the whole CVE universe).
    CREATE TABLE epss_scores (
        score_date  TEXT NOT NULL,
        cve_id      TEXT NOT NULL,
        epss        REAL NOT NULL,
        percentile  REAL NOT NULL,
        PRIMARY KEY (score_date, cve_id)
    ) WITHOUT ROWID;
    CREATE TABLE epss_releases (
        score_date    TEXT PRIMARY KEY,
        model_version TEXT,
        row_count     INTEGER NOT NULL,
        fetched_at    TEXT NOT NULL,
        source_url    TEXT NOT NULL,
        sha256        TEXT NOT NULL,
        coverage      TEXT NOT NULL             -- full | tracked_only
    );
    -- Long-term history for tracked CVEs (KEV, CVSS>=9, watchlists).
    CREATE TABLE epss_history (
        cve_id      TEXT NOT NULL,
        score_date  TEXT NOT NULL,
        epss        REAL NOT NULL,
        percentile  REAL NOT NULL,
        model_version TEXT,
        PRIMARY KEY (cve_id, score_date)
    ) WITHOUT ROWID;
    """),
    (2, """
    -- ---------------- Risk Intelligence Engine (Phase 2) ----------------
    -- One row per assessment run. input_hash makes "same input -> same ranking" checkable.
    CREATE TABLE risk_runs (
        assessment_id   TEXT PRIMARY KEY,
        assessed_at     TEXT NOT NULL,
        kst_date        TEXT NOT NULL,
        model_version   TEXT NOT NULL,
        policy_hash     TEXT NOT NULL,
        tech_version    TEXT NOT NULL,
        input_hash      TEXT NOT NULL,
        population      INTEGER NOT NULL,
        epss_date       TEXT,
        epss_prev_date  TEXT,
        kev_version     TEXT,
        nvd_cursor      TEXT,
        baseline_previous TEXT,                 -- assessment_id compared as "previous run"
        baseline_day      TEXT,                 -- assessment_id compared as "previous KST day"
        input_quality   TEXT NOT NULL,          -- complete | degraded (with reasons in notes)
        notes           TEXT
    );
    -- Ranked snapshot rows (= vulnerability_snapshots of the logical model).
    CREATE TABLE risk_assessments (
        assessment_id TEXT NOT NULL REFERENCES risk_runs(assessment_id),
        cve_id        TEXT NOT NULL,
        rank          INTEGER NOT NULL,
        tier          INTEGER NOT NULL,         -- 1 exploited | 2 exploitation likely | 3 other
        grade         TEXT NOT NULL,            -- P1 | P2   (P0 is never assigned automatically)
        surface       INTEGER,                  -- 2 remote+noauth+noUI, 1 partial, 0 local/physical, NULL unknown
        cvss          REAL,
        cvss_version  TEXT,
        epss          REAL,
        epss_percentile REAL,
        epss_delta_pp REAL,
        in_kev        INTEGER NOT NULL,
        ransomware    INTEGER NOT NULL,
        exploited_by  TEXT,                     -- JSON array of evidence sources
        watchlists    TEXT NOT NULL,            -- JSON array, e.g. ["A","C"]
        technologies  TEXT,                     -- JSON array of matched Watchlist B names
        reasons       TEXT NOT NULL,            -- JSON array of human-readable reasons
        PRIMARY KEY (assessment_id, cve_id)
    ) WITHOUT ROWID;
    CREATE INDEX ix_ra_cve ON risk_assessments(cve_id);

    CREATE TABLE vulnerability_changes (
        assessment_id TEXT NOT NULL,
        compare_to    TEXT NOT NULL,            -- previous | previous_day
        cve_id        TEXT NOT NULL,
        change_type   TEXT NOT NULL,
        detail        TEXT,
        PRIMARY KEY (assessment_id, compare_to, cve_id, change_type)
    ) WITHOUT ROWID;

    CREATE TABLE watchlist_memberships (
        cve_id      TEXT NOT NULL,
        watchlist   TEXT NOT NULL,              -- A | B | C
        entered_at  TEXT NOT NULL,
        exited_at   TEXT,
        enter_assessment TEXT NOT NULL,
        exit_assessment  TEXT,
        PRIMARY KEY (cve_id, watchlist, entered_at)
    );
    CREATE INDEX ix_wm_open ON watchlist_memberships(watchlist, exited_at);
    """),
    (3, """
    -- Per-CVE lookups for the web detail bundle (measured: >10 min without these).
    CREATE INDEX ix_epss_scores_cve ON epss_scores(cve_id);
    CREATE INDEX ix_changes_cve ON vulnerability_changes(cve_id);
    CREATE INDEX ix_wm_cve ON watchlist_memberships(cve_id);
    CREATE INDEX ix_cvss_changes_cve ON cvss_changes(cve_id);
    """),
    (4, """
    -- ---------------- Incident & Human Threat Intelligence (Phase 5) ----------------
    -- Feeds are configured in config/news_sources.json and mirrored here each run.
    CREATE TABLE news_feeds (
        feed_id   TEXT PRIMARY KEY,
        name      TEXT NOT NULL,
        kind      TEXT NOT NULL,             -- media | agency | research
        lang      TEXT NOT NULL,
        region    TEXT NOT NULL,             -- global | kr
        required  INTEGER NOT NULL DEFAULT 0,
        url       TEXT NOT NULL,
        home      TEXT,
        note      TEXT,
        enabled   INTEGER NOT NULL DEFAULT 1
    );
    -- Per-feed state. status: ok | stale (no new item for N days) | discontinued (no item for
    -- M days) | unreachable (404/410/DNS) | error (other fetch/parse failure) | empty.
    CREATE TABLE feed_status (
        feed_id              TEXT PRIMARY KEY REFERENCES news_feeds(feed_id),
        last_attempt_at      TEXT,
        last_success_at      TEXT,
        last_http_status     INTEGER,
        last_error           TEXT,
        item_count           INTEGER,
        newest_item_at       TEXT,
        status               TEXT,
        status_reason        TEXT,
        consecutive_failures INTEGER NOT NULL DEFAULT 0
    );
    -- Title + short publisher summary + link only (never the article body).
    CREATE TABLE news_articles (
        article_id     TEXT PRIMARY KEY,      -- sha256(canonical url)[:20]
        feed_id        TEXT NOT NULL REFERENCES news_feeds(feed_id),
        url            TEXT NOT NULL,
        title          TEXT NOT NULL,
        summary        TEXT,
        published_at   TEXT,                  -- UTC, or NULL if the feed gave no usable date
        published_raw  TEXT,
        tz_assumed     INTEGER NOT NULL DEFAULT 0,
        first_seen_at  TEXT NOT NULL,
        last_seen_at   TEXT NOT NULL,
        updated_at     TEXT,                  -- title/summary changed after first seen
        content_hash   TEXT NOT NULL,
        lang           TEXT NOT NULL,
        region         TEXT NOT NULL,
        cves           TEXT NOT NULL DEFAULT '[]',
        incident_types TEXT NOT NULL DEFAULT '[]',
        human_types    TEXT NOT NULL DEFAULT '[]',
        services       TEXT NOT NULL DEFAULT '[]',
        korea          INTEGER NOT NULL DEFAULT 0,
        attacker_claim INTEGER NOT NULL DEFAULT 0,
        taxonomy_version TEXT,
        cluster_id     TEXT
    );
    CREATE INDEX ix_articles_pub ON news_articles(published_at);
    CREATE INDEX ix_articles_cluster ON news_articles(cluster_id);
    -- One row per event: articles about the same incident/campaign merged (rule-based).
    CREATE TABLE news_clusters (
        cluster_id      TEXT PRIMARY KEY,
        is_incident     INTEGER NOT NULL DEFAULT 0,
        is_human        INTEGER NOT NULL DEFAULT 0,
        title           TEXT NOT NULL,
        primary_article TEXT,
        first_published TEXT,
        last_published  TEXT,
        first_seen_at   TEXT NOT NULL,
        last_updated_at TEXT NOT NULL,
        article_count   INTEGER NOT NULL,
        source_count    INTEGER NOT NULL,
        sources         TEXT NOT NULL,
        cves            TEXT NOT NULL,
        incident_types  TEXT NOT NULL,
        human_types     TEXT NOT NULL,
        services        TEXT NOT NULL,
        korea           INTEGER NOT NULL DEFAULT 0,
        importance      TEXT NOT NULL,        -- 주요 | 일반 (rule-based, docs/07)
        importance_why  TEXT NOT NULL,
        verification    TEXT NOT NULL
    );
    CREATE INDEX ix_clusters_last ON news_clusters(last_published);
    """),
    (5, """
    -- Phase 7. Published reports are immutable snapshots (= executive_briefs / management_insights
    -- of the logical model): one per KST day, never rewritten, kept for the archive.
    CREATE TABLE executive_briefs (
        brief_date     TEXT PRIMARY KEY,       -- KST date (YYYY-MM-DD)
        generated_at   TEXT NOT NULL,          -- UTC
        scheduled_for  TEXT NOT NULL,          -- UTC of 06:30 KST that day
        version        TEXT NOT NULL,          -- generator + template versions
        content        TEXT NOT NULL,          -- JSON
        content_hash   TEXT NOT NULL
    );
    CREATE TABLE management_insights (
        insight_date   TEXT PRIMARY KEY,       -- KST date
        generated_at   TEXT NOT NULL,
        version        TEXT NOT NULL,
        content        TEXT NOT NULL,          -- JSON: up to 3 items, or none with the reason
        content_hash   TEXT NOT NULL
    );
    """),
    (6, """
    -- 법령·제도: agency guidance boards (config/legal.json). Title + date + link only.
    CREATE TABLE legal_boards (
        board_id        TEXT PRIMARY KEY,
        agency          TEXT NOT NULL,
        name            TEXT NOT NULL,
        url             TEXT NOT NULL,
        home            TEXT,
        last_attempt_at TEXT,
        last_success_at TEXT,
        last_error      TEXT,
        item_count      INTEGER,
        newest_item     TEXT,
        status          TEXT                  -- ok | error
    );
    CREATE TABLE legal_documents (
        doc_id        TEXT PRIMARY KEY,       -- sha256(canonical url)[:20]
        board_id      TEXT NOT NULL REFERENCES legal_boards(board_id),
        url           TEXT NOT NULL,
        title         TEXT NOT NULL,
        published     TEXT,                   -- board's posting date (YYYY-MM-DD) or NULL
        first_seen_at TEXT NOT NULL,
        last_seen_at  TEXT NOT NULL
    );
    CREATE INDEX ix_legal_docs_pub ON legal_documents(published);
    """),
    (7, """
    -- 법령 판본 주간 확인 (국가법령정보센터 공개 페이지). Latest check per law.
    CREATE TABLE legal_law_checks (
        law_key     TEXT PRIMARY KEY,         -- config laws[].short
        checked_at  TEXT NOT NULL,
        status      TEXT NOT NULL,            -- ok | error
        url         TEXT NOT NULL,
        title       TEXT,
        effective   TEXT,                     -- YYYY-MM-DD
        number      TEXT,                     -- 법률 제N호
        promulgated TEXT,
        change      TEXT,                     -- 일부개정 | 타법개정 | ...
        last_error  TEXT
    );
    -- SK 전략 인텔리전스: issues imported as-is from the original page, one row per issue date.
    CREATE TABLE strategic_reports (
        issue_date    TEXT PRIMARY KEY,       -- YYYY-MM-DD
        edition       TEXT NOT NULL,
        payload       TEXT NOT NULL,          -- the original report object (JSON)
        sha256        TEXT NOT NULL,
        first_seen_at TEXT NOT NULL,
        last_seen_at  TEXT NOT NULL,
        revised_at    TEXT                    -- set when the original changed an issue already stored
    );
    """),
    (8, """
    -- SK 주간 동향 (config/sk_watch.json): public headlines, title + date + link only.
    CREATE TABLE sk_sources (
        source_id       TEXT PRIMARY KEY,
        name            TEXT NOT NULL,
        url             TEXT NOT NULL,
        last_attempt_at TEXT,
        last_success_at TEXT,
        last_error      TEXT,
        item_count      INTEGER,
        newest_item     TEXT,
        status          TEXT                  -- ok | error
    );
    CREATE TABLE sk_items (
        item_id            TEXT PRIMARY KEY,  -- sha256(canonical url)[:20]
        source_id          TEXT NOT NULL REFERENCES sk_sources(source_id),
        url                TEXT NOT NULL,
        title              TEXT NOT NULL,
        published_at       TEXT NOT NULL,
        published_kst_date TEXT NOT NULL,     -- YYYY-MM-DD (KST): assigns the item to a week
        companies          TEXT NOT NULL,     -- JSON list of company keys (keyword rules)
        topics             TEXT NOT NULL,     -- JSON list of topic keys (keyword rules)
        first_seen_at      TEXT NOT NULL,
        last_seen_at       TEXT NOT NULL
    );
    CREATE INDEX ix_sk_items_day ON sk_items(published_kst_date);
    -- The Vercel-protected import of the original brief was replaced by the public-source digest.
    UPDATE intelligence_sources SET enabled=0 WHERE source_id='strategic';
    """),
    (9, """
    -- SK네트웍스 재무 요약 (OpenDART fnlttSinglAcnt): one row per filed periodic report.
    CREATE TABLE dart_corps (
        stock_code TEXT PRIMARY KEY,
        corp_code  TEXT NOT NULL,
        corp_name  TEXT NOT NULL,
        fetched_at TEXT NOT NULL
    );
    CREATE TABLE sk_financials (
        corp_code  TEXT NOT NULL,
        bsns_year  INTEGER NOT NULL,
        reprt_code TEXT NOT NULL,             -- 11013 Q1 | 11012 H1 | 11014 Q3 | 11011 annual
        rcept_no   TEXT,
        payload    TEXT NOT NULL,             -- JSON: CFS/OFS revenue and operating income, cumulative
        fetched_at TEXT NOT NULL,
        PRIMARY KEY (corp_code, bsns_year, reprt_code)
    );
    """),
    (10, """
    -- 정보보호·개인정보 판례·정책 (config/privacy_watch.json): title + date + link only.
    CREATE TABLE priv_sources (
        source_id       TEXT PRIMARY KEY,
        name            TEXT NOT NULL,
        url             TEXT NOT NULL,
        last_attempt_at TEXT,
        last_success_at TEXT,
        last_error      TEXT,
        item_count      INTEGER,
        newest_item     TEXT,
        status          TEXT                  -- ok | error
    );
    CREATE TABLE priv_items (
        item_id            TEXT PRIMARY KEY,  -- sha256(canonical url)[:20]
        source_id          TEXT NOT NULL REFERENCES priv_sources(source_id),
        url                TEXT NOT NULL,
        title              TEXT NOT NULL,
        published_at       TEXT NOT NULL,
        published_kst_date TEXT NOT NULL,
        jurisdiction       TEXT NOT NULL,     -- KR | US | EU | JP | OTHER (keyword rules)
        lang               TEXT NOT NULL,     -- ko | en | ja (source language)
        categories         TEXT NOT NULL,     -- JSON list (keyword rules)
        first_seen_at      TEXT NOT NULL,
        last_seen_at       TEXT NOT NULL
    );
    CREATE INDEX ix_priv_items_day ON priv_items(published_kst_date);
    """),
]

SOURCES = [
    ("nvd", "NIST National Vulnerability Database (CVE API 2.0)", "vulnerability",
     "https://services.nvd.nist.gov/rest/json/cves/2.0", None,
     "Public domain (US Gov). NVD requests attribution and use of an API key for higher rate limits.", "3h", 1),
    ("epss", "FIRST EPSS daily scores", "exploitation_probability",
     "https://epss.cyentia.com/epss_scores-current.csv.gz", "https://api.first.org/data/v1/epss",
     "FIRST EPSS usage agreement: free to use with attribution.", "3h (source publishes daily)", 1),
    ("kev", "CISA Known Exploited Vulnerabilities Catalog", "exploitation",
     "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
     "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
     "CC0 1.0 (cisagov/kev-data).", "3h", 1),
    ("nvd_kev", "NVD details for KEV CVEs (hasKev)", "exploitation",
     "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev", None,
     "Public domain (US Gov).", "24h full + 3h gap-fill", 0),
    ("news", "Security media & agency feeds (RSS/Atom)", "incident_human_threat",
     "config/news_sources.json", None,
     "Publisher feeds; only title, short summary, date and link are stored, with attribution.", "3h", 0),
    ("legal", "Agency guidance boards (KISA · PIPC · FSEC)", "legal_guidance",
     "config/legal.json", None,
     "Public agency boards; only title, posting date and link are stored, with attribution.", "3h", 0),
    ("legal_laws", "Law versions (국가법령정보센터, public law pages)", "legal_version",
     "https://www.law.go.kr/", None,
     "Public law information; only version metadata (number, dates, amendment type) is stored.", "weekly", 0),
    ("sk_news", "SK 주간 동향 (public newsrooms, media RSS and public article lists)", "strategic_digest",
     "config/sk_watch.json", None,
     "Official newsrooms and media feeds; only title, date and link are stored, with attribution.", "3h", 0),
    ("sk_financials", "SK네트웍스 재무 요약 (FSS OpenDART API)", "financials",
     "https://opendart.fss.or.kr/api/fnlttSinglAcnt.json", None,
     "Public disclosure data via OpenDART (free key in DART_API_KEY secret); figures as filed.", "3h", 0),
    ("privacy_watch", "정보보호·개인정보 판례·정책 (courts, regulators, law firms, media: KR/US/EU/JP)", "privacy_law",
     "config/privacy_watch.json", None,
     "Public feeds and lists; only title, date and link are stored, with attribution.", "3h", 0),
]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso(s: str | None) -> datetime | None:
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    d = datetime.fromisoformat(s)
    if d.tzinfo is None:          # NVD timestamps are UTC without offset
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc)


def connect(path: Path | str) -> sqlite3.Connection:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=30, isolation_level=None)  # autocommit; explicit transactions
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA journal_mode=WAL" if str(path) != ":memory:" else "PRAGMA journal_mode=MEMORY")
    con.execute("PRAGMA busy_timeout=30000")
    migrate(con)
    return con


def migrate(con: sqlite3.Connection) -> None:
    con.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
    done = {r[0] for r in con.execute("SELECT version FROM schema_migrations")}
    for version, sql in MIGRATIONS:
        if version in done:
            continue
        con.execute("BEGIN")
        try:
            for stmt in [s for s in sql.split(";") if s.strip()]:
                con.execute(stmt)
            con.execute("INSERT INTO schema_migrations VALUES (?, ?)", (version, iso(utcnow())))
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            raise
    for row in SOURCES:
        con.execute("""INSERT INTO intelligence_sources
            (source_id, name, category, primary_url, fallback_url, license_note, schedule, is_core)
            VALUES (?,?,?,?,?,?,?,?)
            ON CONFLICT(source_id) DO UPDATE SET name=excluded.name, primary_url=excluded.primary_url,
              fallback_url=excluded.fallback_url, license_note=excluded.license_note""", row)


@contextmanager
def transaction(con: sqlite3.Connection):
    con.execute("BEGIN IMMEDIATE")
    try:
        yield con
    except BaseException:
        con.execute("ROLLBACK")
        raise
    else:
        con.execute("COMMIT")


class LockHeld(Exception):
    pass


def acquire_lock(con: sqlite3.Connection, name: str, ttl: timedelta = timedelta(hours=2)) -> str:
    """Prevent overlapping runs. A stale lock (past expiry) is taken over."""
    holder = uuid.uuid4().hex
    now = utcnow()
    with transaction(con):
        row = con.execute("SELECT holder, expires_at FROM run_lock WHERE name=?", (name,)).fetchone()
        if row and parse_iso(row["expires_at"]) > now:
            raise LockHeld(f"lock '{name}' held by {row['holder']} until {row['expires_at']}")
        con.execute("INSERT OR REPLACE INTO run_lock VALUES (?,?,?,?)", (name, holder, iso(now), iso(now + ttl)))
    return holder


def release_lock(con: sqlite3.Connection, name: str, holder: str) -> None:
    con.execute("DELETE FROM run_lock WHERE name=? AND holder=?", (name, holder))
