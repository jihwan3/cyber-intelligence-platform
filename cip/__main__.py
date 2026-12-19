"""CLI.

  python -m cip collect [--sources kev,nvd,nvd_kev,epss,news,legal,legal_laws,sk_news,sk_financials,privacy_watch] [--mode auto|full|incremental] [--no-assess]
      (legal_laws is weekly: they run only when due, or always with --mode full)
  python -m cip assess
  python -m cip health  [--fail-on Failed]
  python -m cip dbcheck [--baseline old.db]
  python -m cip brief   [--force]    # publish today's CYBER INTELLIGENCE BRIEF + management insight
  python -m cip export
  python -m cip status
"""
from __future__ import annotations

import argparse
import json
import sys
import uuid

from . import config, db, executive, export, health, risk, weekly
from .collectors import dart_fin, epss, kev, laws, legal, news, nvd, privacy_watch, sk_news
from .http import HttpClient
from .runs import run_collector

# KEV first so NVD/EPSS can use it for tracking scope; EPSS last so newly
# tracked CVEs get their history row on the same run.
ORDER = ["kev", "nvd", "nvd_kev", "epss", "news", "legal", "legal_laws", "sk_news", "sk_financials", "privacy_watch"]


def cmd_collect(args, s: config.Settings) -> int:
    con = db.connect(s.db_path)
    batch = uuid.uuid4().hex
    try:
        holder = db.acquire_lock(con, "collect")
    except db.LockHeld as e:
        for src in args.sources:
            rec_status, _ = run_collector(con, src, args.mode, batch, lambda rec: "skipped")
        print(f"SKIPPED: {e}", file=sys.stderr)
        return 3
    results = {}
    try:
        http = HttpClient(user_agent=s.user_agent, timeout=120)
        for src in [x for x in ORDER if x in args.sources]:
            if src in weekly.WEEKLY_SOURCES and args.mode != "full":
                due, why = weekly.is_due(con, src)
                if not due:
                    print(f"[{src}] not due (weekly): {why}")
                    continue
            if src == "kev":
                fn = lambda rec: kev.collect(con, http, rec)
            elif src == "nvd":
                fn = lambda rec: nvd.collect(con, http, rec, mode=args.mode, window_days=s.critical_window_days,
                                             api_key=s.nvd_api_key)
            elif src == "nvd_kev":
                fn = lambda rec: nvd.collect_kev_details(con, http, rec, api_key=s.nvd_api_key)
            elif src == "news":
                ncfg = news.load_sources()
                # Separate client: the allowlist is exactly the configured feed hosts.
                nhttp = HttpClient(user_agent=s.user_agent, timeout=30, max_attempts=2,
                                   allowed_hosts=news.feed_hosts(ncfg))
                fn = lambda rec: news.collect(con, nhttp, rec, ncfg)
            elif src == "legal":
                lcfg = legal.load_config()
                lhttp = HttpClient(user_agent=s.user_agent, timeout=45, max_attempts=2,
                                   allowed_hosts=legal.board_hosts(lcfg))
                fn = lambda rec: legal.collect(con, lhttp, rec, lcfg)
            elif src == "legal_laws":
                lcfg2 = legal.load_config()
                whttp = HttpClient(user_agent=s.user_agent, timeout=45, max_attempts=2,
                                   allowed_hosts=frozenset({laws.LAW_HOST}))
                fn = lambda rec: laws.collect(con, whttp, rec, lcfg2)
            elif src == "sk_news":
                kcfg = sk_news.load_config()
                khttp = HttpClient(user_agent=s.user_agent, timeout=45, max_attempts=2,
                                   allowed_hosts=sk_news.source_hosts(kcfg))
                fn = lambda rec: sk_news.collect(con, khttp, rec, kcfg)
            elif src == "sk_financials":
                fcfg = sk_news.load_config()
                fhttp = HttpClient(user_agent=s.user_agent, timeout=60, max_attempts=2,
                                   allowed_hosts=frozenset({dart_fin.HOST}))
                fn = lambda rec: dart_fin.collect(con, fhttp, rec, fcfg)
            elif src == "privacy_watch":
                pcfg = privacy_watch.load_config()
                phttp = HttpClient(user_agent=s.user_agent, timeout=45, max_attempts=2,
                                   allowed_hosts=privacy_watch.source_hosts(pcfg))
                fn = lambda rec: privacy_watch.collect(con, phttp, rec, pcfg)
            else:
                fn = lambda rec: epss.collect(con, http, rec, raw_dir=s.raw_dir, retention_days=s.raw_retention_days)
            status, rec = run_collector(con, src, args.mode, batch, fn)
            st = rec.stats
            results[src] = status
            print(f"[{src}] {status}: expected={st.expected_count} collected={st.collected_count} "
                  f"validated={st.validated_count} dup={st.duplicate_count} rejected={st.rejected_count} "
                  f"written={st.written_count} requests={st.http_requests} data_ts={st.data_timestamp}"
                  + (f" fallback={st.fallback_used}" if st.fallback_used else ""))
            for n in st.notes:
                print(f"    - {n.splitlines()[0][:300]}")
        if not args.no_assess:
            _print_assessment(risk.assess(con))
            _publish_reports(con)
    finally:
        db.release_lock(con, "collect", holder)
    export.write_all(con, s.export_dir, s.site_dir)
    return 1 if any(v == "failed" for v in results.values()) else 0


def _print_assessment(res: dict) -> None:
    print(f"[assess] population={res['population']} quality={res['quality']}"
          + (f" degraded={','.join(res['degraded_inputs'])}" if res["degraded_inputs"] else "")
          + f" changes(prev)={res['changes']['previous']} changes(prev_day)={res['changes']['previous_day']}"
          f" pruned_snapshots={res['pruned_snapshots']} pruned_cves={res['pruned_cves']}"
          f" input_hash={res['input_hash'][:12]}")


def _publish_reports(con, force: bool = False) -> None:
    """Daily brief/insight. A failure here must not fail data collection: it is logged and the
    previous reports stay published."""
    try:
        r = executive.maybe_publish(con, force=force)
        print(f"[brief] {r['date']} brief={r['brief']} insight={r['insight']}")
    except Exception as e:  # noqa: BLE001 - reported, collection result unaffected
        print(f"[brief] FAILED: {type(e).__name__}: {e}", file=sys.stderr)


def cmd_brief(args, s) -> int:
    con = db.connect(s.db_path)
    try:
        holder = db.acquire_lock(con, "collect")
    except db.LockHeld as e:
        print(f"SKIPPED: {e}", file=sys.stderr)
        return 3
    try:
        r = executive.maybe_publish(con, force=args.force)
        print(f"[brief] {r['date']} brief={r['brief']} insight={r['insight']}")
    finally:
        db.release_lock(con, "collect", holder)
    export.write_all(con, s.export_dir, s.site_dir)
    return 0


def cmd_assess(args, s) -> int:
    con = db.connect(s.db_path)
    try:
        holder = db.acquire_lock(con, "collect")
    except db.LockHeld as e:
        print(f"SKIPPED: {e}", file=sys.stderr)
        return 3
    try:
        _print_assessment(risk.assess(con))
    finally:
        db.release_lock(con, "collect", holder)
    export.write_all(con, s.export_dir, s.site_dir)
    return 0


def cmd_snapshot(args, s) -> int:
    """Consistent, compacted single-file copy (folds the WAL) for persistence."""
    from pathlib import Path
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    con = db.connect(s.db_path)
    try:
        con.execute("VACUUM INTO ?", (str(out),))
    finally:
        con.close()
    print(f"snapshot written: {out} ({out.stat().st_size} bytes)")
    return 0


def cmd_dbcheck(args, s) -> int:
    """Guard before persisting: integrity + 'append-only' tables must not shrink vs a baseline DB."""
    import sqlite3
    con = db.connect(s.db_path)
    try:
        ok = con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        tables = ["collection_runs", "kev_snapshots", "epss_history", "risk_runs", "watchlist_memberships",
                  "executive_briefs", "management_insights", "legal_documents", "sk_items"]
        counts = {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in tables}
    finally:
        con.close()
    print(json.dumps({"integrity": "ok" if ok else "FAILED", "counts": counts}))
    if not ok:
        return 1
    if args.baseline:
        b = sqlite3.connect(f"file:{args.baseline}?mode=ro", uri=True)
        try:
            for t in tables:
                try:
                    n = b.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                except sqlite3.OperationalError:
                    continue        # table did not exist in the older schema
                if counts[t] < n:
                    print(f"REFUSE: {t} shrank {n} -> {counts[t]}", file=sys.stderr)
                    return 1
        finally:
            b.close()
    return 0


def cmd_health(args, s) -> int:
    con = db.connect(s.db_path)
    rep = health.report(con)
    for src in rep["sources"]:
        print(f"{src['source_id']:10} {src['status']:14} last_success={src['last_success']} "
              f"data={src['data_version']} {'; '.join(src['reasons'])}")
    print("OVERALL:", rep["overall"])
    return 1 if args.fail_on and rep["overall"] in args.fail_on.split(",") else 0


def cmd_status(args, s) -> int:
    con = db.connect(s.db_path)
    for r in con.execute("SELECT source_id, mode, started_at, status, expected_count, validated_count, "
                         "duration_sec, error FROM collection_runs ORDER BY started_at DESC LIMIT ?", (args.limit,)):
        print(json.dumps(dict(r), ensure_ascii=False))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="cip")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--sources", default=",".join(ORDER), type=lambda v: [x.strip() for x in v.split(",") if x.strip()])
    c.add_argument("--mode", default="auto", choices=["auto", "full", "incremental"])
    c.add_argument("--no-assess", action="store_true", help="skip the risk assessment step")
    h = sub.add_parser("health")
    h.add_argument("--fail-on", default=None, help="comma list of overall states that should exit 1")
    sub.add_parser("export")
    sub.add_parser("assess")
    b = sub.add_parser("brief")
    b.add_argument("--force", action="store_true", help="re-generate today's reports even if published")
    dc = sub.add_parser("dbcheck")
    dc.add_argument("--baseline", default=None, help="previous DB file; append-only tables must not shrink")
    sn = sub.add_parser("snapshot")
    sn.add_argument("out")
    st = sub.add_parser("status")
    st.add_argument("--limit", type=int, default=20)
    args = p.parse_args(argv)
    s = config.load()
    if args.cmd == "snapshot":
        return cmd_snapshot(args, s)
    if args.cmd == "assess":
        return cmd_assess(args, s)
    if args.cmd == "brief":
        return cmd_brief(args, s)
    if args.cmd == "dbcheck":
        return cmd_dbcheck(args, s)
    if args.cmd == "collect":
        bad = set(args.sources) - set(ORDER)
        if bad:
            p.error(f"unknown sources: {bad}")
        return cmd_collect(args, s)
    if args.cmd == "health":
        return cmd_health(args, s)
    if args.cmd == "export":
        export.write_all(db.connect(s.db_path), s.export_dir, s.site_dir)
        return 0
    return cmd_status(args, s)


if __name__ == "__main__":
    sys.exit(main())
