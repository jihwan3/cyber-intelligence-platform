"use client";
import { useEffect, useState } from "react";

export const BASE = process.env.NEXT_PUBLIC_BASE_PATH || "";

export type Status = "Healthy" | "Delayed" | "Degraded" | "Failed" | "Unknown" | "Not configured";
export type Grade = "P0" | "P1" | "P2";

export interface Vuln {
  id: string; rank: number; tier: 1 | 2 | 3; grade: Grade; wl: string[];
  cvss: number | null; cvssV: string | null; epss: number | null; pct: number | null; dEpss: number | null;
  kev: boolean; rw: boolean; surface: number | null; tech: string[]; vp: string | null; pub: string | null;
  kevAdded: string | null; kevDue: string | null; title: string; chg: string[];
}

export interface SourceHealth {
  source_id: string; name: string; status: Status; is_core: boolean; last_success_kst: string | null;
  next_scheduled_run_kst: string | null; data_version: string | null; reasons: string[];
}

export interface Alert {
  id: string; type: string; severity: "Urgent" | "High" | "Unknown"; label: string; cve: string | null;
  detail: string | null; at: string; atKst: string | null; rank?: number | null; grade?: Grade | null;
  cvss?: number | null; epss?: number | null; title?: string | null;
  category: "vulnerability" | "system" | "incident" | "human"; source?: string; event?: string;
}

export interface NewsArticle {
  feed: string; kind: "media" | "agency" | "research"; title: string; url: string; summary: string | null;
  publishedKst: string | null; tzAssumed: boolean; lang: string;
}
export interface IntelEvent {
  id: string; title: string; importance: "주요" | "일반"; why: string[]; verification: string;
  firstPublishedKst: string | null; lastPublishedKst: string | null; lastPublished: string | null; firstSeen: string;
  state: "신규" | "업데이트" | null; articleCount: number; sourceCount: number; sources: string[]; korea: boolean;
  incidentTypes: string[]; humanTypes: string[]; services: { name: string; group: string | null }[];
  cves: { id: string; kev: boolean; tracked: boolean }[]; articles: NewsArticle[];
}
export interface FeedStatus {
  feed_id: string; name: string; kind: string; lang: string; region: string; required: number; home: string | null;
  status: "ok" | "stale" | "discontinued" | "unreachable" | "error" | "empty" | null; status_reason: string | null;
  last_success_kst: string | null; newest_kst: string | null; item_count: number | null;
  last_http_status: number | null; last_error: string | null; consecutive_failures: number | null;
}
export interface EventBundle { collected: boolean; taxonomy: string; note: string; feeds: FeedStatus[]; items: IntelEvent[] }

export interface Summary {
  generated_at: string; generated_at_kst: string; overall: Status; sources: SourceHealth[];
  assessment: { assessment_id: string; assessed_at: string; model_version: string; input_quality: string;
    population: number; epss_date: string | null; kev_version: string | null; baseline_day: string | null;
    notes: string | null } | null;
  kpis: { critical_30d: number; critical_30d_new_vs_previous_day: number | null; exploited_tracked: number;
    kev_added_since_yesterday: number; epss_surge_day_over_day: number; core_technology: number;
    p1: number; p2: number } | null;
  top: Vuln[];
  watchlistA: { coverage: string; unscored_in_window: number; epss_score_date: string | null;
    epss_previous_date: string | null; definition: string };
  trends: { labels: string[]; critical_by_nvd_published: number[]; kev_added: number[]; note: string };
  alerts: Alert[]; alertCounts: { urgent: number; high: number; system: number };
  newsKpis: { incidents_24h: number | null; incidents_major_72h: number | null; human_7d: number | null };
  topIncidents: Pick<IntelEvent, "id" | "title" | "importance" | "verification" | "lastPublishedKst" | "sourceCount" | "incidentTypes" | "korea" | "state">[];
  notice: string;
}

type State<T> = { data: T | null; error: string | null; loading: boolean };

// One in-flight/settled request per file per page view (the shell and the page share summary.json).
const cache = new Map<string, Promise<unknown>>();
function load(path: string): Promise<unknown> {
  let p = cache.get(path);
  if (!p) {
    p = fetch(`${BASE}/data/${path}`, { cache: "no-cache" }).then(async (r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status} — ${path}`);
      return r.json();
    });
    p.catch(() => cache.delete(path));   // allow retry after a failure
    cache.set(path, p);
  }
  return p;
}

/** Fetch a JSON file from the data bundle. Errors are surfaced, never replaced by defaults. */
/** Shared cached loader, for pages that need several files at once. */
export const loadJson = <T,>(path: string) => load(path) as Promise<T>;

export function useJson<T>(path: string | null): State<T> {
  const [s, setS] = useState<State<T>>({ data: null, error: null, loading: !!path });
  useEffect(() => {
    if (!path) return;
    let alive = true;
    setS({ data: null, error: null, loading: true });
    load(path)
      .then((d) => d as T)
      .then((d) => alive && setS({ data: d, error: null, loading: false }))
      .catch((e: Error) => alive && setS({ data: null, error: e.message, loading: false }));
    return () => { alive = false; };
  }, [path]);
  return s;
}

// ---- formatting: null always renders as an explicit "unknown", never as 0 ----
export const nf = new Intl.NumberFormat("ko-KR");
export const fmtInt = (n: number | null | undefined) => (n === null || n === undefined ? null : nf.format(n));
export const fmtPct = (p: number | null | undefined, digits = 2) => {
  if (p === null || p === undefined) return null;
  const s = (p * 100).toFixed(digits);
  // never round a value below 1 up to "100%" (EPSS 0.99999 is not certainty)
  return p < 1 && Number(s) >= 100 ? `>${(100 - 10 ** -digits).toFixed(digits)}%` : `${s}%`;
};
export const fmtPp = (p: number | null | undefined) =>
  p === null || p === undefined ? null : `${p > 0 ? "+" : ""}${p.toFixed(2)}%p`;

/** Only http(s) links from external data are rendered as links. */
export function safeHref(u: string | null | undefined): string | null {
  if (!u) return null;
  try {
    const p = new URL(u);
    return p.protocol === "https:" || p.protocol === "http:" ? p.href : null;
  } catch {
    return null;
  }
}

export const nvdUrl = (id: string) => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`;
export const cveUrl = (id: string) => `https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}`;
export const SURFACE_LABEL: Record<string, string> = {
  "2": "원격·인증 불필요·상호작용 불필요", "1": "원격(인증 또는 상호작용 필요)", "0": "로컬/물리 접근", null: "미확인",
};
export const CHANGE_LABEL: Record<string, string> = {
  new_entry: "신규 편입", rank_up: "순위 상승", rank_down: "순위 하락", new_kev: "신규 KEV 등재",
  new_exploitation: "신규 실제 악용", cvss_change: "CVSS 변경", grade_change: "등급 변경",
  epss_surge: "EPSS 급등", epss_rising: "EPSS 상승", watchlist_enter_A: "A 편입", watchlist_enter_B: "B 편입",
  watchlist_enter_C: "C 편입", watchlist_exit_B: "B 제외", watchlist_exit_C: "C 제외",
  aged_out_30d: "30일 경과", tracking_ended: "추적 종료",
};
export const changeLabel = (c: string) => CHANGE_LABEL[c.split(" ")[0]] ?? c;
