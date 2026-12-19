"use client";
import { useEffect, useState, type ReactNode } from "react";
import { Badge, ErrorState, Loading, PageHeader } from "@/components/ui";
import { safeHref, useJson } from "@/lib/data";

/* 정보보호 판례·정책 — daily (KST) issues of privacy/security court, regulator and policy headlines
   from KR/US/EU/JP sources (cip/collectors/privacy_watch.py, keyword rules). Foreign items open
   through a machine-translation link. Days with a Claude-written note (config/privacy_analysis/
   <date>.json, written by a scheduled task) show it labelled with author and time. */

interface Item {
  title: string; url: string; date: string; source: string; official: boolean; lang: string;
  jurisdiction: string; jurisdictionLabel: string; categories: string[]; categoryLabels: string[]; translateUrl: string | null;
  ko: string | null; koSummary: string | null;
}
interface Ref { url: string; title?: string; ko?: string | null; date?: string; source?: string; translateUrl?: string | null }
interface Point { text: string; evidence?: string[]; refs?: Ref[] }
interface Analysis {
  date: string; author: string; writtenKst: string; method: string; limits: string[]; headline: string;
  regions: { key: string; title: string; summary?: string; points: Point[] }[];
  insights: { key: string; title: string; points: Point[] }[];
  translations?: { url: string; ko: string; summary?: string }[];
}
interface Day {
  id: string; date: string; status: string; total: number; byJurisdiction: { key: string; label: string; n: number }[];
  byCategory: { key: string; label: string; n: number }[]; analysis: Analysis | null; items: Item[];
}
interface SourceState { id: string; name: string; home: string; jurisdiction: string; status: "ok" | "error" | null; lastError: string | null; count: number | null }
interface Index {
  meta: { schedule: string; lastAttemptKst: string | null; lastSuccessKst: string | null; lastStatus: string | null; days: number; sources: SourceState[]; note: string;
    excluded: { name: string; url: string; reason: string }[]; jurisdictions: { key: string; label: string }[];
    categories: { key: string; label: string }[] };
  issues: { id: string; date: string; total: number; analysis: boolean; byJurisdiction: Record<string, number> }[];
}
const ID = /^d-\d{4}-\d{2}-\d{2}$/;
const day = (k: string | null | undefined) => (k ? k.slice(0, 16).replace("T", " ") : "—");
const LANG: Record<string, string> = { en: "영문", ja: "일문" };

function Kicker({ children }: { children: ReactNode }) {
  return <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-accent">{children}</div>;
}

function Ext({ href, children, className = "" }: { href: string | null | undefined; children: ReactNode; className?: string }) {
  const h = safeHref(href ?? "");
  return h ? <a href={h} target="_blank" rel="noopener noreferrer nofollow" className={`hover:underline ${className}`}>{children}</a> : <span className={className}>{children}</span>;
}

function Evidence({ p }: { p: Point }) {
  const refs: Ref[] = p.refs ?? (p.evidence ?? []).map((url) => ({ url }));
  if (!refs.length) return null;
  return (
    <span className="ml-1 inline-flex flex-wrap gap-1 align-middle">
      {refs.map((r, i) => (
        <Ext key={r.url} href={r.translateUrl ?? r.url} className="rounded border border-line px-1 text-[10px] leading-4 text-ink-3 hover:text-ink">
          <span title={r.title ? `${r.source} · ${r.date} · ${r.ko ?? r.title}` : r.url}>{r.source ?? `근거 ${i + 1}`}</span>
        </Ext>
      ))}
    </span>
  );
}

function AnalysisView({ a }: { a: Analysis }) {
  const [tab, setTab] = useState(a.regions[0]?.key ?? "");
  const reg = a.regions.find((r) => r.key === tab) ?? a.regions[0];
  return (
    <section className="grid gap-4 border-b border-line p-6 sm:p-8" aria-label="일일 분석">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-lg font-bold text-ink">오늘의 분석</h2>
        <Badge tone="info">{a.author} 작성 · {a.writtenKst}</Badge>
        <span className="text-xs text-ink-3">수집된 제목 기준 · 예약 작업으로 작성</span>
      </div>
      <p className="rounded-xl border border-line bg-accent-wash/40 p-4 text-sm font-medium leading-relaxed text-ink">{a.headline}</p>
      <div className="grid gap-3 lg:grid-cols-2">
        {a.insights.map((ins) => (
          <article key={ins.key} className="rounded-xl border border-line bg-surface-2/50 p-4">
            <Kicker>{ins.title}</Kicker>
            <ol className="mt-2 grid list-decimal gap-2 pl-4 text-sm leading-relaxed text-ink-2 marker:text-ink-3">
              {ins.points.map((p, i) => <li key={i}>{p.text}<Evidence p={p} /></li>)}
            </ol>
          </article>
        ))}
      </div>
      <div role="tablist" aria-label="국가·지역" className="flex flex-wrap gap-1.5">
        {a.regions.map((r) => (
          <button key={r.key} role="tab" aria-selected={r.key === reg?.key} onClick={() => setTab(r.key)}
            className={`rounded-full border px-3 py-1 text-sm ${r.key === reg?.key ? "border-accent bg-accent-wash text-ink" : "border-line text-ink-2 hover:text-ink"}`}>
            {r.title}
          </button>
        ))}
      </div>
      {reg && (
        <div role="tabpanel" className="rounded-xl border border-line p-4">
          {reg.summary && <p className="mb-2 text-sm font-medium text-ink">{reg.summary}</p>}
          <ul className="grid gap-2 text-sm leading-relaxed text-ink-2">
            {reg.points.map((p, i) => <li key={i} className="border-l-2 border-line pl-3">{p.text}<Evidence p={p} /></li>)}
          </ul>
        </div>
      )}
      <details className="text-xs text-ink-3">
        <summary className="cursor-pointer select-none hover:text-ink-2">작성 방법과 한계</summary>
        <p className="mt-1.5">{a.method}</p>
        <ul className="mt-1 list-disc pl-4">{a.limits.map((l) => <li key={l}>{l}</li>)}</ul>
      </details>
    </section>
  );
}

function DayView({ d, meta }: { d: Day; meta: Index["meta"] }) {
  const [jur, setJur] = useState("");
  const [cat, setCat] = useState("");
  const items = d.items.filter((x) => (!jur || x.jurisdiction === jur) && (!cat || x.categories.includes(cat)));
  const sel = "rounded-lg border border-line bg-surface-2 px-2.5 py-1.5 text-sm text-ink";
  return (
    <>
      <div className="grid grid-cols-3 gap-2 border-b border-line p-6 sm:grid-cols-6 sm:gap-3 sm:p-8">
        <article className="rounded-xl border border-line bg-surface-2/50 p-3 sm:p-4">
          <Kicker>전체</Kicker>
          <div className="tnum mt-2 text-[22px] font-bold leading-none text-ink">{d.total}<span className="ml-1 text-sm font-medium text-ink-3">건</span></div>
        </article>
        {d.byJurisdiction.map((j) => (
          <button key={j.key} onClick={() => setJur(jur === j.key ? "" : j.key)} aria-pressed={jur === j.key}
            className={`rounded-xl border p-3 text-left sm:p-4 ${jur === j.key ? "border-accent bg-accent-wash/40" : "border-line bg-surface-2/50 hover:border-accent/60"}`}>
            <Kicker>{j.label}</Kicker>
            <div className="tnum mt-2 text-[22px] font-bold leading-none text-ink">{j.n}<span className="ml-1 text-sm font-medium text-ink-3">건</span></div>
          </button>
        ))}
      </div>
      {d.analysis ? <AnalysisView a={d.analysis} /> : (
        <p className="border-b border-line px-6 py-4 text-xs text-ink-3 sm:px-8">
          {d.status.startsWith("진행") ? "오늘 분석은 다음 날 아침 예약 작업이 작성합니다." : "이 날짜의 분석은 작성되지 않았습니다."} 아래 목록은 규칙 기반 자동 수집 결과입니다.
        </p>
      )}
      <section className="grid gap-3 p-6 sm:p-8">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="mr-auto text-lg font-bold text-ink">수집 항목 <span className="tnum text-sm font-normal text-ink-3">{items.length}/{d.total}건</span></h2>
          <select aria-label="국가 필터" className={sel} value={jur} onChange={(e) => setJur(e.target.value)}>
            <option value="">전체 국가</option>{meta.jurisdictions.map((j) => <option key={j.key} value={j.key}>{j.label}</option>)}
          </select>
          <select aria-label="분류 필터" className={sel} value={cat} onChange={(e) => setCat(e.target.value)}>
            <option value="">전체 분류</option>{meta.categories.map((c) => <option key={c.key} value={c.key}>{c.label}</option>)}
          </select>
        </div>
        {items.length === 0 ? <p className="py-6 text-center text-sm text-ink-3">{d.total === 0 ? "이 날짜에 수집된 항목이 아직 없습니다." : "조건에 맞는 항목이 없습니다."}</p> : (
          <ul className="divide-y divide-line rounded-xl border border-line">
            {items.map((x) => {
              return (
                <li key={x.url} className="grid gap-1 px-4 py-3">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-ink-3">
                    <span className="rounded-md bg-accent-wash px-1.5 py-0.5 font-medium text-ink">{x.jurisdictionLabel}</span>
                    <span>{x.source}</span>
                    {x.official && <Badge tone="info">공식</Badge>}
                    {x.categoryLabels.filter((c) => c !== "기타").map((c) => <span key={c} className="rounded-full border border-line px-2 py-0.5 text-[11px] text-ink-2">{c}</span>)}
                  </div>
                  {x.ko && <div className="text-sm font-semibold text-ink">{x.ko}</div>}
                  <div className={x.ko ? "text-xs text-ink-2" : "text-sm font-medium text-ink"}>
                    <Ext href={x.url}>{x.title} ↗</Ext>
                  </div>
                  {x.koSummary && <p className="text-xs leading-relaxed text-ink-2">{x.koSummary}</p>}
                  {x.translateUrl && (
                    <div className="text-xs"><Ext href={x.translateUrl} className="text-accent">한국어로 보기 ({LANG[x.lang] ?? x.lang} 원문 · Google 번역) ↗</Ext></div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </>
  );
}

export default function Page() {
  const idx = useJson<Index>("privacy/index.json");
  const [selected, setSelected] = useState<string | null>(null);
  useEffect(() => {
    const v = new URLSearchParams(window.location.search).get("v");
    if (v && ID.test(v)) setSelected(v);
  }, []);
  const issues = idx.data?.issues ?? [];
  // Default: the latest day that has an analysis note, else the latest day.
  const current = issues.find((x) => x.id === selected) ?? issues.find((x) => x.analysis) ?? issues[0];
  const rep = useJson<Day>(current && ID.test(current.id) ? `privacy/${current.id}.json` : null);

  if (idx.loading) return <Loading what="정보보호 판례·정책" />;
  if (idx.error || !idx.data) return <ErrorState error={idx.error ?? "privacy/index.json 없음"} />;
  const m = idx.data.meta;
  const failing = m.sources.filter((x) => x.status === "error");
  const choose = (id: string) => {
    setSelected(id);
    const u = new URL(window.location.href);
    u.searchParams.set("v", id);
    window.history.replaceState(null, "", u);
  };
  const pos = current ? issues.indexOf(current) : -1;
  const label = (x: Index["issues"][number]) =>
    `${x.date} · ${x.total}건${x.analysis ? " · 분석 포함" : ""}${Object.entries(x.byJurisdiction).length ? " (" + Object.entries(x.byJurisdiction).map(([k, n]) => `${m.jurisdictions.find((j) => j.key === k)?.label ?? k} ${n}`).join(", ") + ")" : ""}`;

  return (
    <>
      <PageHeader title="정보보호 판례·정책" en="Privacy & Security Law Watch"
        desc="한국·미국·EU·일본 등의 정보보호·개인정보 관련 판결·재판, 제재·처분, 정책·입법 소식을 법원·감독기관·로펌·언론의 공개 출처에서 매일 모읍니다. 해외 기사는 '한국어로 보기'로 번역해 볼 수 있고, 국가별 분석과 Insight는 Claude가 매일 아침 작성합니다."
        right={<span className="text-xs text-ink-3">{m.schedule} · 마지막 수집 <b className="tnum text-ink-2">{day(m.lastAttemptKst)}</b>{m.lastStatus === "partial" ? " (일부 출처 실패)" : m.lastStatus === "failed" ? " (실패)" : ""}</span>} />

      <div role="note" className="mb-5 grid gap-2 rounded-2xl border border-line bg-surface-2 p-4 text-xs">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <b className="text-sm text-ink">수집 출처 {m.sources.length}곳</b>
          {m.sources.map((x) => (
            <span key={x.id} className="inline-flex items-center gap-1 text-ink-2">
              <span aria-hidden className={`inline-block h-2 w-2 rounded-full ${x.status === "ok" ? "bg-[color:var(--s-healthy)]" : x.status === "error" ? "bg-[color:var(--s-urgent)]" : "bg-[color:var(--s-unknown)]"}`} />
              <Ext href={x.home}>{x.name}</Ext>
              <span className="sr-only">{x.status === "ok" ? "수집 정상" : x.status === "error" ? "수집 실패" : "미수집"}</span>
            </span>
          ))}
          <span className="text-ink-3">+ 개인정보보호위원회·KISA 게시판(법령·제도 수집 결과)</span>
        </div>
        {failing.length > 0 && <p className="break-all text-ink-2">수집 실패: {failing.map((x) => `${x.name} (${x.lastError})`).join(" · ")}</p>}
        <details className="text-ink-3">
          <summary className="cursor-pointer select-none hover:text-ink-2">수집하지 않는 출처 {m.excluded.length}곳 · 사유</summary>
          <ul className="mt-1.5 grid gap-1 pl-1">
            {m.excluded.map((x) => <li key={x.url}><b className="font-medium text-ink-2">{x.name}</b> — {x.reason}</li>)}
          </ul>
        </details>
      </div>

      {!current ? <ErrorState error="표시할 날짜가 없습니다." /> : (
        <article className="card overflow-hidden rounded-2xl border border-line bg-surface">
          <header className="relative border-b border-line p-6 sm:p-8">
            <span aria-hidden className="pointer-events-none absolute inset-0 bg-[radial-gradient(600px_220px_at_100%_0%,var(--glow-1),transparent_70%)]" />
            <div className="relative">
              <Kicker>Daily Privacy &amp; Security Law Watch / {current.date}</Kicker>
              <h2 className="mt-3 text-[28px] font-extrabold leading-tight tracking-tight text-ink sm:text-[36px]">
                {current.date} <span className="brand-gradient">판례·정책 동향</span>
              </h2>
              <div className="mt-4 flex flex-wrap items-center gap-2 text-sm">
                <label className="text-ink-3" htmlFor="pday">발행일</label>
                <select id="pday" aria-label="발행일" className="max-w-full rounded-lg border border-line bg-surface-2 px-2.5 py-1.5 text-sm text-ink"
                  value={current.id} onChange={(e) => choose(e.target.value)}>
                  {issues.map((x) => <option key={x.id} value={x.id}>{label(x)}</option>)}
                </select>
                <button className="rounded-lg border border-line px-2.5 py-1.5 text-ink-2 hover:text-ink disabled:opacity-40" disabled={pos >= issues.length - 1}
                  onClick={() => choose(issues[pos + 1].id)}>← 이전 날짜</button>
                <button className="rounded-lg border border-line px-2.5 py-1.5 text-ink-2 hover:text-ink disabled:opacity-40" disabled={pos <= 0}
                  onClick={() => choose(issues[pos - 1].id)}>다음 날짜 →</button>
                {rep.data && <span className="rounded-full border border-line px-2.5 py-1 text-xs text-ink-2">{rep.data.status}</span>}
              </div>
            </div>
          </header>
          {rep.loading ? <div className="p-8"><Loading what="날짜별 항목" /></div>
            : rep.error || !rep.data ? <div className="p-8"><ErrorState error={rep.error ?? "데이터 없음"} /></div>
            : <DayView key={rep.data.id} d={rep.data} meta={m} />}
          <p className="border-t border-line px-6 py-4 text-xs leading-relaxed text-ink-3 sm:px-8">{m.note}</p>
        </article>
      )}
    </>
  );
}
