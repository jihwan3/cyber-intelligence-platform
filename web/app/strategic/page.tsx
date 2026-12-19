"use client";
import { useEffect, useState, type ReactNode } from "react";
import { ErrorState, Loading, PageHeader } from "@/components/ui";
import { safeHref, useJson } from "@/lib/data";

/* SK 전략 인텔리전스 — issues imported weekly, as-is, from the user's original platform
   (cip/collectors/strategic.py). This platform does not write or edit the analysis. Every issue
   ever imported stays selectable in the 발행 회차 menu. */

interface Item { label?: string; title?: string; text?: string; value?: string }
interface Table { title?: string; headers: string[]; rows: string[][] }
interface Chart { title?: string; unit?: string; items: { label: string; value: number }[]; note?: string }
interface Signal { title: string; direction?: string; confidence?: string; text?: string }
interface Action { priority?: string; title: string; text?: string }
interface Source { date?: string; label?: string; url: string }
interface Section {
  title?: string; short?: string; lead?: string; cards?: Item[]; paragraphs?: string[]; flow?: Item[];
  tables?: Table[]; chart?: Chart; radar?: Signal[]; actions?: Action[]; callout?: string; sources?: Source[];
}
interface Report {
  date: string; edition: string; asOf?: string; period?: string; status?: string; headline?: string;
  limitations?: string; metrics?: Item[]; sections: Section[];
}
interface IssueMeta {
  date: string; edition: string; headline?: string; period?: string; status?: string;
  origin: "import" | "seed"; importedKst: string | null; revisedKst: string | null;
}
interface Index {
  meta: { sourceName: string; schedule: string; nextKst: string | null; lastAttemptKst: string | null;
    lastSuccessKst: string | null; lastStatus: string | null; lastNote: string | null; configured: boolean };
  issues: IssueMeta[];
}

const list = <T,>(v: T[] | undefined | null): T[] => (Array.isArray(v) ? v : []);
const day = (k: string | null | undefined) => (k ? k.slice(0, 16).replace("T", " ") : "—");
const nf = new Intl.NumberFormat("ko-KR");
const ISO = /^\d{4}-\d{2}-\d{2}$/;

function Kicker({ children }: { children: ReactNode }) {
  return <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-accent">{children}</div>;
}

function Cards({ items }: { items: Item[] }) {
  if (!items.length) return null;
  return (
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
      {items.map((c, i) => (
        <article key={i} className="rounded-xl border border-line bg-surface-2/50 p-4">
          <Kicker>{c.label || "INSIGHT"}</Kicker>
          {c.value && <div className="tnum mt-2 text-[26px] font-bold leading-none tracking-tight text-ink">{c.value}</div>}
          {c.title && <h3 className="mt-2 text-sm font-semibold text-ink">{c.title}</h3>}
          {c.text && <p className="mt-1 text-xs leading-relaxed text-ink-2">{c.text}</p>}
        </article>
      ))}
    </div>
  );
}

function Para({ s }: { s: string }) {
  const m = s.match(/^([A-Z][A-Z ]+|조기경보 \d|전략적 해석|확신도) ?(—|:) ?(.*)$/);
  return m
    ? <p className="text-sm leading-relaxed text-ink-2"><b className="font-semibold text-ink">{m[1]}</b> {m[2]} {m[3]}</p>
    : <p className="text-sm leading-relaxed text-ink-2">{s}</p>;
}

function Bars({ c }: { c: Chart }) {
  const items = list(c.items);
  if (!items.length) return null;
  const max = Math.max(...items.map((i) => Number(i.value) || 0), 1);
  return (
    <div className="grid gap-2">
      <h3 className="pt-2 text-sm font-semibold text-ink">{c.title}</h3>
      <div className="grid gap-2" role="img" aria-label={items.map((i) => `${i.label} ${nf.format(i.value)}${c.unit ?? ""}`).join(", ")}>
        {items.map((i) => (
          <div key={i.label} className="grid grid-cols-[72px_1fr_96px] items-center gap-3 text-xs">
            <span className="text-ink-2">{i.label}</span>
            <svg viewBox="0 0 100 10" preserveAspectRatio="none" className="h-3 w-full" aria-hidden>
              <rect width="100" height="10" rx="2" fill="var(--surface-3)" />
              <rect width={Math.max(((Number(i.value) || 0) / max) * 100, 0.6)} height="10" rx="2" fill="var(--series)" />
            </svg>
            <b className="tnum text-right text-ink">{nf.format(i.value)} {c.unit}</b>
          </div>
        ))}
      </div>
      {c.note && <p className="text-[11px] text-ink-3">{c.note}</p>}
    </div>
  );
}

function SectionView({ s, i }: { s: Section; i: number }) {
  return (
    <section id={`sib-${i + 1}`} className="grid scroll-mt-28 gap-3 p-6 sm:p-8">
      <Kicker>SECTION {String(i + 1).padStart(2, "0")}</Kicker>
      <h2 className="text-xl font-bold tracking-tight text-ink">{s.title}</h2>
      {s.lead && <p className="text-[15px] font-medium leading-relaxed text-ink">{s.lead}</p>}
      <Cards items={list(s.cards)} />
      {list(s.paragraphs).map((p, j) => <Para key={j} s={p} />)}
      {list(s.flow).length > 0 && (
        <ol className="grid gap-2" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))" }}>
          {list(s.flow).map((c, j) => (
            <li key={j} className="rounded-xl border border-line bg-surface p-3">
              <Kicker>STEP {j + 1}</Kicker>
              <div className="mt-1 text-sm font-semibold text-ink">{c.title}</div>
              <p className="mt-0.5 text-xs text-ink-2">{c.text}</p>
            </li>
          ))}
        </ol>
      )}
      {list(s.tables).filter((t) => Array.isArray(t.headers) && Array.isArray(t.rows)).map((t, j) => (
        <div key={j} className="grid gap-2">
          <h3 className="pt-2 text-sm font-semibold text-ink">{t.title || "비교 분석"}</h3>
          <div className="overflow-x-auto rounded-xl border border-line">
            <table className="w-full min-w-[480px] text-left text-sm">
              <thead className="bg-surface-2 text-xs text-ink-2"><tr>{t.headers.map((h) => <th key={h} scope="col" className="px-3 py-2">{h}</th>)}</tr></thead>
              <tbody>
                {t.rows.map((r, k) => (
                  <tr key={k} className="border-t border-line">{list(r).map((c, m) => <td key={m} className={`px-3 py-2 ${m === 0 ? "font-medium text-ink" : "text-ink-2"}`}>{c}</td>)}</tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ))}
      {s.chart && <Bars c={s.chart} />}
      {list(s.radar).length > 0 && (
        <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {list(s.radar).map((x) => (
            <div key={x.title} className="rounded-xl border border-line bg-surface-2/50 p-3">
              <div className="text-sm font-semibold text-ink">{x.title}</div>
              <div className="mt-1 inline-block rounded-full border border-line-strong px-2 py-0.5 text-[11px] font-medium text-ink-2">
                {x.direction} · {x.confidence || "미평가"}</div>
              <p className="mt-1.5 text-xs text-ink-2">{x.text}</p>
            </div>
          ))}
        </div>
      )}
      {list(s.actions).length > 0 && (
        <ul className="grid gap-2">
          {list(s.actions).map((x) => (
            <li key={x.title} className="flex gap-3 rounded-xl border border-line bg-surface p-3">
              <span className="h-fit rounded-md border border-line-strong px-1.5 text-xs font-bold text-ink">{x.priority}</span>
              <div><div className="text-sm font-semibold text-ink">{x.title}</div><p className="text-xs text-ink-2">{x.text}</p></div>
            </li>
          ))}
        </ul>
      )}
      {s.callout && <blockquote className="rounded-r-lg border-l-[3px] border-accent bg-accent-wash px-4 py-2.5 text-sm text-ink">{s.callout}</blockquote>}
      {list(s.sources).length > 0 && (
        <div className="rounded-xl border border-dashed border-line-strong p-3">
          <div className="mb-1 text-[11px] font-semibold uppercase tracking-[0.14em] text-ink-3">SOURCE · 원문 및 발표일</div>
          <ul className="grid gap-0.5 text-xs">
            {list(s.sources).map((x, j) => {
              const h = safeHref(x.url);
              const t = `${x.date ?? ""} · ${x.label ?? ""}`;
              return <li key={j}>{h ? <a href={h} target="_blank" rel="noopener noreferrer nofollow" className="text-accent hover:underline">{t} ↗</a> : t}</li>;
            })}
          </ul>
        </div>
      )}
    </section>
  );
}

export default function Page() {
  const idx = useJson<Index>("strategic/index.json");
  const [selected, setSelected] = useState<string | null>(null);
  useEffect(() => {
    const v = new URLSearchParams(window.location.search).get("v");
    if (v && ISO.test(v)) setSelected(v);
  }, []);
  const issues = idx.data?.issues ?? [];
  const current = issues.find((x) => x.date === selected) ?? issues[0];
  const rep = useJson<Report>(current && ISO.test(current.date) ? `strategic/${current.date}.json` : null);

  if (idx.loading) return <Loading what="SK 전략 인텔리전스" />;
  if (idx.error || !idx.data) return <ErrorState error={idx.error ?? "strategic/index.json 없음"} />;
  const m = idx.data.meta;

  const choose = (d: string) => {
    setSelected(d);
    const u = new URL(window.location.href);
    if (d === issues[0]?.date) u.searchParams.delete("v"); else u.searchParams.set("v", d);
    window.history.replaceState(null, "", u);
  };
  const pos = current ? issues.indexOf(current) : -1;

  return (
    <>
      <PageHeader title="SK 전략 인텔리전스" en="SK Strategic Intelligence"
        desc="공개 정보 기반 주간 전략 분석 보고서입니다. 원본 플랫폼에서 매주 그대로 가져와 회차별로 보관하며, 이 플랫폼은 분석 내용을 생성하거나 수정하지 않습니다."
        right={<span className="text-xs text-ink-3">자동 이관 {m.schedule} · 다음 <b className="tnum text-ink-2">{day(m.nextKst)}</b></span>} />

      <div role="note" className="mb-5 grid gap-2 rounded-2xl border border-line-strong bg-surface-2 p-4 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-full border border-line-strong bg-surface px-2.5 py-0.5 text-xs font-semibold text-ink">
            {m.configured ? (m.lastStatus === "failed" ? "최근 이관 실패" : "매주 자동 이관") : "자동 이관 미설정"}
          </span>
          <span className="text-xs text-ink-3">마지막 시도 {day(m.lastAttemptKst)} · 마지막 성공 {day(m.lastSuccessKst)}</span>
        </div>
        <p className="leading-relaxed text-ink-2">
          원본: &lsquo;{m.sourceName}&rsquo;. 원본에 새 회차가 발행되면 다음 주간 수집 때 추가되고, 이전 회차는 아래 &lsquo;발행 회차&rsquo;에서 계속 볼 수 있습니다.
          원본이 발행하지 않은 주에는 새 회차가 생기지 않습니다. 개인용 전략 분석이며 공식 회사 전망이나 내부 경영방침이 아닙니다.
          {!m.configured && " 원본이 로그인으로 보호되어 있어 접근용 비밀값(VERCEL_AUTOMATION_BYPASS_SECRET)이 등록되기 전까지는 기존 회차만 표시됩니다."}
          {m.configured && m.lastStatus === "failed" && m.lastNote && ` 최근 오류: ${m.lastNote}`}
        </p>
      </div>

      {!current ? <ErrorState error="보관된 회차가 없습니다." /> : (
        <article className="card overflow-hidden rounded-2xl border border-line bg-surface">
          <header className="relative border-b border-line p-6 sm:p-8">
            <span aria-hidden className="pointer-events-none absolute inset-0 bg-[radial-gradient(600px_220px_at_100%_0%,var(--glow-1),transparent_70%)]" />
            <div className="relative">
              <Kicker>WEEKLY EXECUTIVE INTELLIGENCE / {current.edition}</Kicker>
              <h1 className="mt-3 text-3xl font-extrabold leading-[1.05] tracking-tight text-ink sm:text-4xl">
                SK STRATEGIC<br /><span className="brand-gradient">INTELLIGENCE BRIEF</span>
              </h1>
              <p className="mt-2 text-sm italic text-ink-3">Beyond the News, Ahead of the Change.</p>
              <p className="mt-4 max-w-2xl text-lg font-semibold leading-snug text-ink">{rep.data?.headline ?? current.headline}</p>
              <div className="mt-4 flex flex-wrap items-center gap-2 text-xs">
                <label className="flex items-center gap-1.5 text-ink-2">발행 회차
                  <select aria-label="발행 회차" value={current.date} onChange={(e) => choose(e.target.value)}
                    className="max-w-[18rem] rounded-lg border border-line bg-surface-2 px-2 py-1 text-ink">
                    {issues.map((x, i) => <option key={x.date} value={x.date}>{x.date} · {x.edition}{i === 0 ? " (최신)" : ""}</option>)}
                  </select>
                </label>
                <button type="button" disabled={pos >= issues.length - 1} onClick={() => choose(issues[pos + 1].date)}
                  className="rounded-lg border border-line px-2 py-1 text-ink-2 enabled:hover:bg-surface-2 disabled:opacity-40">← 이전 회차</button>
                <button type="button" disabled={pos <= 0} onClick={() => choose(issues[pos - 1].date)}
                  className="rounded-lg border border-line px-2 py-1 text-ink-2 enabled:hover:bg-surface-2 disabled:opacity-40">다음 회차 →</button>
                {current.status && <span className="rounded-full border border-line px-2.5 py-0.5 text-ink-2">{current.status}</span>}
                <span className="text-ink-3">{current.period}{rep.data?.asOf ? ` · ${rep.data.asOf}` : ""}</span>
              </div>
              <p className="mt-2 text-[11px] text-ink-3">
                {current.origin === "seed" ? `최초 이관본 (${current.importedKst})` : `자동 이관 ${day(current.importedKst)}`}
                {current.revisedKst && ` · 원본 수정 반영 ${day(current.revisedKst)}`} · 보관 회차 {issues.length}개
              </p>
            </div>
          </header>

          {rep.loading && <div className="p-8"><Loading what={`${current.date} 회차`} /></div>}
          {rep.error && <div className="p-8"><ErrorState error={rep.error} /></div>}
          {rep.data && (
            <>
              {list(rep.data.metrics).length > 0 && (
                <div className="border-b border-line p-6 sm:p-8"><Cards items={list(rep.data.metrics)} /></div>
              )}
              {rep.data.limitations && (
                <div className="border-b border-line px-6 py-4 text-xs leading-relaxed text-ink-2 sm:px-8">
                  <b className="text-ink">검증 범위</b> — {rep.data.limitations}
                </div>
              )}
              <nav aria-label="보고서 섹션" className="sticky top-[52px] z-10 flex gap-1 overflow-x-auto border-b border-line bg-surface/95 px-4 py-2 backdrop-blur sm:px-6">
                {list(rep.data.sections).map((s, i) => (
                  <a key={i} href={`#sib-${i + 1}`} className="shrink-0 rounded-lg px-2.5 py-1 text-xs text-ink-2 hover:bg-surface-2 hover:text-ink">
                    {String(i + 1).padStart(2, "0")} {s.short || s.title}</a>
                ))}
              </nav>
              <div className="divide-y divide-line">
                {list(rep.data.sections).map((s, i) => <SectionView key={i} s={s} i={i} />)}
              </div>
            </>
          )}
          <footer className="border-t border-line px-6 py-4 text-xs text-ink-3 sm:px-8">
            공개 정보 기반 개인용 전략 분석 · 공식 회사 전망이나 내부 경영방침이 아님 · 원본 발행: 매주 토요일 21:00 KST · 이 플랫폼 이관: {m.schedule}
          </footer>
        </article>
      )}
    </>
  );
}
