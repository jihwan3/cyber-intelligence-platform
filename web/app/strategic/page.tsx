"use client";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Badge, ErrorState, Loading, PageHeader } from "@/components/ui";
import { safeHref, useJson } from "@/lib/data";

/* SK 전략 인텔리전스 — weekly SK digests built from public headlines (cip/collectors/sk_news.py,
   keyword rules, no generated analysis) plus the one archived analysis issue (VOL. 001). Every week
   stays selectable in the 발행 회차 menu. */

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
interface IssueMeta { id: string; kind: "digest" | "archive"; date: string; edition: string; period?: string; status: string; total: number | null; partial: boolean }
interface SourceState { id: string; name: string; home: string; official: boolean; status: "ok" | "error" | null; lastError: string | null; lastSuccessKst: string | null; count: number | null; newest: string | null }
interface Index {
  meta: { schedule: string; collectionStart: string | null; lastAttemptKst: string | null; lastSuccessKst: string | null;
    lastStatus: string | null; sources: SourceState[]; excluded?: { name: string; url: string; reason: string }[]; groups: string[]; topics: string[]; note: string };
  issues: IssueMeta[];
}
interface Count { label: string; n: number }
interface DItem { title: string; url: string; date: string; source: string; official: boolean; companies: string[]; groups: string[]; topics: string[] }
interface Digest {
  kind: "digest"; id: string; date: string; period: string; status: string; coverage: string; total: number; official: number;
  media: number; previousTotal: number | null; byGroup: Count[]; byCompany: Count[]; byTopic: Count[]; bySource: Count[]; items: DItem[];
}
type Payload = Digest | (Report & { kind: "archive"; id: string });
const list = <T,>(v: T[] | undefined | null): T[] => (Array.isArray(v) ? v : []);
const day = (k: string | null | undefined) => (k ? k.slice(0, 16).replace("T", " ") : "—");
const nf = new Intl.NumberFormat("ko-KR");
const ID = /^[wa]-\d{4}-\d{2}-\d{2}$/;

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

function CountBars({ title, rows }: { title: string; rows: Count[] }) {
  if (!rows.length) return null;
  const max = Math.max(...rows.map((r) => r.n), 1);
  return (
    <div className="rounded-xl border border-line p-4">
      <h3 className="mb-2 text-sm font-semibold text-ink">{title}</h3>
      <ul className="grid gap-1.5" role="list">
        {rows.map((r) => (
          <li key={r.label} className="grid grid-cols-[minmax(84px,auto)_1fr_32px] items-center gap-2 text-xs" title={`${r.label} ${r.n}건`}>
            <span className="truncate text-ink-2">{r.label}</span>
            <svg viewBox="0 0 100 8" preserveAspectRatio="none" className="h-2 w-full" aria-hidden>
              <rect width="100" height="8" rx="2" fill="var(--surface-3)" />
              <rect width={Math.max((r.n / max) * 100, r.n ? 2 : 0)} height="8" rx="2" fill="var(--series)" />
            </svg>
            <b className="tnum text-right text-ink">{r.n}</b>
          </li>
        ))}
      </ul>
    </div>
  );
}

function DigestView({ d, meta }: { d: Digest; meta: Index["meta"] }) {
  const [group, setGroup] = useState("");
  const [topic, setTopic] = useState("");
  const [kind, setKind] = useState("");
  const items = useMemo(() => d.items.filter((x) =>
    (!group || x.groups.includes(group)) && (!topic || x.topics.includes(topic)) &&
    (!kind || (kind === "official") === x.official)), [d, group, topic, kind]);
  const sel = "rounded-lg border border-line bg-surface-2 px-2.5 py-1.5 text-sm text-ink";
  const kpis: [string, string, string][] = [
    ["수집 항목", String(d.total), d.previousTotal === null ? "전주 비교 기준 미확보" : `전주 ${d.previousTotal}건`],
    ["SK네트웍스 계열", String(d.byGroup.find((g) => g.label === "SK네트웍스 계열")?.n ?? 0), "제목에 계열사명이 있는 항목"],
    ["공식 발표", String(d.official), "회사 뉴스룸 게시물"],
    ["언론 보도", String(d.media), "언론·자본시장 매체 중 제목에 SK 계열사명"],
  ];
  return (
    <>
      <div className="grid gap-3 border-b border-line p-6 sm:grid-cols-2 xl:grid-cols-4 sm:p-8">
        {kpis.map(([k, v, h]) => (
          <article key={k} className="rounded-xl border border-line bg-surface-2/50 p-4">
            <Kicker>{k}</Kicker>
            <div className="tnum mt-2 text-[26px] font-bold leading-none tracking-tight text-ink">{v}<span className="ml-1 text-sm font-medium text-ink-3">건</span></div>
            <p className="mt-1 text-xs text-ink-2">{h}</p>
          </article>
        ))}
      </div>
      <div className="border-b border-line px-6 py-4 text-xs leading-relaxed text-ink-2 sm:px-8">
        <b className="text-ink">수집 범위</b> — {d.coverage}. {meta.note}
      </div>
      <div className="grid gap-3 border-b border-line p-6 sm:p-8 lg:grid-cols-3">
        <CountBars title="회사별" rows={d.byCompany} />
        <CountBars title="주제별 (제목 키워드, 중복 분류)" rows={d.byTopic} />
        <CountBars title="출처별" rows={d.bySource} />
      </div>
      <section className="grid gap-3 p-6 sm:p-8">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="mr-auto text-lg font-bold text-ink">이번 회차 항목 <span className="text-sm font-normal text-ink-3 tnum">{items.length}/{d.total}건</span></h2>
          <select aria-label="계열 필터" className={sel} value={group} onChange={(e) => setGroup(e.target.value)}>
            <option value="">전체 계열</option>{meta.groups.map((g) => <option key={g}>{g}</option>)}
          </select>
          <select aria-label="주제 필터" className={sel} value={topic} onChange={(e) => setTopic(e.target.value)}>
            <option value="">전체 주제</option>{meta.topics.map((t) => <option key={t}>{t}</option>)}
          </select>
          <select aria-label="출처 유형 필터" className={sel} value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">공식+언론</option><option value="official">공식 발표</option><option value="media">언론 보도</option>
          </select>
        </div>
        {items.length === 0 ? <p className="py-6 text-center text-sm text-ink-3">{d.total === 0 ? "이 주에 수집된 항목이 아직 없습니다." : "조건에 맞는 항목이 없습니다."}</p> : (
          <ul className="divide-y divide-line rounded-xl border border-line">
            {items.map((x) => {
              const h = safeHref(x.url);
              return (
                <li key={x.url} className="grid gap-1 px-4 py-3">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-ink-3">
                    <span className="tnum">{x.date}</span><span>{x.source}</span>
                    <Badge tone={x.official ? "info" : "unknown"}>{x.official ? "공식" : "언론"}</Badge>
                    {x.companies.map((c) => <span key={c} className="rounded-md bg-accent-wash px-1.5 py-0.5 text-ink">{c}</span>)}
                  </div>
                  <div className="text-sm font-medium text-ink">
                    {h ? <a href={h} target="_blank" rel="noopener noreferrer nofollow" className="hover:underline">{x.title} ↗</a> : x.title}
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {x.topics.map((t) => <span key={t} className="rounded-full border border-line px-2 py-0.5 text-[11px] text-ink-2">{t}</span>)}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </>
  );
}

function ArchiveView({ r }: { r: Report }) {
  return (
    <>
      <div className="border-b border-line bg-surface-2 px-6 py-3 text-xs text-ink-2 sm:px-8">
        <b className="text-ink">분석 보관본</b> — &lsquo;Cyber Intelligence Platform with ChatGPT&rsquo;에서 2026-12-19에 한 번 이관한 개인용 전략 분석입니다. 자동 갱신되지 않으며 공식 회사 전망이 아닙니다.
      </div>
      {list(r.metrics).length > 0 && <div className="border-b border-line p-6 sm:p-8"><Cards items={list(r.metrics)} /></div>}
      {r.limitations && (
        <div className="border-b border-line px-6 py-4 text-xs leading-relaxed text-ink-2 sm:px-8"><b className="text-ink">검증 범위</b> — {r.limitations}</div>
      )}
      <nav aria-label="보고서 섹션" className="sticky top-[52px] z-10 flex gap-1 overflow-x-auto border-b border-line bg-surface/95 px-4 py-2 backdrop-blur sm:px-6">
        {list(r.sections).map((s, i) => (
          <a key={i} href={`#sib-${i + 1}`} className="shrink-0 rounded-lg px-2.5 py-1 text-xs text-ink-2 hover:bg-surface-2 hover:text-ink">
            {String(i + 1).padStart(2, "0")} {s.short || s.title}</a>
        ))}
      </nav>
      <div className="divide-y divide-line">{list(r.sections).map((s, i) => <SectionView key={i} s={s} i={i} />)}</div>
    </>
  );
}

export default function Page() {
  const idx = useJson<Index>("strategic/index.json");
  const [selected, setSelected] = useState<string | null>(null);
  useEffect(() => {
    const v = new URLSearchParams(window.location.search).get("v");
    if (v && ID.test(v)) setSelected(v);
  }, []);
  const issues = idx.data?.issues ?? [];
  const current = issues.find((x) => x.id === selected) ?? issues[0];
  const rep = useJson<Payload>(current && ID.test(current.id) ? `strategic/${current.id}.json` : null);

  if (idx.loading) return <Loading what="SK 전략 인텔리전스" />;
  if (idx.error || !idx.data) return <ErrorState error={idx.error ?? "strategic/index.json 없음"} />;
  const m = idx.data.meta;
  const failing = m.sources.filter((x) => x.status === "error");

  const choose = (id: string) => {
    setSelected(id);
    const u = new URL(window.location.href);
    if (id === issues[0]?.id) u.searchParams.delete("v"); else u.searchParams.set("v", id);
    window.history.replaceState(null, "", u);
  };
  const pos = current ? issues.indexOf(current) : -1;
  const label = (x: IssueMeta) => x.kind === "digest"
    ? `${x.date} · SK 주간 동향 ${x.total ?? 0}건${x.status.startsWith("진행") ? " (진행 중)" : ""}${x.partial ? " · 부분 수집" : ""}`
    : `${x.date} · ${x.edition}`;

  return (
    <>
      <PageHeader title="SK 전략 인텔리전스" en="SK Strategic Intelligence"
        desc="SK네트웍스와 SK그룹 주요 계열의 공개 소식을 공식 뉴스룸·언론 RSS·공개 기사 목록에서 모아 매주 회차로 정리합니다. 분류는 제목 키워드 규칙이며 분석·해석 문장은 만들지 않습니다."
        right={<span className="text-xs text-ink-3">{m.schedule} · 마지막 수집 <b className="tnum text-ink-2">{day(m.lastSuccessKst)}</b></span>} />

      <div role="note" className="mb-5 grid gap-2 rounded-2xl border border-line bg-surface-2 p-4 text-xs">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <b className="text-sm text-ink">수집 출처 {m.sources.length}곳</b>
          {m.sources.map((x) => (
            <span key={x.id} className="inline-flex items-center gap-1 text-ink-2">
              <span aria-hidden className={`inline-block h-2 w-2 rounded-full ${x.status === "ok" ? "bg-[color:var(--s-healthy)]" : x.status === "error" ? "bg-[color:var(--s-urgent)]" : "bg-[color:var(--s-unknown)]"}`} />
              {(() => { const h = safeHref(x.home); return h ? <a href={h} target="_blank" rel="noopener noreferrer" className="hover:underline">{x.name}</a> : x.name; })()}
              <span className="sr-only">{x.status === "ok" ? "수집 정상" : x.status === "error" ? "수집 실패" : "미수집"}</span>
            </span>
          ))}
        </div>
        {failing.length > 0 && <p className="break-all text-ink-2">수집 실패: {failing.map((x) => `${x.name} (${x.lastError})`).join(" · ")}</p>}
        {(m.excluded?.length ?? 0) > 0 && (
          <details className="text-ink-3">
            <summary className="cursor-pointer select-none hover:text-ink-2">수집하지 않는 출처 {m.excluded!.length}곳 · 사유</summary>
            <ul className="mt-1.5 grid gap-1 pl-1">
              {m.excluded!.map((x) => (
                <li key={x.url}><b className="font-medium text-ink-2">{x.name}</b> — {x.reason}</li>
              ))}
            </ul>
          </details>
        )}
      </div>

      {!current ? <ErrorState error="표시할 회차가 없습니다." /> : (
        <article className="card overflow-hidden rounded-2xl border border-line bg-surface">
          <header className="relative border-b border-line p-6 sm:p-8">
            <span aria-hidden className="pointer-events-none absolute inset-0 bg-[radial-gradient(600px_220px_at_100%_0%,var(--glow-1),transparent_70%)]" />
            <div className="relative">
              <Kicker>{current.kind === "digest" ? `WEEKLY SK DIGEST / ${current.period}` : `WEEKLY EXECUTIVE INTELLIGENCE / ${current.edition}`}</Kicker>
              <h1 className="mt-3 text-3xl font-extrabold leading-[1.05] tracking-tight text-ink sm:text-4xl">
                SK STRATEGIC<br /><span className="brand-gradient">{current.kind === "digest" ? "WEEKLY SIGNALS" : "INTELLIGENCE BRIEF"}</span>
              </h1>
              {current.kind === "archive" && rep.data?.kind === "archive" && rep.data.headline &&
                <p className="mt-4 max-w-2xl text-lg font-semibold leading-snug text-ink">{rep.data.headline}</p>}
              <div className="mt-4 flex flex-wrap items-center gap-2 text-xs">
                <label className="flex items-center gap-1.5 text-ink-2">발행 회차
                  <select aria-label="발행 회차" value={current.id} onChange={(e) => choose(e.target.value)}
                    className="max-w-[20rem] rounded-lg border border-line bg-surface-2 px-2 py-1 text-ink">
                    {issues.map((x) => <option key={x.id} value={x.id}>{label(x)}</option>)}
                  </select>
                </label>
                <button type="button" disabled={pos >= issues.length - 1} onClick={() => choose(issues[pos + 1].id)}
                  className="rounded-lg border border-line px-2 py-1 text-ink-2 enabled:hover:bg-surface-2 disabled:opacity-40">← 이전 회차</button>
                <button type="button" disabled={pos <= 0} onClick={() => choose(issues[pos - 1].id)}
                  className="rounded-lg border border-line px-2 py-1 text-ink-2 enabled:hover:bg-surface-2 disabled:opacity-40">다음 회차 →</button>
                <span className="rounded-full border border-line px-2.5 py-0.5 text-ink-2">{current.status}</span>
                {current.period && <span className="text-ink-3">{current.period}</span>}
              </div>
            </div>
          </header>
          {rep.loading && <div className="p-8"><Loading what={`${current.date} 회차`} /></div>}
          {rep.error && <div className="p-8"><ErrorState error={rep.error} /></div>}
          {rep.data?.kind === "digest" && <DigestView d={rep.data} meta={m} />}
          {rep.data?.kind === "archive" && <ArchiveView r={rep.data} />}
          <footer className="border-t border-line px-6 py-4 text-xs text-ink-3 sm:px-8">
            공개 출처 기반 · 제목·발행일·원문 링크만 수집 · 분류는 키워드 규칙(AI 미사용) · 공식 회사 전망이나 내부 경영방침이 아님
          </footer>
        </article>
      )}
    </>
  );
}
