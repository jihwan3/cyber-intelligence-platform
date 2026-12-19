"use client";
import type { ReactNode } from "react";
import { PageHeader } from "@/components/ui";
import { safeHref } from "@/lib/data";
import vol001 from "@/lib/strategic-vol001.json";

/* SK 전략 인텔리전스 — archived copy of one issue (VOL. 001) imported from the user's other
   platform. It is a static snapshot: not collected, not regenerated, not updated weekly here. */

type CardT = { k?: string; v?: string; h?: string; x?: string; p?: string };
type Block =
  | { t: "kicker" | "h2" | "h3" | "lead" | "p" | "small" | "quote"; s: string }
  | { t: "cards" | "flow"; items: CardT[] }
  | { t: "table"; rows: string[][] }
  | { t: "bars"; items: { label: string; value: number; unit: string }[] }
  | { t: "source"; items: { s: string; href: string }[] }
  | { t: "radar" | "actions"; items: string[][] };
interface Issue {
  archive: { volume: string; issueDate: string; importedAt: string; importedFrom: string };
  hero: { kicker: string; tagline: string; lead: string; chip: string; small: string; options: string[] };
  cards: CardT[]; note: string; nav: string[]; sections: Block[][]; footer: string;
}
const issue = vol001 as unknown as Issue;
const nf = new Intl.NumberFormat("ko-KR");

function Kicker({ children }: { children: ReactNode }) {
  return <div className="text-[11px] font-semibold uppercase tracking-[0.16em] text-accent">{children}</div>;
}

function Card({ c }: { c: CardT }) {
  return (
    <article className="rounded-xl border border-line bg-surface-2/50 p-4">
      {c.k && <Kicker>{c.k}</Kicker>}
      {c.v && <div className="tnum mt-2 text-[26px] font-bold leading-none tracking-tight text-ink">{c.v}</div>}
      {c.h && <h3 className="mt-2 text-sm font-semibold text-ink">{c.h}</h3>}
      {c.p && <p className="mt-1 text-xs leading-relaxed text-ink-2">{c.p}</p>}
    </article>
  );
}

function Bars({ items }: { items: { label: string; value: number; unit: string }[] }) {
  const max = Math.max(...items.map((i) => i.value));
  return (
    <div className="grid gap-2" role="img" aria-label={items.map((i) => `${i.label} ${nf.format(i.value)}${i.unit}`).join(", ")}>
      {items.map((i) => (
        <div key={i.label} className="grid grid-cols-[72px_1fr_96px] items-center gap-3 text-xs">
          <span className="text-ink-2">{i.label}</span>
          <svg viewBox="0 0 100 10" preserveAspectRatio="none" className="h-3 w-full" aria-hidden>
            <rect width="100" height="10" rx="2" fill="var(--surface-3)" />
            <rect width={Math.max((i.value / max) * 100, 0.6)} height="10" rx="2" fill="var(--series)" />
          </svg>
          <b className="tnum text-right text-ink">{nf.format(i.value)} {i.unit}</b>
        </div>
      ))}
    </div>
  );
}

function BlockView({ b }: { b: Block }) {
  switch (b.t) {
    case "kicker": return <Kicker>{b.s}</Kicker>;
    case "h2": return <h2 className="text-xl font-bold tracking-tight text-ink">{b.s}</h2>;
    case "h3": return <h3 className="pt-2 text-sm font-semibold text-ink">{b.s}</h3>;
    case "lead": return <p className="text-[15px] font-medium leading-relaxed text-ink">{b.s}</p>;
    case "p": {
      const m = b.s.match(/^([A-Z][A-Z ]+|조기경보 \d|전략적 해석|확신도) ?(—|:) ?(.*)$/);
      return m
        ? <p className="text-sm leading-relaxed text-ink-2"><b className="font-semibold text-ink">{m[1]}</b> {m[2]} {m[3]}</p>
        : <p className="text-sm leading-relaxed text-ink-2">{b.s}</p>;
    }
    case "small": return <p className="text-[11px] text-ink-3">{b.s}</p>;
    case "quote": return <blockquote className="rounded-r-lg border-l-[3px] border-accent bg-accent-wash px-4 py-2.5 text-sm text-ink">{b.s}</blockquote>;
    case "cards": return <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">{b.items.map((c, i) => <Card key={i} c={c} />)}</div>;
    case "flow":
      return (
        <ol className="grid gap-2" style={{ gridTemplateColumns: `repeat(auto-fit, minmax(140px, 1fr))` }}>
          {b.items.map((c, i) => (
            <li key={i} className="relative rounded-xl border border-line bg-surface p-3">
              <Kicker>{c.k}</Kicker>
              <div className="mt-1 text-sm font-semibold text-ink">{c.x}</div>
              <p className="mt-0.5 text-xs text-ink-2">{c.p}</p>
            </li>
          ))}
        </ol>
      );
    case "table":
      return (
        <div className="overflow-x-auto rounded-xl border border-line">
          <table className="w-full min-w-[480px] text-left text-sm">
            <thead className="bg-surface-2 text-xs text-ink-2"><tr>{b.rows[0].map((h) => <th key={h} className="px-3 py-2">{h}</th>)}</tr></thead>
            <tbody>
              {b.rows.slice(1).map((r, i) => (
                <tr key={i} className="border-t border-line">{r.map((c, j) => <td key={j} className={`px-3 py-2 ${j === 0 ? "font-medium text-ink" : "text-ink-2"}`}>{c}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    case "bars": return <Bars items={b.items} />;
    case "radar":
      return (
        <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {b.items.map(([name, level, why]) => (
            <div key={name} className="rounded-xl border border-line bg-surface-2/50 p-3">
              <div className="text-sm font-semibold text-ink">{name}</div>
              <div className="mt-1 inline-block rounded-full border border-line-strong px-2 py-0.5 text-[11px] font-medium text-ink-2">{level}</div>
              <p className="mt-1.5 text-xs text-ink-2">{why}</p>
            </div>
          ))}
        </div>
      );
    case "actions":
      return (
        <ul className="grid gap-2">
          {b.items.map(([pri, title, desc]) => (
            <li key={title} className="flex gap-3 rounded-xl border border-line bg-surface p-3">
              <span className="h-fit rounded-md border border-line-strong px-1.5 text-xs font-bold text-ink">{pri}</span>
              <div><div className="text-sm font-semibold text-ink">{title}</div><p className="text-xs text-ink-2">{desc}</p></div>
            </li>
          ))}
        </ul>
      );
    case "source":
      return (
        <div className="rounded-xl border border-dashed border-line-strong p-3">
          <div className="mb-1 text-[11px] font-semibold uppercase tracking-[0.14em] text-ink-3">SOURCE · 원문 및 발표일</div>
          <ul className="grid gap-0.5 text-xs">
            {b.items.map((s) => {
              const h = safeHref(s.href);
              return <li key={s.s}>{h ? <a href={h} target="_blank" rel="noopener noreferrer nofollow" className="text-accent hover:underline">{s.s} ↗</a> : s.s}</li>;
            })}
          </ul>
        </div>
      );
  }
}

export default function Page() {
  const { archive: a, hero } = issue;
  return (
    <>
      <PageHeader title="SK 전략 인텔리전스" en="SK Strategic Intelligence"
        desc="공개 정보 기반 주간 전략 분석 보고서의 보관본입니다. 이 플랫폼이 수집·생성한 데이터가 아니며, 이관 시점의 내용을 그대로 보존합니다." />

      <div role="note" className="mb-5 flex flex-wrap items-start gap-3 rounded-2xl border border-line-strong bg-surface-2 p-4 text-sm">
        <span className="rounded-full border border-line-strong bg-surface px-2.5 py-0.5 text-xs font-semibold text-ink">보관본 · 자동 갱신 안 됨</span>
        <p className="min-w-0 flex-1 leading-relaxed text-ink-2">
          <b className="text-ink">{a.volume}</b> ({a.issueDate} 회차)을 {a.importedAt}에 &lsquo;{a.importedFrom}&rsquo;에서 그대로 이관했습니다.
          원본의 &lsquo;매주 토요일 21:00 KST&rsquo; 발행은 이 플랫폼에서 운영되지 않으므로 다음 회차가 자동으로 추가되지 않습니다.
          개인용 전략 분석이며 공식 회사 전망이나 내부 경영방침이 아닙니다. 사실관계는 각 섹션의 원문 링크에서 확인하세요.
        </p>
      </div>

      <article className="card overflow-hidden rounded-2xl border border-line bg-surface">
        <header className="relative border-b border-line p-6 sm:p-8">
          <span aria-hidden className="pointer-events-none absolute inset-0 bg-[radial-gradient(600px_220px_at_100%_0%,var(--glow-1),transparent_70%)]" />
          <div className="relative">
            <Kicker>{hero.kicker}</Kicker>
            <h1 className="mt-3 text-3xl font-extrabold leading-[1.05] tracking-tight text-ink sm:text-4xl">
              SK STRATEGIC<br /><span className="brand-gradient">INTELLIGENCE BRIEF</span>
            </h1>
            <p className="mt-2 text-sm italic text-ink-3">{hero.tagline}</p>
            <p className="mt-4 max-w-2xl text-lg font-semibold leading-snug text-ink">{hero.lead}</p>
            <div className="mt-4 flex flex-wrap items-center gap-2 text-xs">
              <label className="flex items-center gap-1.5 text-ink-2">발행 회차
                <select aria-label="발행 회차" className="rounded-lg border border-line bg-surface-2 px-2 py-1 text-ink">
                  {hero.options.map((o) => <option key={o}>{o}</option>)}
                </select>
              </label>
              <span className="rounded-full border border-line px-2.5 py-0.5 text-ink-2">{hero.chip}</span>
              <span className="text-ink-3">{hero.small}</span>
            </div>
          </div>
        </header>

        <div className="grid gap-3 border-b border-line p-6 sm:grid-cols-2 xl:grid-cols-4 sm:p-8">
          {issue.cards.map((c, i) => <Card key={i} c={c} />)}
        </div>

        <div className="border-b border-line px-6 py-4 text-xs leading-relaxed text-ink-2 sm:px-8">
          <b className="text-ink">검증 범위</b> — {issue.note}
        </div>

        <nav aria-label="보고서 섹션" className="sticky top-[52px] z-10 flex gap-1 overflow-x-auto border-b border-line bg-surface/95 px-4 py-2 backdrop-blur sm:px-6">
          {issue.nav.map((n, i) => (
            <a key={n} href={`#sib-${i + 1}`} className="shrink-0 rounded-lg px-2.5 py-1 text-xs text-ink-2 hover:bg-surface-2 hover:text-ink">{n}</a>
          ))}
        </nav>

        <div className="divide-y divide-line">
          {issue.sections.map((sec, i) => (
            <section key={i} id={`sib-${i + 1}`} className="grid scroll-mt-28 gap-3 p-6 sm:p-8">
              {sec.map((b, j) => <BlockView key={j} b={b} />)}
            </section>
          ))}
        </div>

        <footer className="border-t border-line px-6 py-4 text-xs text-ink-3 sm:px-8">
          {issue.footer} <span className="text-ink-2">(원본 발행 일정 — 이 플랫폼에서는 갱신되지 않음)</span>
        </footer>
      </article>
    </>
  );
}
