"use client";
import Link from "next/link";
import type { ReactNode } from "react";
import type { Grade, Status } from "@/lib/data";

/* Status / risk badges: colored icon + text label (never color alone). Label text uses text ink. */
type Tone = "emergency" | "urgent" | "high" | "healthy" | "info" | "unknown";
const TONE_VAR: Record<Tone, string> = {
  emergency: "var(--s-emergency)", urgent: "var(--s-urgent)", high: "var(--s-high)",
  healthy: "var(--s-healthy)", info: "var(--s-info)", unknown: "var(--s-unknown)",
};

function Icon({ tone }: { tone: Tone }) {
  const c = TONE_VAR[tone];
  const common = { width: 12, height: 12, viewBox: "0 0 12 12", "aria-hidden": true } as const;
  switch (tone) {
    case "emergency": return <svg {...common}><path d="M6 1 11 10H1z" fill={c} /><rect x="5.4" y="4" width="1.2" height="3.2" fill="#fff" /><rect x="5.4" y="8" width="1.2" height="1.2" fill="#fff" /></svg>;
    case "urgent": return <svg {...common}><path d="M6 1 11 6 6 11 1 6z" fill={c} /></svg>;
    case "high": return <svg {...common}><rect x="1.5" y="1.5" width="9" height="9" rx="2" fill={c} /></svg>;
    case "healthy": return <svg {...common}><circle cx="6" cy="6" r="5" fill={c} /><path d="M3.6 6.2 5.3 7.8 8.5 4.4" stroke="#fff" strokeWidth="1.4" fill="none" /></svg>;
    case "info": return <svg {...common}><circle cx="6" cy="6" r="5" fill={c} /><rect x="5.4" y="5" width="1.2" height="3.6" fill="#fff" /><rect x="5.4" y="3" width="1.2" height="1.2" fill="#fff" /></svg>;
    default: return <svg {...common}><circle cx="6" cy="6" r="4.5" fill="none" stroke={c} strokeWidth="1.5" strokeDasharray="2 1.6" /></svg>;
  }
}

export function Badge({ tone, children, title }: { tone: Tone; children: ReactNode; title?: string }) {
  return (
    <span title={title} className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2 py-0.5 text-xs font-medium text-ink"
      style={{
        background: `color-mix(in srgb, ${TONE_VAR[tone]} 11%, var(--surface))`,
        borderColor: `color-mix(in srgb, ${TONE_VAR[tone]} 32%, transparent)`,
      }}>
      <Icon tone={tone} />{children}
    </span>
  );
}

export const STATUS_TONE: Record<Status, Tone> = {
  Healthy: "healthy", Delayed: "high", Degraded: "urgent", Failed: "emergency", Unknown: "unknown",
  "Not configured": "unknown",
};
const STATUS_KO: Record<Status, string> = {
  Healthy: "정상", Delayed: "지연", Degraded: "일부 장애", Failed: "실패", Unknown: "확인 불가",
  "Not configured": "미설정",
};
export function StatusBadge({ status }: { status: Status }) {
  return <Badge tone={STATUS_TONE[status] ?? "unknown"}>{status} · {STATUS_KO[status] ?? status}</Badge>;
}

const GRADE: Record<Grade, [Tone, string]> = { P0: ["emergency", "P0 Emergency"], P1: ["urgent", "P1 Urgent"], P2: ["high", "P2 High"] };
export function GradeBadge({ grade }: { grade: Grade }) {
  const [t, l] = GRADE[grade];
  return <Badge tone={t} title="공개 인텔리전스 기준 조건부 권고 — 내부 자산 보유·노출 미확인">{l}</Badge>;
}

const TIER: Record<number, string> = { 1: "실제 악용", 2: "악용 가능성 높음", 3: "주요 취약점" };
export function TierLabel({ tier }: { tier: number }) {
  return <span className="text-xs text-ink-2">T{tier} {TIER[tier]}</span>;
}

const WL: Record<string, string> = { A: "A 30일 Critical", B: "B 핵심기술", C: "C 실제 악용" };
export function WatchlistTags({ wl, compact }: { wl: string[]; compact?: boolean }) {
  return (
    <span className="inline-flex flex-wrap gap-1">
      {wl.map((w) => (
        <span key={w} title={WL[w]} className="rounded-md border border-line-strong bg-surface-2 px-1.5 text-[11px] font-semibold text-ink-2">
          {compact ? w : WL[w]}
        </span>
      ))}
    </span>
  );
}

/** Renders a value, or an explicit "미확인" marker when it is null. */
export function V({ v, unknown = "미확인" }: { v: ReactNode | null | undefined; unknown?: string }) {
  if (v === null || v === undefined || v === "") return <span className="text-ink-3 italic">{unknown}</span>;
  return <>{v}</>;
}

export function Card({ title, sub, action, children, className = "" }:
  { title?: ReactNode; sub?: ReactNode; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card min-w-0 rounded-2xl border border-line bg-surface ${className}`}>
      {(title || action) && (
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-3.5">
          <div className="min-w-0">
            {title && (
              <h2 className="flex items-center gap-2 text-[14px] font-semibold tracking-tight text-ink">
                <span aria-hidden className="h-3.5 w-[3px] shrink-0 rounded-full bg-gradient-to-b from-accent to-accent-2" />
                {title}
              </h2>
            )}
            {sub && <p className="mt-1 text-xs leading-relaxed text-ink-2">{sub}</p>}
          </div>
          {action && <div className="shrink-0 pt-0.5">{action}</div>}
        </header>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

export function Kpi({ label, value, hint, href, state }:
  { label: string; value: string | null; hint?: ReactNode; href?: string; state?: "uncollected" }) {
  const body = (
    <div className={`card group relative h-full overflow-hidden rounded-2xl border border-line bg-surface p-4 transition-all duration-200 ${href ? "hover:-translate-y-0.5 hover:border-line-strong hover:[box-shadow:var(--shadow-lift)]" : ""}`}>
      <span aria-hidden className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-accent/60 to-transparent opacity-60 transition-opacity group-hover:opacity-100" />
      <div className="flex items-start justify-between gap-2">
        <div className="text-xs font-medium leading-snug text-ink-2">{label}</div>
        {href && (
          <svg aria-hidden width="14" height="14" viewBox="0 0 14 14" className="mt-0.5 shrink-0 text-ink-3 transition-all group-hover:translate-x-0.5 group-hover:text-accent">
            <path d="M3 7h8M7.5 3.5 11 7l-3.5 3.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        )}
      </div>
      <div className="tnum mt-3 text-[28px] font-bold leading-none tracking-tight text-ink">
        {state === "uncollected" ? <span className="text-base font-medium text-ink-3">미수집</span>
          : value === null ? <span className="text-base font-medium text-ink-3">미확인</span> : value}
      </div>
      {hint && <div className="mt-2 text-xs leading-snug text-ink-3">{hint}</div>}
    </div>
  );
  return href ? <Link href={href} className="block">{body}</Link> : body;
}

export function Loading({ what = "데이터" }: { what?: string }) {
  return (
    <div role="status" className="flex items-center gap-3 p-6 text-sm text-ink-2">
      <span aria-hidden className="h-4 w-4 animate-spin rounded-full border-2 border-line-strong border-t-accent" />
      {what} 불러오는 중…
    </div>
  );
}

export function ErrorState({ error }: { error: string }) {
  return (
    <div role="alert" className="rounded-2xl border border-line bg-surface-2 p-4 text-sm">
      <div className="flex items-center gap-2 font-medium"><Icon tone="emergency" />데이터를 불러오지 못했습니다</div>
      <div className="mt-1 font-mono text-xs text-ink-2">{error}</div>
      <div className="mt-1 text-xs text-ink-3">수집 또는 배포 문제일 수 있습니다. System Health 화면에서 상태를 확인하세요.</div>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="rounded-xl border border-dashed border-line-strong bg-surface-2/40 p-6 text-center text-sm leading-relaxed text-ink-2">{children}</div>;
}

export function PageHeader({ title, en, desc, right }: { title: string; en?: string; desc?: ReactNode; right?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        {en && <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-[0.18em] text-accent">{en}</div>}
        <h1 className="text-[26px] font-bold leading-tight tracking-tight text-ink">{title}</h1>
        {desc && <p className="mt-2 max-w-3xl text-sm leading-relaxed text-ink-2">{desc}</p>}
      </div>
      {right}
    </div>
  );
}

export function CveLink({ id }: { id: string }) {
  return <Link href={`/cve/?id=${encodeURIComponent(id)}`} className="font-mono text-[13px] font-medium text-accent hover:underline">{id}</Link>;
}
