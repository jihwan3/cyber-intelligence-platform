"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { useJson, type Summary } from "@/lib/data";
import { StatusBadge } from "./ui";

type Item = { href: string; label: string; en: string; phase?: string };
const NAV: { group: string; items: Item[] }[] = [
  { group: "Overview", items: [
    { href: "/", label: "대시보드", en: "Dashboard" },
    { href: "/alerts/", label: "위협 경보", en: "Threat Alert Center" },
  ] },
  { group: "Vulnerabilities", items: [
    { href: "/vulnerabilities/", label: "취약점 인텔리전스", en: "Vulnerability Intelligence" },
    { href: "/core-tech/", label: "핵심 기술 Watchlist", en: "Core Technology" },
    { href: "/exploited/", label: "실제 악용 취약점", en: "Active Exploitation" },
  ] },
  { group: "Threats & Incidents", items: [
    { href: "/incidents/", label: "침해사고", en: "Incident Intelligence" },
    { href: "/human-threat/", label: "구성원 대상 위협", en: "Human Threat" },
  ] },
  { group: "Response", items: [
    { href: "/advisory/", label: "구성원 보안 안내", en: "Employee Advisory" },
    { href: "/brief/", label: "경영진 브리핑", en: "Executive Brief" },
    { href: "/insight/", label: "관리 과제", en: "Management Insight" },
  ] },
  { group: "Knowledge", items: [
    { href: "/archive/", label: "인텔리전스 아카이브", en: "Archive" },
    { href: "/analytics/", label: "위협 분석", en: "Threat Analytics" },
  ] },
  { group: "Governance & Strategy", items: [
    { href: "/legal/", label: "법령·제도", en: "Law & Compliance" },
    { href: "/privacy-law/", label: "정보보호 판례·정책", en: "Privacy & Security Law Watch" },
    { href: "/strategic/", label: "SK 전략 인텔리전스", en: "SK Strategic Intelligence" },
  ] },
  { group: "Operations", items: [
    { href: "/health/", label: "시스템 상태", en: "System Health" },
    { href: "/settings/", label: "설정", en: "Settings" },
  ] },
];

/* Decorative line icons for the menu (aria-hidden; the label carries the meaning). */
const ICON: Record<string, string> = {
  "/": "M3 3h6v8H3zM11 3h6v5h-6zM11 10h6v7h-6zM3 13h6v4H3z",
  "/alerts/": "M10 3a5 5 0 0 0-5 5v3l-1.5 3h13L15 11V8a5 5 0 0 0-5-5zM8 17a2 2 0 0 0 4 0",
  "/vulnerabilities/": "M10 2.5 16 5v5c0 3.5-2.6 6.4-6 7.5-3.4-1.1-6-4-6-7.5V5zM10 7v4M10 13.5v.5",
  "/core-tech/": "M4 4h12v4H4zM4 12h12v4H4zM7 6h.01M7 14h.01",
  "/exploited/": "M10 2.5c1 3 4 4.5 4 8.5a4 4 0 0 1-8 0c0-1.8 1-3 2-4 0 1.5.8 2.5 2 2.5-.5-2.5 0-5 0-7z",
  "/incidents/": "M10 3 17.5 16h-15zM10 8v4M10 14v.5",
  "/human-threat/": "M10 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM4 17c0-3.3 2.7-5 6-5s6 1.7 6 5",
  "/advisory/": "M3 8v4l9 4V4zM12 7h2a3 3 0 0 1 0 6h-2",
  "/brief/": "M5 2.5h7l3 3v12H5zM8 9h5M8 12h5M8 15h3",
  "/insight/": "M10 2.5a5 5 0 0 0-3 9V14h6v-2.5a5 5 0 0 0-3-9zM8 17h4",
  "/archive/": "M3 4h14v4H3zM4 8v9h12V8M8 11h4",
  "/analytics/": "M3 17h14M5 14V9M9 14V5M13 14v-3M17 14V7",
  "/legal/": "M10 3v14M5 17h10M4 6h12M4 6l-2.5 5a2.5 2.5 0 0 0 5 0zM16 6l-2.5 5a2.5 2.5 0 0 0 5 0z",
  "/privacy-law/": "M10 2.5 3.5 5v4.5c0 4 2.8 7.3 6.5 8.5 3.7-1.2 6.5-4.5 6.5-8.5V5zM7 10h6M7 7.5h6M7 12.5h3.5",
  "/strategic/": "M10 2.5a7.5 7.5 0 1 0 0 15 7.5 7.5 0 0 0 0-15zM10 6a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM10 10l5-5M15 5h-2.5M15 5v2.5",
  "/health/": "M2 10h4l2-5 4 10 2-5h4",
  "/settings/": "M10 7a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM10 2v2.5M10 15.5V18M2 10h2.5M15.5 10H18M4.3 4.3l1.8 1.8M13.9 13.9l1.8 1.8M4.3 15.7l1.8-1.8M13.9 6.1l1.8-1.8",
};
function NavIcon({ href }: { href: string }) {
  return (
    <svg aria-hidden width="16" height="16" viewBox="0 0 20 20" className="shrink-0">
      <path d={ICON[href] ?? ""} fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function BrandMark() {
  return (
    <svg aria-hidden width="34" height="34" viewBox="0 0 34 34" className="shrink-0">
      <defs>
        <linearGradient id="cip-brand" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="var(--accent)" />
          <stop offset="1" stopColor="var(--accent-2)" />
        </linearGradient>
      </defs>
      <rect x="0.5" y="0.5" width="33" height="33" rx="9" fill="url(#cip-brand)" opacity="0.14" stroke="url(#cip-brand)" strokeOpacity="0.5" />
      <path d="M17 7.5 25 10.5v6c0 4.6-3.3 8.4-8 9.9-4.7-1.5-8-5.3-8-9.9v-6z" fill="none" stroke="url(#cip-brand)" strokeWidth="1.8" strokeLinejoin="round" />
      <circle cx="17" cy="16.5" r="2.6" fill="url(#cip-brand)" />
    </svg>
  );
}

function useTheme(): [string, () => void] {
  const [theme, setTheme] = useState("dark");
  useEffect(() => {
    const saved = localStorage.getItem("cip-theme");
    const t = saved === "light" || saved === "dark" ? saved
      : window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    setTheme(t);
    document.documentElement.dataset.theme = t;
  }, []);
  const toggle = () => {
    const t = theme === "dark" ? "light" : "dark";
    setTheme(t);
    document.documentElement.dataset.theme = t;
    localStorage.setItem("cip-theme", t);
  };
  return [theme, toggle];
}

export default function Shell({ children }: { children: ReactNode }) {
  const path = usePathname();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [theme, toggleTheme] = useTheme();
  const { data: s, error } = useJson<Summary>("summary.json");
  useEffect(() => setOpen(false), [path]);

  const onSearch = (e: FormEvent) => {
    e.preventDefault();
    const v = q.trim();
    if (!v) return;
    if (/^CVE-\d{4}-\d{4,}$/i.test(v)) router.push(`/cve/?id=${encodeURIComponent(v.toUpperCase())}`);
    else router.push(`/vulnerabilities/?q=${encodeURIComponent(v)}`);
  };
  // All sources run in the same scheduled job, so the next run follows the most recent one.
  const nextRun = s?.sources.map((x) => x.next_scheduled_run_kst).filter(Boolean).sort().at(-1) ?? null;
  // The status in the bundle was computed when it was generated. If the site itself stops being
  // refreshed (workflow disabled, deploy failing), say so here instead of showing a stale "Healthy".
  const [ageH, setAgeH] = useState<number | null>(null);
  useEffect(() => {
    if (!s) return;
    const tick = () => setAgeH((Date.now() - new Date(s.generated_at).getTime()) / 3.6e6);
    tick();
    const id = setInterval(tick, 60_000);
    return () => clearInterval(id);
  }, [s]);
  const stale = ageH !== null && ageH > 4;
  const isActive = (href: string) => (href === "/" ? path === "/" : path.startsWith(href.replace(/\/$/, "")));

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[260px_1fr]">
      <aside className={`fixed inset-y-0 left-0 z-40 flex w-[260px] flex-col overflow-y-auto border-r border-line bg-sidebar transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${open ? "translate-x-0" : "-translate-x-full"}`}>
        <Link href="/" className="flex items-center gap-3 px-5 pb-4 pt-5">
          <BrandMark />
          <div className="min-w-0">
            <div className="text-[14px] font-extrabold leading-tight tracking-tight text-ink">Cyber Intelligence Platform</div>
            <div className="brand-gradient mt-0.5 text-[12px] font-bold tracking-wide">by BAE JIHWAN</div>
          </div>
        </Link>
        <div className="mx-5 mb-2 border-t border-line pt-2 text-[10px] tracking-wide text-ink-3">Collect · Validate · Analyze · Act</div>
        <nav className="flex-1 px-3 pb-4" aria-label="주 메뉴">
          {NAV.map((g) => (
            <div key={g.group} className="mt-3">
              <div className="px-3 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-ink-3">{g.group}</div>
              {g.items.map((it) => {
                const active = isActive(it.href);
                return (
                  <Link key={it.href} href={it.href} aria-current={active ? "page" : undefined}
                    className={`group relative flex items-center gap-2.5 rounded-lg px-3 py-[7px] text-[13px] transition-colors ${active ? "bg-accent-wash font-semibold text-ink" : "text-ink-2 hover:bg-surface-2 hover:text-ink"}`}>
                    {active && <span aria-hidden className="absolute inset-y-1.5 left-0 w-[3px] rounded-r-full bg-gradient-to-b from-accent to-accent-2" />}
                    <span className={active ? "text-accent" : "text-ink-3 transition-colors group-hover:text-ink-2"}><NavIcon href={it.href} /></span>
                    <span className="flex-1">{it.label}</span>
                    {it.phase && <span className="rounded bg-surface-3 px-1 text-[10px] text-ink-3" title={`${it.phase} 구현 예정`}>{it.phase}</span>}
                  </Link>
                );
              })}
            </div>
          ))}
        </nav>
      </aside>
      {open && <button aria-label="메뉴 닫기" onClick={() => setOpen(false)} className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm lg:hidden" />}

      <div className="min-w-0">
        <header className="sticky top-0 z-20 flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-line bg-page/75 px-4 py-2.5 backdrop-blur-xl lg:px-8">
          <button className="flex h-8 w-8 items-center justify-center rounded-lg border border-line bg-surface text-ink-2 lg:hidden" onClick={() => setOpen(true)} aria-label="메뉴 열기">
            <svg aria-hidden width="16" height="16" viewBox="0 0 16 16"><path d="M2.5 4h11M2.5 8h11M2.5 12h11" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" /></svg>
          </button>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5 text-xs text-ink-2">
            {error ? <StatusBadge status="Unknown" />
              : s ? <Link href="/health/"><StatusBadge status={stale ? "Delayed" : s.overall} /></Link> : <span>상태 확인 중…</span>}
            {stale && <span className="font-medium text-ink">데이터 갱신 지연 — 마지막 갱신 후 {Math.floor(ageH!)}시간 경과 (아래 상태는 갱신 시점 기준)</span>}
            <span className="rounded-full border border-line bg-surface/70 px-2.5 py-0.5">마지막 갱신 <b className="tnum font-semibold text-ink">{s?.generated_at_kst?.replace("T", " ").slice(0, 16) ?? "—"}</b> KST</span>
            <span className="hidden rounded-full border border-line bg-surface/70 px-2.5 py-0.5 sm:inline">다음 예정 <b className="tnum font-semibold text-ink">{nextRun?.replace("T", " ").slice(0, 16) ?? "—"}</b></span>
          </div>
          <form onSubmit={onSearch} className="relative order-last basis-full sm:order-none sm:ml-auto sm:basis-auto" role="search">
            <svg aria-hidden width="15" height="15" viewBox="0 0 16 16" className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-3">
              <circle cx="7" cy="7" r="4.5" fill="none" stroke="currentColor" strokeWidth="1.5" /><path d="m10.5 10.5 3 3" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
            </svg>
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE ID, 제품, 제조사 검색"
              aria-label="통합 검색" className="w-full min-w-0 rounded-lg border border-line bg-surface py-1.5 pl-9 pr-3 text-sm text-ink transition-colors placeholder:text-ink-3 hover:border-line-strong focus:border-accent focus:outline-none sm:w-80" />
          </form>
          <button onClick={toggleTheme} className="ml-auto flex items-center gap-1.5 rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-ink-2 transition-colors hover:border-line-strong hover:text-ink sm:ml-0" aria-label="화면 테마 전환">
            {theme === "dark"
              ? <svg aria-hidden width="14" height="14" viewBox="0 0 16 16"><circle cx="8" cy="8" r="3" fill="none" stroke="currentColor" strokeWidth="1.5" /><path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1 1M11.6 11.6l1 1M3.4 12.6l1-1M11.6 4.4l1-1" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" /></svg>
              : <svg aria-hidden width="14" height="14" viewBox="0 0 16 16"><path d="M13 9.5A5.5 5.5 0 0 1 6.5 3a5.5 5.5 0 1 0 6.5 6.5z" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" /></svg>}
            {theme === "dark" ? "라이트 모드" : "다크 모드"}
          </button>
        </header>
        <main className="mx-auto max-w-[1440px] px-4 py-7 lg:px-8">{children}</main>
        <footer className="mx-auto max-w-[1440px] border-t border-line px-4 pb-8 pt-5 text-[11px] leading-relaxed text-ink-3 lg:px-8">
          데이터 출처: NIST NVD (This product uses data from the NVD API but is not endorsed or certified by the NVD), FIRST EPSS, CISA KEV (CC0).
          순위·등급은 공개 위협 인텔리전스 기준이며 기업 내부 대응 우선순위와 다릅니다.
        </footer>
      </div>
    </div>
  );
}
