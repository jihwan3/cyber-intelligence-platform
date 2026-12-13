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
    { href: "/advisory/", label: "구성원 보안 안내", en: "Employee Advisory", phase: "P6" },
    { href: "/brief/", label: "경영진 브리핑", en: "Executive Brief", phase: "P7" },
    { href: "/insight/", label: "관리 과제", en: "Management Insight", phase: "P7" },
  ] },
  { group: "Knowledge", items: [
    { href: "/archive/", label: "인텔리전스 아카이브", en: "Archive", phase: "P7" },
    { href: "/analytics/", label: "위협 분석", en: "Threat Analytics", phase: "P8" },
  ] },
  { group: "Operations", items: [
    { href: "/health/", label: "시스템 상태", en: "System Health" },
    { href: "/settings/", label: "설정", en: "Settings" },
  ] },
];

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
    <div className="min-h-screen lg:grid lg:grid-cols-[248px_1fr]">
      <aside className={`fixed inset-y-0 left-0 z-40 w-[248px] overflow-y-auto border-r border-line bg-surface transition-transform lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${open ? "translate-x-0" : "-translate-x-full"}`}>
        <Link href="/" className="block border-b border-line px-5 py-4">
          <div className="text-[15px] font-bold tracking-wide text-ink">CYBER INTELLIGENCE</div>
          <div className="text-[11px] font-semibold tracking-[0.2em] text-accent">PLATFORM · CIP</div>
          <div className="mt-1 text-[10px] text-ink-3">Collect · Validate · Analyze · Act</div>
        </Link>
        <nav className="px-3 py-3" aria-label="주 메뉴">
          {NAV.map((g) => (
            <div key={g.group} className="mb-3">
              <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-ink-3">{g.group}</div>
              {g.items.map((it) => (
                <Link key={it.href} href={it.href} aria-current={isActive(it.href) ? "page" : undefined}
                  className={`flex items-center justify-between rounded-md px-2 py-1.5 text-[13px] ${isActive(it.href) ? "bg-accent-wash font-semibold text-ink" : "text-ink-2 hover:bg-surface-2 hover:text-ink"}`}>
                  <span>{it.label}</span>
                  {it.phase && <span className="rounded bg-surface-3 px-1 text-[10px] text-ink-3" title={`${it.phase} 구현 예정`}>{it.phase}</span>}
                </Link>
              ))}
            </div>
          ))}
        </nav>
      </aside>
      {open && <button aria-label="메뉴 닫기" onClick={() => setOpen(false)} className="fixed inset-0 z-30 bg-black/50 lg:hidden" />}

      <div className="min-w-0">
        <header className="sticky top-0 z-20 flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-line bg-surface/95 px-4 py-2.5 backdrop-blur lg:px-6">
          <button className="rounded-md border border-line px-2 py-1 text-sm lg:hidden" onClick={() => setOpen(true)} aria-label="메뉴 열기">☰</button>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-2">
            {error ? <StatusBadge status="Unknown" />
              : s ? <Link href="/health/"><StatusBadge status={stale ? "Delayed" : s.overall} /></Link> : <span>상태 확인 중…</span>}
            {stale && <span className="font-medium text-ink">데이터 갱신 지연 — 마지막 갱신 후 {Math.floor(ageH!)}시간 경과 (아래 상태는 갱신 시점 기준)</span>}
            <span>마지막 갱신 <b className="tnum font-medium text-ink">{s?.generated_at_kst?.replace("T", " ").slice(0, 16) ?? "—"}</b> KST</span>
            <span className="hidden sm:inline">다음 예정 <b className="tnum font-medium text-ink">{nextRun?.replace("T", " ").slice(0, 16) ?? "—"}</b></span>
          </div>
          <form onSubmit={onSearch} className="order-last basis-full sm:order-none sm:ml-auto sm:basis-auto" role="search">
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE ID, 제품, 제조사 검색"
              aria-label="통합 검색" className="w-full min-w-0 rounded-md border border-line bg-surface-2 px-3 py-1.5 text-sm text-ink placeholder:text-ink-3 sm:w-72" />
          </form>
          <button onClick={toggleTheme} className="ml-auto rounded-md border border-line px-2 py-1 text-xs text-ink-2 hover:text-ink sm:ml-0" aria-label="화면 테마 전환">
            {theme === "dark" ? "라이트 모드" : "다크 모드"}
          </button>
        </header>
        <main className="mx-auto max-w-[1440px] px-4 py-6 lg:px-6">{children}</main>
        <footer className="mx-auto max-w-[1440px] px-4 pb-8 text-[11px] leading-relaxed text-ink-3 lg:px-6">
          데이터 출처: NIST NVD (This product uses data from the NVD API but is not endorsed or certified by the NVD), FIRST EPSS, CISA KEV (CC0).
          순위·등급은 공개 위협 인텔리전스 기준이며 기업 내부 대응 우선순위와 다릅니다.
        </footer>
      </div>
    </div>
  );
}
