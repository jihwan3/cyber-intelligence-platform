"use client";
import { useSearchParams } from "next/navigation";
import { useMemo, useState } from "react";
import { changeLabel, fmtInt, fmtPct, fmtPp, useJson, type Vuln } from "@/lib/data";
import { CveLink, Empty, ErrorState, GradeBadge, Loading, TierLabel, V, WatchlistTags } from "./ui";

type SortKey = "rank" | "cvss" | "epss" | "dEpss" | "pub" | "kevAdded";
const PAGE = 50;

export default function VulnTable({ watchlist, defaultSort = "rank", columns = "default" }:
  { watchlist?: "A" | "B" | "C"; defaultSort?: SortKey; columns?: "default" | "kev" }) {
  const params = useSearchParams();
  const { data, error, loading } = useJson<{ items: Vuln[] }>("vulns.json");
  const [q, setQ] = useState(params.get("q") ?? "");
  const [grade, setGrade] = useState<string>("");
  const [tier, setTier] = useState<string>("");
  const [kevOnly, setKevOnly] = useState(false);
  const [tech, setTech] = useState<string>("");
  const initSort = (["rank", "cvss", "epss", "dEpss", "pub", "kevAdded"] as SortKey[]).find((k) => k === params.get("sort")) ?? defaultSort;
  const [sort, setSort] = useState<SortKey>(initSort);
  const [desc, setDesc] = useState(initSort !== "rank");
  const [page, setPage] = useState(0);

  const base = useMemo(() => (data?.items ?? []).filter((v) => !watchlist || v.wl.includes(watchlist)), [data, watchlist]);
  const techs = useMemo(() => {
    const m = new Map<string, number>();
    base.forEach((v) => v.tech.forEach((t) => m.set(t, (m.get(t) ?? 0) + 1)));
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [base]);

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const r = base.filter((v) =>
      (!needle || v.id.toLowerCase().includes(needle) || (v.vp ?? "").toLowerCase().includes(needle)
        || v.title.toLowerCase().includes(needle) || v.tech.some((t) => t.toLowerCase().includes(needle)))
      && (!grade || v.grade === grade) && (!tier || String(v.tier) === tier) && (!kevOnly || v.kev)
      && (!tech || v.tech.includes(tech)));
    const val = (v: Vuln) => (sort === "rank" ? v.rank : v[sort]);
    return [...r].sort((a, b) => {
      const x = val(a), y = val(b);
      if (x === null || x === undefined) return 1;      // unknowns always last, never treated as 0
      if (y === null || y === undefined) return -1;
      const c = x < y ? -1 : x > y ? 1 : a.rank - b.rank;
      return desc ? -c : c;
    });
  }, [base, q, grade, tier, kevOnly, tech, sort, desc]);

  if (loading) return <Loading what="취약점 목록" />;
  if (error) return <ErrorState error={error} />;
  const pages = Math.max(1, Math.ceil(rows.length / PAGE));
  const cur = Math.min(page, pages - 1);
  const view = rows.slice(cur * PAGE, cur * PAGE + PAGE);
  const th = (k: SortKey, label: string, right = true) => (
    <th className={`px-2 py-2 font-medium ${right ? "text-right" : "text-left"}`}>
      <button className="hover:text-ink" onClick={() => { if (sort === k) setDesc(!desc); else { setSort(k); setDesc(k !== "rank"); } setPage(0); }}>
        {label}{sort === k ? (desc ? " ↓" : " ↑") : ""}
      </button>
    </th>
  );
  const sel = "rounded-md border border-line bg-surface-2 px-2 py-1.5 text-sm text-ink";

  return (
    <div className="card rounded-2xl border border-line bg-surface">
      <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
        <input value={q} onChange={(e) => { setQ(e.target.value); setPage(0); }} placeholder="CVE, 제조사, 제품, 기술 검색"
          aria-label="목록 내 검색" className={`${sel} w-64 max-w-full placeholder:text-ink-3`} />
        <select aria-label="대응 등급" value={grade} onChange={(e) => { setGrade(e.target.value); setPage(0); }} className={sel}>
          <option value="">전체 등급</option><option value="P1">P1 Urgent</option><option value="P2">P2 High</option>
        </select>
        <select aria-label="위험 Tier" value={tier} onChange={(e) => { setTier(e.target.value); setPage(0); }} className={sel}>
          <option value="">전체 Tier</option><option value="1">T1 실제 악용</option><option value="2">T2 악용 가능성 높음</option><option value="3">T3 주요 취약점</option>
        </select>
        {techs.length > 0 && (
          <select aria-label="핵심 기술" value={tech} onChange={(e) => { setTech(e.target.value); setPage(0); }} className={`${sel} max-w-56`}>
            <option value="">전체 기술</option>
            {techs.map(([t, n]) => <option key={t} value={t}>{t} ({n})</option>)}
          </select>
        )}
        <label className="flex items-center gap-1.5 text-sm text-ink-2">
          <input type="checkbox" checked={kevOnly} onChange={(e) => { setKevOnly(e.target.checked); setPage(0); }} /> KEV만
        </label>
        <span className="ml-auto text-xs text-ink-2 tnum">{fmtInt(rows.length)}건 / 전체 {fmtInt(base.length)}건</span>
      </div>
      {rows.length === 0 ? <div className="p-4"><Empty>조건에 맞는 취약점이 없습니다.</Empty></div> : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[960px] text-sm">
            <thead className="text-xs text-ink-2"><tr className="border-b border-line">
              {th("rank", "순위", false)}
              <th className="px-2 py-2 text-left font-medium">CVE / 제품</th>
              <th className="px-2 py-2 text-left font-medium">등급</th>
              {th("cvss", "CVSS")}
              {th("epss", "EPSS")}
              {th("dEpss", "EPSS 변화")}
              <th className="px-2 py-2 text-left font-medium">근거</th>
              {columns === "kev" ? th("kevAdded", "KEV 등재일") : th("pub", "NVD 공개일")}
            </tr></thead>
            <tbody>
              {view.map((v) => (
                <tr key={v.id} className="border-b border-line align-top hover:bg-surface-2">
                  <td className="px-2 py-2 text-ink-2 tnum">{fmtInt(v.rank)}</td>
                  <td className="max-w-[420px] px-2 py-2">
                    <div className="flex flex-wrap items-center gap-2"><CveLink id={v.id} /><WatchlistTags wl={v.wl} compact />
                      {v.chg.slice(0, 2).map((c) => <span key={c} className="rounded bg-accent-wash px-1 text-[11px] text-ink">{changeLabel(c)}</span>)}
                    </div>
                    <div className="mt-0.5 truncate text-xs text-ink-2" title={v.title}><V v={v.vp} unknown="제품 미확인" /> · {v.title}</div>
                  </td>
                  <td className="px-2 py-2"><GradeBadge grade={v.grade} /><div className="mt-1"><TierLabel tier={v.tier} /></div></td>
                  <td className="px-2 py-2 text-right tnum"><V v={v.cvss?.toFixed(1)} unknown="미산정" />{v.cvssV && <div className="text-[11px] text-ink-3">v{v.cvssV}</div>}</td>
                  <td className="px-2 py-2 text-right tnum"><V v={fmtPct(v.epss)} unknown="미산정" />{v.pct !== null && <div className="text-[11px] text-ink-3">상위 {((1 - v.pct) * 100).toFixed(1)}%</div>}</td>
                  <td className="px-2 py-2 text-right tnum text-ink-2"><V v={fmtPp(v.dEpss)} unknown="—" /></td>
                  <td className="px-2 py-2 text-xs">
                    <div className="flex flex-wrap gap-1">
                      {v.kev && <span className="rounded border border-line-strong px-1">KEV</span>}
                      {v.rw && <span className="rounded border border-line-strong px-1">랜섬웨어</span>}
                      {v.surface === 2 && <span className="rounded border border-line-strong px-1">원격·무인증</span>}
                    </div>
                    {v.tech.length > 0 && <div className="mt-1 text-ink-2">{v.tech.join(", ")}</div>}
                  </td>
                  <td className="px-2 py-2 text-right text-xs text-ink-2 tnum"><V v={columns === "kev" ? v.kevAdded : v.pub} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {pages > 1 && (
        <div className="flex items-center justify-end gap-2 p-3 text-sm">
          <button disabled={cur === 0} onClick={() => setPage(cur - 1)} className="rounded border border-line px-2 py-1 disabled:opacity-40">이전</button>
          <span className="text-ink-2 tnum">{cur + 1} / {pages}</span>
          <button disabled={cur >= pages - 1} onClick={() => setPage(cur + 1)} className="rounded border border-line px-2 py-1 disabled:opacity-40">다음</button>
        </div>
      )}
    </div>
  );
}
