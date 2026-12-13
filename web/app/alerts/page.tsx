"use client";
import Link from "next/link";
import { useMemo, useState } from "react";
import { Badge, CveLink, Empty, ErrorState, Loading, PageHeader, V } from "@/components/ui";
import { fmtPct, useJson, type Alert } from "@/lib/data";

const TONE = { Urgent: "urgent", High: "high", Unknown: "unknown" } as const;

export default function Page() {
  const { data, error, loading } = useJson<{ baseline: boolean; items: Alert[] }>("alerts.json");
  const [sev, setSev] = useState("");
  const [cat, setCat] = useState("");
  const items = useMemo(() => (data?.items ?? []).filter((a) => (!sev || a.severity === sev) && (!cat || a.category === cat)), [data, sev, cat]);
  const sel = "rounded-md border border-line bg-surface-2 px-2 py-1.5 text-sm text-ink";

  return (
    <>
      <PageHeader title="위협 경보 센터" en="Threat Alert Center"
        desc="직전 평가 대비 새로 확인된 변화(신규 KEV 등재·실제 악용·EPSS 급등·신규 Critical·P1 등급 상향), 새로 보도된 주요 침해사고·구성원 대상 위협, 데이터 수집 실패를 최근 14일간 보여줍니다. 경보는 플랫폼 내 표시만 하며 외부로 자동 발송하지 않습니다." />
      {loading ? <Loading what="경보" /> : error ? <ErrorState error={error} /> : (
        <div className="card rounded-2xl border border-line bg-surface">
          <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
            <select aria-label="심각도" value={sev} onChange={(e) => setSev(e.target.value)} className={sel}>
              <option value="">전체 심각도</option><option value="Urgent">Urgent</option><option value="High">High</option><option value="Unknown">Unknown (시스템)</option>
            </select>
            <select aria-label="분류" value={cat} onChange={(e) => setCat(e.target.value)} className={sel}>
              <option value="">전체 분류</option><option value="vulnerability">취약점</option><option value="incident">침해사고</option><option value="human">구성원 대상 위협</option><option value="system">데이터 수집</option>
            </select>
            <span className="ml-auto text-xs text-ink-2 tnum">{items.length}건</span>
          </div>
          <div className="p-3">
            {!data?.baseline ? <Empty>비교 기준(직전 평가)이 아직 없어 경보를 생성할 수 없습니다.</Empty>
              : items.length === 0 ? <Empty>최근 14일 내 해당 조건의 경보가 없습니다.<br /><span className="text-xs text-ink-3">경보가 없다는 것은 수집된 공개 데이터에서 새 변화가 없었다는 뜻이며, 위협이 없다는 뜻은 아닙니다.</span></Empty>
              : (
                <ul className="divide-y divide-line">
                  {items.map((a) => (
                    <li key={a.id} className="grid gap-1 py-3 md:grid-cols-[150px_1fr_auto] md:items-start md:gap-4">
                      <div className="text-xs text-ink-2 tnum">{a.atKst?.replace("T", " ")} KST</div>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge tone={TONE[a.severity]}>{a.severity}</Badge>
                          <span className="font-medium text-ink">{a.label}</span>
                          {a.cve && <CveLink id={a.cve} />}
                          {a.source && <span className="text-xs text-ink-2">출처: {a.source}</span>}
                        </div>
                        {a.title && (a.event
                          ? <Link href={`/${a.category === "human" ? "human-threat" : "incidents"}/#e-${a.event}`} className="mt-1 block truncate text-sm text-ink-2 hover:underline" title={a.title}>{a.title}</Link>
                          : <div className="mt-1 truncate text-sm text-ink-2" title={a.title}>{a.title}</div>)}
                        {a.detail && <div className="mt-1 break-all font-mono text-xs text-ink-3">{a.detail}</div>}
                      </div>
                      {a.category === "vulnerability" && (
                        <div className="flex gap-3 text-xs text-ink-2 tnum">
                          <span>순위 <b className="text-ink"><V v={a.rank} unknown="—" /></b></span>
                          <span>CVSS <b className="text-ink"><V v={a.cvss?.toFixed(1)} unknown="—" /></b></span>
                          <span>EPSS <b className="text-ink"><V v={fmtPct(a.epss, 1)} unknown="—" /></b></span>
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              )}
          </div>
        </div>
      )}
    </>
  );
}
