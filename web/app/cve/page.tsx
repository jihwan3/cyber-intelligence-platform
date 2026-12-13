"use client";
import { useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { LineChart } from "@/components/charts";
import { Card, Empty, ErrorState, GradeBadge, Loading, PageHeader, TierLabel, V, WatchlistTags } from "@/components/ui";
import { changeLabel, cveUrl, fmtPct, fmtPp, nvdUrl, safeHref, SURFACE_LABEL, useJson, type Grade } from "@/lib/data";

interface Detail {
  id: string; aliases: string[];
  nvd: null | { published: string; lastModified: string; status: string; description: string | null; cwes: string[];
    cpes: string[]; cpeTotal: number; references: { url: string; source?: string; tags?: string[] }[];
    ssvc: { exploitation: string | null; automatable: string | null; technicalImpact: string | null };
    repScore: { score: number | null; version: string | null; source: string | null; vector: string | null } };
  cvss?: { version: string; source: string; type: string; base_score: number; severity: string | null; vector: string | null }[];
  cvssChanges?: { changed_at: string; old_score: number | null; new_score: number | null }[];
  kev: null | { vendor_project: string; product: string; vulnerability_name: string; date_added: string;
    short_description: string; required_action: string; due_date: string; known_ransomware_use: string;
    notes: string | null; removed_at: string | null };
  epssHistory: { date: string; epss: number; pct: number }[];
  risk: null | { rank: number; tier: number; tierLabel: string; grade: Grade; gradeDeadline: string; gradeBasis: string;
    surface: number | null; epssDeltaPp: number | null; exploitedBy: string[]; watchlists: string[];
    technologies: { name: string; evidence: string }[] | string[]; reasons: string[] };
  rankHistory: { at: string; rank: number; grade: string }[];
  changes: { at: string; compare: string; type: string; detail: string | null }[];
  memberships: { watchlist: string; entered_at: string; exited_at: string | null }[];
  news?: { feed: string; title: string; url: string; publishedKst: string | null; event: string | null }[] | null;
}

function Row({ k, children }: { k: string; children: React.ReactNode }) {
  return <div className="grid grid-cols-[120px_1fr] gap-3 py-1.5 text-sm"><dt className="text-ink-2">{k}</dt><dd className="min-w-0 break-words text-ink">{children}</dd></div>;
}

function Content() {
  const id = (useSearchParams().get("id") ?? "").toUpperCase();
  const valid = /^CVE-\d{4}-\d{4,}$/.test(id);
  const { data: d, error, loading } = useJson<Detail>(valid ? `cve/${id}.json` : null);
  if (!valid) return <Empty>올바른 CVE ID가 아닙니다. 예: CVE-2024-3400</Empty>;
  if (loading) return <Loading what={id} />;
  if (error?.startsWith("HTTP 404")) return (
    <Empty>{id}는 현재 플랫폼의 추적 대상(Watchlist A·B·C)이 아닙니다.<br />
      <a className="text-accent hover:underline" href={nvdUrl(id)} target="_blank" rel="noopener noreferrer">NVD에서 보기 ↗</a></Empty>);
  if (error || !d) return <ErrorState error={error ?? "데이터 없음"} />;
  const r = d.risk;

  return (
    <>
      <PageHeader title={d.id} en={d.aliases.length ? `별칭: ${d.aliases.join(", ")}` : undefined}
        desc={d.kev?.vulnerability_name ?? undefined}
        right={<div className="flex gap-2 text-xs">
          <a className="rounded border border-line px-2 py-1 text-ink-2 hover:text-ink" href={nvdUrl(d.id)} target="_blank" rel="noopener noreferrer">NVD ↗</a>
          <a className="rounded border border-line px-2 py-1 text-ink-2 hover:text-ink" href={cveUrl(d.id)} target="_blank" rel="noopener noreferrer">CVE.org ↗</a>
        </div>} />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <div className="grid min-w-0 content-start gap-4">
          <Card title="위험 평가" sub={r?.gradeBasis}>
            {!r ? <Empty>현재 평가 대상이 아닙니다.</Empty> : (
              <>
                <div className="flex flex-wrap items-center gap-3">
                  <span className="text-2xl font-semibold text-ink tnum">#{r.rank}</span>
                  <GradeBadge grade={r.grade} /><TierLabel tier={r.tier} /><WatchlistTags wl={r.watchlists} />
                  <span className="text-xs text-ink-2">권고 대응 시간 {r.gradeDeadline}</span>
                </div>
                <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-ink">{r.reasons.map((x, i) => <li key={i}>{x}</li>)}</ul>
              </>
            )}
          </Card>

          <Card title="취약점 설명" sub="NVD 원문(영문)">
            {!d.nvd ? <Empty>NVD 상세 정보가 아직 수집되지 않았습니다.</Empty> : (
              <>
                <p className="whitespace-pre-line text-sm leading-relaxed text-ink">{d.nvd.description ?? "설명 미확인"}</p>
                <dl className="mt-3 divide-y divide-line">
                  <Row k="NVD 공개일">{d.nvd.published?.slice(0, 10)}</Row>
                  <Row k="최종 수정">{d.nvd.lastModified?.slice(0, 16).replace("T", " ")} UTC</Row>
                  <Row k="NVD 상태">{d.nvd.status}</Row>
                  <Row k="CWE"><V v={d.nvd.cwes.join(", ")} /></Row>
                  <Row k="공격 표면"><V v={r ? SURFACE_LABEL[String(r.surface)] : null} /></Row>
                  <Row k="CISA SSVC"><V v={d.nvd.ssvc.exploitation ? `Exploitation: ${d.nvd.ssvc.exploitation} · Automatable: ${d.nvd.ssvc.automatable ?? "?"} · Technical Impact: ${d.nvd.ssvc.technicalImpact ?? "?"}` : null} unknown="SSVC 미제공" /></Row>
                </dl>
              </>
            )}
          </Card>

          {d.kev && (
            <Card title="CISA KEV (실제 악용 확인)">
              <dl className="divide-y divide-line">
                <Row k="제조사/제품">{d.kev.vendor_project} {d.kev.product}</Row>
                <Row k="등재일">{d.kev.date_added}</Row>
                <Row k="랜섬웨어 악용">{d.kev.known_ransomware_use === "Known" ? "확인됨 (Known)" : "미확인 (Unknown)"}</Row>
                <Row k="CISA 요구 조치">{d.kev.required_action}</Row>
                <Row k="조치 기한">{d.kev.due_date} <span className="text-xs text-ink-3">(미국 연방기관 기준)</span></Row>
                <Row k="요약">{d.kev.short_description}</Row>
              </dl>
            </Card>
          )}

          {d.news !== undefined && (
            <Card title="관련 보도" sub="보안 매체·관계기관 기사 중 이 CVE를 제목·요약에 언급한 글 (최근 10건)">
              {d.news === null ? <Empty>보안 매체 피드가 아직 수집되지 않았습니다.</Empty>
                : d.news.length === 0 ? <Empty>수집한 매체에서 이 CVE를 언급한 기사가 없습니다.</Empty> : (
                <ul className="divide-y divide-line text-sm">
                  {d.news.map((n) => {
                    const href = safeHref(n.url);
                    return (
                      <li key={n.url} className="py-2">
                        {href ? <a href={href} target="_blank" rel="noopener noreferrer nofollow" className="text-ink hover:underline">{n.title}</a> : n.title}
                        <div className="mt-0.5 text-xs text-ink-2">{n.feed} · <span className="tnum">{n.publishedKst?.slice(0, 16).replace("T", " ") ?? "날짜 미확인"}</span></div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </Card>
          )}

          {d.nvd && d.nvd.references.length > 0 && (
            <Card title="참고 자료" sub="외부 링크는 새 창으로 열립니다">
              <ul className="space-y-1 text-sm">
                {d.nvd.references.map((ref, i) => {
                  const href = safeHref(ref.url);
                  return (
                    <li key={i} className="break-all">
                      {href ? <a href={href} target="_blank" rel="noopener noreferrer nofollow" className="text-accent hover:underline">{ref.url}</a> : <span className="text-ink-2">{ref.url}</span>}
                      {ref.tags && ref.tags.length > 0 && <span className="ml-2 text-xs text-ink-3">{ref.tags.join(", ")}</span>}
                    </li>
                  );
                })}
              </ul>
            </Card>
          )}
        </div>

        <div className="grid min-w-0 content-start gap-4">
          <Card title="CVSS 점수" sub="출처별 전체 (대표 점수: v4.0 > v3.1 > v3.0 > v2.0, Primary 우선)">
            {!d.cvss || d.cvss.length === 0 ? <Empty>CVSS 미산정</Empty> : (
              <ul className="divide-y divide-line">
                {d.cvss.map((c, i) => (
                  <li key={i} className="py-2 text-sm">
                    <div className="flex items-center justify-between"><span className="text-ink-2">v{c.version} · {c.type} · {c.source}</span><b className="text-ink tnum">{c.base_score.toFixed(1)} {c.severity}</b></div>
                    {c.vector && <div className="mt-0.5 break-all font-mono text-[11px] text-ink-3">{c.vector}</div>}
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card title="EPSS 추이" sub={d.epssHistory.length ? `최신 ${fmtPct(d.epssHistory.at(-1)!.epss)} · 전일 대비 ${fmtPp(r?.epssDeltaPp) ?? "미확인"}` : "EPSS 이력 없음"}>
            {d.epssHistory.length === 0 ? <Empty>EPSS 점수가 아직 없습니다.</Empty>
              : d.epssHistory.length === 1 ? <p className="text-sm text-ink">{d.epssHistory[0].date}: <b>{fmtPct(d.epssHistory[0].epss)}</b> <span className="text-xs text-ink-3">(추이는 이력이 2일 이상 쌓이면 표시)</span></p>
              : <LineChart points={d.epssHistory.map((p) => ({ x: p.date, y: p.epss }))} format={(v) => `${(v * 100).toFixed(1)}%`} ariaLabel={`${d.id} EPSS 일별 추이`} />}
          </Card>

          <Card title="변화 이력" sub="평가 실행 간 비교 결과">
            {d.changes.length === 0 ? <Empty>기록된 변화가 없습니다.</Empty> : (
              <ul className="divide-y divide-line text-sm">
                {d.changes.slice(0, 30).map((c, i) => (
                  <li key={i} className="flex flex-wrap justify-between gap-2 py-1.5">
                    <span className="text-ink">{changeLabel(c.type)} <span className="text-xs text-ink-3">{c.compare === "previous_day" ? "전일 대비" : "직전 대비"}</span></span>
                    <span className="text-xs text-ink-2 tnum">{c.at.slice(0, 16).replace("T", " ")} UTC</span>
                    {c.detail && <span className="basis-full font-mono text-xs text-ink-3">{c.detail}</span>}
                  </li>
                ))}
              </ul>
            )}
          </Card>

          {d.nvd && d.nvd.cpes.length > 0 && (
            <Card title="영향받는 제품 (CPE)" sub={d.nvd.cpeTotal > d.nvd.cpes.length ? `${d.nvd.cpeTotal}개 중 ${d.nvd.cpes.length}개 표시` : `${d.nvd.cpeTotal}개`}>
              <ul className="max-h-64 space-y-0.5 overflow-auto font-mono text-[11px] text-ink-2">{d.nvd.cpes.map((c) => <li key={c} className="break-all">{c}</li>)}</ul>
            </Card>
          )}
        </div>
      </div>
    </>
  );
}

export default function Page() {
  return <Suspense fallback={<Loading />}><Content /></Suspense>;
}
