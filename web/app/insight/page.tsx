"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, type ReactNode } from "react";
import { Badge, CveLink, Empty, ErrorState, Loading, PageHeader } from "@/components/ui";
import { safeHref, useJson } from "@/lib/data";
import { ROLE_NOTE, type ArchiveIndex, type Insight, type InsightItem } from "@/lib/reports";

function Row({ k, children }: { k: string; children: ReactNode }) {
  return <div className="grid gap-1 py-1.5 text-sm sm:grid-cols-[150px_1fr]"><dt className="text-ink-3">{k}</dt><dd className="min-w-0 text-ink">{children}</dd></div>;
}
const List = ({ xs }: { xs: string[] }) => <ul className="list-disc space-y-0.5 pl-5">{xs.map((x) => <li key={x}>{x}</li>)}</ul>;

function Item({ it }: { it: InsightItem }) {
  return (
    <article className="card rounded-2xl border border-line bg-surface p-4">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={it.priority === 1 ? "urgent" : "high"}>우선순위 {it.priority}</Badge>
        <span className="text-xs text-ink-2">{it.area}</span>
      </div>
      <h2 className="mt-2 text-base font-semibold text-ink">{it.title}</h2>
      <dl className="mt-3 divide-y divide-line">
        <Row k="근거 (사실)">
          <p className="text-ink-2">{it.facts.join(" · ")}</p>
          <ul className="mt-1 space-y-1">
            {it.evidence.map((e) => {
              const link = e.links[0];
              const href = link ? safeHref(link.url) : null;
              return (
                <li key={e.id} className="text-sm">
                  {e.kind === "cve" ? <CveLink id={e.id} /> : <Link href={`/${e.page ?? "incidents"}/#e-${e.id}`} className="hover:underline">{e.title}</Link>}
                  {e.kind === "cve" && <span className="ml-1 text-xs text-ink-2">{e.title}</span>}
                  <span className="ml-1 text-xs text-ink-3">{e.date}{e.verification ? ` · ${e.verification}` : ""}</span>
                  {href && <a href={href} target="_blank" rel="noopener noreferrer nofollow" className="ml-1 text-xs text-accent hover:underline">출처: {link.feed}</a>}
                </li>
              );
            })}
          </ul>
        </Row>
        <Row k="추론"><span className="text-ink-2">{it.inference}</span></Row>
        <Row k="구조적 위험">{it.structuralRisk}</Row>
        <Row k="사업 영향">{it.businessImpact}</Row>
        <Row k="내부 확인 질문"><List xs={it.questions} /></Row>
        <Row k="점검 대상"><List xs={it.targets} /></Row>
        <Row k="점검 통과 기준"><List xs={it.passCriteria} /></Row>
        <Row k="필요한 증적"><List xs={it.evidenceNeeded} /></Row>
        <Row k="개선 조치"><List xs={it.actions} /></Row>
        <Row k="담당 역할">{it.role}</Row>
        <Row k="권고 기한">{it.deadline}</Row>
        <Row k="적용 범위">{it.scope}</Row>
        <Row k="경영진 결정">{it.execDecision ?? "필요 없음"}</Row>
        <Row k="측정 KPI"><List xs={it.kpis} /></Row>
      </dl>
    </article>
  );
}

const THEME_KO: Record<string, string> = {
  patch_edge: "핵심 장비 패치", phishing_response: "피싱 대응", iam: "인증 통제", supply_chain: "공급망",
  privacy: "개인정보보호", ransomware_bcp: "랜섬웨어·복구", ai_security: "AI 보안", cloud_api: "클라우드·API",
};

function Content() {
  const params = useSearchParams();
  const router = useRouter();
  const date = params.get("date");
  const valid = !date || /^\d{4}-\d{2}-\d{2}$/.test(date);
  const idx = useJson<ArchiveIndex>("archive/index.json");
  const { data: d, error, loading } = useJson<Insight>(valid ? (date ? `insight/${date}.json` : "insight/latest.json") : null);
  const header = (
    <PageHeader title="관리 과제" en="Weekly Security Management Insight"
      desc="최근 7일간 검증된 사건·취약점을 종합해 회사 내부에서 점검할 구조적 관리 과제를 최대 3개 제안합니다. 근거가 기준에 못 미치면 만들지 않으며, 내부 운영 현황은 추정하지 않습니다."
      right={idx.data && idx.data.insights.length > 0 ? (
        <select aria-label="기준일" value={d?.date ?? ""} onChange={(e) => router.push(`/insight/?date=${e.target.value}`)}
          className="rounded-md border border-line bg-surface-2 px-2 py-1.5 text-sm text-ink">
          {idx.data.insights.map((x) => <option key={x.date} value={x.date}>{x.date}</option>)}
        </select>) : undefined} />
  );
  if (!valid) return <>{header}<ErrorState error="날짜 형식이 올바르지 않습니다." /></>;
  if (loading) return <>{header}<Loading what="관리 과제" /></>;
  if (error || !d) return <>{header}<Empty>아직 생성된 관리 과제가 없습니다. 매일 브리핑과 함께 생성됩니다.</Empty></>;
  return (
    <>
      {header}
      <p className="mb-4 text-xs text-ink-2">기준일 {d.date} · 최근 {d.windowDays}일 이벤트 {d.basis.events}건 · KEV 신규 등재 {d.basis.kevAdded}건 검토</p>
      {d.items.length === 0 ? <Empty>{d.noneReason}</Empty> : <div className="grid gap-4">{d.items.map((it) => <Item key={it.key} it={it} />)}</div>}
      <div className="mt-4 card rounded-2xl border border-line bg-surface p-4 text-xs text-ink-2">
        <b className="text-ink">검토한 영역별 근거 수</b>
        <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 tnum">{Object.entries(d.considered).map(([k, n]) => <span key={k}>{THEME_KO[k] ?? k} {n}</span>)}</div>
        <p className="mt-2">{d.disclaimer} {ROLE_NOTE}</p>
      </div>
    </>
  );
}

export default function Page() {
  return <Suspense fallback={<Loading what="관리 과제" />}><Content /></Suspense>;
}
