"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState, type ReactNode } from "react";
import { Badge, CveLink, Empty, ErrorState, Loading, PageHeader } from "@/components/ui";
import { changeLabel, fmtInt, fmtPct, useJson, type Alert, type EventBundle } from "@/lib/data";
import { ROLE_NOTE, type ArchiveIndex, type Brief, type BriefEvent } from "@/lib/reports";

const LEVEL_KO: Record<string, string> = { "Security Warning": "보안 경고", "Security Advisory": "보안 권고" };
const dt = (s: string | null | undefined) => (s ? s.slice(0, 16).replace("T", " ") : "—");

function Section({ n, title, en, children }: { n: number; title: string; en: string; children: ReactNode }) {
  return (
    <section className="card rounded-2xl border border-line bg-surface p-4 break-inside-avoid" aria-labelledby={`s${n}`}>
      <h2 id={`s${n}`} className="mb-3 flex flex-wrap items-baseline gap-2">
        <span className="font-mono text-xs text-ink-3">{String(n).padStart(2, "0")}</span>
        <span className="text-base font-semibold text-ink">{title}</span>
        <span className="text-xs text-ink-3">{en}</span>
      </h2>
      {children}
    </section>
  );
}

function Events({ items, windowHours }: { items: BriefEvent[]; windowHours: number }) {
  if (!items.length) return <Empty>최근 {windowHours}시간 해당 보도가 없습니다 (수집 매체 기준).</Empty>;
  return (
    <>
      {windowHours > 24 && <p className="mb-2 text-xs text-ink-3">최근 24시간 보도가 없어 72시간으로 넓혀 표시합니다.</p>}
      <ol className="divide-y divide-line">
        {items.map((e) => (
          <li key={e.id} className="py-2.5">
            <div className="flex flex-wrap items-center gap-1.5">
              {e.importance === "주요" ? <Badge tone="high" title={e.why.join(", ")}>주요</Badge> : <Badge tone="info">일반</Badge>}
              <span className="text-xs text-ink-2">{e.verification} · 출처 {e.sourceCount}곳 · {dt(e.lastPublishedKst)}</span>
            </div>
            <Link href={`/${e.page}/#e-${e.id}`} className="mt-1 block text-sm font-medium text-ink hover:underline">{e.title}</Link>
            <div className="mt-0.5 text-xs text-ink-3">{[...e.types.slice(0, 3), ...e.services].join(" · ")}</div>
          </li>
        ))}
      </ol>
    </>
  );
}

function Updates({ b }: { b: Brief }) {
  // Threats confirmed after this brief was published (§19: reflect, and offer follow-up updates).
  const alerts = useJson<{ items: Alert[] }>("alerts.json");
  const inc = useJson<EventBundle>("incidents.json");
  const after = (s: string | null | undefined) => !!s && s > b.generatedAt;
  const a = (alerts.data?.items ?? []).filter((x) => x.severity === "Urgent" && after(x.at)).slice(0, 8);
  const e = (inc.data?.items ?? []).filter((x) => x.importance === "주요" && after(x.firstSeen)).slice(0, 5);
  if (!a.length && !e.length) return null;
  return (
    <div className="rounded-xl border border-line bg-surface-2 p-4">
      <h2 className="text-sm font-semibold text-ink">발행 이후 업데이트</h2>
      <p className="mt-0.5 text-xs text-ink-3">{dt(b.generatedKst)} 발행 이후 새로 확인된 긴급 경보·주요 사건입니다. 정규 브리핑 본문은 바뀌지 않습니다.</p>
      <ul className="mt-2 space-y-1 text-sm">
        {a.map((x) => <li key={x.id} className="flex flex-wrap gap-2"><Badge tone="urgent">{x.label}</Badge>{x.cve ? <CveLink id={x.cve} /> : <Link href="/alerts/" className="hover:underline">{x.title}</Link>}</li>)}
        {e.map((x) => <li key={x.id}><Link href={`/incidents/#e-${x.id}`} className="text-ink hover:underline">{x.title}</Link></li>)}
      </ul>
    </div>
  );
}

function Content() {
  const params = useSearchParams();
  const router = useRouter();
  const date = params.get("date");
  const valid = !date || /^\d{4}-\d{2}-\d{2}$/.test(date);
  const idx = useJson<ArchiveIndex>("archive/index.json");
  const { data: b, error, loading } = useJson<Brief>(valid ? (date ? `brief/${date}.json` : "brief/latest.json") : null);
  const [copied, setCopied] = useState(false);
  const isLatest = !!b && idx.data?.briefs[0]?.date === b.date;

  const header = (
    <PageHeader title="경영진 브리핑" en="CYBER INTELLIGENCE BRIEF"
      desc="매일 06:30(KST) 목표로 발행하는 일일 정규 브리핑입니다. 수집·검증된 공개 데이터와 고정 규칙으로 만들며(AI 미사용), 발행본은 수정하지 않고 아카이브에 보관합니다."
      right={idx.data && idx.data.briefs.length > 0 ? (
        <select aria-label="브리핑 날짜" value={b?.date ?? ""} onChange={(e) => router.push(`/brief/?date=${e.target.value}`)}
          className="rounded-md border border-line bg-surface-2 px-2 py-1.5 text-sm text-ink">
          {idx.data.briefs.map((x) => <option key={x.date} value={x.date}>{x.date}</option>)}
        </select>) : undefined} />
  );
  if (!valid) return <>{header}<ErrorState error="날짜 형식이 올바르지 않습니다." /></>;
  if (loading) return <>{header}<Loading what="브리핑" /></>;
  if (error || !b) return <>{header}<Empty>아직 발행된 브리핑이 없습니다. 매일 06:30(KST) 이후 첫 수집 실행에서 발행됩니다.</Empty></>;
  const v = b.vulnerability;
  const delayH = Math.round(b.delayMinutes / 6) / 10;

  return (
    <>
      {header}
      <div className="mb-4 card rounded-2xl border border-line bg-surface p-4">
        <div className="text-lg font-semibold tracking-wide text-ink">{b.name}</div>
        <div className="text-sm text-ink-2">{b.tagline} · <span className="text-ink-3">{b.motto}</span></div>
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-2 tnum">
          <span>{b.date} 호</span><span>발행 {dt(b.generatedKst)} KST</span>
          <span>{b.onSchedule ? "정규 시각 발행" : `정규 시각(06:30)보다 ${delayH}시간 늦게 발행 — 예약 실행 지연 또는 최초 발행`}</span>
          <span>평가 기준 {dt(b.inputs.assessedKst)} · EPSS {b.inputs.epssDate ?? "미확인"} · KEV {b.inputs.kevVersion ?? "미확인"}</span>
        </div>
      </div>

      {isLatest && <div className="mb-4"><Updates b={b} /></div>}

      <div className="grid gap-4">
        <Section n={1} title="핵심 요약" en="Executive Summary">
          <ul className="space-y-1.5 text-sm text-ink">{b.summary.headline.map((h) => <li key={h}>• {h}</li>)}</ul>
          {b.summary.priorities.length > 0 && <div className="mt-3 text-sm"><b className="text-ink">오늘의 우선 대응</b>
            <ol className="mt-1 list-decimal space-y-0.5 pl-5 text-ink-2">{b.summary.priorities.map((p) => <li key={p}>{p}</li>)}</ol></div>}
        </Section>

        <div className="grid gap-4 lg:grid-cols-2">
          <Section n={2} title="국내 침해사고" en="Domestic Incidents">
            <p className="mb-2 text-xs text-ink-3">국내 매체 보도 또는 한국 관련 언급 기준 · 최대 5건</p>
            {b.inputs.newsCollected ? <Events {...b.domestic} /> : <Empty>보안 매체 피드 미수집</Empty>}
          </Section>
          <Section n={3} title="해외 침해사고" en="Global Incidents">
            <p className="mb-2 text-xs text-ink-3">최대 5건 · 주요 이벤트·출처 수 순</p>
            {b.inputs.newsCollected ? <Events {...b.global} /> : <Empty>보안 매체 피드 미수집</Empty>}
          </Section>
        </div>

        <Section n={4} title="취약점 인텔리전스" en="Vulnerability Intelligence">
          <div className="mb-3 flex flex-wrap gap-x-5 gap-y-1 text-sm text-ink-2 tnum">
            <span>최근 30일 Critical <b className="text-ink">{fmtInt(v.kpis.critical_30d) ?? "—"}</b></span>
            <span>핵심 기술 <b className="text-ink">{fmtInt(v.kpis.core_technology) ?? "—"}</b></span>
            <span>실제 악용(KEV) <b className="text-ink">{fmtInt(v.kpis.exploited_tracked) ?? "—"}</b></span>
            <span>P1 <b className="text-ink">{fmtInt(v.kpis.p1) ?? "—"}</b></span>
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <div>
              <h3 className="mb-1 text-sm font-medium text-ink">신규 KEV 등재 (CISA 등재일 최근 2일)</h3>
              {v.kevNew.length === 0 ? <p className="text-sm text-ink-3">없음</p> : (
                <ul className="space-y-1 text-sm">{v.kevNew.map((k) => (
                  <li key={k.cve}><CveLink id={k.cve} /> <span className="text-ink-2">{k.vendor} {k.product}</span>
                    {k.tech.length > 0 && <span className="ml-1 text-xs text-ink-3">· 핵심 기술</span>}{k.ransomware && <span className="ml-1 text-xs text-ink-3">· 랜섬웨어 악용</span>}</li>))}</ul>)}
              <h3 className="mb-1 mt-3 text-sm font-medium text-ink">EPSS 급등 (전일 대비 +5%p)</h3>
              {v.epssSurge.length === 0 ? <p className="text-sm text-ink-3">없음</p> : (
                <ul className="space-y-1 text-sm">{v.epssSurge.map((x) => <li key={x.id}><CveLink id={x.id} /> <span className="text-ink-2 tnum">{fmtPct(x.epss, 1)}</span></li>)}</ul>)}
            </div>
            <div>
              <h3 className="mb-1 text-sm font-medium text-ink">통합 대응 순위 Top 10</h3>
              <ol className="space-y-1 text-sm">{v.top.map((x) => (
                <li key={x.id} className="flex flex-wrap items-baseline gap-2"><span className="w-5 text-right text-xs text-ink-3 tnum">{x.rank}</span>
                  <CveLink id={x.id} /><span className="min-w-0 flex-1 truncate text-xs text-ink-2" title={x.title}>{x.vp ?? x.title}</span>
                  {x.chg.length > 0 && <span className="text-xs text-ink-3">{x.chg.map(changeLabel).join(", ")}</span>}</li>))}</ol>
            </div>
          </div>
        </Section>

        <Section n={5} title="구성원 대상 위협" en="Human Threat Intelligence">
          {b.inputs.newsCollected ? <Events items={b.human.items} windowHours={24} /> : <Empty>보안 매체 피드 미수집</Empty>}
        </Section>

        <Section n={6} title="전략적 시사점" en="Strategic Insights">
          {b.strategic.length === 0 ? <Empty>연관성 근거가 기준에 미치지 않아 시사점을 만들지 않았습니다.</Empty> : (
            <ol className="space-y-3 text-sm">{b.strategic.map((s, i) => (
              <li key={i}><div className="text-ink"><span className="mr-1 rounded bg-surface-3 px-1.5 py-0.5 text-xs">사실</span>{s.fact}</div>
                <div className="mt-1 text-ink-2"><span className="mr-1 rounded border border-line px-1.5 py-0.5 text-xs">추론</span>{s.inference}</div></li>))}</ol>)}
        </Section>

        <Section n={7} title="오늘의 조치 사항" en="Today's Action Items">
          {b.actions.length === 0 ? <Empty>공개 정보 기준으로 오늘 새로 필요한 긴급 조치가 없습니다.</Empty> : (
            <ol className="space-y-3">{b.actions.map((a, i) => (
              <li key={i} className="rounded-lg border border-line p-3 text-sm">
                <div className="font-medium text-ink">{i + 1}. {a.title}</div>
                <div className="mt-1 text-xs text-ink-2">근거: {a.why}</div>
                <dl className="mt-2 grid gap-1 text-xs sm:grid-cols-3">
                  <div><dt className="inline text-ink-3">담당 역할 </dt><dd className="inline text-ink">{a.role}</dd></div>
                  <div><dt className="inline text-ink-3">권고 기한 </dt><dd className="inline text-ink">{a.deadline}</dd></div>
                  <div><dt className="inline text-ink-3">자회사·위탁사 전파 </dt><dd className="inline text-ink">{a.propagate ? "필요" : "판단 필요"}</dd></div>
                </dl>
                <div className="mt-1 text-xs text-ink-3">{a.propagateWhy}</div>
              </li>))}</ol>)}
          <p className="mt-2 text-xs text-ink-3">{ROLE_NOTE}</p>
        </Section>

        <Section n={8} title="구성원 보안 안내" en="Employee Security Advisory">
          <p className="text-sm text-ink"><b>{b.advisory.needed ? "전사 안내 검토 필요" : "신규 전사 안내 필요 사항 없음"}</b> — <span className="text-ink-2">{b.advisory.why}</span></p>
          {b.advisory.items.length > 0 && <ul className="mt-2 space-y-1 text-sm">{b.advisory.items.map((x) => (
            <li key={x.id}><Badge tone={x.level === "Security Warning" ? "urgent" : "high"}>{LEVEL_KO[x.level] ?? x.level}</Badge> <span className="text-ink">{x.title}</span></li>))}</ul>}
          <Link href="/advisory/" className="mt-2 inline-block text-xs text-accent hover:underline">안내문 작성 화면으로 →</Link>
        </Section>

        <Section n={9} title="위험 기반 대응 기준" en="Risk-Based Response">
          <p className="mb-2 text-sm text-ink-2">적용 조건: {b.response.when}</p>
          <dl className="grid gap-2 text-sm">{b.response.measures.map((m) => (
            <div key={m.name} className="grid gap-1 sm:grid-cols-[140px_1fr]"><dt className="font-medium text-ink">{m.name}</dt><dd className="text-ink-2">{m.criteria}</dd></div>))}</dl>
        </Section>

        <Section n={10} title="경영진 의사결정" en="Executive Decision">
          <p className="text-sm"><b className="text-ink">경영진 보고 {b.decision.needed ? "필요" : "불필요"}</b>
            {b.decision.why.length > 0 && <span className="text-ink-2"> — {b.decision.why.join(" · ")}</span>}</p>
          <div className="mt-3 rounded-lg border border-line bg-surface-2 p-3">
            <div className="mb-1 flex items-center justify-between"><span className="text-xs text-ink-3">CEO 보고용 3줄 요약</span>
              <button className="rounded border border-line px-2 py-0.5 text-xs text-ink hover:bg-surface-3"
                onClick={async () => { try { await navigator.clipboard.writeText(b.decision.ceo.join("\n")); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* clipboard blocked */ } }}>
                {copied ? "복사됨" : "복사"}</button></div>
            <ol className="list-decimal space-y-1 pl-5 text-sm text-ink">{b.decision.ceo.map((c) => <li key={c}>{c}</li>)}</ol>
          </div>
        </Section>

        <Section n={11} title="주간 보안 관리 과제" en="Weekly Security Management Insight">
          {!b.weekly ? <Empty>관리 과제 없음</Empty> : b.weekly.items.length === 0 ? <p className="text-sm text-ink-2">{b.weekly.noneReason}</p> : (
            <ol className="space-y-1 text-sm">{b.weekly.items.map((x) => <li key={x.priority}><span className="text-ink-3">우선순위 {x.priority}</span> · <b className="text-ink">{x.area}</b> — {x.title}</li>)}</ol>)}
          <Link href={`/insight/?date=${b.weekly?.date ?? ""}`} className="mt-2 inline-block text-xs text-accent hover:underline">관리 과제 상세 →</Link>
        </Section>

        <Section n={12} title="인텔리전스 품질 평가" en="Intelligence Quality Assessment">
          <p className="text-sm text-ink-2">전체 상태 <b className="text-ink">{b.quality.overall}</b> · {b.quality.coverage}</p>
          <ul className="mt-2 grid gap-1 text-xs sm:grid-cols-2">{b.quality.sources.map((s) => (
            <li key={s.name} className="text-ink-2"><b className="text-ink">{s.status}</b> {s.name} · 최근 성공 {dt(s.lastSuccessKst)}</li>))}</ul>
          {b.quality.problems.length > 0 && <><h3 className="mt-3 text-xs font-medium text-ink">장애·지연</h3>
            <ul className="mt-1 space-y-0.5 text-xs text-ink-2">{b.quality.problems.map((p) => <li key={p}>• {p}</li>)}</ul></>}
          <h3 className="mt-3 text-xs font-medium text-ink">미확인 사항</h3>
          <ul className="mt-1 space-y-0.5 text-xs text-ink-2">{b.quality.unknowns.map((p) => <li key={p}>• {p}</li>)}</ul>
        </Section>
      </div>

      <div className="mt-4 flex flex-wrap gap-2 text-xs text-ink-3">
        <span>기사 원문 링크는 각 사건 화면에서 확인할 수 있습니다.</span>
        <Link href="/archive/" className="hover:underline">지난 브리핑 (아카이브)</Link>
      </div>
    </>
  );
}

export default function Page() {
  return <Suspense fallback={<Loading what="브리핑" />}><Content /></Suspense>;
}
