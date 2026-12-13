"use client";
import type { ReactNode } from "react";
import { HBars, StackedColumns, type Series } from "@/components/charts";
import { Card, Empty, ErrorState, Loading, PageHeader } from "@/components/ui";
import { fmtInt, fmtPct, useJson } from "@/lib/data";

type KN = { key: string; n: number };
interface Analytics {
  generatedKst: string;
  vuln: {
    coverageFrom: string | null; note?: string;
    dailyCritical?: { d: string; n: number }[]; dailyTotal?: { d: string; n: number }[];
    monthlyCritical?: { m: string; n: number; partial: boolean }[]; yearlyCritical?: { y: string; n: number }[];
    cvss?: { window: [string, string]; bins: { k: string; n: number }[]; unscored: number };
    vendors?: KN[]; products?: KN[];
    tech?: { date: string; areas: KN[]; technologies: KN[] };
    riskHistory?: { d: string; p1: number; p2: number; kev: number; population: number }[];
  };
  kev: { monthly: { m: string; n: number; ransomware: number }[]; yearly?: { y: string; n: number }[]; vendors12m?: KN[]; total?: number; note?: string };
  epss: { daily: { d: string; tracked: number; ge10: number; ge50: number; mean: number; published: number | null }[]; note: string };
  events: {
    coverageFrom: string | null; note?: string;
    weeks?: ({ w: string; backlog: boolean; domestic: number; global: number; breachDomestic: number; breachGlobal: number } & Record<string, number | string | boolean>)[];
    humanTrendTypes?: { key: string; label: string }[];
    incidentTypes?: KN[]; incidentTypes30d?: KN[]; humanTypes?: KN[]; impersonation?: KN[]; services?: KN[]; serviceGroups?: KN[];
    region?: { domestic: number; other: number }; totals?: { events: number; incidents: number; human: number };
  };
  advisory: { weeks: ({ w: string } & Record<string, number | string>)[]; levels: string[] };
  limits: string[];
}

const S1 = "var(--series)", S2 = "var(--series-2)";
const LEVEL_KO: Record<string, string> = { "Emergency Alert": "긴급 경보", "Security Warning": "보안 경고", "Security Advisory": "보안 권고",
  "Security Awareness": "보안 인식", Monitoring: "모니터링" };
const md = (s: string) => s.slice(5);

function Section({ id, title, en, children }: { id: string; title: string; en: string; children: ReactNode }) {
  return (
    <section id={id} className="mt-6 scroll-mt-4">
      <h2 className="mb-3 flex items-baseline gap-2"><span className="text-lg font-semibold text-ink">{title}</span><span className="text-xs text-ink-3">{en}</span></h2>
      <div className="grid gap-4 lg:grid-cols-2">{children}</div>
    </section>
  );
}
const Note = ({ children }: { children: ReactNode }) => <p className="mt-2 text-[11px] leading-relaxed text-ink-3">{children}</p>;

export default function Page() {
  const { data: a, error, loading } = useJson<Analytics>("analytics.json");
  const header = <PageHeader title="위협 분석" en="Threat Analytics"
    desc="플랫폼이 수집한 데이터로 만든 장기 통계입니다. 수치는 수집 출처에서 관측한 건수이며 전 세계 실제 공격 건수가 아닙니다. 수집 시작 이전 기간은 집계하지 않거나 빗금으로 구분합니다." />;
  if (loading) return <>{header}<Loading what="분석 데이터" /></>;
  if (error || !a) return <>{header}<ErrorState error={error ?? "analytics.json 없음"} /></>;
  const v = a.vuln, e = a.events;
  const trendSeries = (k: string, label: string): Series[] => [{ key: k, label, color: S1 }];

  return (
    <>
      {header}
      <div className="card rounded-2xl border border-line bg-surface p-4">
        <h2 className="text-sm font-semibold text-ink">수집 범위와 표본의 한계</h2>
        <ul className="mt-2 space-y-1 text-xs text-ink-2">{a.limits.map((l) => <li key={l}>• {l}</li>)}</ul>
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-2 tnum">
          <span>NVD 전체 수집 시작 {v.coverageFrom ?? "기록 없음"}</span><span>보안 매체 수집 시작 {e.coverageFrom ?? "기록 없음"}</span>
          <span>EPSS 이력 {a.epss.daily.length}일</span><span>집계 {a.generatedKst.replace("T", " ").slice(0, 16)} KST</span>
        </div>
        <nav className="mt-3 flex flex-wrap gap-2 text-xs">
          {[["vuln", "취약점"], ["kev", "실제 악용"], ["incident", "침해사고"], ["human", "구성원 대상 위협"]].map(([id, l]) =>
            <a key={id} href={`#${id}`} className="rounded-md border border-line px-2 py-1 text-ink-2 hover:text-ink">{l}</a>)}
        </nav>
      </div>

      <Section id="vuln" title="취약점 분석" en="Vulnerabilities">
        {!v.coverageFrom ? <Empty>{v.note}</Empty> : <>
          <Card title="일별 Critical CVE (CVSS 9.0 이상)" sub={`NVD 공개일(UTC) 기준 · ${v.coverageFrom} 이후`}>
            <StackedColumns cols={(v.dailyCritical ?? []).map((x) => ({ label: x.d, values: { n: x.n } }))} series={trendSeries("n", "Critical CVE")}
              unit="건" ariaLabel="일별 Critical CVE 수" tickFmt={md} />
            <Note>대표 CVSS(정책: docs/01) 기준입니다. CVSS 미평가 CVE는 포함되지 않으며, 이후 점수가 매겨지면 해당 날짜 수치가 늘어날 수 있습니다.</Note>
          </Card>
          <Card title="월별·연도별 Critical CVE" sub="수집 시작 이후 누적">
            <table className="w-full text-sm tnum"><thead><tr className="text-left text-xs text-ink-3"><th className="py-1 font-normal">기간</th><th className="py-1 text-right font-normal">Critical CVE</th></tr></thead>
              <tbody>
                {(v.monthlyCritical ?? []).map((m) => <tr key={m.m} className="border-t border-line"><td className="py-1.5 text-ink-2">{m.m}{m.partial && <span className="ml-1 text-xs text-ink-3">(일부 기간)</span>}</td><td className="py-1.5 text-right text-ink">{fmtInt(m.n)}</td></tr>)}
                {(v.yearlyCritical ?? []).map((y) => <tr key={y.y} className="border-t border-line-strong"><td className="py-1.5 font-medium text-ink">{y.y}년 합계</td><td className="py-1.5 text-right font-medium text-ink">{fmtInt(y.n)}</td></tr>)}
              </tbody></table>
            <Note>월·연도 통계는 수집 기간이 쌓일수록 채워집니다. 수집 시작({v.coverageFrom}) 이전 기간은 집계하지 않습니다.</Note>
          </Card>
          <Card title="일별 신규 CVE (전체 심각도)" sub="최근 30일 · NVD 공개일(UTC)">
            <StackedColumns cols={(v.dailyTotal ?? []).map((x) => ({ label: x.d, values: { n: x.n } }))} series={trendSeries("n", "신규 CVE")}
              unit="건" ariaLabel="일별 신규 CVE 수" tickFmt={md} />
            <Note>Critical이 아닌 CVE는 보존 정책상 38일 뒤 삭제되므로 최근 30일만 표시합니다.</Note>
          </Card>
          <Card title="CVSS 점수 분포" sub={v.cvss ? `${v.cvss.window[0]} ~ ${v.cvss.window[1]} 공개 CVE` : ""}>
            {v.cvss && <><StackedColumns cols={v.cvss.bins.map((b) => ({ label: b.k, values: { n: b.n } }))} series={trendSeries("n", "CVE")} unit="건"
              ariaLabel="CVSS 점수 구간별 CVE 수" tickFmt={(s) => s.split("–")[0]} />
              <Note>대표 CVSS 기준 · CVSS 미평가 {fmtInt(v.cvss.unscored)}건은 분포에서 제외.</Note></>}
          </Card>
          {v.tech && <Card title="기술 영역별 분포" sub={`위험 평가 모집단 중 핵심 기술 일치 · ${v.tech.date}`}>
            <HBars rows={v.tech.areas} />
            <h3 className="mb-1.5 mt-4 text-xs font-medium text-ink">핵심 기술 Top</h3>
            <HBars rows={v.tech.technologies} />
            <Note>한 CVE가 여러 기술에 해당하면 각각 집계합니다. 핵심 기술 목록: config/core_technologies.json.</Note>
          </Card>}
          <Card title="제조사·제품별 신규 CVE" sub="최근 30일 · NVD CPE 기준">
            <HBars rows={v.vendors ?? []} />
            <h3 className="mb-1.5 mt-4 text-xs font-medium text-ink">제품 Top</h3>
            <HBars rows={v.products ?? []} />
            <Note>NVD가 CPE를 아직 부여하지 않은 CVE는 제외됩니다(최근 공개분일수록 많음).</Note>
          </Card>
        </>}
      </Section>

      <Section id="kev" title="실제 악용 취약점" en="Exploited · KEV · EPSS">
        <Card title="CISA KEV 월별 신규 등재" sub={`전체 카탈로그 ${fmtInt(a.kev.total ?? 0)}건 · 등재일 기준`} className="lg:col-span-2">
          <StackedColumns cols={a.kev.monthly.map((m) => ({ label: m.m, values: { r: m.ransomware, o: m.n - m.ransomware } }))}
            series={[{ key: "o", label: "등재", color: S1 }, { key: "r", label: "랜섬웨어 악용 확인", color: S2 }]} unit="건"
            ariaLabel="CISA KEV 월별 신규 등재 수" />
          <Note>{a.kev.note} 랜섬웨어 악용 여부는 CISA가 표시한 값(knownRansomwareCampaignUse)입니다.</Note>
        </Card>
        <Card title="연도별 KEV 등재" sub="CISA 등재일 기준">
          <HBars rows={(a.kev.yearly ?? []).map((y) => ({ key: `${y.y}년`, n: y.n }))} max={12} />
        </Card>
        <Card title="최근 12개월 KEV 등재 제조사" sub="CISA vendorProject 기준">
          <HBars rows={a.kev.vendors12m ?? []} />
        </Card>
        <Card title="EPSS 변화 추이" sub="추적 대상 취약점 · FIRST 점수 기준일">
          {a.epss.daily.length === 0 ? <Empty>EPSS 이력이 없습니다.</Empty> : (
            <table className="w-full text-xs tnum"><thead><tr className="text-left text-ink-3">
              <th className="py-1 font-normal">기준일</th><th className="py-1 text-right font-normal">추적</th><th className="py-1 text-right font-normal">EPSS ≥10%</th>
              <th className="py-1 text-right font-normal">≥50%</th><th className="py-1 text-right font-normal">평균</th></tr></thead>
              <tbody>{a.epss.daily.map((x) => <tr key={x.d} className="border-t border-line text-ink-2"><td className="py-1">{x.d}</td>
                <td className="py-1 text-right">{fmtInt(x.tracked)}</td><td className="py-1 text-right text-ink">{fmtInt(x.ge10)}</td>
                <td className="py-1 text-right">{fmtInt(x.ge50)}</td><td className="py-1 text-right">{fmtPct(x.mean, 1)}</td></tr>)}</tbody></table>)}
          <Note>{a.epss.note} 7일 이상 쌓이면 추이를 판단할 수 있습니다. CVE별 EPSS 일별 이력은 CVE 상세 화면에 있습니다.</Note>
        </Card>
        <Card title="위험 등급 추이" sub="KST 일자별 마지막 위험 평가">
          {(v.riskHistory ?? []).length === 0 ? <Empty>위험 평가 이력이 없습니다.</Empty> : (
            <table className="w-full text-xs tnum"><thead><tr className="text-left text-ink-3"><th className="py-1 font-normal">일자</th>
              <th className="py-1 text-right font-normal">모집단</th><th className="py-1 text-right font-normal">P1</th><th className="py-1 text-right font-normal">P2</th><th className="py-1 text-right font-normal">KEV</th></tr></thead>
              <tbody>{(v.riskHistory ?? []).map((r) => <tr key={r.d} className="border-t border-line text-ink-2"><td className="py-1">{r.d}</td>
                <td className="py-1 text-right">{fmtInt(r.population)}</td><td className="py-1 text-right text-ink">{fmtInt(r.p1)}</td>
                <td className="py-1 text-right">{fmtInt(r.p2)}</td><td className="py-1 text-right">{fmtInt(r.kev)}</td></tr>)}</tbody></table>)}
          <Note>수집 시작 이후 일자만 있습니다. 평가 모델: CIP-RPM-1.0 (docs/04-risk-model.md).</Note>
        </Card>
      </Section>

      <Section id="incident" title="침해사고 분석" en="Incidents">
        {!e.coverageFrom ? <Empty>{e.note}</Empty> : <>
          <Card title="주간 침해사고 이벤트 — 국내 관련 / 그 외" sub="등록 매체 보도를 묶은 이벤트 · 최근 보도일(KST) 주 단위" className="lg:col-span-2">
            <StackedColumns cols={(e.weeks ?? []).map((w) => ({ label: w.w, muted: w.backlog, values: { d: w.domestic, g: w.global } }))}
              series={[{ key: "d", label: "국내 관련", color: S1 }, { key: "g", label: "그 외", color: S2 }]} unit="건"
              ariaLabel="주간 침해사고 이벤트 수" mutedLabel="수집 이전(불완전)" tickFmt={md} />
            <Note>보안 매체 수집은 {e.coverageFrom}에 시작했습니다. 그 이전 주는 첫 수집 때 피드에 남아 있던 일부 기사만 반영되어 실제보다 적습니다(빗금).</Note>
          </Card>
          <Card title="국가별 분포" sub="수집한 침해사고 이벤트 전체">
            <HBars rows={[{ key: "국내 관련", n: e.region?.domestic ?? 0 }, { key: "그 외 (국가 미분류)", n: e.region?.other ?? 0 }]} />
            <Note>국내 매체 보도 또는 한국 관련 언급 여부만 판별합니다. 개별 국가는 분류하지 않습니다.</Note>
          </Card>
          <Card title="산업별 분포" sub="미제공">
            <p className="text-sm text-ink-2">피해 기관의 산업군은 자동 분류하지 않아 통계를 제공하지 않습니다. 추정으로 채우지 않습니다.</p>
          </Card>
          <Card title="공격 유형별 분포" sub="수집 기간 전체 · 한 이벤트가 여러 유형에 해당할 수 있음">
            <HBars rows={e.incidentTypes ?? []} />
          </Card>
          <Card title="개인정보 유출 동향" sub="주간 · 개인정보·데이터 유출 유형 이벤트">
            <StackedColumns cols={(e.weeks ?? []).map((w) => ({ label: w.w, muted: w.backlog, values: { d: w.breachDomestic, g: w.breachGlobal } }))}
              series={[{ key: "d", label: "국내 관련", color: S1 }, { key: "g", label: "그 외", color: S2 }]} unit="건"
              ariaLabel="주간 개인정보 유출 이벤트 수" mutedLabel="수집 이전(불완전)" tickFmt={md} />
          </Card>
        </>}
      </Section>

      <Section id="human" title="구성원 대상 위협 분석" en="Human Threats">
        {!e.coverageFrom ? <Empty>{e.note}</Empty> : <>
          {(e.humanTrendTypes ?? []).map((t) => (
            <Card key={t.key} title={`${t.label} 추세`} sub="주간 이벤트 수">
              <StackedColumns cols={(e.weeks ?? []).map((w) => ({ label: w.w, muted: w.backlog, values: { n: Number(w[t.key] ?? 0) } }))}
                series={trendSeries("n", t.label)} unit="건" ariaLabel={`주간 ${t.label} 이벤트 수`} height={120} mutedLabel="수집 이전(불완전)" tickFmt={md} />
            </Card>))}
          <Card title="공격 대상 서비스별 분포" sub="구성원 대상 위협 이벤트">
            <HBars rows={e.services ?? []} empty="서비스가 특정된 이벤트 없음" />
            <h3 className="mb-1.5 mt-4 text-xs font-medium text-ink">서비스 분야</h3>
            <HBars rows={e.serviceGroups ?? []} empty="—" />
            <Note>메신저 기반 공격 동향은 위 &apos;메신저&apos; 분야와 메신저 계정 탈취 추세 차트에서 확인합니다.</Note>
          </Card>
          <Card title="공격 수법·사칭 유형 분포" sub="수집 기간 전체">
            <HBars rows={e.humanTypes ?? []} />
            <h3 className="mb-1.5 mt-4 text-xs font-medium text-ink">사칭 유형 (브랜드·CEO·BEC·딥페이크·보이스피싱)</h3>
            <HBars rows={e.impersonation ?? []} empty="사칭 유형 이벤트 없음" />
          </Card>
          <Card title="전사 구성원 보안 안내 등급 이력" sub="Phase 6 규칙이 제안한 등급 · 주간" className="lg:col-span-2">
            {a.advisory.weeks.length === 0 ? <Empty>안내 후보 이력 없음</Empty> : (
              <div className="overflow-x-auto"><table className="w-full text-xs tnum"><thead><tr className="text-left text-ink-3"><th className="py-1 font-normal">주 (월요일)</th>
                {a.advisory.levels.map((l) => <th key={l} className="py-1 text-right font-normal">{LEVEL_KO[l] ?? l}</th>)}</tr></thead>
                <tbody>{a.advisory.weeks.map((w) => <tr key={w.w} className="border-t border-line text-ink-2"><td className="py-1">{w.w}</td>
                  {a.advisory.levels.map((l) => <td key={l} className="py-1 text-right">{fmtInt(Number(w[l] ?? 0))}</td>)}</tr>)}</tbody></table></div>)}
            <Note>플랫폼이 제안한 안내 등급의 이력이며 실제로 발송된 공지가 아닙니다(플랫폼은 자동 발송하지 않음). 긴급 경보는 자동 부여하지 않아 항상 0입니다.</Note>
          </Card>
        </>}
      </Section>
    </>
  );
}
