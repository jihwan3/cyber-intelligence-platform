"use client";
import Link from "next/link";
import { ColumnChart } from "@/components/charts";
import { Badge, Card, CveLink, Empty, ErrorState, GradeBadge, Kpi, Loading, PageHeader, StatusBadge, TierLabel, V, WatchlistTags } from "@/components/ui";
import { fmtInt, fmtPct, useJson, type Summary } from "@/lib/data";

export default function Dashboard() {
  const { data: s, error, loading } = useJson<Summary>("summary.json");
  if (loading) return <Loading what="대시보드" />;
  if (error || !s) return <ErrorState error={error ?? "summary.json 없음"} />;
  const k = s.kpis;
  const sum = (a: number[]) => a.reduce((x, y) => x + y, 0);

  return (
    <>
      <PageHeader title="대시보드" en="Executive Overview"
        desc="공개 위협 인텔리전스(NVD·EPSS·CISA KEV·보안 매체 피드)를 수집·검증해 산출한 현재 위협 상황입니다. 순위와 등급은 내부 자산 보유·노출 여부를 반영하지 않은 조건부 권고입니다."
        right={<span className="text-xs text-ink-3">평가 모델 {s.assessment?.model_version ?? "—"} · EPSS {s.watchlistA.epss_score_date ?? "미확인"}</span>} />

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-4">
        <Kpi label="최근 30일 Critical (CVSS ≥ 9.0)" value={fmtInt(k?.critical_30d)} href="/vulnerabilities/"
          hint={k?.critical_30d_new_vs_previous_day === null || k?.critical_30d_new_vs_previous_day === undefined ? "전일 비교 기준 미확보" : `전일 대비 신규 ${fmtInt(k.critical_30d_new_vs_previous_day)}건`} />
        <Kpi label="실제 악용 확인 (CISA KEV)" value={fmtInt(k?.exploited_tracked)} href="/exploited/"
          hint={k ? `최근 1일 신규 등재 ${fmtInt(k.kev_added_since_yesterday)}건` : undefined} />
        <Kpi label="EPSS 급등 (전일 대비 +5%p)" value={fmtInt(k?.epss_surge_day_over_day)} href="/vulnerabilities/?sort=dEpss"
          hint={s.watchlistA.epss_previous_date ? `추적 대상 · EPSS ${s.watchlistA.epss_previous_date} → ${s.watchlistA.epss_score_date}` : "전일 EPSS 미확보"} />
        <Kpi label="핵심 기술 관련 취약점" value={fmtInt(k?.core_technology)} href="/core-tech/" hint="Watchlist B · 40개 기술 기준" />
      </div>

      <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-4">
        <Kpi label="P1 Urgent (24~72시간 권고)" value={fmtInt(k?.p1)} hint="KEV 전체가 P1에 포함됨" />
        <Kpi label="P2 High (7~14일 권고)" value={fmtInt(k?.p2)} />
        <Kpi label="침해사고 보도 (최근 24시간)" value={fmtInt(s.newsKpis.incidents_24h)} href="/incidents/"
          state={s.newsKpis.incidents_24h === null ? "uncollected" : undefined}
          hint={s.newsKpis.incidents_major_72h === null ? "보안 매체 피드 미수집" : `최근 72시간 주요 사건 ${fmtInt(s.newsKpis.incidents_major_72h)}건 · 사건 단위`} />
        <Kpi label="구성원 대상 위협 (최근 7일)" value={fmtInt(s.newsKpis.human_7d)} href="/human-threat/"
          state={s.newsKpis.human_7d === null ? "uncollected" : undefined} hint="피싱·스미싱·계정 탈취 등 캠페인 단위" />
      </div>

      <div className="mt-5 grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
        <Card title="공개 인텔리전스 기준 우선순위 Top 10" sub="실제 악용 증거 → 랜섬웨어 → 공격 표면 → EPSS → CVSS 순 사전식 정렬"
          action={<Link href="/vulnerabilities/" className="text-xs text-accent hover:underline">전체 보기</Link>}>
          <ol className="divide-y divide-line">
            {s.top.map((v) => (
              <li key={v.id} className="flex flex-wrap items-start gap-x-3 gap-y-1 py-2.5">
                <span className="w-6 pt-0.5 text-right text-sm font-semibold text-ink-2 tnum">{v.rank}</span>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2"><CveLink id={v.id} /><WatchlistTags wl={v.wl} compact /></div>
                  <div className="truncate text-xs text-ink-2" title={v.title}><V v={v.vp} unknown="제품 미확인" /> · {v.title}</div>
                </div>
                <div className="flex basis-full items-center gap-3 pl-9 text-xs tnum sm:basis-auto sm:pl-0">
                  <span className="text-ink-2">CVSS <b className="text-ink"><V v={v.cvss?.toFixed(1)} unknown="—" /></b></span>
                  <span className="text-ink-2">EPSS <b className="text-ink"><V v={fmtPct(v.epss, 1)} unknown="—" /></b></span>
                  <GradeBadge grade={v.grade} />
                </div>
                <div className="basis-full pl-9"><TierLabel tier={v.tier} />{v.rw && <span className="ml-2 text-xs text-ink-2">· 랜섬웨어 악용 확인</span>}</div>
              </li>
            ))}
          </ol>
        </Card>

        <div className="grid min-w-0 content-start gap-4">
          <Card title="최근 경보" sub="직전 평가 대비 변화 · 최근 14일"
            action={<Link href="/alerts/" className="text-xs text-accent hover:underline">경보 센터</Link>}>
            {s.alerts.length === 0 ? (
              <Empty>최근 14일 내 신규 경보가 없습니다.<br /><span className="text-xs text-ink-3">경보는 이전 평가 결과와 비교해 생성되며, 수집 이력이 쌓일수록 정확해집니다.</span></Empty>
            ) : (
              <ul className="divide-y divide-line">
                {s.alerts.map((a) => (
                  <li key={a.id} className="py-2 text-sm">
                    <div className="flex items-center gap-2">
                      <Badge tone={a.severity === "Urgent" ? "urgent" : a.severity === "High" ? "high" : "unknown"}>{a.severity}</Badge>
                      <span className="text-ink">{a.label}</span>
                    </div>
                    <div className="mt-0.5 text-xs text-ink-2">{a.cve ? <CveLink id={a.cve} />
                      : a.event ? <Link href={`/${a.category === "human" ? "human-threat" : "incidents"}/#e-${a.event}`} className="hover:underline">{a.title}</Link>
                      : a.source} · {a.atKst?.replace("T", " ")}</div>
                  </li>
                ))}
              </ul>
            )}
          </Card>
          <Card title="주요 침해사고 보도" sub="최근 30일 · 같은 사건 기사 통합"
            action={<Link href="/incidents/" className="text-xs text-accent hover:underline">전체 보기</Link>}>
            {s.newsKpis.incidents_24h === null ? <Empty>보안 매체 피드가 아직 수집되지 않았습니다.</Empty>
              : s.topIncidents.length === 0 ? <Empty>최근 30일 내 &lsquo;주요&rsquo;로 분류된 사건이 없습니다.</Empty> : (
              <ul className="divide-y divide-line">
                {s.topIncidents.map((e) => (
                  <li key={e.id} className="py-2 text-sm">
                    <Link href={`/incidents/#e-${e.id}`} className="text-ink hover:underline">{e.title}</Link>
                    <div className="mt-0.5 flex flex-wrap gap-x-2 text-xs text-ink-2">
                      <span className="tnum">{e.lastPublishedKst?.slice(0, 16).replace("T", " ")}</span>
                      <span>{e.verification}</span><span>출처 {e.sourceCount}곳</span>{e.korea && <span>국내</span>}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>
          <Card title="데이터 수집 상태" action={<Link href="/health/" className="text-xs text-accent hover:underline">상세</Link>}>
            <ul className="space-y-2">
              {s.sources.map((src) => (
                <li key={src.source_id} className="flex items-center justify-between gap-2 text-sm">
                  <span className="text-ink-2">{src.name}</span><StatusBadge status={src.status} />
                </li>
              ))}
            </ul>
          </Card>
        </div>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card title="일별 Critical 취약점 공개 건수" sub={`최근 31일 · NVD 공개일(KST) 기준 · 합계 ${fmtInt(sum(s.trends.critical_by_nvd_published))}건`}>
          <ColumnChart labels={s.trends.labels} values={s.trends.critical_by_nvd_published} unit="건" ariaLabel="일별 CVSS 9.0 이상 취약점 공개 건수" />
          <p className="mt-2 text-[11px] text-ink-3">{s.trends.note}</p>
        </Card>
        <Card title="일별 CISA KEV 신규 등재 건수" sub={`최근 31일 · KEV dateAdded 기준 · 합계 ${fmtInt(sum(s.trends.kev_added))}건`}>
          <ColumnChart labels={s.trends.labels} values={s.trends.kev_added} unit="건" ariaLabel="일별 CISA KEV 신규 등재 건수" />
          <p className="mt-2 text-[11px] text-ink-3">CISA가 실제 악용을 확인해 카탈로그에 추가한 날짜 기준입니다.</p>
        </Card>
      </div>

      <p className="mt-4 rounded-lg border border-line bg-surface-2 p-3 text-xs text-ink-2">{s.notice}</p>
    </>
  );
}
