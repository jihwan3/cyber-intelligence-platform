"use client";
import { Card, Empty, ErrorState, Loading, PageHeader, StatusBadge, V } from "@/components/ui";
import { FeedTable } from "@/components/EventList";
import { fmtInt, useJson, type FeedStatus, type Status } from "@/lib/data";

interface Src { source_id: string; name: string; status: Status; is_core: boolean; reasons: string[];
  last_attempt_kst: string | null; last_success_kst: string | null; next_scheduled_run_kst: string | null;
  data_version: string | null; last_status: string | null }
interface Run { run_id: string; source_id: string; mode: string | null; started_kst: string | null; status: string;
  expected_count: number | null; collected_count: number | null; validated_count: number | null;
  rejected_count: number | null; written_count: number | null; http_requests: number | null;
  fallback_used: number | null; duration_sec: number | null; error: string | null }
interface Health { overall: Status; generated_at_kst: string; schedule_note: string; sources: Src[]; runs: Run[];
  errors: { source_id: string; occurred_at: string; stage: string; url: string | null; http_status: number | null; error_class: string; message: string }[];
  assessments: { assessment_id: string; assessed_at: string; model_version: string; input_quality: string; population: number; notes: string | null }[];
  feeds: FeedStatus[] }

const RUN_KO: Record<string, string> = { success: "성공", no_change: "변경 없음", partial: "일부 성공", failed: "실패", skipped: "건너뜀(중복 실행)" };
const t = (s: string | null) => s?.replace("T", " ").slice(0, 16) ?? null;

export default function Page() {
  const { data: h, error, loading } = useJson<Health>("health.json");
  if (loading) return <Loading what="시스템 상태" />;
  if (error || !h) return <ErrorState error={error ?? "health.json 없음"} />;
  return (
    <>
      <PageHeader title="시스템 상태" en="System Health" desc={h.schedule_note}
        right={<div className="flex items-center gap-2 text-xs text-ink-2">전체 상태 <StatusBadge status={h.overall} /></div>} />

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        {h.sources.map((s) => (
          <Card key={s.source_id} title={s.name} sub={s.is_core ? "핵심 소스" : "보조 소스"} action={<StatusBadge status={s.status} />}>
            <dl className="space-y-1 text-xs">
              <div className="flex justify-between gap-2"><dt className="text-ink-2">마지막 성공</dt><dd className="text-ink tnum"><V v={t(s.last_success_kst)} unknown="없음" /></dd></div>
              <div className="flex justify-between gap-2"><dt className="text-ink-2">마지막 시도</dt><dd className="text-ink tnum"><V v={t(s.last_attempt_kst)} unknown="없음" /></dd></div>
              <div className="flex justify-between gap-2"><dt className="text-ink-2">다음 예정</dt><dd className="text-ink tnum"><V v={t(s.next_scheduled_run_kst)} /></dd></div>
              <div className="flex justify-between gap-2"><dt className="text-ink-2">데이터 버전</dt><dd className="truncate text-ink"><V v={s.data_version} /></dd></div>
            </dl>
            {s.reasons.length > 0 && <ul className="mt-2 list-disc pl-4 text-xs text-ink-2">{s.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>}
          </Card>
        ))}
      </div>

      <Card className="mt-4" title="최근 수집 실행" sub="collection_runs · 최근 80건 (KST)">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[900px] text-xs tnum">
            <thead className="text-ink-2"><tr className="border-b border-line text-left">
              <th className="py-1.5 pr-2 font-medium">시작</th><th className="pr-2 font-medium">소스</th><th className="pr-2 font-medium">모드</th>
              <th className="pr-2 font-medium">결과</th><th className="pr-2 text-right font-medium">예상</th><th className="pr-2 text-right font-medium">수집</th>
              <th className="pr-2 text-right font-medium">검증</th><th className="pr-2 text-right font-medium">거부</th><th className="pr-2 text-right font-medium">저장</th>
              <th className="pr-2 text-right font-medium">요청</th><th className="pr-2 text-right font-medium">소요(초)</th><th className="font-medium">오류</th>
            </tr></thead>
            <tbody>
              {h.runs.map((r) => (
                <tr key={r.run_id} className="border-b border-line align-top">
                  <td className="py-1.5 pr-2">{t(r.started_kst)}</td><td className="pr-2">{r.source_id}</td><td className="pr-2 text-ink-2">{r.mode ?? "—"}</td>
                  <td className="pr-2">{RUN_KO[r.status] ?? r.status}{r.fallback_used ? " · 대체 경로" : ""}</td>
                  <td className="pr-2 text-right">{fmtInt(r.expected_count) ?? "—"}</td><td className="pr-2 text-right">{fmtInt(r.collected_count) ?? "—"}</td>
                  <td className="pr-2 text-right">{fmtInt(r.validated_count) ?? "—"}</td><td className="pr-2 text-right">{fmtInt(r.rejected_count) ?? "—"}</td>
                  <td className="pr-2 text-right">{fmtInt(r.written_count) ?? "—"}</td><td className="pr-2 text-right">{fmtInt(r.http_requests) ?? "—"}</td>
                  <td className="pr-2 text-right">{r.duration_sec?.toFixed(1) ?? "—"}</td>
                  <td className="max-w-[280px] break-words text-ink-2">{r.error ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {h.feeds?.length > 0 && <div className="mt-4"><FeedTable feeds={h.feeds} /></div>}

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card title="수집 오류 기록" sub="실제 발생한 오류와 HTTP 응답 코드만 표시">
          {h.errors.length === 0 ? <Empty>기록된 오류가 없습니다.</Empty> : (
            <ul className="divide-y divide-line text-xs">
              {h.errors.map((e, i) => (
                <li key={i} className="py-1.5">
                  <div className="flex flex-wrap gap-2"><b className="text-ink">{e.source_id}</b><span className="text-ink-2">{e.stage}</span>
                    {e.http_status !== null && <span className="text-ink">HTTP {e.http_status}</span>}<span className="text-ink-3 tnum">{t(e.occurred_at)} UTC</span></div>
                  <div className="break-all font-mono text-ink-2">{e.error_class}: {e.message}</div>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card title="위험 평가 실행" sub="risk_runs · 최근 20건">
          <ul className="divide-y divide-line text-xs">
            {h.assessments.map((a) => (
              <li key={a.assessment_id} className="flex flex-wrap justify-between gap-2 py-1.5 tnum">
                <span className="text-ink">{t(a.assessed_at)} UTC</span>
                <span className="text-ink-2">{a.model_version} · 품질 {a.input_quality} · 대상 {fmtInt(a.population)}건</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </>
  );
}
