import { PageHeader } from "./ui";

/** Honest placeholder for menus whose data pipeline is not built yet. Shows no sample or fake data. */
export default function Planned({ title, en, phase, what, sources }:
  { title: string; en: string; phase: string; what: string; sources: string[] }) {
  return (
    <>
      <PageHeader title={title} en={en} />
      <div className="rounded-xl border border-dashed border-line-strong bg-surface p-6">
        <div className="text-sm font-semibold text-ink">준비 중 — {phase}에서 구현 예정</div>
        <p className="mt-2 max-w-2xl text-sm text-ink-2">{what}</p>
        <div className="mt-4 text-xs text-ink-3">예정 데이터 소스: {sources.join(" · ")}</div>
        <p className="mt-4 text-xs text-ink-3">이 화면에는 샘플·가상 데이터를 표시하지 않습니다. 수집 엔진이 구축되고 검증된 뒤 실제 데이터로 표시됩니다.</p>
      </div>
    </>
  );
}
