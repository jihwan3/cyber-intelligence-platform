"use client";
import { useMemo, useState } from "react";
import { Badge, Card, Empty, ErrorState, Loading, PageHeader, V } from "@/components/ui";
import { fmtInt, safeHref, useJson } from "@/lib/data";

interface Milestone { title: string; effective: string; status: string; url: string; summary: string }
interface Verified {
  status: "ok" | "error"; checkedKst: string | null; url: string; error: string | null;
  title?: string; effective?: string; number?: string; promulgated?: string; change?: string; changed?: boolean;
}
interface Law {
  name: string; short: string; status: string; promulgated: string; effective: string;
  number: string; change: string; url: string; summary: string; verified: Verified | null;
}
interface LawCheck { lastAttemptKst: string | null; lastSuccessKst: string | null; lastStatus: string | null; schedule: string; nextKst: string | null }
interface Program { title: string; agency: string; group: string; url: string; reference?: string; summary: string; check: string }
interface Board {
  id: string; agency: string; name: string; home: string | null; status: "ok" | "error" | null;
  lastError: string | null; lastAttemptKst: string | null; lastSuccessKst: string | null; count: number | null; newest: string | null;
}
interface Doc { board: string; agency: string; url: string; title: string; published: string | null; firstSeenKst: string | null }
interface Legal {
  version: string; baselineDate: string; baselineSource: string; milestones: Milestone[]; laws: Law[];
  programs: Program[]; collected: boolean; boards: Board[]; documents: Doc[]; note: string; lawCheck: LawCheck;
}
const day = (k: string | null | undefined) => (k ? k.slice(0, 16).replace("T", " ") : "—");

type Tab = "laws" | "programs" | "docs";
const sel = "rounded-lg border border-line bg-surface-2 px-2.5 py-1.5 text-sm text-ink";
const PAGE = 60;

function Ext({ href, children, className = "text-accent hover:underline" }: { href: string; children: React.ReactNode; className?: string }) {
  const h = safeHref(href);
  return h ? <a href={h} target="_blank" rel="noopener noreferrer" className={className}>{children}</a> : <>{children}</>;
}

export default function Page() {
  const { data: d, error, loading } = useJson<Legal>("legal.json");
  const [tab, setTab] = useState<Tab>("laws");
  if (loading) return <Loading what="법령·제도" />;
  if (error || !d) return <ErrorState error={error ?? "legal.json 없음"} />;
  const tabs: [Tab, string, number | null][] = [
    ["laws", "법령 변동", d.laws.length + d.milestones.length], ["programs", "제도·인증", d.programs.length],
    ["docs", "기관 자료실", d.collected ? d.documents.length : null],
  ];
  return (
    <>
      <PageHeader title="법령·제도" en="Law & Compliance"
        desc="국내 보안·개인정보 법령의 판본과 기관별 실무 자료를 확인합니다. 법령 판본은 매주 국가법령정보센터에서 자동 확인하고, 기관 자료실은 3시간마다 공식 게시판에서 수집합니다."
        right={<span className="text-xs text-ink-3">판본 자동 확인 <b className="tnum text-ink-2">{day(d.lawCheck.lastSuccessKst)}</b> · 다음 {day(d.lawCheck.nextKst)}</span>} />
      <div className="card rounded-2xl border border-line bg-surface">
        <div className="flex flex-wrap gap-1 border-b border-line p-2" role="tablist">
          {tabs.map(([k, l, n]) => (
            <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
              className={`rounded-lg px-3 py-1.5 text-sm transition-colors ${tab === k ? "bg-accent-wash font-semibold text-ink" : "text-ink-2 hover:bg-surface-2"}`}>
              {l} <span className="text-xs text-ink-3 tnum">{n === null ? "미수집" : fmtInt(n)}</span></button>
          ))}
        </div>
        <div className="p-4">
          {tab === "laws" && <Laws d={d} />}
          {tab === "programs" && <Programs items={d.programs} />}
          {tab === "docs" && <Docs d={d} />}
        </div>
      </div>
      <p className="mt-3 text-xs leading-relaxed text-ink-3">{d.note} 법령 요약·제도 설명 출처: {d.baselineSource} ({d.baselineDate} 이관, {d.version}).</p>
    </>
  );
}

function Laws({ d }: { d: Legal }) {
  return (
    <div className="grid gap-5">
      <section>
        <h3 className="mb-2 text-sm font-semibold text-ink">주요 개정과 예정 시행</h3>
        <ol className="grid gap-2 md:grid-cols-3">
          {d.milestones.map((m) => (
            <li key={m.title} className="rounded-xl border border-line bg-surface-2/50 p-3">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="tnum font-semibold text-ink">{m.effective}</span>
                <Badge tone={m.status === "시행 예정" ? "high" : m.status.startsWith("시행 (") ? "healthy" : "info"}>{m.status}</Badge>
              </div>
              <div className="mt-1.5 text-sm font-semibold"><Ext href={m.url} className="text-ink hover:underline">{m.title}</Ext></div>
              <p className="mt-1 text-xs leading-relaxed text-ink-2">{m.summary}</p>
            </li>
          ))}
        </ol>
      </section>
      <section className="grid gap-3 lg:grid-cols-2">
        {d.laws.map((l) => <LawCard key={l.short} l={l} />)}
      </section>
      <p className="rounded-xl border border-line bg-surface-2 p-3 text-xs leading-relaxed text-ink-2">
        <b className="text-ink">판본과 적용일 확인</b> — 공포일과 시행일을 분리해 표시합니다. 조문마다 적용일이 다를 수 있으므로 공식 원문의 부칙과 경과조치를 확인하세요.
        판본 정보는 {d.lawCheck.schedule} 국가법령정보센터 현행 법령 페이지에서 자동 확인합니다
        (마지막 확인 {day(d.lawCheck.lastSuccessKst)}). 시행 예정 판본은 이 페이지로 확인할 수 없어, 시행일이 지나면 현행 판본 번호와 대조합니다.
      </p>
    </div>
  );
}

function LawCard({ l }: { l: Law }) {
  const v = l.verified;
  const ok = v?.status === "ok";
  const cur = ok ? { promulgated: v.promulgated!, effective: v.effective!, number: v.number!, change: v.change! } : l;
  const badge = !v ? <Badge tone="unknown">자동 확인 전</Badge>
    : !ok ? <Badge tone="urgent">확인 실패</Badge>
    : v.changed ? <Badge tone="high">기준일 이후 변경 감지</Badge>
    : <Badge tone="healthy">{l.status} · 현행 확인</Badge>;
  return (
    <Card title={<span>{l.short} <span className="ml-1 text-xs font-normal text-ink-3">{l.name}</span></span>} action={badge}>
      <p className="text-sm leading-relaxed text-ink-2">{l.summary}</p>
      <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 text-xs sm:grid-cols-4">
        {([["공포일", cur.promulgated], ["시행일", cur.effective], ["법률 번호", `제${cur.number}호`], ["개정 구분", cur.change]] as const).map(([k, val]) => (
          <div key={k}><dt className="text-ink-3">{k}</dt><dd className="tnum mt-0.5 font-medium text-ink">{val}</dd></div>
        ))}
      </dl>
      {ok && v.changed && (
        <p className="mt-2 text-xs text-ink-2">이관 기준값: 제{l.number}호 · 시행 {l.effective} → 현행 페이지 값으로 표시 중. 요약 문구는 이전 판본 기준일 수 있습니다.</p>
      )}
      {v && !ok && <p className="mt-2 break-all text-xs text-ink-2">기준값 표시 중 · 오류: {v.error}</p>}
      <div className="mt-3 flex flex-wrap gap-x-3 text-xs">
        <Ext href={l.url}>현행·연혁·신구법 비교 ↗</Ext>
        {v && <span className="text-ink-3">국가법령정보센터 확인 {day(v.checkedKst)}</span>}
      </div>
    </Card>
  );
}

function Programs({ items }: { items: Program[] }) {
  const groups = Array.from(new Set(items.map((p) => p.group)));
  return (
    <div className="grid gap-5">
      {groups.map((g) => (
        <section key={g}>
          <h3 className="mb-2 text-sm font-semibold text-ink">{g}</h3>
          <ul className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {items.filter((p) => p.group === g).map((p) => (
              <li key={p.title} className="rounded-xl border border-line bg-surface-2/50 p-3">
                <div className="text-sm font-semibold"><Ext href={p.url} className="text-ink hover:underline">{p.title} ↗</Ext></div>
                <div className="mt-0.5 text-xs text-ink-3">{p.agency}</div>
                <p className="mt-2 text-xs leading-relaxed text-ink-2">{p.summary}</p>
                <p className="mt-2 text-xs text-ink-2"><span className="font-medium text-ink">점검 포인트</span> · {p.check}</p>
                {p.reference && <div className="mt-1.5 text-xs"><Ext href={p.reference}>관련 공지 ↗</Ext></div>}
              </li>
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}

function Docs({ d }: { d: Legal }) {
  const [agency, setAgency] = useState("");
  const [q, setQ] = useState("");
  const [n, setN] = useState(PAGE);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return d.documents.filter((x) => (!agency || x.board === agency) && (!needle || x.title.toLowerCase().includes(needle)));
  }, [d.documents, agency, q]);
  if (!d.collected) return <Empty>기관 게시판이 아직 수집되지 않았습니다. 다음 정기 수집 후 표시됩니다.</Empty>;
  return (
    <div className="grid gap-4">
      <ul className="grid gap-2 md:grid-cols-3">
        {d.boards.map((b) => (
          <li key={b.id} className="rounded-xl border border-line bg-surface-2/50 p-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-ink">{b.home ? <Ext href={b.home} className="hover:underline">{b.agency}</Ext> : b.agency}</span>
              {b.status === "ok" ? <Badge tone="healthy">수집 정상</Badge>
                : b.status === "error" ? <Badge tone="urgent">수집 실패</Badge> : <Badge tone="unknown">미수집</Badge>}
            </div>
            <div className="mt-1 text-ink-3">{b.name}</div>
            <div className="mt-2 text-ink-2">저장 <b className="tnum text-ink"><V v={fmtInt(b.count)} unknown="—" /></b>건 · 최근 게시 <b className="tnum text-ink"><V v={b.newest} unknown="—" /></b></div>
            <div className="mt-0.5 text-ink-3">마지막 성공 <span className="tnum">{b.lastSuccessKst?.replace("T", " ").slice(0, 16) ?? "없음"}</span></div>
            {b.status === "error" && b.lastError && <div className="mt-1 break-all font-mono text-[11px] text-ink-2">{b.lastError.slice(0, 160)}</div>}
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap gap-2">
        <select aria-label="기관" value={agency} onChange={(e) => { setAgency(e.target.value); setN(PAGE); }} className={sel}>
          <option value="">전체 기관</option>
          {d.boards.map((b) => <option key={b.id} value={b.id}>{b.agency}</option>)}
        </select>
        <input aria-label="자료 검색" value={q} onChange={(e) => { setQ(e.target.value); setN(PAGE); }} placeholder="자료명 검색"
          className={`${sel} min-w-0 flex-1 sm:max-w-sm`} />
      </div>
      {rows.length === 0 ? <Empty>조건에 맞는 자료가 없습니다.</Empty> : (
        <>
          <p className="text-xs text-ink-2 tnum">{fmtInt(rows.length)}건 · 게시일 최신순</p>
          <ul className="divide-y divide-line">
            {rows.slice(0, n).map((x) => (
              <li key={x.url} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 py-2 text-sm">
                <span className="w-24 shrink-0 tnum text-xs text-ink-2"><V v={x.published} unknown="게시일 미확인" /></span>
                <Ext href={x.url} className="min-w-0 flex-1 text-ink hover:underline">{x.title}</Ext>
                <span className="text-xs text-ink-3">{x.agency}</span>
              </li>
            ))}
          </ul>
          {rows.length > n && <button onClick={() => setN(n + PAGE)} className="justify-self-start rounded-lg border border-line px-3 py-1.5 text-xs text-ink hover:bg-surface-2">더 보기</button>}
        </>
      )}
    </div>
  );
}
