"use client";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { Badge, CveLink, Empty, ErrorState, Loading, PageHeader } from "@/components/ui";
import { fmtInt, loadJson, useJson, type Alert } from "@/lib/data";
import type { ArchiveEvent, ArchiveIndex } from "@/lib/reports";

type Tab = "briefs" | "insights" | "events" | "kev" | "alerts" | "runs";
interface Kev { cve: string; vendor: string; product: string; name: string; added: string; ransomware: boolean; removed: string | null }
interface RunDay { day: string; source_id: string; runs: number; ok: number; partial: number; failed: number }

const sel = "rounded-md border border-line bg-surface-2 px-2 py-1.5 text-sm text-ink";
const PAGE = 100;

export default function Page() {
  const { data: idx, error, loading } = useJson<ArchiveIndex>("archive/index.json");
  const [tab, setTab] = useState<Tab>("briefs");
  const [q, setQ] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");

  if (loading) return <Loading what="아카이브" />;
  if (error || !idx) return <ErrorState error={error ?? "archive/index.json 없음"} />;
  const c = idx.counts;
  const tabs: [Tab, string, number][] = [
    ["briefs", "일일 브리핑", c.briefs], ["insights", "관리 과제", c.insights], ["events", "침해사고·구성원 위협", c.events],
    ["kev", "KEV 등재 이력", c.kev], ["alerts", "긴급 경보", c.alerts], ["runs", "수집·장애 이력", c.runDays],
  ];
  const inRange = (d: string) => (!from || d >= from) && (!to || d <= to);
  const needle = q.trim().toLowerCase();
  const match = (...xs: (string | null | undefined)[]) => !needle || xs.some((x) => x?.toLowerCase().includes(needle));

  return (
    <>
      <PageHeader title="인텔리전스 아카이브" en="Intelligence Archive"
        desc="발행된 브리핑·관리 과제와 수집한 사건, KEV 등재, 긴급 경보, 수집 이력을 기간·키워드로 찾습니다. 취약점별 상세 이력(EPSS 일별 점수·CVSS 변경·순위 변화)은 각 CVE 상세 화면에 있습니다." />
      <div className="card rounded-2xl border border-line bg-surface">
        <div className="flex flex-wrap gap-1 border-b border-line p-2" role="tablist">
          {tabs.map(([k, l, n]) => (
            <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
              className={`rounded-md px-2.5 py-1.5 text-sm ${tab === k ? "bg-surface-3 font-medium text-ink" : "text-ink-2 hover:bg-surface-2"}`}>
              {l} <span className="text-xs text-ink-3 tnum">{fmtInt(n)}</span></button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
          <input aria-label="검색" value={q} onChange={(e) => setQ(e.target.value)} placeholder="키워드·CVE·제조사·제품·서비스·출처"
            className={`${sel} min-w-0 flex-1 sm:max-w-sm`} />
          <label className="flex items-center gap-1 text-xs text-ink-2">기간
            <input type="date" aria-label="시작일" value={from} onChange={(e) => setFrom(e.target.value)} className={sel} />~
            <input type="date" aria-label="종료일" value={to} onChange={(e) => setTo(e.target.value)} className={sel} />
          </label>
        </div>
        <div className="p-3">
          {tab === "briefs" && <Briefs idx={idx} inRange={inRange} match={match} />}
          {tab === "insights" && <Insights idx={idx} inRange={inRange} match={match} />}
          {tab === "events" && <Events months={idx.months} from={from} to={to} inRange={inRange} match={match} />}
          {tab === "kev" && <KevTab inRange={inRange} match={match} />}
          {tab === "alerts" && <AlertsTab inRange={inRange} match={match} />}
          {tab === "runs" && <Runs inRange={inRange} match={match} />}
        </div>
      </div>
      <p className="mt-3 text-xs text-ink-3">
        보존 기간: 보안 매체 기사 {idx.retention.news_days}일 · 브리핑·관리 과제 {idx.retention.reports_days ? `${idx.retention.reports_days}일` : "무기한"} (config/retention.json).
        산업군은 자동 분류하지 않아 필터로 제공하지 않습니다.
      </p>
    </>
  );
}

type F = { inRange: (d: string) => boolean; match: (...xs: (string | null | undefined)[]) => boolean };

function More<T>({ rows, render }: { rows: T[]; render: (r: T) => React.ReactNode }) {
  const [n, setN] = useState(PAGE);
  if (!rows.length) return <Empty>조건에 맞는 기록이 없습니다.</Empty>;
  return (
    <>
      <p className="mb-2 text-xs text-ink-2 tnum">{fmtInt(rows.length)}건</p>
      <ul className="divide-y divide-line">{rows.slice(0, n).map(render)}</ul>
      {rows.length > n && <button onClick={() => setN(n + PAGE)} className="mt-2 rounded-md border border-line px-3 py-1.5 text-xs text-ink hover:bg-surface-2">더 보기</button>}
    </>
  );
}

function Briefs({ idx, inRange, match }: { idx: ArchiveIndex } & F) {
  const rows = idx.briefs.filter((b) => inRange(b.date) && match(b.date, ...b.headline));
  return <More rows={rows} render={(b) => (
    <li key={b.date} className="py-2.5">
      <div className="flex flex-wrap items-center gap-2"><Link href={`/brief/?date=${b.date}`} className="font-medium text-ink hover:underline">{b.date} 브리핑</Link>
        {b.decision && <Badge tone="high">경영진 보고 필요</Badge>}<span className="text-xs text-ink-3">조치 {b.actions}건 · 발행 {b.generatedKst.slice(11, 16)}</span></div>
      <div className="mt-0.5 text-sm text-ink-2">{b.headline.join(" ")}</div>
    </li>)} />;
}

function Insights({ idx, inRange, match }: { idx: ArchiveIndex } & F) {
  const rows = idx.insights.filter((i) => inRange(i.date) && match(i.date, ...i.titles, i.noneReason));
  return <More rows={rows} render={(i) => (
    <li key={i.date} className="py-2.5">
      <Link href={`/insight/?date=${i.date}`} className="font-medium text-ink hover:underline">{i.date} 관리 과제</Link>
      <div className="mt-0.5 text-sm text-ink-2">{i.titles.length ? i.titles.join(" / ") : i.noneReason}</div>
    </li>)} />;
}

function Events({ months, from, to, inRange, match }: { months: string[]; from: string; to: string } & F) {
  const [rows, setRows] = useState<ArchiveEvent[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [kind, setKind] = useState("");
  const [imp, setImp] = useState("");
  // Load only the monthly partitions that overlap the chosen period.
  const want = useMemo(() => months.filter((m) => (!from || m >= from.slice(0, 7)) && (!to || m <= to.slice(0, 7))), [months, from, to]);
  useEffect(() => {
    let live = true;
    setRows(null);
    Promise.all(want.map((m) => loadJson<ArchiveEvent[]>(`archive/events-${m}.json`)))
      .then((parts) => live && setRows(parts.flat()))
      .catch((e: Error) => live && setErr(e.message));
    return () => { live = false; };
  }, [want]);
  if (err) return <ErrorState error={err} />;
  if (!rows) return <Loading what="사건 기록" />;
  const list = rows.filter((e) => inRange(e.date) && (!imp || e.importance === imp)
    && (!kind || (kind === "incident" ? e.incident : kind === "human" ? e.human : e.korea))
    && match(e.title, ...e.types, ...e.services, ...e.cves, ...e.sources));
  return (
    <>
      <div className="mb-2 flex flex-wrap gap-2">
        <select aria-label="구분" value={kind} onChange={(e) => setKind(e.target.value)} className={sel}>
          <option value="">전체</option><option value="incident">침해사고</option><option value="human">구성원 대상 위협</option><option value="kr">국내 관련</option>
        </select>
        <select aria-label="중요도" value={imp} onChange={(e) => setImp(e.target.value)} className={sel}>
          <option value="">전체 중요도</option><option value="주요">주요</option><option value="일반">일반</option>
        </select>
      </div>
      <More rows={list} render={(e) => (
        <li key={e.id} className="py-2">
          <div className="flex flex-wrap items-center gap-1.5 text-xs text-ink-2">
            <span className="tnum">{e.date}</span>{e.importance === "주요" ? <Badge tone="high">주요</Badge> : <Badge tone="info">일반</Badge>}
            <span>{e.verification} · {e.sources.join(", ")}</span></div>
          <div className="mt-0.5 text-sm text-ink">{e.title}</div>
          <div className="text-xs text-ink-3">{[...e.types, ...e.services, ...e.cves].join(" · ")}</div>
        </li>)} />
      <p className="mt-2 text-xs text-ink-3">최근 30일 사건은 침해사고·구성원 대상 위협 화면에서 원문 기사와 함께 볼 수 있습니다.</p>
    </>
  );
}

function KevTab({ inRange, match }: F) {
  const { data, error, loading } = useJson<Kev[]>("archive/kev.json");
  if (loading) return <Loading what="KEV 이력" />;
  if (error || !data) return <ErrorState error={error ?? "kev.json 없음"} />;
  const rows = data.filter((k) => inRange(k.added) && match(k.cve, k.vendor, k.product, k.name));
  return <More rows={rows} render={(k) => (
    <li key={k.cve} className="flex flex-wrap items-baseline gap-2 py-2 text-sm">
      <span className="w-24 text-xs text-ink-2 tnum">{k.added}</span><CveLink id={k.cve} />
      <span className="text-ink-2">{k.vendor} {k.product}</span>{k.ransomware && <Badge tone="urgent">랜섬웨어 악용</Badge>}
      {k.removed && <span className="text-xs text-ink-3">카탈로그에서 제외됨 {k.removed.slice(0, 10)}</span>}
    </li>)} />;
}

function AlertsTab({ inRange, match }: F) {
  const { data, error, loading } = useJson<Alert[]>("archive/alerts.json");
  if (loading) return <Loading what="경보 이력" />;
  if (error || !data) return <ErrorState error={error ?? "alerts.json 없음"} />;
  const rows = data.filter((a) => inRange((a.atKst ?? "").slice(0, 10)) && match(a.label, a.cve, a.title, a.source));
  return <More rows={rows} render={(a) => (
    <li key={a.id} className="py-2 text-sm">
      <div className="flex flex-wrap items-center gap-2"><span className="text-xs text-ink-2 tnum">{a.atKst?.slice(0, 16).replace("T", " ")}</span>
        <Badge tone="urgent">{a.label}</Badge>{a.cve && <CveLink id={a.cve} />}</div>
      {a.title && <div className="mt-0.5 truncate text-xs text-ink-2" title={a.title}>{a.title}</div>}
    </li>)} />;
}

function Runs({ inRange, match }: F) {
  const { data, error, loading } = useJson<RunDay[]>("archive/runs.json");
  if (loading) return <Loading what="수집 이력" />;
  if (error || !data) return <ErrorState error={error ?? "runs.json 없음"} />;
  const rows = data.filter((r) => inRange(r.day) && match(r.source_id));
  return <More rows={rows} render={(r) => (
    <li key={`${r.day}-${r.source_id}`} className="flex flex-wrap gap-3 py-1.5 text-sm tnum">
      <span className="w-24 text-ink-2">{r.day}</span><span className="w-20 font-mono text-xs text-ink">{r.source_id}</span>
      <span className="text-ink-2">실행 {r.runs} · 성공 {r.ok}</span>
      {r.partial > 0 && <span className="text-ink-2">일부 성공 {r.partial}</span>}
      {r.failed > 0 && <span className="font-medium text-ink">실패 {r.failed}</span>}
    </li>)} />;
}
