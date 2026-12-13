"use client";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { Badge, Card, CveLink, Empty, ErrorState, Loading } from "@/components/ui";
import { safeHref, useJson, type EventBundle, type FeedStatus, type IntelEvent } from "@/lib/data";

const KIND_LABEL = { media: "언론", agency: "관계기관", research: "보안 연구" } as const;
const FEED_STATUS: Record<string, { label: string; tone: "healthy" | "high" | "urgent" | "unknown" }> = {
  ok: { label: "정상", tone: "healthy" }, stale: { label: "업데이트 지연", tone: "high" },
  discontinued: { label: "발행 중단 추정", tone: "unknown" }, unreachable: { label: "접속 불가", tone: "urgent" },
  error: { label: "오류", tone: "urgent" }, empty: { label: "항목 없음", tone: "unknown" },
};
const UNCONFIRMED = "미확인 (원문 확인 필요)";
const sel = "rounded-md border border-line bg-surface-2 px-2 py-1.5 text-sm text-ink";
const dt = (s: string | null) => (s ? s.replace("T", " ").replace("+09:00", "") : "—");

/** One list for both 침해사고 and 구성원 대상 위협: the bundles share a shape. */
export default function EventList({ file, kind }: { file: "incidents.json" | "human.json"; kind: "incident" | "human" }) {
  const { data, error, loading } = useJson<EventBundle>(file);
  const [q, setQ] = useState("");
  const [imp, setImp] = useState("");
  const [type, setType] = useState("");
  const [region, setRegion] = useState("");
  const [days, setDays] = useState("30");
  const [open, setOpen] = useState<string | null>(null);

  useEffect(() => {                          // /incidents/#e-<id> opens that event (links from alerts)
    const h = decodeURIComponent(window.location.hash.slice(1));
    if (h.startsWith("e-")) setOpen(h.slice(2));
  }, []);
  useEffect(() => {
    if (open && data) document.getElementById(`e-${open}`)?.scrollIntoView({ block: "start" });
  }, [open, data]);

  const typesOf = (e: IntelEvent) => (kind === "incident" ? e.incidentTypes : e.humanTypes);
  const allTypes = useMemo(() => {
    const m = new Map<string, number>();
    for (const e of data?.items ?? []) for (const t of typesOf(e)) m.set(t, (m.get(t) ?? 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data]);
  const items = useMemo(() => {
    const now = Date.now();
    const needle = q.trim().toLowerCase();
    return (data?.items ?? []).filter((e) =>
      (!imp || e.importance === imp) && (!type || typesOf(e).includes(type)) &&
      (!region || (region === "kr") === e.korea) &&
      (!e.lastPublished || now - Date.parse(e.lastPublished) <= Number(days) * 86400000) &&
      (!needle || [e.title, ...e.articles.map((a) => a.title), ...e.cves.map((c) => c.id), ...e.services.map((s) => s.name)]
        .some((s) => s.toLowerCase().includes(needle))));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, q, imp, type, region, days]);

  if (loading) return <Loading what={kind === "incident" ? "침해사고" : "구성원 대상 위협"} />;
  if (error) return <ErrorState error={error} />;
  if (!data) return null;
  if (!data.collected) return <Empty>보안 매체 피드가 아직 수집되지 않았습니다. 첫 수집이 끝나면 표시됩니다.</Empty>;

  return (
    <div className="grid gap-4">
      <div className="card rounded-2xl border border-line bg-surface">
        <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
          <input aria-label="검색" value={q} onChange={(e) => setQ(e.target.value)} placeholder="제목·CVE·서비스 검색"
            className={`${sel} min-w-0 flex-1 sm:max-w-xs`} />
          <select aria-label="중요도" value={imp} onChange={(e) => setImp(e.target.value)} className={sel}>
            <option value="">전체 중요도</option><option value="주요">주요</option><option value="일반">일반</option>
          </select>
          <select aria-label="유형" value={type} onChange={(e) => setType(e.target.value)} className={`${sel} max-w-[14rem]`}>
            <option value="">전체 유형</option>
            {allTypes.map(([t, n]) => <option key={t} value={t}>{t} ({n})</option>)}
          </select>
          <select aria-label="지역" value={region} onChange={(e) => setRegion(e.target.value)} className={sel}>
            <option value="">국내외</option><option value="kr">국내 관련</option><option value="global">해외</option>
          </select>
          <select aria-label="기간" value={days} onChange={(e) => setDays(e.target.value)} className={sel}>
            <option value="1">24시간</option><option value="3">3일</option><option value="7">7일</option><option value="30">30일</option>
          </select>
          <span className="ml-auto text-xs text-ink-2 tnum">{items.length}건</span>
        </div>
        <div className="p-3">
          {items.length === 0 ? (
            <Empty>조건에 맞는 {kind === "incident" ? "사건" : "캠페인"}이 없습니다.<br />
              <span className="text-xs text-ink-3">수집한 매체에서 해당 보도가 없었다는 뜻이며, 위협이 없다는 뜻은 아닙니다.</span></Empty>
          ) : (
            <ul className="divide-y divide-line">
              {items.map((e) => <EventRow key={e.id} e={e} kind={kind} open={open === e.id}
                toggle={() => setOpen(open === e.id ? null : e.id)} />)}
            </ul>
          )}
        </div>
      </div>
      <p className="text-xs leading-relaxed text-ink-3">{data.note} 분류 규칙 버전 {data.taxonomy}.</p>
      <FeedTable feeds={data.feeds} />
    </div>
  );
}

function EventRow({ e, kind, open, toggle }: { e: IntelEvent; kind: "incident" | "human"; open: boolean; toggle: () => void }) {
  const types = kind === "incident" ? e.incidentTypes : e.humanTypes;
  const other = kind === "incident" ? e.humanTypes : e.incidentTypes;
  return (
    <li id={`e-${e.id}`} className="scroll-mt-20 py-3">
      <button type="button" onClick={toggle} aria-expanded={open}
        className="grid w-full gap-1 text-left md:grid-cols-[140px_1fr_auto] md:items-start md:gap-4">
        <span className="text-xs text-ink-2 tnum">{dt(e.lastPublishedKst)} KST</span>
        <span className="min-w-0">
          <span className="flex flex-wrap items-center gap-1.5">
            {e.importance === "주요" ? <Badge tone="high" title={e.why.join(", ")}>주요</Badge> : <Badge tone="info">일반</Badge>}
            {e.state && <Badge tone="info">{e.state}</Badge>}
            {e.korea && <span className="rounded border border-line px-1.5 py-0.5 text-xs text-ink-2">국내</span>}
            {types.slice(0, 3).map((t) => <span key={t} className="rounded bg-surface-2 px-1.5 py-0.5 text-xs text-ink-2">{t}</span>)}
          </span>
          <span className="mt-1 block font-medium text-ink">{e.title}</span>
          {e.importance === "주요" && e.why.length > 0 && <span className="mt-0.5 block text-xs text-ink-3">주요 판단 근거: {e.why.join(" · ")}</span>}
        </span>
        <span className="flex gap-3 text-xs text-ink-2 tnum md:flex-col md:items-end md:gap-0.5">
          <span>{e.verification}</span>
          <span>출처 {e.sourceCount}곳 · 기사 {e.articleCount}건</span>
        </span>
      </button>
      {open && (
        <div className="mt-3 grid gap-3 rounded-lg border border-line bg-surface-2 p-3 text-sm md:ml-[156px]">
          <dl className="grid gap-x-6 gap-y-1.5 xl:grid-cols-2">
            <Field k="최초 보도">{dt(e.firstPublishedKst)} KST</Field>
            <Field k="최근 보도">{dt(e.lastPublishedKst)} KST</Field>
            <Field k="확인 수준">{e.verification}</Field>
            <Field k="보도 출처">{e.sources.join(", ")}</Field>
            <Field k={kind === "incident" ? "공격 유형" : "공격 수법"}>{types.join(", ") || "—"}</Field>
            {other.length > 0 && <Field k={kind === "incident" ? "관련 수법" : "관련 사고 유형"}>{other.join(", ")}</Field>}
            <Field k={kind === "incident" ? "관련 서비스" : "악용 서비스"}>
              {e.services.length ? e.services.map((s) => s.group ? `${s.name} (${s.group})` : s.name).join(", ") : UNCONFIRMED}</Field>
            <Field k="관련 CVE">
              {e.cves.length ? <span className="flex flex-wrap gap-2">{e.cves.map((c) => (
                <span key={c.id} className="inline-flex items-center gap-1">
                  {c.tracked ? <CveLink id={c.id} /> : <span className="font-mono text-xs">{c.id}</span>}
                  {c.kev && <Badge tone="urgent">KEV</Badge>}
                </span>))}</span> : "보도에 CVE 언급 없음"}
            </Field>
            {kind === "incident" ? (<>
              <Field k="피해 기관·업종">{UNCONFIRMED}</Field>
              <Field k="피해 규모·유출 데이터">{UNCONFIRMED}</Field>
              <Field k="공격 주체">{UNCONFIRMED}</Field>
            </>) : (<>
              <Field k="대상">{UNCONFIRMED}</Field>
              <Field k="사칭 대상·유인 문구">{UNCONFIRMED}</Field>
            </>)}
          </dl>
          <p className="text-xs text-ink-3">
            피해 규모·주체 등은 헤드라인 기반 자동 추출을 하지 않습니다(오추출 방지). 아래 원문에서 확인하세요.
            {kind === "human" && " 기사 속 악성 URL은 무력화(hxxp, [.])해서 표시합니다."}
          </p>
          <ol className="grid gap-2">
            {e.articles.map((a) => {
              const href = safeHref(a.url);
              return (
                <li key={a.url} className="rounded-md border border-line bg-surface p-2.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-ink-2">
                    <span className="font-medium text-ink">{a.feed}</span>
                    <span>{KIND_LABEL[a.kind]}</span>
                    <span className="tnum">{dt(a.publishedKst)} KST{a.tzAssumed && " (시간대 추정)"}</span>
                  </div>
                  {href ? <a href={href} target="_blank" rel="noopener noreferrer nofollow"
                    className="mt-1 block text-ink underline decoration-line underline-offset-2 hover:decoration-ink">{a.title}</a>
                    : <span className="mt-1 block text-ink">{a.title}</span>}
                  {a.summary && <p className="mt-1 text-xs leading-relaxed text-ink-2">{a.summary}</p>}
                </li>
              );
            })}
          </ol>
        </div>
      )}
    </li>
  );
}

function Field({ k, children }: { k: string; children: React.ReactNode }) {
  return <div className="flex min-w-0 gap-2"><dt className="w-28 shrink-0 text-ink-3">{k}</dt><dd className="min-w-0 break-words text-ink">{children}</dd></div>;
}

export function FeedTable({ feeds }: { feeds: FeedStatus[] }) {
  return (
    <Card title="수집 매체 상태" sub="필수 매체(마스터 프롬프트 §9.2) 포함, 매 수집마다 갱신">
      <div className="overflow-x-auto">
        <table className="w-full min-w-[640px] text-sm">
          <thead><tr className="border-b border-line text-left text-xs text-ink-3">
            <th className="py-2 pr-3 font-medium">매체</th><th className="py-2 pr-3 font-medium">구분</th>
            <th className="py-2 pr-3 font-medium">상태</th><th className="py-2 pr-3 font-medium">최근 글 (KST)</th>
            <th className="py-2 font-medium">비고</th></tr></thead>
          <tbody>
            {feeds.map((f) => {
              const st = f.status ? FEED_STATUS[f.status] : null;
              const home = safeHref(f.home);
              return (
                <tr key={f.feed_id} className="border-b border-line/60 last:border-0">
                  <td className="py-2 pr-3 text-ink">
                    {home ? <a href={home} target="_blank" rel="noopener noreferrer" className="hover:underline">{f.name}</a> : f.name}
                    {f.required ? <span className="ml-1.5 text-xs text-ink-3">필수</span> : null}
                  </td>
                  <td className="py-2 pr-3 text-ink-2">{KIND_LABEL[f.kind as keyof typeof KIND_LABEL] ?? f.kind} · {f.region === "kr" ? "국내" : "해외"}</td>
                  <td className="py-2 pr-3">{st ? <Badge tone={st.tone}>{st.label}</Badge> : <Badge tone="unknown">미수집</Badge>}</td>
                  <td className="py-2 pr-3 text-ink-2 tnum">{f.newest_kst ? f.newest_kst.slice(0, 10) : "—"}</td>
                  <td className="py-2 text-xs text-ink-3">
                    {f.status === "discontinued" ? f.status_reason
                      : f.status === "unreachable" || f.status === "error" ? `${f.last_http_status ? `HTTP ${f.last_http_status} · ` : ""}${f.last_error ?? ""} (연속 ${f.consecutive_failures ?? 0}회)`
                      : f.status === "stale" ? f.status_reason : ""}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-xs text-ink-3">발행이 중단된 매체는 &lsquo;발행 중단 추정&rsquo;으로 표시하며 정상 매체처럼 다루지 않습니다. 관련 화면: <Link href="/health/" className="underline">데이터 상태</Link></p>
    </Card>
  );
}
