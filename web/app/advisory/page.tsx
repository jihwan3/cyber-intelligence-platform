"use client";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { Badge, Card, Empty, ErrorState, Loading, PageHeader } from "@/components/ui";
import { useJson } from "@/lib/data";
import {
  emptyOrg, FORMATS, generate, genericCandidate, loadWs, newDoc, PLACEHOLDER_RE, saveWs, STATUS,
  type AdvisoryBundle, type Candidate, type Doc, type FormatKey, type Level, type Org, type Status, type Workspace,
} from "@/lib/advisory";

const TONE: Record<Level, "emergency" | "urgent" | "high" | "info" | "unknown"> = {
  "Emergency Alert": "emergency", "Security Warning": "urgent", "Security Advisory": "high",
  "Security Awareness": "info", Monitoring: "unknown",
};
const sel = "rounded-md border border-line bg-surface-2 px-2 py-1.5 text-sm text-ink";
const btn = "rounded-md border border-line bg-surface-2 px-2.5 py-1.5 text-xs font-medium text-ink hover:bg-surface-3 disabled:opacity-50";
const nowIso = () => new Date().toISOString();
const kst = (iso: string) => new Date(new Date(iso).getTime() + 9 * 3600e3).toISOString().slice(0, 16).replace("T", " ");

export default function Page() {
  const { data, error, loading } = useJson<AdvisoryBundle>("advisories.json");
  const [ws, setWs] = useState<Workspace>({ org: { ...emptyOrg }, docs: {} });
  const [ready, setReady] = useState(false);
  const [tab, setTab] = useState<"event" | "generic">("event");
  const [lvFilter, setLvFilter] = useState("");
  const [stFilter, setStFilter] = useState("");
  const [selId, setSelId] = useState<string | null>(null);

  useEffect(() => { setWs(loadWs()); setReady(true); }, []);
  useEffect(() => { if (ready) saveWs(ws); }, [ws, ready]);

  const generic = useMemo(() => data ? Object.entries(data.playbooks).map(([k, p]) => genericCandidate(k, p)) : [], [data]);
  const docOf = (id: string): Doc => ws.docs[id] ?? newDoc();
  const levelOf = (c: Candidate): Level => ws.docs[c.id]?.level ?? c.level;
  const pool = tab === "event" ? data?.items ?? [] : generic;
  const items = pool.filter((c) => (!lvFilter || levelOf(c) === lvFilter) && (!stFilter || docOf(c.id).status === stFilter));
  const selected = [...(data?.items ?? []), ...generic].find((c) => c.id === selId) ?? null;

  const update = (id: string, f: (d: Doc) => Doc) => setWs((w) => ({ ...w, docs: { ...w.docs, [id]: f(w.docs[id] ?? newDoc()) } }));

  if (loading) return <Loading what="구성원 보안 안내" />;
  if (error || !data) return <ErrorState error={error ?? "advisories.json 없음"} />;

  return (
    <>
      <PageHeader title="구성원 보안 안내" en="Employee Security Advisory"
        desc="구성원 대상 위협과 외부 서비스 유출 보도를 바탕으로 안내 등급을 제안하고, 전사 공지·메신저 공지·경영진 보고 등 9가지 안내문 초안을 만듭니다. 검토·편집·복사만 할 수 있으며, 플랫폼은 메일이나 메신저로 아무것도 자동 발송하지 않습니다." />

      <div className="mb-4 grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <OrgCard org={ws.org} onChange={(org) => setWs((w) => ({ ...w, org }))} />
        <Card title="안내 등급 기준" sub="취약점 P0/P1/P2와 별도 · 마스터 프롬프트 §16.1">
          <ul className="space-y-1.5 text-sm">
            {data.levelOrder.map((lv) => (
              <li key={lv} className="flex flex-wrap items-center gap-2">
                <Badge tone={TONE[lv]}>{data.levels[lv].ko}</Badge>
                <span className="text-ink-2">{data.levels[lv].basis}</span>
                <span className="ml-auto text-xs text-ink-3 tnum">{data.levels[lv].when} · 후보 {data.counts[lv]}건</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[380px_minmax(0,1fr)]">
        <div className="min-w-0 card rounded-2xl border border-line bg-surface">
          <div className="flex border-b border-line text-sm" role="tablist">
            {([["event", `위협 기반 후보 (${data.items.length})`], ["generic", `유형별 기본 안내 (${generic.length})`]] as const).map(([k, l]) => (
              <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
                className={`flex-1 px-3 py-2.5 ${tab === k ? "border-b-2 border-accent font-medium text-ink" : "text-ink-2"}`}>{l}</button>
            ))}
          </div>
          <div className="flex flex-wrap gap-2 border-b border-line p-3">
            <select aria-label="등급" value={lvFilter} onChange={(e) => setLvFilter(e.target.value)} className={sel}>
              <option value="">전체 등급</option>
              {data.levelOrder.map((lv) => <option key={lv} value={lv}>{data.levels[lv].ko}</option>)}
            </select>
            <select aria-label="상태" value={stFilter} onChange={(e) => setStFilter(e.target.value)} className={sel}>
              <option value="">전체 상태</option>
              {STATUS.map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
          {!data.collected && tab === "event" ? <div className="p-3"><Empty>보안 매체 피드가 아직 수집되지 않았습니다.</Empty></div>
            : items.length === 0 ? <div className="p-3"><Empty>조건에 맞는 안내 후보가 없습니다.</Empty></div> : (
            <ul className="max-h-[70vh] divide-y divide-line overflow-y-auto">
              {items.map((c) => {
                const d = docOf(c.id);
                const lv = levelOf(c);
                const last = d.versions.at(-1);
                const follow = c.event && last && last.basis !== c.basis;
                return (
                  <li key={c.id}>
                    <button onClick={() => {
                      setSelId(c.id);
                      // Below xl the editor sits under the list: bring it into view.
                      if (window.innerWidth < 1280) requestAnimationFrame(() => document.getElementById("advisory-editor")?.scrollIntoView({ block: "start" }));
                    }} aria-current={selId === c.id}
                      className={`w-full px-3 py-2.5 text-left ${selId === c.id ? "bg-surface-2" : "hover:bg-surface-2"}`}>
                      <span className="flex flex-wrap items-center gap-1.5">
                        <Badge tone={TONE[lv]}>{data.levels[lv].ko}</Badge>
                        <span className="rounded border border-line px-1.5 py-0.5 text-xs text-ink-2">{d.status}</span>
                        {follow && <Badge tone="high">후속 정보</Badge>}
                      </span>
                      <span className="mt-1 block text-sm text-ink">{c.title}</span>
                      {c.event && <span className="text-xs text-ink-3 tnum">{c.lastPublishedKst?.slice(0, 10)} · 출처 {c.sourceCount}곳</span>}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        <div id="advisory-editor" className="min-w-0 scroll-mt-20">
          {selected ? <Editor key={selected.id} c={selected} b={data} org={ws.org} doc={docOf(selected.id)}
            onDoc={(f) => update(selected.id, f)} />
            : <Card title="안내문 작성"><Empty>왼쪽 목록에서 안내 후보를 선택하세요.</Empty></Card>}
        </div>
      </div>

      <div className="mt-4 grid gap-3 lg:grid-cols-2">
        <p className="text-xs leading-relaxed text-ink-3">{data.note} 템플릿 버전 {data.playbookVersion}.</p>
        <Backup ws={ws} onImport={setWs} />
      </div>
    </>
  );
}

function OrgCard({ org, onChange }: { org: Org; onChange: (o: Org) => void }) {
  const f = (k: keyof Org, label: string, ph: string) => (
    <label className="grid gap-1 text-xs text-ink-2">{label}
      <input value={org[k]} onChange={(e) => onChange({ ...org, [k]: e.target.value })} placeholder={ph} maxLength={120}
        className="rounded-md border border-line bg-surface-2 px-2 py-1.5 text-sm text-ink" />
    </label>
  );
  return (
    <Card title="조직 정보" sub="안내문에 들어갈 값 · 이 브라우저에만 저장">
      <div className="grid gap-2 sm:grid-cols-2">
        {f("company", "회사명", "예: ○○주식회사")}
        {f("team", "담당 조직", "예: 정보보호팀")}
        {f("contact", "연락처", "예: 내선 번호 또는 메일 주소")}
        {f("channel", "신고 채널", "예: 사내 신고 게시판")}
      </div>
      <p className="mt-2 text-xs text-ink-3">비워 두면 안내문에 [회사명]처럼 표시됩니다. 플랫폼은 회사명이나 연락처를 임의로 만들지 않습니다.</p>
    </Card>
  );
}

function Editor({ c, b, org, doc, onDoc }: { c: Candidate; b: AdvisoryBundle; org: Org; doc: Doc; onDoc: (f: (d: Doc) => Doc) => void }) {
  const [fmt, setFmt] = useState<FormatKey>("notice");
  const [preview, setPreview] = useState(true);
  const [copied, setCopied] = useState<string | null>(null);
  const [emergencyAsk, setEmergencyAsk] = useState(false);
  const level: Level = doc.level ?? c.level;
  const seen = doc.versions.at(-1)?.basis ?? null;
  const generated = generate(fmt, c, b, org, level, seen);
  const text = doc.drafts[fmt] ?? generated;
  const edited = doc.drafts[fmt] !== undefined && doc.drafts[fmt] !== generated;
  const placeholders = [...new Set(text.match(PLACEHOLDER_RE) ?? [])];

  const copy = async (label: string, value: string) => {
    try { await navigator.clipboard.writeText(value); setCopied(label); setTimeout(() => setCopied(null), 1600); }
    catch { setCopied("복사 실패 — 직접 선택해 복사하세요"); }
  };
  const setLevel = (lv: Level) => {
    if (lv === "Emergency Alert") { setEmergencyAsk(true); return; }
    onDoc((d) => ({ ...d, level: lv === c.level ? undefined : lv, emergencyConfirmed: false }));
  };
  const saveVersion = () => onDoc((d) => ({
    ...d, status: d.status === "미검토" ? "초안 작성" : d.status,
    versions: [...d.versions, { n: d.versions.length + 1, at: nowIso(), format: fmt, text, status: d.status, basis: c.basis }],
  }));
  const setStatus = (s: Status) => onDoc((d) => ({
    ...d, status: s, approvedVersion: s === "승인됨" ? d.versions.at(-1)?.n : d.approvedVersion,
  }));

  return (
    <div className="grid gap-4">
      <Card title={c.title} sub={c.event ? `${c.verification} · 출처 ${c.sourceCount}곳 · 최근 보도 ${c.lastPublishedKst?.slice(0, 16).replace("T", " ")} KST` : "특정 이벤트 없는 정기 안내"}
        action={c.event && c.eventPage ? <Link href={`/${c.eventPage}/#e-${c.event}`} className="text-xs text-accent hover:underline">원본 이벤트</Link> : undefined}>
        <div className="grid gap-3 text-sm sm:grid-cols-2">
          <label className="grid gap-1 text-xs text-ink-2">안내 등급
            <select value={level} onChange={(e) => setLevel(e.target.value as Level)} className={sel}>
              {b.levelOrder.map((lv) => <option key={lv} value={lv}>{b.levels[lv].ko} ({lv}){lv === c.level ? " · 제안" : ""}</option>)}
            </select>
          </label>
          <label className="grid gap-1 text-xs text-ink-2">검토 상태
            <select value={doc.status} onChange={(e) => setStatus(e.target.value as Status)} className={sel}>
              {STATUS.map((s) => <option key={s}>{s}</option>)}
            </select>
          </label>
        </div>
        <p className="mt-2 text-xs text-ink-3">
          제안 등급 {b.levels[c.level].ko} — 근거: {c.levelWhy.join(" · ")} · 권고 시점: {b.levels[level].when}
          {doc.level && <> · <b className="text-ink-2">담당자가 등급을 변경함</b></>}
          {doc.status === "승인됨" && doc.approvedVersion && <> · 승인 버전 v{doc.approvedVersion}</>}
        </p>
        {emergencyAsk && (
          <div className="mt-3 rounded-lg border border-line bg-surface-2 p-3 text-sm">
            <p className="text-ink">긴급 경보는 <b>내부 피해 또는 급속한 확산이 확인된 경우</b>에만 지정합니다. 외부 보도만으로는 지정하지 않습니다.</p>
            <div className="mt-2 flex gap-2">
              <button className={btn} onClick={() => { onDoc((d) => ({ ...d, level: "Emergency Alert", emergencyConfirmed: true })); setEmergencyAsk(false); }}>
                내부 확인을 마쳤고 긴급 경보로 지정합니다</button>
              <button className={btn} onClick={() => setEmergencyAsk(false)}>취소</button>
            </div>
          </div>
        )}
        {level === "Emergency Alert" && (
          <p className="mt-2 text-xs text-ink-2">긴급 경보로 지정됐습니다. 생성 문안은 외부 정보 기준의 예방 안내 문구를 담고 있으니, 확인된 내부 상황에 맞게 직접 고쳐 주세요.</p>
        )}
      </Card>

      <div className="card rounded-2xl border border-line bg-surface">
        <div className="flex flex-wrap gap-1 border-b border-line p-2" role="tablist" aria-label="안내문 형식">
          {FORMATS.map((f) => (
            <button key={f.key} role="tab" aria-selected={fmt === f.key} onClick={() => setFmt(f.key)} title={f.en}
              className={`rounded-md px-2.5 py-1.5 text-xs ${fmt === f.key ? "bg-surface-3 font-medium text-ink" : "text-ink-2 hover:bg-surface-2"}`}>
              {f.label}{doc.drafts[f.key] !== undefined && " ✎"}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2 border-b border-line p-2">
          <button className={btn} onClick={() => setPreview(!preview)}>{preview ? "편집" : "미리보기"}</button>
          <button className={btn} onClick={() => copy("복사됨", text)}>이 문안 복사</button>
          {fmt === "notice" && <button className={btn} onClick={() => copy("이메일용 복사됨", text)}>이메일용 복사</button>}
          <button className={btn} onClick={() => copy("메신저용 복사됨", doc.drafts.messenger ?? generate("messenger", c, b, org, level, seen))}>메신저용 축약 복사</button>
          <button className={btn} onClick={() => copy("경영진 보고 복사됨", doc.drafts.executive ?? generate("executive", c, b, org, level, seen))}>경영진 보고 복사</button>
          <button className={btn} onClick={saveVersion}>버전 저장</button>
          <button className={btn} disabled={!edited} onClick={() => onDoc((d) => { const dr = { ...d.drafts }; delete dr[fmt]; return { ...d, drafts: dr }; })}>
            자동 생성 문안으로 되돌리기</button>
          {copied && <span className="text-xs text-ink-2" role="status">{copied}</span>}
        </div>
        {placeholders.length > 0 && (
          <p className="border-b border-line px-3 py-2 text-xs text-ink-2">
            채워지지 않은 항목: {placeholders.join(", ")} — 위 「조직 정보」에 입력하거나 직접 고쳐 주세요.</p>
        )}
        <div className="p-3">
          {preview
            ? <pre className="max-h-[60vh] overflow-y-auto whitespace-pre-wrap break-words font-sans text-sm leading-relaxed text-ink">{text}</pre>
            : <textarea aria-label="안내문 편집" value={text} rows={22}
                onChange={(e) => { const v = e.target.value; onDoc((d) => ({ ...d, drafts: { ...d.drafts, [fmt]: v } })); }}
                className="w-full rounded-md border border-line bg-surface-2 p-3 font-sans text-sm leading-relaxed text-ink" />}
        </div>
      </div>

      <Card title="버전 기록" sub="이 브라우저에만 저장 · 저장 시점의 문안과 상태">
        {doc.versions.length === 0 ? <Empty>저장된 버전이 없습니다. 「버전 저장」으로 현재 문안을 기록하세요.</Empty> : (
          <ul className="divide-y divide-line text-sm">
            {[...doc.versions].reverse().map((v) => (
              <li key={v.n} className="flex flex-wrap items-center gap-2 py-2">
                <b className="text-ink tnum">v{v.n}</b>
                <span className="text-xs text-ink-2 tnum">{kst(v.at)} KST</span>
                <span className="text-xs text-ink-2">{FORMATS.find((f) => f.key === v.format)?.label} · {v.status}</span>
                {doc.approvedVersion === v.n && <Badge tone="healthy">승인</Badge>}
                {c.event && v.basis !== c.basis && <span className="text-xs text-ink-3">이후 이벤트 갱신됨</span>}
                <button className={`${btn} ml-auto`} onClick={() => { setFmt(v.format); onDoc((d) => ({ ...d, drafts: { ...d.drafts, [v.format]: v.text } })); }}>
                  이 버전 불러오기</button>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}

function Backup({ ws, onImport }: { ws: Workspace; onImport: (w: Workspace) => void }) {
  const [msg, setMsg] = useState<string | null>(null);
  const exportJson = () => {
    const blob = new Blob([JSON.stringify({ kind: "cip-advisory-workspace", version: 1, ...ws }, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `cip-advisory-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  };
  const importJson = async (file: File | undefined) => {
    if (!file) return;
    try {
      if (file.size > 5_000_000) throw new Error("파일이 너무 큽니다");
      const w = JSON.parse(await file.text());
      if (w?.kind !== "cip-advisory-workspace" || typeof w.docs !== "object" || typeof w.org !== "object") throw new Error("형식이 다릅니다");
      onImport({ org: { ...emptyOrg, ...w.org }, docs: w.docs });
      setMsg("불러왔습니다");
    } catch (e) { setMsg(`불러오기 실패: ${(e as Error).message}`); }
  };
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs text-ink-2 lg:justify-end">
      <span>작업 내용(조직 정보·편집·버전·상태)은 이 브라우저에만 저장됩니다.</span>
      <button className={btn} onClick={exportJson}>백업 내보내기 (JSON)</button>
      <label className={`${btn} cursor-pointer`}>백업 불러오기
        <input type="file" accept="application/json,.json" className="sr-only" onChange={(e) => importJson(e.target.files?.[0])} />
      </label>
      {msg && <span role="status">{msg}</span>}
    </div>
  );
}
