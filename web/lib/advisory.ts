// Employee security advisory text generation (master prompt §16). Runs in the browser so it can
// use the organisation settings the user typed in; nothing here sends anything anywhere.

export type Level = "Emergency Alert" | "Security Warning" | "Security Advisory" | "Security Awareness" | "Monitoring";
export interface Playbook {
  label: string; traits: string[]; cautions: string[]; do: string[]; dont: string[];
  stages: { stage: string; actions: string[] }[]; spread: string[]; it: string[]; faq: { q: string; a: string }[];
}
export interface Candidate {
  id: string; event: string | null; eventPage?: string; level: Level; levelWhy: string[]; when: string;
  playbooks: string[]; title: string; humanTypes: string[]; incidentTypes: string[]; services: string[];
  korea: boolean; verification: string; importance: string; sourceCount: number; sources: string[];
  firstPublishedKst: string | null; lastPublishedKst: string | null; basis: string;
  articles: { feed: string; kind: string; title: string; url: string; publishedKst: string | null }[];
}
export interface AdvisoryBundle {
  collected: boolean; playbookVersion: string; note: string; levelOrder: Level[];
  levels: Record<Level, { ko: string; when: string; basis: string }>;
  playbooks: Record<string, Playbook>; reportTemplate: string[]; items: Candidate[]; counts: Record<Level, number>;
}
export interface Org { company: string; team: string; contact: string; channel: string }

export const FORMATS = [
  { key: "notice", label: "전사 공지문", en: "Company-wide Notice" },
  { key: "messenger", label: "메신저 공지", en: "Messenger Alert" },
  { key: "executive", label: "경영진 보고", en: "Executive Alert" },
  { key: "card", label: "보안 카드", en: "Security Card" },
  { key: "checklist", label: "대응 체크리스트", en: "Action Checklist" },
  { key: "it", label: "IT 대응 요청", en: "IT Security Directive" },
  { key: "faq", label: "FAQ", en: "FAQ" },
  { key: "report", label: "피해 신고 양식", en: "Incident Report Template" },
  { key: "followup", label: "후속 공지", en: "Follow-up Notice" },
] as const;
export type FormatKey = (typeof FORMATS)[number]["key"];

/** A generic, event-free candidate for regular awareness notices built from one playbook. */
export function genericCandidate(key: string, pb: Playbook): Candidate {
  return {
    id: `gen-${key}`, event: null, level: "Security Awareness", levelWhy: ["정기 예방 안내 (특정 이벤트 없음)"], when: "정기 안내",
    playbooks: [key], title: `${pb.label} 예방 안내`, humanTypes: [], incidentTypes: [], services: [], korea: false,
    verification: "", importance: "", sourceCount: 0, sources: [], firstPublishedKst: null, lastPublishedKst: null,
    basis: "", articles: [],
  };
}

const uniq = <T,>(xs: T[], n: number) => [...new Set(xs)].slice(0, n);
const day = (s: string | null) => (s ? s.slice(0, 10) : "날짜 미확인");
const todayKst = () => new Date(Date.now() + 9 * 3600e3).toISOString().slice(0, 10);
const list = (xs: string[], mark = "-") => xs.map((x) => `${mark} ${x}`).join("\n");
const num = (xs: string[]) => xs.map((x, i) => `${i + 1}. ${x}`).join("\n");

/** Missing settings stay as visible placeholders; the platform never invents a company or contact. */
export const orgText = (o: Org) => ({
  company: o.company.trim() || "[회사명]",
  team: o.team.trim() || "[정보보호팀]",
  contact: o.contact.trim() || "[정보보호팀 연락처]",
  channel: o.channel.trim() || "[신고 채널]",
});
export const PLACEHOLDER_RE = /\[(회사명|정보보호팀|정보보호팀 연락처|신고 채널)\]/g;

const SERVICE_KO: Record<string, string> = {
  Telegram: "텔레그램", KakaoTalk: "카카오톡", WhatsApp: "왓츠앱", LINE: "라인", Signal: "시그널", Slack: "슬랙",
  "Microsoft Teams": "팀즈", Zoom: "줌", Outlook: "아웃룩", Gmail: "지메일", Instagram: "인스타그램",
  Facebook: "페이스북", LinkedIn: "링크드인", Dropbox: "드롭박스", "Google Account": "구글 계정", "Apple Account": "애플 계정",
};

/** Playbook sentences say "정보보호팀"; use the team name the user set, if any. */
function withTeam(p: Playbook, team: string): Playbook {
  if (!team.trim()) return p;
  const r = (s: string) => s.replaceAll("정보보호팀", team.trim());
  return {
    ...p, traits: p.traits.map(r), cautions: p.cautions.map(r), do: p.do.map(r), dont: p.dont.map(r),
    stages: p.stages.map((s) => ({ stage: r(s.stage), actions: s.actions.map(r) })), spread: p.spread.map(r),
    it: p.it.map(r), faq: p.faq.map((f) => ({ q: r(f.q), a: r(f.a) })),
  };
}

function ctx(c: Candidate, b: AdvisoryBundle, o: Org, level: Level) {
  const pbs = c.playbooks.map((k) => b.playbooks[k]).filter(Boolean).map((p) => withTeam(p, o.team));
  const primary = pbs[0];
  const types = uniq([...c.humanTypes, ...(c.humanTypes.length ? [] : c.incidentTypes)], 4);
  const svc = c.services.length ? `${c.services.map((s) => SERVICE_KO[s] ?? s).join("·")} ` : "";
  const subject = c.event ? `${svc}${types.length ? types.join("·") : primary.label}` : primary.label;
  return {
    c, b, o: orgText(o), level, lv: b.levels[level], pbs, primary, subject,
    traits: uniq(pbs.flatMap((p) => p.traits), 4), cautions: uniq(pbs.flatMap((p) => p.cautions), 5),
    dos: uniq(pbs.flatMap((p) => p.do), 5), donts: uniq(pbs.flatMap((p) => p.dont), 5),
    spread: uniq(pbs.flatMap((p) => p.spread), 4), it: uniq(pbs.flatMap((p) => p.it), 8),
    faq: pbs.flatMap((p) => p.faq).filter((f, i, a) => a.findIndex((x) => x.q === f.q) === i).slice(0, 6),
  };
}
type Ctx = ReturnType<typeof ctx>;

function observed(x: Ctx): string {
  const { c } = x;
  if (!c.event) return `최근 ${x.primary.label} 수법을 이용한 공격이 국내외에서 꾸준히 보고되고 있습니다.`;
  return `${day(c.firstPublishedKst)}부터 외부 보안 매체·관계기관에서 ${x.subject} 관련 공격이 보고되었습니다` +
    ` (보도 ${c.sourceCount}곳, 확인 수준: ${c.verification}).`;
}
const NOT_INTERNAL = "이 안내는 외부에 공개된 정보를 바탕으로 한 예방 안내이며, 회사에서 사고가 발생했다는 뜻이 아닙니다.";

function sources(x: Ctx): string {
  const { c } = x;
  const lines = c.articles.slice(0, 5).map((a) => `- ${a.feed}, ${day(a.publishedKst)}: ${a.title}\n  ${a.url}`);
  return (lines.length ? lines.join("\n") + "\n" : "- 정보보호팀 정기 안내 (특정 보도 없음)\n") + `- 공지 기준일: ${todayKst()}`;
}

function notice(x: Ctx): string {
  const { o, primary } = x;
  return [
    `[${x.lv.ko}] ${x.subject} 공격 주의 안내`,
    "",
    `${o.company} 구성원 여러분께 알려드립니다.`,
    NOT_INTERNAL,
    "",
    "1. 확인된 공격 내용", observed(x),
    "",
    "2. 주요 공격 특징", list(x.traits),
    "",
    "3. 이렇게 주의하세요", list(x.cautions),
    "",
    "4. 공격을 받았다면 이렇게 하세요", list(x.dos),
    "",
    "5. 이것은 하지 마세요", list(x.donts),
    "",
    "6. 피해 단계별 대응",
    primary.stages.map((s) => `■ ${s.stage}\n${list(s.actions, "  -")}`).join("\n"),
    "",
    "7. 추가 피해를 막으려면", list(x.spread),
    "",
    "8. 신고 안내",
    `의심되는 연락을 받았거나 피해가 의심되면 ${o.team}(${o.contact})으로 바로 알려 주세요. 신고 채널: ${o.channel}`,
    "작은 의심이라도 신고해 주시면 다른 구성원을 보호하는 데 큰 도움이 됩니다.",
    "",
    "9. 출처", sources(x),
    "",
    `${o.team} 드림`,
  ].join("\n");
}

function messenger(x: Ctx): string {
  const { o } = x;
  return [
    `[${x.lv.ko}] ${x.subject} 공격 주의`,
    x.c.event ? `외부 보도로 확인된 수법입니다 (${day(x.c.lastPublishedKst)}). 회사 사고 안내가 아닙니다.` : "정기 예방 안내입니다.",
    ...x.cautions.slice(0, 2).map((s) => `• ${s}`),
    `• ${x.donts[0]}`,
    `의심되면 ${o.team} ${o.contact} / ${o.channel}`,
  ].join("\n");
}

function executive(x: Ctx): string {
  const { c, o } = x;
  return [
    `[경영진 보고] ${x.subject} 공격 동향 — 안내 등급: ${x.lv.ko} (${x.level})`,
    "",
    "요약",
    `- ${observed(x)}`,
    "- 현재까지 회사 내부 피해 여부는 이 보고에 반영되어 있지 않습니다 (내부 확인 필요).",
    "",
    "판단 근거",
    list(c.levelWhy),
    "",
    "권고 조치",
    `- 전사 구성원 안내: ${x.lv.when}`,
    `- 정보보호팀 기술 조치: ${x.it.slice(0, 2).join(" / ")}`,
    "",
    "경영진 확인 필요 사항",
    "- 전사 공지 발송 승인 여부",
    "- 재무·구매 등 고위험 부서 대상 별도 안내 필요 여부",
    "",
    `보고: ${o.team} (${o.contact})`,
    `출처: ${c.articles.slice(0, 3).map((a) => a.feed).join(", ") || "정기 안내"} · 기준일 ${todayKst()}`,
  ].join("\n");
}

function card(x: Ctx): string {
  const { o } = x;
  return [
    `🔒 ${x.primary.label}`,
    `[${x.lv.ko}]`,
    "",
    "✔ 이렇게 하세요", ...x.cautions.slice(0, 3).map((s) => `  · ${s}`),
    "",
    "✖ 하지 마세요", ...x.donts.slice(0, 3).map((s) => `  · ${s}`),
    "",
    `의심되면 바로 신고: ${o.team} ${o.contact}`,
  ].join("\n");
}

function checklist(x: Ctx): string {
  return [
    `${x.primary.label} 피해 대응 체크리스트`,
    "",
    ...x.primary.stages.flatMap((s) => [`[${s.stage}]`, ...s.actions.map((a) => `☐ ${a}`), ""]),
    "[공통]",
    `☐ ${x.o.team}(${x.o.contact})에 신고했다`,
    "☐ 증거(원본 메일·캡처·통화 기록)를 지우지 않고 보관했다",
    "☐ 같은 비밀번호를 쓰는 다른 계정도 바꿨다",
  ].join("\n");
}

function it(x: Ctx): string {
  const { c, o } = x;
  return [
    `[IT 보안 대응 요청] ${x.subject} — ${x.lv.ko}`,
    "수신: IT 운영 / 관제센터 / 자회사 보안 담당",
    `요청: ${o.team} (${o.contact})`,
    "",
    "배경", observed(x), NOT_INTERNAL,
    "",
    "요청 조치", num(x.it),
    "",
    "참고",
    "- 공격 지표(IOC)는 아래 원문과 관계기관 공지에서 확인 후 적용하세요. 플랫폼은 IOC를 자동 추출하지 않습니다.",
    sources(x),
    "",
    `회신 요청: 조치 결과와 영향 여부(해당 없음 포함)를 ${o.channel}로 회신`,
    ...(c.event ? [`권고 시점: ${x.lv.when}`] : []),
  ].join("\n");
}

function faq(x: Ctx): string {
  return [
    `${x.primary.label} 관련 자주 묻는 질문`, "",
    ...x.faq.flatMap((f) => [`Q. ${f.q}`, `A. ${f.a}`, ""]),
    `Q. 어디로 신고하나요?`, `A. ${x.o.team}(${x.o.contact}) 또는 ${x.o.channel}로 알려 주세요.`,
  ].join("\n");
}

function report(x: Ctx): string {
  return [
    `[피해 신고 양식] ${x.subject}`,
    `제출처: ${x.o.team} (${x.o.contact}) / ${x.o.channel}`, "",
    ...x.b.reportTemplate.map((f, i) => `${i + 1}. ${f}:\n   `),
    "", "※ 피해 사실을 숨기지 말고 있는 그대로 적어 주세요. 신고자는 불이익을 받지 않습니다.",
  ].join("\n");
}

function followup(x: Ctx, seenBasis: string | null): string {
  const { c, o } = x;
  const changed = seenBasis && c.basis && seenBasis !== c.basis;
  return [
    `[후속 안내] ${x.subject} 공격 관련 추가 정보`, "",
    `${o.company} 구성원 여러분, 앞서 안내드린 ${x.subject} 공격과 관련해 추가 정보를 알려드립니다.`,
    NOT_INTERNAL, "",
    "변경·추가된 내용",
    c.event
      ? (changed ? `- 이후 보도가 추가되었습니다. 현재 보도 ${c.sourceCount}곳, 최근 보도 ${day(c.lastPublishedKst)}.`
        : `- 현재 보도 ${c.sourceCount}곳, 최근 보도 ${day(c.lastPublishedKst)}. (이전 안내 이후 새 보도 여부는 저장된 버전 기준으로 판단합니다)`)
      : "- [변경 내용을 입력하세요]",
    "- [변경된 대응 방법이 있으면 입력하세요]", "",
    "다시 한번 확인해 주세요", list(x.dos.slice(0, 3)), "",
    `문의·신고: ${o.team} (${o.contact}) / ${o.channel}`, "",
    "출처", sources(x),
  ].join("\n");
}

export function generate(fmt: FormatKey, c: Candidate, b: AdvisoryBundle, o: Org, level: Level, seenBasis: string | null): string {
  const x = ctx(c, b, o, level);
  switch (fmt) {
    case "notice": return notice(x);
    case "messenger": return messenger(x);
    case "executive": return executive(x);
    case "card": return card(x);
    case "checklist": return checklist(x);
    case "it": return it(x);
    case "faq": return faq(x);
    case "report": return report(x);
    case "followup": return followup(x, seenBasis);
  }
}

// ---------------------------------------------------------------- local workspace (this browser only)

export const STATUS = ["미검토", "초안 작성", "검토 중", "승인됨", "보류", "종료"] as const;
export type Status = (typeof STATUS)[number];
export interface Version { n: number; at: string; format: FormatKey; text: string; status: Status; basis: string }
export interface Doc {
  status: Status; level?: Level; emergencyConfirmed?: boolean; drafts: Partial<Record<FormatKey, string>>;
  versions: Version[]; approvedVersion?: number;
}
export interface Workspace { org: Org; docs: Record<string, Doc> }

const KEY = "cip.advisory.v1";
export const emptyOrg: Org = { company: "", team: "", contact: "", channel: "" };
export function loadWs(): Workspace {
  try {
    const raw = localStorage.getItem(KEY);
    if (raw) {
      const w = JSON.parse(raw);
      if (w && typeof w === "object" && w.docs && w.org) return { org: { ...emptyOrg, ...w.org }, docs: w.docs };
    }
  } catch { /* corrupted or unavailable storage: start empty */ }
  return { org: { ...emptyOrg }, docs: {} };
}
export function saveWs(w: Workspace) {
  try { localStorage.setItem(KEY, JSON.stringify(w)); } catch { /* quota/private mode: keep in memory */ }
}
export const newDoc = (): Doc => ({ status: "미검토", drafts: {}, versions: [] });
