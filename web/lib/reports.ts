// Phase 7 bundle shapes (cip/executive.py, cip/site.py write_reports).

export interface Link { feed: string; title: string; url: string; publishedKst: string | null }
export interface BriefEvent {
  id: string; title: string; importance: string; why: string[]; verification: string; korea: boolean;
  sourceCount: number; lastPublishedKst: string | null; cves: string[]; types: string[]; services: string[];
  page: string; links: Link[];
}
export interface Action { title: string; why: string; role: string; deadline: string; propagate: boolean; propagateWhy: string; refs: string[] }
export interface Brief {
  name: string; tagline: string; motto: string; date: string; generatedAt: string; generatedKst: string;
  scheduledKst: string; delayMinutes: number; onSchedule: boolean;
  inputs: { assessment: string | null; assessedKst: string | null; epssDate: string | null; kevVersion: string | null; newsCollected: boolean };
  summary: { headline: string[]; priorities: string[] };
  domestic: { items: BriefEvent[]; windowHours: number }; global: { items: BriefEvent[]; windowHours: number };
  vulnerability: {
    kpis: Record<string, number | null>;
    top: { id: string; rank: number; grade: string; tier: number; cvss: number | null; epss: number | null; kev: boolean; tech: string[]; vp: string | null; title: string; chg: string[] }[];
    kevNew: { cve: string; vendor: string; product: string; name: string; added: string; due: string; ransomware: boolean; tech: string[]; rank: number | null; grade: string | null }[];
    epssSurge: { id: string; rank: number; grade: string; epss: number | null; dEpss: number | null; title: string }[];
    newP1: { id: string; rank: number; title: string; chg: string[] }[];
  };
  human: { items: BriefEvent[]; advisories: { id: string; level: string; title: string }[] };
  strategic: { fact: string; inference: string; refs: string[] }[];
  actions: Action[];
  advisory: { needed: boolean; why: string; items: { id: string; level: string; title: string }[] };
  response: { when: string; measures: { name: string; criteria: string }[] };
  decision: { needed: boolean; why: string[]; ceo: string[] };
  weekly: { date: string; items: { priority: number; area: string; title: string }[]; noneReason: string | null } | null;
  quality: { overall: string; sources: { name: string; status: string; lastSuccessKst: string | null; dataVersion: string | null }[];
    problems: string[]; unknowns: string[]; coverage: string };
}

export interface EvidenceRef { kind: "event" | "cve"; id: string; page?: string; title: string; importance?: string; verification?: string; date: string; links: Link[] }
export interface InsightItem {
  key: string; priority: number; area: string; title: string; facts: string[]; evidence: EvidenceRef[]; inference: string;
  structuralRisk: string; businessImpact: string; questions: string[]; targets: string[]; passCriteria: string[];
  evidenceNeeded: string[]; actions: string[]; role: string; deadline: string; scope: string; execDecision: string | null; kpis: string[];
}
export interface Insight {
  date: string; generatedAt: string; windowDays: number; basis: { events: number; kevAdded: number };
  items: InsightItem[]; considered: Record<string, number>; noneReason: string | null; disclaimer: string;
}

export interface ArchiveIndex {
  briefs: { date: string; generatedKst: string; headline: string[]; decision: boolean; actions: number }[];
  insights: { date: string; titles: string[]; noneReason: string | null }[];
  months: string[];
  counts: Record<string, number>;
  retention: { news_days: number; reports_days: number; note: string };
}
export interface ArchiveEvent {
  id: string; title: string; date: string; importance: string; verification: string; korea: boolean; incident: boolean;
  human: boolean; types: string[]; services: string[]; cves: string[]; sources: string[]; articles: number;
}

export const ROLE_NOTE = "담당 역할은 일반적인 조직 기준의 권고이며 회사 조직도에 맞게 조정하세요.";
