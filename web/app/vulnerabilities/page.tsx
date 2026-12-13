"use client";
import { Suspense } from "react";
import VulnTable from "@/components/VulnTable";
import { Loading, PageHeader } from "@/components/ui";
import { useJson, type Summary } from "@/lib/data";

export default function Page() {
  const { data: s } = useJson<Summary>("summary.json");
  return (
    <>
      <PageHeader title="취약점 인텔리전스" en="Vulnerability Intelligence"
        desc={<>Watchlist A·B·C 전체 통합 목록입니다. A: 최근 30일 NVD 공개 + CVSS v3.x/v4.0 ≥ 9.0 · B: 핵심 기술 관련 · C: 실제 악용 확인(KEV 등).
          {s && s.watchlistA.unscored_in_window > 0 && <> 최근 30일 공개 CVE 중 <b className="text-ink">{s.watchlistA.unscored_in_window.toLocaleString("ko-KR")}건</b>은 아직 CVSS가 산정되지 않아 A 편입 여부를 판단할 수 없습니다.</>}</>} />
      <Suspense fallback={<Loading />}><VulnTable /></Suspense>
    </>
  );
}
