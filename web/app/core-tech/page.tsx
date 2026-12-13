"use client";
import { Suspense } from "react";
import VulnTable from "@/components/VulnTable";
import { Loading, PageHeader } from "@/components/ui";

export default function Page() {
  return (
    <>
      <PageHeader title="핵심 기술 Watchlist" en="Core Technology Watchlist"
        desc="40개 핵심 기술(VPN·방화벽·원격접속·메일·가상화·운영체제 등)과 CPE 또는 제품명으로 매칭된 취약점 중 CVSS ≥ 7.0, EPSS ≥ 10% 또는 실제 악용이 확인된 항목입니다. 기술 필터로 좁혀볼 수 있습니다. 매칭은 공개 데이터 기준이며 귀사 보유 여부를 의미하지 않습니다." />
      <Suspense fallback={<Loading />}><VulnTable watchlist="B" /></Suspense>
    </>
  );
}
