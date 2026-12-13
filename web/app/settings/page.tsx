"use client";
import { Card, PageHeader } from "@/components/ui";

export default function Page() {
  return (
    <>
      <PageHeader title="설정" en="Settings"
        desc="이 사이트는 정적 사이트로 배포되어 화면에서 설정을 바꿀 수 없습니다. 기준값은 저장소의 설정 파일로 관리되며, 변경 시 버전과 해시가 평가 이력에 기록됩니다." />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="위험 평가 정책" sub="config/risk_policy.json · CIP-RPM-1.0">
          <ul className="list-disc space-y-1 pl-5 text-sm text-ink-2">
            <li>Watchlist A: 최근 30일 NVD 공개 + CVSS v3.x/v4.0 ≥ 9.0</li>
            <li>Watchlist B: 핵심 기술 매칭 + (CVSS ≥ 7.0 또는 EPSS ≥ 10% 또는 실제 악용)</li>
            <li>Watchlist C: CISA KEV 등재 또는 SSVC Exploitation = active</li>
            <li>Tier 2: EPSS ≥ 10% 또는 SSVC = poc</li>
            <li>EPSS 급등: 전일 대비 +5%p 이상</li>
            <li>P0(Emergency)는 자동 부여하지 않음 — 내부 확인 후 담당자가 판단</li>
          </ul>
        </Card>
        <Card title="핵심 기술 목록" sub="config/core_technologies.json · 40개">
          <p className="text-sm text-ink-2">VPN·방화벽·원격접속·메일·협업·가상화·운영체제·웹서버·DB·개발도구 등 40개 기술을 CPE 패턴과 제품명 규칙으로 정의합니다. 매칭 근거(CPE 또는 제품명)는 CVE 상세 화면에 표시됩니다.</p>
        </Card>
        <Card title="수집 일정" sub=".github/workflows/collect.yml">
          <p className="text-sm text-ink-2">3시간 간격(KST 00:30·03:30·06:30·09:30·12:30·15:30·18:30·21:30) GitHub Actions로 실행됩니다. 예약 실행은 GitHub 사정으로 지연될 수 있습니다.</p>
        </Card>
        <Card title="구성원 보안 안내 조직 정보" sub="브라우저에 저장">
          <p className="text-sm text-ink-2">회사명·담당 조직·연락처·신고 채널은 「구성원 보안 안내」 화면에서 입력합니다. 이 브라우저에만 저장되며 안내문에만 쓰입니다. 백업 파일(JSON)로 다른 브라우저에 옮길 수 있습니다.</p>
        </Card>
        <Card title="화면 테마" sub="브라우저에 저장">
          <p className="text-sm text-ink-2">상단의 「라이트 모드 / 다크 모드」 버튼으로 전환합니다. 선택은 이 브라우저에만 저장됩니다.</p>
        </Card>
      </div>
    </>
  );
}
