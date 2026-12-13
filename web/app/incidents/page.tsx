import Planned from "@/components/Planned";

export default function Page() {
  return <Planned title="침해사고 인텔리전스" en="Incident Intelligence" phase="Phase 5"
    what="국내외 보안 매체 10곳의 RSS를 수집해 침해사고·랜섬웨어·공급망 공격 기사를 중복 제거·분류하고, 관련 CVE와 연결합니다."
    sources={["보안뉴스 · 데일리시큐 · BleepingComputer · The Hacker News · SecurityWeek · The Record · Dark Reading 등"]} />;
}
