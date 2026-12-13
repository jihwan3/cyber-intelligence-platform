import EventList from "@/components/EventList";
import { PageHeader } from "@/components/ui";

export default function Page() {
  return (
    <>
      <PageHeader title="침해사고 인텔리전스" en="Incident Intelligence"
        desc="국내외 보안 매체·관계기관·보안 연구기관 피드에서 침해사고·랜섬웨어·데이터 유출·공급망 공격 보도를 모아, 같은 사건을 다룬 기사를 하나로 묶어 보여줍니다(최근 30일). 공격자 주장, 기업 발표, 기관 확인, 연구기관 분석을 구분해 표시합니다." />
      <EventList file="incidents.json" kind="incident" />
    </>
  );
}