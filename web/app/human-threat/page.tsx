import EventList from "@/components/EventList";
import { PageHeader } from "@/components/ui";

export default function Page() {
  return (
    <>
      <PageHeader title="구성원 대상 위협" en="Human Threat Intelligence"
        desc="임직원을 노리는 피싱·스미싱·메신저 계정 탈취·딥페이크·악성 앱 등 사회공학 공격 보도와 관계기관 주의 권고를 캠페인 단위로 묶어 보여줍니다(최근 30일). 교육·공지 소재 검토용이며, 공격 재현 기능은 제공하지 않습니다." />
      <EventList file="human.json" kind="human" />
    </>
  );
}