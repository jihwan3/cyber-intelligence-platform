import Planned from "@/components/Planned";

export default function Page() {
  return <Planned title="구성원 대상 위협" en="Human Threat Intelligence" phase="Phase 5"
    what="피싱·스미싱·사칭 등 구성원을 노리는 위협 동향을 수집합니다. 악성 URL은 무력화(Defang)하여 표시하며, 피싱 캠페인 생성 기능은 만들지 않습니다."
    sources={["OpenPhish · PhishTank(검토) · 보안 매체 피싱 기사"]} />;
}
