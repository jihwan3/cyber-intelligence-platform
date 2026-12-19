# 12. 정보보호 판례·정책 (`/privacy-law/`)

한국·미국·EU·일본 등의 정보보호·개인정보 관련 판결·재판, 제재·처분, 정책·입법 소식을 매일 모아 보여 주는 메뉴입니다.

## 수집 (`privacy_watch`, 3시간마다)

- 수집기: `cip/collectors/privacy_watch.py`. 설정: `config/privacy_watch.json`. 테이블: `priv_sources`, `priv_items` (migration 10).
- 저장 항목: 제목, 발행일, 원문 링크뿐입니다. 기사 본문은 열지 않고 저장하지 않습니다.
- 출처 20곳:
  - 한국: 대법원 판결 소식, 금융감독원 보도자료, 법률신문, 보안뉴스, 데일리시큐, 디지털데일리, 지디넷코리아, 연합뉴스·뉴시스 사회, 태평양·지평·세종.
  - 미국: 연방대법원 Slip Opinions, CourtListener 판결 검색 피드(개인정보 관련 검색어), DOJ, SEC.
  - EU: EDPB 뉴스.
  - 일본: 개인정보보호위원회(PPC) 보도발표.
  - 국제: IAPP 뉴스, Data Protection Report.
  - 개인정보보호위원회·KISA 게시판은 법령·제도 수집기(`legal`) 결과를 다시 요청하지 않고 그대로 함께 보여 줍니다.
- 출처별 필터(`filter`):
  - `all`: 주제 전문 출처는 전부 수집합니다.
  - `privacy`: 제목에 정보보호·개인정보 용어가 있어야 합니다.
  - `privacy_legal`: 위 용어와 법·제재·재판 용어가 함께 있어야 합니다(일반 보안·종합 매체).
- 국가·분류(판결·재판 / 제재·처분 / 정책·입법 / 사고·유출)는 제목 키워드 규칙으로 정합니다. 사이트를 만들 때 다시 분류하므로 규칙을 바꾸면 저장된 항목에도 반영됩니다. 제목에 외국 표현이 있으면 출처 기본값보다 우선합니다.
- 수집하지 않는 출처 21곳과 사유는 `excluded_sources`에 적고 화면에도 보여 줍니다. robots.txt 금지(헌법재판소, GDPRhub), 스크립트 전용 화면, 로그인 필요(PACER), 자동 접속 거부(FTC 404, 율촌 403) 등입니다. 우회하지 않습니다.
- GitHub Actions 실행 환경에서의 접근은 2026-12-20 임시 워크플로로 확인했습니다. Data Protection Report는 Actions에서는 200이지만 일부 네트워크에서는 403을 반환합니다. 실패하면 해당 출처만 실패로 표시됩니다.

## 화면

- 날짜(KST)별 회차로 보여 주며, 최근 30일을 보관합니다. 발행일 드롭다운과 이전·다음 버튼으로 지난 날짜를 봅니다.
- 국가 카드를 누르거나 국가·분류 필터로 항목을 좁힐 수 있습니다.
- 해외 항목에는 Google 번역으로 여는 '한국어로 보기' 링크가 붙습니다(`translate.google.com/translate?sl=auto&tl=ko&u=…`). 번역은 독자가 링크를 열 때 Google이 처리하며, 플랫폼은 원문을 가져오지 않습니다.
- 분석 노트에 한국어 제목(`translations`)이 있으면, 해당 항목이 나오는 모든 날짜에 한국어 제목을 함께 보여 줍니다.

## 일일 분석 (`config/privacy_analysis/<YYYY-MM-DD>.json`)

- Claude가 쓰는 분석입니다. 사용자의 PC에 있는 Claude 데스크톱 앱 예약 작업이 매일 아침 전날(KST) 수집분을 읽고 작성한 뒤 커밋·푸시합니다. 유료 API는 호출하지 않습니다.
- PC가 꺼져 있거나 앱이 실행 중이 아니면 그날 분석은 작성되지 않습니다. 화면에는 '분석이 작성되지 않았습니다'라고 표시되고 수집 목록은 그대로 보입니다.
- 스키마:
  - `date`, `period`, `author`, `writtenKst`, `method`, `limits[]`, `headline`.
  - `regions[]`: `{key: KR|US|EU|JP|OTHER, title, summary?, points[{text, evidence[url]}]}`.
  - `insights[]`: `top`(Top Management), `ciso`(CISO/CPO) 순서.
  - `translations[]`: `{url, ko, summary?}`.
- 근거 URL은 사이트를 만들 때 수집 항목과 맞춰 출처명·날짜로 표시됩니다. `tests/test_privacy_watch.py`가 스키마를 검사합니다.
- 작성 원칙:
  - 제목에 없는 사실(처분 사유, 금액 근거, 피해 규모)은 추정하지 않습니다.
  - 회사 내부 시스템 보유·피해·조치 여부를 단정하지 않습니다.
  - 시사점은 확인할 점검 항목으로 씁니다.
