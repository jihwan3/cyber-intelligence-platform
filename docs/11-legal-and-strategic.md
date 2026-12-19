# 11. 법령·제도 / SK 전략 인텔리전스

2026-12-19 사용자 요청으로 'Cyber Intelligence Platform with ChatGPT'의 두 메뉴를 이관했다.

## 법령·제도 (`/legal/`)

| 구성 | 데이터 | 갱신 |
|---|---|---|
| 주요 법령 4개의 판본(시행일·법률 번호·공포일·개정 구분) | `cip/collectors/laws.py` → `legal_law_checks` (source_id `legal_laws`) | **매주** 국가법령정보센터 현행 법령 페이지(`https://www.law.go.kr/법령/<약칭>`)에서 자동 확인. API 키 불필요. 기준값과 다르면 '기준일 이후 변경 감지' 표시 |
| 주요 개정·예정 시행 | `config/legal.json` (`milestones`) | 상태는 빌드 때 계산: 시행일 전 '시행 예정', 이후 현행 판본 번호와 대조해 '시행 (현행 판본 확인)' 또는 '원문 확인 필요'. 시행 예정 판본 자체는 공개 페이지로 확인할 수 없음 |
| 법령 요약 문구 | `config/legal.json` (`laws[].summary`) | 수동 |
| 제도·인증 11개 | `config/legal.json` (`programs`) | 수동 |
| 기관 자료실 | `cip/collectors/legal.py` → `legal_documents` 테이블 | 3시간마다 수집 (source_id `legal`) |

- 수집 대상: KISA 안내서 게시판, 개인정보보호위원회 안내서·가이드라인 게시판, 금융보안원 자료마당 › 가이드(POST JSON 목록 API).
- 저장 항목: 제목·게시일·원문 링크만 저장한다. 본문, 첨부, 요약은 저장하지 않는다.
  - 원본 사이트의 'AI 요약'은 0원 운영(LLM 미사용) 결정에 따라 이관하지 않았다.
- 게시판 하나가 실패하면 실제 오류를 기록하고 나머지 게시판은 계속 수집한다(run status `partial`). 화면에는 게시판별 `수집 실패`와 오류 원문을 표시한다.
- 게시판 구조가 바뀌어 행을 인식하지 못하면 0건으로 처리하지 않고 오류(`BoardError`)로 기록한다.
- 처음 수집할 때는 게시판 전체(`max_pages`)를 읽는다. 저장된 문서가 생긴 뒤에는 앞쪽 `incremental_pages` 페이지만 읽는다.
- 2026-12-19 로컬 확인 결과:
  - KISA 70건, 개인정보보호위원회 86건을 수집했다.
  - 금융보안원은 연결이 끊기는 응답(RemoteDisconnected)을 보냈고, curl로 접속해도 같았다. 그래서 수집 실패로 표시된다.

## SK 전략 인텔리전스 (`/strategic/`)

- `cip/collectors/strategic.py`(source_id `strategic`)가 **매주** 원본 페이지를 가져와 `const strategicReports=[...]` 데이터를 그대로 읽습니다.
  - 회차별(발행일 기준)로 `strategic_reports` 테이블에 보관합니다. 원본에서 사라진 회차도 여기서는 지우지 않습니다.
  - 같은 회차를 원본이 고치면 내용을 갱신하고 `revised_at`을 기록합니다.
  - 이 플랫폼은 분석 문장을 생성하거나 수정하지 않습니다(LLM 미사용, 0원 운영 유지).
- 화면의 '발행 회차' 드롭다운과 '이전 회차 / 다음 회차' 버튼으로 보관된 모든 회차를 볼 수 있습니다. `?v=YYYY-MM-DD`로 특정 회차에 링크할 수 있습니다.
- 최초 회차 VOL.001(2026-12-12)은 `config/strategic.json`의 `seed`로 저장소에 포함합니다. 원본 데이터와 정렬 기준 SHA-256이 같은지 확인했습니다.
- **원본 접근:** 원본은 Vercel Deployment Protection(로그인)으로 보호됩니다.
  - 자동 수집에는 Vercel의 'Protection Bypass for Automation' 비밀값이 필요하며, GitHub Actions secret `VERCEL_AUTOMATION_BYPASS_SECRET`으로 전달합니다.
  - 비밀값은 원본 호스트에만 `x-vercel-protection-bypass` 헤더로 보내고, 다른 호스트로 리디렉션되면 제거합니다. 로그에는 남기지 않습니다.
  - 비밀값이 없으면 실행을 `skipped`(not configured)로 한 주에 한 번 기록합니다. 시스템 상태에는 '미설정'으로 표시되며 전체 상태 판정에서는 제외됩니다.
- 원본이 새 회차를 발행하지 않은 주에는 새 회차가 생기지 않습니다.

## 주간 실행 규칙 (`cip/weekly.py`)

- 한 주는 토요일 22:00 KST에 바뀝니다(원본 발행 토요일 21:00 KST + 1시간).
- 3시간 주기 실행 중, 그 주에 아직 성공하지 않은 주간 소스만 실행합니다. 실패하면 다음 3시간 주기에 다시 시도합니다.
- 수동 실행(`workflow_dispatch`)에서 mode를 `full`로 주면 주간 소스도 바로 실행합니다.
- 시스템 상태는 주간 소스에 7일+1일 유예 기준을 적용합니다.
