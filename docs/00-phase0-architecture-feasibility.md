# Phase 0 — 요구사항 분석 · 아키텍처 · 타당성 검토

작성일: 2026-12-13 (KST) · 대상: CIP Master Development Prompt v2.0 §36 항목 1~10
모든 "검증 결과"는 2026-12-13 03:30 UTC 전후 실제 호출 결과이며, 추정치는 "추정"으로 표시한다.

---

## 1. 요구사항 이해 및 핵심 기능 정리

CIP의 본질은 **"AI가 검색·추론하지 않는 수집 엔진 + 품질 게이트 + 해석 레이어"** 이다. 기존 실패 10가지(§03)는 모두 *수집 단계가 없거나, 실패가 보이지 않는* 문제이므로 우선순위는 다음과 같다.

| 우선순위 | 기능 묶음 | 근거 |
|---|---|---|
| 1 | NVD·EPSS·KEV 수집, 전수 페이지네이션, 검증, 이력 | 실패 원인 1~7 직접 해결 |
| 2 | System Health (수집 성공 ≠ 실행 완료) | 실패 원인 7 "실패해도 정상 완료" |
| 3 | 3중 Watchlist + 설명 가능한 위험 순위 + 변화 탐지 | 의사결정의 핵심 |
| 4 | 3시간 자동화, 증분·누락 복구 | 실패 원인 9 |
| 5 | Web UI (Dashboard 등 14개 메뉴) | 데이터 검증 이후 |
| 6 | 침해사고·Human Threat·구성원 안내문 | 실패 원인 10 |
| 7 | CIB 일일 브리핑, Management Insight | 상위 데이터에 의존 |
| 8 | AI 해석, LinkedIn, 장기 통계 | 선택 기능 |

불변 규칙(구현에 반영됨): 미수집을 0으로 표시하지 않음 · 미확인은 `null`/"미확인" · 실제 오류 원문만 기록 · 불완전 데이터가 정상 데이터를 덮어쓰지 않음 · 내부 자산 추정 금지 · 자동 발송/게시 금지.

## 2. 추천 시스템 아키텍처

```text
GitHub Actions (cron 3h, concurrency=1)
  └─ python -m cip collect          ← 표준 라이브러리만 사용 (외부 의존성 0)
       ├─ KEV  collector  (GitHub raw → cisa.gov 공식 대체경로)
       ├─ NVD  collector  (full: 일 1회 31일 창 전수 / incremental: lastMod + 2h 중첩)
       └─ EPSS collector  (current.csv.gz → 전일 파일 백필 → FIRST API 대체경로)
            ↓ 소스별 격리 · 페이지 단위 트랜잭션 · 커서는 완전 성공 시에만 전진
  SQLite (data/cip.db)  ── raw 보존(zlib) · 이력 · collection_runs/errors
            ↓
  python -m cip export → data/export/*.json  (원자적 교체)
            ↓
  정적 웹 UI (Phase 4: Next.js static export) → GitHub Pages / Cloudflare Pages
```

설계 판단:
- **서버 없는 구조(Static + Batch)**: 상시 백엔드가 없으므로 공격면·비용·장애점이 최소. 관리자 기능(수동 재수집)은 GitHub `workflow_dispatch`로 대체 → 웹에 관리자 API가 존재하지 않음.
- **SQLite → PostgreSQL 이식 가능 스키마**: 초기에는 단일 파일, 규모·동시성 필요 시 Supabase/Postgres로 이전.
- 마이크로서비스·큐·컨테이너 미사용 (§26.2 "가장 단순하고 안정적인 구성").

## 3. 기술 스택 및 근거

| 영역 | 선택 | 근거 |
|---|---|---|
| 수집·분석 | Python 3.12, **표준 라이브러리만** | 공급망 위험 0, lockfile 불필요, 어디서나 실행 |
| 저장소 | SQLite (WAL) | 무료, 파일 1개, 트랜잭션, Postgres 이식 가능 |
| 스케줄러 | GitHub Actions cron | 무료, Secrets 관리, 수동 실행 지원 |
| 프론트엔드 | Next.js + TypeScript + Tailwind (static export), Recharts | 요구사항 권고안, 정적 배포 가능 |
| 호스팅 | GitHub Pages 또는 Cloudflare Pages | 무료, HTTPS 기본 |
| 테스트 | unittest(표준) → 이후 Playwright(UI) | 의존성 없이 CI 실행 |
| AI | 선택 (기본 비활성) | §28: AI 없이 전 기능 동작 |

## 4. 무료 운영 가능성 (추정 포함)

| 항목 | 산정 | 무료 한도 | 판정 |
|---|---|---|---|
| Actions 실행 시간 | full 1회 ≈ 3분(NVD 11페이지×6.5s + EPSS 2회), incremental ≈ 1분, 런너 기동 포함 회당 ~2~4분 × 8회 × 30일 ≈ **500~1,000분/월 (추정)** | Public repo 무제한 / Private 2,000분 | 가능 |
| DB 크기 | 실측 **142 MB** (CVE 21,115건, raw 26MB, EPSS 3일분 85만 행) | — | 저장 방식 결정 필요 (아래) |
| DB 증가 | NVD 월 ~2만 건 신규 → 월 ~8~10MB (추정), 비추적 CVE 정리 시 정체 | — | Phase 2에서 보존정책 |
| EPSS raw | 일 3MB, 7일 보존 = 21MB | — | 가능 |
| NVD API | 키 없음 5 req/30s, 키 있음 50 req/30s | 무료 | 키 발급 권장 |
| 호스팅 트래픽 | 정적 JSON 수 MB | Pages 100GB/월 | 가능 |
| AI API | 미사용 | — | 월 0원 |

**결정 필요 — DB 지속 저장 위치** (비용·공개범위 관련이므로 사용자 승인 사항):
- (A) GitHub Release asset/별도 data 브랜치에 DB 압축본 저장: 계정 추가 없음. 단 Git에 대용량 바이너리 누적 금지 → 브랜치 강제 덮어쓰기 필요.
- (B) Supabase Free(Postgres 500MB): 관계형 DB, 7일 미사용 시 일시중지(3시간 주기라 해당 없음).
- (C) Cloudflare R2 Free(10GB) 객체 저장: 신용카드 등록 필요.
- 권고: **초기 (A)**, 사용자 수·쿼리 요구 증가 시 (B). → **2026-12-13 사용자 결정: A**

**GitHub Actions 한계(시스템 한계로 명시)**: cron은 정시 보장이 없고 부하 시 수~수십 분 지연·드물게 누락된다. 대응: `concurrency`로 중복 방지, 다음 실행이 커서 기준으로 누락 기간을 자동 재조회(최대 120일), System Health가 `Delayed`로 표시, 필요 시 외부 무료 cron(cron-job.org 등)에서 `workflow_dispatch` 호출로 보완.

## 5. 데이터 소스별 실제 접근 검증 결과 (2026-12-13)

| 소스 | 결과 | 관찰 내용 |
|---|---|---|
| NVD CVE API 2.0 | ✅ 200 | 전체 445,681건. 최근 30일 공개 **21,115건**(전수 11페이지 수집 성공). 신규 필드 `ssvcV203`(CISA SSVC), `affected`(CNA 영향 버전) 확인 |
| NVD 서버측 심각도 필터 | ⚠️ 신뢰 불가 | `cvssV3Severity=CRITICAL` → 54건, `cvssV4Severity=CRITICAL` → **0건**. 동일 기간 로컬 필터 결과 v3≥9.0 1,193건 / v4≥9.0 680건 → **로컬 필터링 채택** |
| FIRST EPSS CSV | ✅ 200 | 425,994행, model v2026.06.15, score_date 2026-12-12. 일자별 파일(`epss_scores-YYYY-MM-DD.csv.gz`) 백필 성공 |
| FIRST EPSS API | ✅ 200 | 대체 경로로 사용 |
| CISA KEV (GitHub raw) | ✅ 200 | catalogVersion 2026.12.11, 1,826건. 신규 필드 `forensicTriage` 확인(보존 처리) |
| CISA KEV (cisa.gov feed) | ✅ 200 | 동일 버전 — 공식 대체 경로 |
| KrebsOnSecurity | ✅ RSS | 최신 2026-12-11 |
| The Hacker News | ✅ RSS(feedburner) | |
| BleepingComputer | ✅ RSS | |
| Dark Reading | ✅ RSS | |
| SecurityWeek | ✅ RSS | |
| VICE Motherboard | ❌ 404 | 공식 RSS 경로 확인 실패 → "접근 불가/피드 없음"으로 분류, 대체 경로 조사 필요 |
| ZDNET Security | ✅ Atom | |
| Threatpost | ⚠️ **발행 중단** | 피드는 응답하나 최신 글 **2022-08-31** → "발행 중단"으로 표시해야 함 |
| CyberScoop | ✅ RSS | |
| WIRED Security | ✅ RSS | 최신 2026-12-12 |
| KISA 보호나라 보안공지 RSS | ✅ 200 | `boho.or.kr/kr/rss.do?bbsId=B0000133`, 최신 2026-12-12 |
| KrCERT KNVD RSS(추정 경로) | ❌ 404 | 올바른 경로 재조사 필요 |
| MSRC Security Update Guide RSS | ✅ 200 | |
| Microsoft Security Blog / Cisco Talos | ✅ RSS | |
| OpenPhish (community feed) | ✅ 200 | 무료 피드는 URL 목록만, 상업적 이용 제한 → 라이선스 확인 필요 |
| PhishTank | ✅ 200 | 이용 약관·API 키 정책 확인 필요 |
| URLhaus `downloads/json_recent` / `csv_recent` | ❌ **410 Gone** | 공개 다운로드 경로 폐지 확인. 신규 API(인증키 필요 여부)는 재검증 필요. 악성코드 유포 URL이므로 피싱 데이터와 분리 |
| URLhaus API, CERT-EU RSS | ❌ TLS 검증 실패 | 이 개발 PC에서 "self-signed certificate in chain" — 로컬 네트워크(프록시/TLS 검사) 영향 가능성. **검증을 끄지 않음.** GitHub Actions 환경에서 재검증 필요 |

## 6. 데이터베이스 구조

Phase 1 구현(실제 테이블): `intelligence_sources`, `collection_runs`, `collection_errors`, `source_state`, `run_lock`, `vulnerabilities`, `cvss_scores`, `cvss_changes`, `cve_raw`, `kev_catalog`, `kev_snapshots`, `epss_scores`, `epss_releases`, `epss_history`, `schema_migrations`. 상세는 [cip/db.py](../cip/db.py).

§27 논리 모델 대응(이후 Phase): `vulnerability_products`/`vulnerability_advisories`(P2·P5), `watchlist_memberships`·`risk_assessments`·`vulnerability_snapshots`(P2), `security_incidents`·`incident_updates`·`threat_campaigns`·`threat_indicators`(P5), `security_advisories`·`advisory_versions`·`threat_alerts`(P4·P6), `executive_briefs`·`management_insights`(P7), `user_settings`(P4). `system_health`는 테이블 대신 `collection_runs`에서 계산(중복 상태 저장 방지). `source_references`는 각 레코드의 `references_json`/`source_url`로 시작, P5에서 정규화.

## 7. 웹사이트 메뉴 및 화면 구성 (Phase 4 설계안)

사이드바 그룹:
- **Overview**: Dashboard · Threat Alert Center
- **Vulnerabilities**: Vulnerability Intelligence(A) · Core Technology Watchlist(B) · Active Exploitation(C) · CVE 상세
- **Threats & Incidents**: Incident Intelligence · Human Threat Intelligence
- **Response**: Employee Security Advisory · Executive Brief(CIB) · Management Insight
- **Knowledge**: Intelligence Archive · Threat Analytics
- **Operations**: System Health · Settings

상단 바: 전체 상태 배지(Healthy/Delayed/Degraded/Failed/Unknown, 텍스트+아이콘), 마지막 갱신(KST), 다음 예정 갱신, 통합 검색. 모든 KPI 카드는 `data/export/*.json`의 실제 값 또는 "미수집"만 표시.

## 8. 단계별 구현 계획

| Phase | 상태 (2026-12-13) |
|---|---|
| 0 Architecture & Feasibility | ✅ 본 문서 |
| 1 Data Collection Engine (NVD/EPSS/KEV) | ✅ 구현·실데이터 검증 (docs/03-test-results.md) |
| 2 Risk Intelligence Engine | ✅ 구현·실데이터 검증 (CIP-RPM 1.0, docs/04-risk-model.md) |
| 3 Automated Ops & System Health | 🟡 일부 — GitHub Actions 3시간 주기 운영·Release 저장·Pages 배포 검증(2026-12-13), **7일 연속 운영 미검증** |
| 4 Web Dashboard | 🟡 1차 구현 — 대시보드·경보·취약점 A/B/C·CVE 상세·System Health·설정 화면을 실데이터로 연결, 나머지 메뉴는 「준비 중(Phase N)」으로 표시. GitHub Pages 배포 검증 (docs/06-web-ui.md) |
| 5 Incident & Human Threat | 🟡 1차 구현 — 피드 17개 수집·매체 상태 판정·규칙 기반 분류·사건 통합·웹 화면. 피해 규모 등 세부 필드와 피싱 URL 피드는 미구현 (docs/07-incident-human-threat.md) |
| 6 Employee Security Advisory | 🟡 1차 구현 — 안내 후보·등급 제안, 9가지 안내문 생성·편집·복사·버전·검토 상태(브라우저 저장). PDF·이미지 카드 내보내기 미구현 (docs/08-employee-advisory.md) |
| 7 Executive Intelligence (CIB) | 🟡 1차 구현 — 일일 브리핑 12개 섹션(06:30 KST 이후 첫 실행에서 발행), 관리 과제(근거 부족 시 미생성), 아카이브 검색. 정시 발행률은 운영 기록 확보 후 평가 (docs/09-executive-intelligence.md) |
| 8 Advanced | 🟡 일부 구현 — 장기 통계(Threat Analytics) 구현. AI 심층 분석·LinkedIn 초안은 0원 운영 유지 결정(2026-12-13)으로 미구현, 고급 위험 평가·설정 고도화 미구현 (docs/10-threat-analytics.md) |

## 9. 개발 완료 검수 기준

§33을 그대로 채택하고 Phase별로 [docs/03-test-results.md](03-test-results.md)에 증적을 남긴다. 7일 연속 운영 검증은 실제 운영 기록(collection_runs 56회 이상)이 쌓인 뒤에만 완료 처리한다.

## 10. 주요 기술적 위험 및 해결 방안

| 위험 | 영향 | 대응 |
|---|---|---|
| NVD 서버측 필터 부정확 (실측) | Critical 대량 누락 | 전수 수집 후 로컬 필터 (구현 완료) |
| NVD 처리 지연(“Awaiting Analysis”) · CVSS 미평가 | 순위 왜곡 | CNA 점수 포함 합집합, 미평가는 별도 집계(`unscored_in_window`, 실측 2,927건) |
| NVD 공개일 ≠ CVE.org 최초 공개일 | 30일 창 오차 | `cve_published` 컬럼 확보, CVE.org 연동은 P2 |
| Actions cron 지연·누락 | 3시간 목표 미달 | 커서 기반 자동 복구, Delayed 표시, 외부 트리거 보완 |
| DB 파일 증가 · 저장 위치 | 무료 한도 | 보존정책(P2), 저장 방식 사용자 결정 |
| 피드 종료/경로 변경 (Threatpost, URLhaus, Motherboard 실측) | 조용한 누락 | 소스별 "발행 중단/접근 불가/오류" 상태 구분 (P5) |
| 외부 HTML/텍스트의 Prompt Injection | AI 오염 | AI 입력은 구조화 필드만, 원문은 데이터로 격리 (P8) |
| TLS 검사 환경 | 일부 소스 실패 | 검증 비활성화 금지, 실행 환경 분리 |
