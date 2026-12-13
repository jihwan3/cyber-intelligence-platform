# 테스트 결과 및 미해결 문제 (2026-12-13)

## 1. 자동 테스트
`python -m unittest discover -s tests -t .` → **40 tests OK** (네트워크 미사용, 테스트 더블).

§34 필수 장애 테스트 대응:
| # | 시나리오 | 테스트 | 결과 |
|---|---|---|---|
| 1 | NVD 접속 실패 | `test_connection_refused`, `test_total_failure_keeps_existing_data` | ✅ 기존 데이터 유지 |
| 2 | EPSS 미제공 | `test_truncated_file_refused`, `test_corrupt_gzip_falls_back_to_api_partial` | ✅ |
| 3 | KEV 다운로드 실패 | `test_primary_down_uses_official_fallback`, `test_both_down_fails_and_keeps_data` | ✅ |
| 4 | Rate Limit 초과 | `test_rate_limit_then_success` (Retry-After 준수) | ✅ |
| 5 | Timeout | `test_timeout_exhausts_and_reports_real_error` (상태코드 임의 생성 없음) | ✅ |
| 6 | 잘못된 JSON·스키마 | `test_invalid_schema_rejected`, `test_malformed_json_page`, `test_count_mismatch_rejected` | ✅ |
| 7 | 중복 CVE | `test_full_pagination_and_dedup` | ✅ 중복 집계 + 커버리지 갭 탐지 |
| 8 | 일부 페이지만 수집 | `test_partial_pages_do_not_advance_cursor` | ✅ `partial`, 커서 유지 |
| 9 | 데이터 기준일 지연 | EPSS score_date 2일 초과 → Delayed (`health.py`) | 🟡 로직 구현, 전용 테스트 미작성 |
| 10 | 예약 실행 누락 | `test_delayed_when_schedule_missed` | ✅ |
| 11 | 중복 예약 실행 | `test_concurrent_run_blocked` + 실환경 동시 실행(아래) | ✅ |
| 12 | DB 저장 실패 | `test_db_write_failure_rolls_back` | ✅ 페이지 단위 롤백 |
| 13 | 악성 HTML | `test_unsafe_or_wrong_documents_refused`, `test_text_cleaning_defang_and_truncation` | ✅ ENTITY·HTML 문서 거부, 태그 제거, URL 무력화 |
| 14 | 비정상 외부 URL | `test_rejects_*` (SSRF·스킴·포트·인증정보) | ✅ |
| 15 | AI 분석 실패 | — | ⏳ Phase 8 |
| 16 | 전일 비교 데이터 없음 | `test_backfill_missing_marks_note_not_failure`, `test_watchlist_partial_flag_and_unknown_delta` | ✅ 변화량 "미확인"(null) |
| 17 | 뉴스 발행 중단 | `test_partial_failure_stale_and_discontinued` + 실측(Threatpost·Motherboard → 「발행 중단 추정」) | ✅ |
| 18 | 피싱 소스 장애 | 매체 단위 격리 `test_partial_failure_stale_and_discontinued`(404 → 실제 상태코드 기록, 나머지 계속) | 🟡 피싱 URL 피드는 미연동(docs/07 §5) |

## 2. 실데이터 검증 (실제 API 호출)

**최초 실행 (full)** — 2026-12-13 03:37 UTC
```
[kev]  success  expected=1826  validated=1826  catalogVersion=2026.12.11
[nvd]  success  expected=21115 validated=21115 dup=0 rejected=0  requests=11 (full, 31일 창)
[epss] success  expected=425994 score_date=2026-12-12, 전일(2026-12-11, 425,631행) 백필
```
**두 번째 실행 (auto→incremental)**
```
[kev]  no_change  (catalogVersion 동일)
[nvd]  success    lastModified 창 71건: unchanged=67, out_of_scope=4
[epss] no_change  (score_date 동일 — 실패로 처리하지 않음)
OVERALL: Healthy
```
**동시 실행 2개**: 1개 정상 실행, 1개 `SKIPPED: lock 'collect' held ...` → `collection_runs`에 `skipped` 기록.

**Watchlist A 통합 결과** (`data/export/watchlist_a.json`)
| 항목 | 값 |
|---|---|
| 최근 30일 CVSS v3/v4 ≥ 9.0 (CVE 단위 중복 제거) | **1,612건**, coverage=complete |
| 대표 버전 분포 | v4.0 778 / v3.1 828 / v3.0 6 |
| 버전별(중복 포함) | v3.x≥9.0 1,193 / v4.0≥9.0 680 |
| 참고: NVD 서버 필터 결과 | v3 CRITICAL 54 / v4 CRITICAL 0 → 서버 필터 사용 시 97% 누락 |
| KEV 등재 | 19건 (NVD `cisaExploitAdd` 표식과 KEV 테이블 불일치 0건) |
| EPSS 보유 / 전일 대비 변화량 계산 가능 | 1,594 / 1,546 (나머지는 신규 CVE로 "미확인") |
| CVSS 미평가(v3/v4 점수 없음) | 2,927건 — 별도 상태로 집계 |
| CISA SSVC exploitation=active (30일 창) | 32건 — Active Exploitation(C) 후보 소스로 활용 예정 |
| DB 크기 | 142.4 MB (raw zlib 25.7MB, 본문 38.3MB, EPSS 3일분 85만 행) |

## 3. Phase 2 — Risk Intelligence Engine (2026-12-13)

자동 테스트: 전체 **65 tests OK** (Phase 2 신규 25개: `tests/test_risk.py`).

| 검수 항목(§33 위험 평가) | 증적 | 결과 |
|---|---|---|
| 동일 입력 → 동일 순위 | `test_deterministic_under_shuffle`, `test_first_run_has_unknown_changes_then_real_changes`; 실데이터 2회 연속 평가 `input_hash=e155cdce01eb` 동일, 변화 0건 | ✅ |
| 실제 악용 우선 평가 | `test_exploitation_outranks_cvss` (KEV CVSS 7.0이 비악용 CVSS 10.0보다 상위) | ✅ |
| A/B/C 분류 | `ClassifyTests`, `WatchlistBTests`, `test_kev_without_nvd_record_still_ranked` | ✅ |
| EPSS 변화량 계산 | `test_epss_surge_reason`, 실데이터 급등 2건 | ✅ |
| 신규·변경 탐지 | `test_change_types`, KEV 신규 등재 → `new_kev`/`rank_up`/`watchlist_enter_C` | ✅ |
| 미확인 처리 | `test_missing_epss_and_cvss_are_unknown_not_zero`, 기준 없을 때 변화량 `null` | ✅ |
| P0 자동 지정 금지 | `test_plain_critical_tier3_p2_and_never_p0` | ✅ |
| 입력 품질 저하 표시 | `test_degraded_inputs_are_flagged` | ✅ |
| 보존 정책 | `test_retention_prunes_only_untracked_low_cvss`, `test_snapshot_retention_keeps_last_per_day`, `test_weekly_thinning_after_daily_window` | ✅ |
| 저장 전 축소 거부 | `test_refuses_shrunk_append_only_table` | ✅ |

**실데이터 결과** (`data/export/risk_ranking.json`)
| 항목 | 값 |
|---|---|
| 위험 모집단 (A∪B∪C, CVE 단위) | 4,877 |
| A / B / C | 1,612 / 2,183 / 1,826 |
| Tier 1 / 2 / 3 | 1,826 / 308 / 2,743 |
| P1 / P2 (P0 자동 지정 0) | 2,017 / 2,860 |
| NVD hasKev vs KEV 카탈로그 | 1,826 = 1,826 (KEV 1,793건 신규 상세 수집) |
| EPSS 전일 대비 급등(≥ +5%p) | 2 |
| Top 1~3 | CVE-2024-3400 (PAN-OS), CVE-2023-22527 (Confluence), CVE-2023-35082 (Ivanti EPMM) — 모두 KEV·랜섬웨어·EPSS 0.99999 |

**실데이터에서 발견·수정한 문제**
- 핵심기술 패턴 `ivanti:endpoint_manager*`가 Ivanti EPMM(모바일 관리)을 "네트워크 관리"로 오분류 → 패턴 수정(tech v2026-12-13.2), 회귀 테스트 추가. 재평가에서 `watchlist_exit_B (still tracked)` 변화로 정상 기록됨.
- 변화 테이블에 `unchanged` 행이 실행마다 약 1만 건 저장되어 연 2,800만 행 증가가 예상됨 → 저장 제외(14,631행 정리). 이전 스냅샷 설명문 압축(250B → 96B/행), 90일 이후 주별 보관.

## 3-1. Phase 5 — 침해사고·구성원 대상 위협 (2026-12-13)

자동 테스트: `python -m unittest discover -s tests -t .` → **84 tests OK** (뉴스 13개, peer 주소 재검증 2개 추가).

실데이터(실제 피드 17개 호출):

| 항목 | 결과 |
|---|---|
| 첫 수집 | 17개 피드 모두 응답, 기사 330건 수집(400일 보존 기간 밖 20건 제외 → 310건 저장) |
| 매체 상태 | 정상 15 · 발행 중단 추정 2 (Motherboard 최신 2025-04-28, Threatpost 최신 2022-08-31) |
| 재수집 | 같은 피드로 다시 실행 → `no_change`, 기록 0건, 이벤트 재계산 0건 |
| 분류 | 침해사고·구성원 대상 유형이 붙은 기사 142건, CVE 언급 21건 |
| 사건 통합 | 이벤트 128개(침해사고 123 · 구성원 대상 10, 일부는 양쪽에 해당). 화면에는 최근 30일분 침해사고 118 · 구성원 대상 10. 예: NemesIIS 관련 6건(3개 매체) → 1개, GitHub 침해 3건(3개 매체) → 1개 |
| 발견·수정한 오탐 | ① 다른 제품의 「Under Active Exploitation」 기사 2건이 한 사건으로 묶임 → 공통 공격 어휘를 불용어로 처리 ② 「조사기관」 속 「사기」가 사회공학으로 분류됨 → 국문 키워드 구체화. 둘 다 회귀 테스트 추가 |

## 3-2. Phase 6 — 구성원 보안 안내 (2026-12-13)

자동 테스트: **99 tests OK** (`tests/test_analytics.py` 5개 추가: 주·CPE 계산, NVD 수집 범위와 이전 기간 제외, CVE당 제조사 1회 집계, KEV 월 연속성·제외 항목, 수집 이전 주 표시, 데이터 없음 처리). 이전: 94 tests OK (`tests/test_executive.py` 5개 추가: 06:30 KST 기준, 관리 과제 근거 조건, 템플릿 필수 항목, 하루 1회·발행본 불변, 데이터 없을 때 임의 생성 금지). 이전: 89 tests OK (`tests/test_advisory.py` 5개 추가: 등급 규칙, 긴급 경보 자동 부여 금지, 템플릿 선택, 18개 유형 매핑·필수 항목, 템플릿 내 임의 연락처 부재).

실데이터: 최근 30일 이벤트에서 안내 후보 12건(보안 경고 1 · 보안 권고 2 · 보안 인식 9 · 긴급 경보 0). 보안 경고 후보는 KISA 「텔레그램 Mini App 악용 계정탈취 피싱 주의 권고」 → 메신저·이메일 피싱 템플릿.

브라우저 확인(로컬 정적 빌드): 9가지 형식 생성, 회사명 입력 즉시 반영, 미입력 항목 경고, 편집 → 버전 저장 → 상태 「초안 작성」 전환, 긴급 경보 선택 시 확인 전에는 등급이 바뀌지 않음.

## 4. 미해결 문제 / 사용자 조치 필요
1. ~~DB 지속 저장 방식 결정~~ → **옵션 A 확정**(2026-12-13), 워크플로 반영. 실제 GitHub 환경 실행은 미검증.
2. **GitHub 저장소 생성·공개 범위** (public/private) — 이 PC에 git 미설치. 저장소 생성 및 Actions 실행은 사용자 승인 후 진행.
10. Watchlist B의 Windows(756)·Linux kernel(556) 비중이 큼 — NVD 영향 제품 기준 매칭의 특성. 사용자가 관심 기술을 조정할 수 있도록 Phase 4 Settings에서 편집 기능 제공 예정.
11. P1이 2,017건(KEV 전체가 Tier 1)으로 많음 — 요구사항 정의(실제 악용 = P1)를 따른 결과. Dashboard는 "신규·변화" 중심으로 표시해야 함(Phase 4). 내부 자산 연동 시 실제 우선순위로 축소 가능.
12. Spring4Shell 등 별칭: 공식 페이지에서 확인되지 않아 `unverified`로 두고 CVE를 연결하지 않음.
13. 제조사 확인 실제 악용(PSIRT)은 Watchlist C 근거에 아직 미포함 — Phase 5.
3. **NVD API 키 발급**(무료, 이메일 필요) — 없으면 full 수집이 약 75초 더 소요될 뿐 기능상 문제 없음.
4. 워크플로의 외부 Action 커밋 SHA 고정 — 배포 시점에 실제 SHA 확인 후 적용.
5. CERT-EU·URLhaus API TLS 실패 — Actions 환경에서 재검증.
6. URLhaus 공개 다운로드 410(피싱/악성 URL 피드는 연동하지 않기로 함 — docs/07 §5). Motherboard는 태그 피드로 대체했으나 2025-04 이후 새 글이 없어 「발행 중단 추정」. KrCERT KNVD RSS 대신 KISA 보호나라 보안공지 RSS 사용.
7. `cve_published`(CVE.org 최초 공개일) 미수집 — Phase 2.
8. 3시간 주기 자동 운영 및 **7일 연속 운영 검증: 미수행** (배포 전).
9. 데이터 보존 정책(비추적 CVE 정리) — Phase 2.
