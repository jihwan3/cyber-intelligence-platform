# 데이터 수집·정규화·품질 정책 (Phase 1 기준, v0.1)

## 1. 시간 기준
- 저장: 모든 시각은 **UTC ISO-8601** (`...Z`). NVD 타임스탬프(오프셋 없음)는 UTC로 해석.
- 표시: KST(UTC+09:00 고정 — 한국은 DST 없음).
- 원천 기준시각(`data_timestamp`)과 수집시각(`started_at/finished_at`)을 분리 저장.

## 2. 수집 상태 어휘 (`collection_runs.status`)
| 상태 | 의미 |
|---|---|
| `success` | 전체 데이터 수집·검증 완료 |
| `no_change` | 접근 성공, 신규 배포 없음 (EPSS 동일 score_date, KEV 동일 catalogVersion). **실패 아님** |
| `partial` | 일부만 확보. 누락 사유를 `notes`/`collection_errors`에 기록. **커서 미전진** |
| `failed` | 사용 가능한 데이터 없음. 기존 데이터 변경 없음 |
| `skipped` | 실행하지 않음(다른 실행이 잠금 보유) — "미실행"과 "실패" 구분 |

오류는 실제 HTTP 상태코드·예외 메시지 원문만 기록(`collection_errors`). 임의 생성 금지.

## 3. CVSS 대표 점수 선정 기준
모든 평가값(버전·평가기관별)은 `cvss_scores`에 보존. 대표 점수는 아래 순서의 첫 항목:
1. 최신 버전 우선: 4.0 > 3.1 > 3.0 > 2.0
2. 같은 버전 내 NVD `Primary` 우선, 그 다음 CNA `Secondary`
3. 높은 점수 우선
4. 평가기관 ID 사전순 (결정적 동점 처리)

**Watchlist A 편입은 대표 점수가 아니라 `cvss_max_v3v4`**(모든 기관·v3.x/v4.0 중 최댓값) ≥ 9.0 기준 — 요구사항의 "v3.x와 v4.0 결과의 합집합". 평가기관 간 상충 시 보수적으로 편입하고 원 평가값은 상세 화면에서 모두 공개.

## 4. NVD
- **full**: `pubStartDate = now − 31일` ~ `now`, 2,000건/페이지 전수. 24시간마다 1회(일일 정합성 재검증).
- **incremental**: `lastModStartDate = 커서 − 2시간(중첩)` ~ `now`. 커서가 없거나 120일(API 한계) 초과 시 full.
- 페이지 간격: API 키 없음 6.5초, 있음 0.7초.
- 페이지 단위 트랜잭션. 한 페이지가 실패하면 그 이전 페이지의 *완전한 레코드*만 보존되고 상태는 `partial`, 커서는 전진하지 않음 → 다음 실행이 같은 구간을 재조회(누락 복구).
- 완전성 검증: `고유 CVE 수 + 거부 수 ≥ totalResults`가 아니면 `partial`. 페이징 중 `totalResults` 변동도 기록.
- 업서트 규칙: 원문 해시 동일 → 변경 없음 / 저장본의 `lastModified`가 더 최신 → 덮어쓰지 않음(`stale`).
- 대표 CVSS 변경 시 `cvss_changes`에 이력.
- incremental 보존 범위: 이미 추적 중, 30(+1)일 이내 공개, v3/v4 ≥ 9.0, KEV(NVD 표식 또는 KEV 테이블), 핵심 기술(Watchlist B) 일치 + CVSS ≥ 7.0. 그 외는 `out_of_scope`로 **집계만**.
- **KEV 상세(`nvd_kev` 소스)**: 24시간마다 `hasKev` 쿼리로 KEV 전체의 NVD 레코드 수집(실측 2026-12-13: totalResults 1,826 = KEV 1,826, 1페이지). 그 사이 실행에서는 NVD 레코드가 없는 신규 KEV CVE만 `cveId`로 개별 조회(실행당 최대 25건, 초과분은 다음 실행 — `partial`).
- `cve_published`(CVE.org 최초 공개일)는 아직 미수집 → `NULL`. 현재 30일 창은 **NVD 공개일 기준**임을 화면에 명시해야 함.
- 보존: 공개 후 38일 경과 + 위험 모집단 밖 + CVSS < 9.0(또는 미평가) + KEV 아님 → 삭제. 상세는 docs/04-risk-model.md §8.

## 4-1. 저장 방식 (결정: 옵션 A, 2026-12-13)
- DB는 GitHub Release `data-store`의 자산 `cip.db.gz`(+ 직전본 `cip.db.prev.gz` 1개 순환)로 보관. Git 이력에는 대용량 파일을 넣지 않음.
- 복원 실패 시 작업 실패 처리. 빈 DB로 시작하는 것은 수동 `bootstrap=true` 실행에서만 허용 → 장애가 정상 데이터를 빈 DB로 덮어쓰는 경로 차단.
- 업로드 전 `python -m cip dbcheck --baseline`: `PRAGMA integrity_check` + 누적 테이블(collection_runs, kev_snapshots, epss_history, risk_runs, watchlist_memberships)이 직전본보다 줄면 업로드 거부.
- `python -m cip snapshot`(SQLite `VACUUM INTO`)로 WAL을 포함한 일관된 단일 파일을 만든 뒤 gzip. 실측: 175MB → 54.4MB.

## 5. FIRST EPSS
- 3시간마다 `epss_scores-current.csv.gz` 확인 → 헤더의 `score_date`가 이미 있으면 `no_change`.
- 검증: 헤더 형식, 컬럼명, CVE ID 형식, 0~1 범위, 중복, 최소 100,000행(부분 파일 거부), 압축 해제 256MB 제한.
- 전일 파일이 없으면 `epss_scores-YYYY-MM-DD.csv.gz`로 백필 → 전일 대비 변화 계산 가능. 실패 시 변화량은 "미확인".
- 저장: 전체 CVE 점수는 최근 3개 score_date만(`epss_scores`), 추적 CVE(KEV ∪ v3/v4≥9.0 ∪ NVD KEV 표식)는 영구 이력(`epss_history`). raw 파일 7일 보존.
- 대체 경로: CSV 실패 시 FIRST API로 추적 CVE만 조회 → `partial`, `coverage=tracked_only`.
- 변화량 단위: %p (`(epss_today − epss_prev) × 100`). EPSS 급등 임계값 정책은 Phase 2.

## 6. CISA KEV
- GitHub raw(1순위) → cisa.gov 공식 피드(2순위).
- 쓰기 전 전체 검증: 필수 필드, `count == len(vulnerabilities)`, CVE ID 형식, 중복, 날짜 형식.
- `catalogVersion` 동일 → `no_change`.
- 이전 스냅샷 대비 5건 넘게 감소 → 의심 데이터로 `failed`, 기존 카탈로그 유지.
- 알 수 없는 신규 필드(예: `forensicTriage`)는 `extra_json`에 보존.
- 버전별 신규 등재/삭제 CVE를 `kev_snapshots.added_cves/removed_cves`에 기록(최초 적재 시는 계산하지 않음).

## 6-1. 보안 매체·관계기관 피드 (Phase 5, 비핵심 소스 `news`)
- 대상: `config/news_sources.json`(17개). 허용목록은 이 파일의 피드 호스트로만 구성된다.
- 저장 항목: 제목, 피드가 준 요약(태그 제거·최대 300자·URL 무력화), 발행일(UTC), 원래 날짜 문자열, 링크(추적 파라미터 제거). 기사 본문은 가져오지 않는다.
- 시간대: 시간대 없는 날짜는 매체별 `naive_tz`로 해석하고 `tz_assumed=1`로 표시한다. 미래 날짜(+1일 초과)는 날짜 미확인으로 처리한다.
- 매체 상태: 최신 글 기준 14일 초과 → 업데이트 지연, 180일 초과 → 발행 중단 추정, 404·410·DNS 실패 → 접속 불가, 그 외 실패 → 오류.
- 실행 상태: 모든 매체 실패 → `failed`, 일부 실패 → `partial`, 새 기사·수정 없음 → `no_change`.
- 분류 규칙(`config/intel_taxonomy.json`)의 버전이 바뀌면 저장된 기사를 모두 다시 분류하고 사건을 다시 묶는다.
- 보존: 400일.
- 세부 규칙은 [docs/07-incident-human-threat.md](07-incident-human-threat.md)를 따른다.

## 7. System Health 판정 기준 (소스별)
| 상태 | 기준 |
|---|---|
| Unknown | 완료된 실행 기록 없음 |
| Failed | 최근 실행 `failed` 또는 한 번도 성공 없음 |
| Degraded | 최근 실행 `partial` 또는 대체 경로 사용 |
| Delayed | 위가 아니면서 마지막 성공이 3시간 + 45분(유예) 초과, 또는 EPSS score_date가 2일 초과 |
| Healthy | 위 어느 것도 아님 |

전체(overall): 핵심 소스 중 하나라도 Failed → Failed / 그 외 Failed·Degraded 존재 → Degraded / Delayed 존재 → Delayed / Unknown 존재 → Unknown / 모두 Healthy → Healthy.
유예 45분 근거: GitHub Actions cron 시작 지연 실측 사례(통상 수~수십 분). 운영 데이터로 재조정 예정.
