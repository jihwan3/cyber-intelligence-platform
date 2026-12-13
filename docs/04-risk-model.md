# CIP Risk Priority Model (CIP-RPM 1.0) — 위험 평가 모델 설명

구현: [cip/risk.py](../cip/risk.py) · 정책값: [config/risk_policy.json](../config/risk_policy.json)

> 이 모델은 **국제 표준이 아니며 가중합 점수도 아니다.** 실제 악용 근거를 최우선으로 두는 *설명 가능한 규칙 순서*이다. 순위는 **공개 위협 인텔리전스 기준**이며 기업 내부 대응 우선순위와 다르다.

## 1. 대상 모집단 (3중 Watchlist, CVE 단위 1 레코드 + 태그)
| 태그 | 조건 |
|---|---|
| **A** Rolling 30-Day Critical | NVD 공개일이 최근 30일 이내 **그리고** CVSS v3.x/v4.0 중 어느 기관의 점수든 최댓값 ≥ 9.0 |
| **B** Core Technology | [config/core_technologies.json](../config/core_technologies.json)의 기술과 일치 **그리고** "주요 취약점"(CVSS ≥ 7.0 또는 EPSS ≥ 0.10 또는 실제 악용). 공개일 무관 |
| **C** Active Exploitation | CISA KEV 등재 **또는** CISA SSVC `exploitation=active` **또는** NVD `cisaExploitAdd`. 공개일·CVSS 무관 |

B 일치 판정은 구조화된 제품 데이터(NVD CPE `vendor:product`, CNA `affected`, KEV vendor/product)만 사용하며 설명문 키워드는 쓰지 않는다. **NVD CPE 목록에는 구성요소를 내장한 타사 제품도 포함되므로**(예: Log4Shell이 Cisco·SonicWall 제품으로도 등재) "B 일치"는 "NVD가 해당 기술을 영향 제품으로 등재함"을 뜻한다. 근거(일치한 CPE/제품명)를 항목마다 공개한다.

KEV에 있으나 NVD 레코드가 없는 CVE도 C로 포함한다(CVSS·공격조건은 "미확인").

## 2. Tier (실제 악용 근거 우선)
| Tier | 조건 |
|---|---|
| 1 실제 악용 확인 | C 조건 충족 |
| 2 악용 가능성 높음 | EPSS ≥ 0.10 또는 SSVC `exploitation=poc` |
| 3 주요 취약점 | 그 외 A/B 대상 |

## 3. Tier 내 정렬 (사전식, 결정적)
1. 랜섬웨어 캠페인 사용(KEV `knownRansomwareCampaignUse=Known`) 우선
2. 공격 표면: 2 = 원격·인증 불필요·사용자 상호작용 불필요 > 1 = 원격(인증 또는 상호작용 필요) > 0 = 로컬/물리. **미확인은 1로 정렬**하고 "공격 조건 미확인"으로 표시
3. EPSS 높은 순 (미확인은 0으로 정렬, "EPSS 미확인" 표시)
4. CVSS v3/v4 최댓값 높은 순 (미평가는 최하위)
5. 근거 일자 최신 순 (Tier 1은 KEV 등재일, 그 외 NVD 공개일)
6. CVE ID 사전순 — 완전 동점 처리

공격 표면은 대표 CVSS(정책: docs/01-data-policy.md §3)의 AV/PR/UI 값으로 판정한다.

## 4. 대응 등급 (조건부 권고)
| 등급 | 자동 판정 기준 | 권고 기한 |
|---|---|---|
| P0 | **자동 지정하지 않음** — 내부 침해 또는 자산 노출이 확인된 경우에만 사람이 지정 | 즉시 |
| P1 | Tier 1, 또는 Tier 2 이면서 공격 표면 2 이고 CVSS ≥ 9.0 | 24~72시간 |
| P2 | 그 외 모집단 전체 | 7~14일 |

모든 등급에 "공개 인텔리전스 기준 조건부 권고 — 내부 자산 보유·외부 노출 여부 미확인"을 함께 표시한다. KEV 미등재·낮은 EPSS를 "안전"으로 해석하지 않는다(Tier 3도 P2로 관리).

## 5. 재현성
- `risk_runs.input_hash` = SHA-256(정책 해시, 기술목록 버전, 30일 창 경계일, 모든 입력 행). 동일 입력 → 동일 해시 → 동일 순위(테스트 및 실데이터에서 검증).
- `policy_hash`, `model_version`, `tech_version`을 실행마다 저장 → 정책 변경 시점 추적 가능.

## 6. 변화 탐지
비교 기준 2종: **직전 평가**(`previous`), **전일(KST) 마지막 평가**(`previous_day`). 기준이 없으면 변화량은 `null`(미확인)이며 "전부 신규"로 처리하지 않는다.

변화 유형: `new_entry`, `rank_up`, `rank_down`, (`unchanged` — 저장하지 않음, 계산 가능), `new_kev`, `new_exploitation`, `cvss_change`, `grade_change`, `epss_surge`, `epss_rising`, `watchlist_enter_{A,B,C}`, `watchlist_exit_{B,C}`, `aged_out_30d`, `tracking_ended`.

## 7. EPSS 급등 정책 (설정 가능)
- `epss_surge.min_delta_pp = 5.0` (전일 대비 +5%p 이상), `rising_min_delta_pp = 1.0`.
- 선정 근거(실측, 2026-12-11 → 12-12, 전체 425,630 CVE): Δ ≥ +1%p 43건, ≥ +2%p 27건, **≥ +5%p 6건**, ≥ +10%p 5건. +5%p는 하루 한 자릿수 경보로 운영 가능한 수준이며, 전 구간에서 해당 CVE가 모두 EPSS ≥ 0.10에 속했다. 운영 데이터 4주 축적 후 재검토.

## 8. 데이터 보존
- 스냅샷 행(`risk_assessments`): 7일간 전부 → 90일까지 KST 일별 마지막 1개 → 이후 ISO 주별 1개. 이전 스냅샷의 설명문(`reasons`)은 비움(구조화 필드는 유지). `risk_runs`·`vulnerability_changes`는 삭제하지 않음.
- 실측: 최신 스냅샷 행 평균 약 250B, 압축 행 약 96B, 모집단 4,877건. 연간 증가 추정 약 25MB(주별 스냅샷) + 고정 약 65MB.
- CVE 레코드: 공개 후 38일이 지나고, 모집단에 없고, CVSS < 9.0(또는 미평가)이며, KEV가 아닌 CVE만 삭제. Critical·KEV는 아카이브용으로 영구 보존.
