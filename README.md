# CYBER INTELLIGENCE PLATFORM (CIP)

**Collect · Validate · Analyze · Act** — Data-driven Cyber Threat Intelligence & Executive Decision Support

현재 단계: **Phase 1 (데이터 수집) · Phase 2 (위험 인텔리전스 엔진) 완료 · 실데이터 검증 완료. Phase 4 웹 UI 1차 구현(로컬 검증).**
GitHub 배포·7일 연속 운영 검증은 아직 없음.

웹 UI (요구사항: Node.js 20.9+):

```powershell
python -m cip export             # web/public/data 데이터 번들 생성
cd web; npm ci; npm run build    # 정적 사이트 → web/out
python -m http.server 8090 --bind 127.0.0.1 --directory web/out
```

## 빠른 시작
요구사항: Python 3.12+ (서드파티 패키지 없음)

```powershell
python -m cip collect            # KEV → NVD → NVD(KEV 상세) → EPSS → 위험 평가 → export
python -m cip collect --sources kev --mode full --no-assess
python -m cip assess             # 위험 평가만 다시 실행
python -m cip health             # 소스별 Healthy/Delayed/Degraded/Failed/Unknown
python -m cip status             # 최근 수집 실행 기록
python -m cip snapshot out\cip.db            # 영속 저장용 일관 사본 (VACUUM INTO)
python -m cip dbcheck --baseline old.db      # 무결성 + 누적 테이블 축소 거부
python -m unittest discover -s tests -t .
```

종료 코드: `0` 정상 / `1` 하나 이상의 소스 실패(또는 dbcheck 거부) / `3` 다른 실행이 잠금 보유(skipped).

## 구조
| 경로 | 내용 |
|---|---|
| `cip/http.py` | 허용목록·SSRF 차단·재시도·크기 제한 HTTP 클라이언트 |
| `cip/db.py` | SQLite 스키마/마이그레이션, 트랜잭션, 실행 잠금 |
| `cip/runs.py` | 수집 실행 기록, 소스별 장애 격리 |
| `cip/collectors/{nvd,epss,kev}.py` | 소스별 독립 수집기 (`nvd.collect_kev_details` = KEV 전체 NVD 상세) |
| `cip/watchlists.py` | Watchlist B 핵심기술 매칭(근거 포함), 별칭 |
| `cip/risk.py` | CIP-RPM 1.0: 모집단·Tier·등급·결정적 순위·변화 탐지·보존 |
| `cip/health.py` | System Health 판정 |
| `cip/export.py` | `data/export/*.json` (risk_ranking, watchlist_a, kev_recent, health) |
| `cip/site.py` | 웹 UI 데이터 번들 `web/public/data` (summary, vulns, alerts, health, cve/*.json) |
| `web/` | Next.js 정적 웹 UI (14개 메뉴, 7개 실데이터 화면) |
| `config/` | 핵심기술 목록, 별칭, 위험 정책 (사용자 편집 가능) |
| `tests/` | 단위 테스트 + §34 장애 시나리오 (70개) |
| `.github/workflows/collect.yml` | 3시간 주기 수집 + Release 자산 저장(옵션 A) + GitHub Pages 배포 — **미배포** |

## 문서
- [Phase 0 — 요구사항·아키텍처·타당성·소스 검증](docs/00-phase0-architecture-feasibility.md)
- [데이터 수집·정규화·품질·저장 정책](docs/01-data-policy.md)
- [보안 설계](docs/02-security-design.md)
- [테스트 결과 및 미해결 문제](docs/03-test-results.md)
- [위험 평가 모델 CIP-RPM 1.0](docs/04-risk-model.md)
- [배포·운영 가이드](docs/05-deployment.md)
- [웹 UI (Phase 4)](docs/06-web-ui.md)

## 데이터 출처 및 라이선스
- NIST NVD — 미국 정부 공개 데이터. *This product uses data from the NVD API but is not endorsed or certified by the NVD.*
- FIRST EPSS — FIRST.org 이용 조건에 따른 무료 이용, 출처 표기.
- CISA KEV — CC0 1.0 (cisagov/kev-data).
