# Cyber Intelligence Platform by BAE JIHWAN (CIP)

**Collect · Validate · Analyze · Act** — Data-driven Cyber Threat Intelligence & Executive Decision Support

현재 단계: **Phase 1~2 완료 · Phase 4 웹 UI, Phase 5 침해사고·구성원 대상 위협, Phase 6 구성원 보안 안내, Phase 7 경영진 브리핑·관리 과제·아카이브, Phase 8 위협 분석(장기 통계) 구현 · GitHub Actions/Pages로 3시간마다 자동 운영 중.**
사이트: https://jihwan3.github.io/cyber-intelligence-platform/ · 7일 연속 운영 검증은 아직 없음(운영 기록 확보 후 판정).

웹 UI (요구사항: Node.js 20.9+):

```powershell
python -m cip export             # web/public/data 데이터 번들 생성
cd web; npm ci; npm run build    # 정적 사이트 → web/out
python -m http.server 8090 --bind 127.0.0.1 --directory web/out
```

## 빠른 시작
요구사항: Python 3.12+ (서드파티 패키지 없음)

```powershell
python -m cip collect            # KEV → NVD → NVD(KEV 상세) → EPSS → 보안 매체 피드 → 위험 평가 → export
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
| `cip/collectors/news.py` · `cip/intel.py` | 보안 매체·관계기관 RSS/Atom 수집, 매체 상태 판정, 규칙 기반 분류·사건 통합·중요도 |
| `cip/watchlists.py` | Watchlist B 핵심기술 매칭(근거 포함), 별칭 |
| `cip/risk.py` | CIP-RPM 1.0: 모집단·Tier·등급·결정적 순위·변화 탐지·보존 |
| `cip/health.py` | System Health 판정 |
| `cip/export.py` | `data/export/*.json` (risk_ranking, watchlist_a, kev_recent, health) |
| `cip/analytics.py` | 위협 분석 장기 통계 (수집 범위·표본 한계 포함) |
| `cip/executive.py` | CYBER INTELLIGENCE BRIEF·관리 과제 생성과 일 1회 발행 |
| `cip/advisory.py` | 구성원 보안 안내 후보·안내 등급 제안 (긴급 경보는 자동 부여 안 함) |
| `cip/site.py` | 웹 UI 데이터 번들 `web/public/data` (summary, vulns, alerts, health, incidents, human, advisories, cve/*.json) |
| `web/` | Next.js 정적 웹 UI (14개 메뉴, 10개 실데이터 화면) |
| `config/` | 핵심기술 목록, 별칭, 위험 정책, 수집 매체(`news_sources.json`), 분류 규칙(`intel_taxonomy.json`), 안내문 템플릿(`advisory_playbooks.json`), 브리핑·관리 과제 템플릿(`executive_templates.json`), 보존 기간(`retention.json`) |
| `tests/` | 단위 테스트 + §34 장애 시나리오 (89개) |
| `.github/workflows/collect.yml` | 3시간 주기 수집 + Release 자산 저장(옵션 A) + GitHub Pages 배포 |

## 문서
- [Phase 0 — 요구사항·아키텍처·타당성·소스 검증](docs/00-phase0-architecture-feasibility.md)
- [데이터 수집·정규화·품질·저장 정책](docs/01-data-policy.md)
- [보안 설계](docs/02-security-design.md)
- [테스트 결과 및 미해결 문제](docs/03-test-results.md)
- [위험 평가 모델 CIP-RPM 1.0](docs/04-risk-model.md)
- [배포·운영 가이드](docs/05-deployment.md)
- [웹 UI (Phase 4)](docs/06-web-ui.md)
- [침해사고·구성원 대상 위협 (Phase 5)](docs/07-incident-human-threat.md)
- [구성원 보안 안내 (Phase 6)](docs/08-employee-advisory.md)
- [경영진 브리핑·관리 과제·아카이브 (Phase 7)](docs/09-executive-intelligence.md)
- [위협 분석 (Phase 8)](docs/10-threat-analytics.md)

## 데이터 출처 및 라이선스
- NIST NVD — 미국 정부 공개 데이터. *This product uses data from the NVD API but is not endorsed or certified by the NVD.*
- FIRST EPSS — FIRST.org 이용 조건에 따른 무료 이용, 출처 표기.
- CISA KEV — CC0 1.0 (cisagov/kev-data).
- 보안 매체·관계기관 피드 — 각 매체의 공개 RSS/Atom. 제목·피드 요약(최대 300자)·발행일·링크만 저장하고 출처를 표시하며, 기사 본문은 복제하지 않습니다.
