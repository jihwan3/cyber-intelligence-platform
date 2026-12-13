# 배포·운영 가이드 (GitHub Actions + Release 저장, Public 저장소)

결정 사항(2026-12-13): 저장 방식 A(Release 자산), 저장소 공개 범위 **Public**.

## 1. Public 저장소에서 공개되는 것
| 항목 | 공개 여부 | 비고 |
|---|---|---|
| 소스코드·문서·config | 공개 | 비밀값·개인정보 없음 (배포 전 점검 완료) |
| Release `data-store`의 `cip.db.gz` | 공개 | 공개 위협 인텔리전스 + 수집 실행 기록만 포함 |
| Actions 실행 로그, export 아티팩트 | 공개 | 오류 원문이 그대로 기록됨(설계 의도) |
| 웹 UI (GitHub Pages, `https://<사용자>.github.io/cyber-intelligence-platform/`) | 공개 | DB와 같은 공개 데이터만 표시. 검색엔진 색인 거부(`robots: noindex`) |
| `NVD_API_KEY` (Secrets) | 비공개 | 로그에 마스킹, fork PR에는 전달되지 않음 |

내부 자산·피해 정보·비공개 보고서는 이 저장소에 절대 넣지 않는다(§30.5). 향후 내부 연동 시 별도 비공개 저장소로 분리.

## 2. 최초 배포 절차
```powershell
winget install --id Git.Git -e --source winget
winget install --id GitHub.cli -e --source winget
gh auth login            # 사용자가 직접 브라우저에서 로그인
gh repo create cyber-intelligence-platform --public --source . --remote origin
git add . ; git commit -m "CIP Phase 1-2: collection engine and risk intelligence engine" ; git push -u origin main
gh api -X POST repos/{owner}/{repo}/pages -f build_type=workflow   # GitHub Pages를 Actions 배포 방식으로 활성화
gh workflow run collect.yml -f bootstrap=true -f mode=full     # 최초 1회: 빈 DB로 시작해 전체 수집 → 웹 배포
gh run watch
```
선택: `gh secret set NVD_API_KEY` (무료 키 발급 후).

## 3. 정상 동작 확인 항목
1. bootstrap 실행 성공, Release `data-store`에 `cip.db.gz` 생성
2. 다음 예약 실행(UTC 매 3시간 30분)이 `cip.db.gz`를 내려받아 incremental로 진행
3. 실행 요약(Step Summary)의 Health가 Healthy
4. 두 번째 실행부터 `cip.db.prev.gz` 백업 생성
5. deploy 잡 성공 → Pages 주소에서 대시보드 표시, 상단 「마지막 갱신」이 실행 시각과 일치
6. 7일간 `collection_runs` 56회 이상 → 7일 연속 운영 검증(Phase 3 완료 조건)

## 4. 시스템 한계와 대응
| 한계 | 대응 |
|---|---|
| cron 시작 지연·간헐적 누락 | 커서 기반 자동 누락 복구, Health `Delayed` 표시. 필요 시 외부 무료 스케줄러가 `workflow_dispatch` 호출 |
| Public 저장소 예약 워크플로는 60일간 저장소 활동이 없으면 자동 비활성화 | 매 실행 마지막 단계에서 워크플로 enable API 호출(keepalive). 실제 효과는 운영 중 확인 필요 |
| 복원 실패 | 작업 실패로 종료(빈 DB로 덮어쓰지 않음) |
| 저장 전 검증 실패 | 업로드하지 않음 → 기존 자산 유지 |

## 5. 복구 (롤백)
직전 DB로 되돌리기: Release에서 `cip.db.prev.gz`를 내려받아 `cip.db.gz` 이름으로 다시 업로드.
```powershell
gh release download data-store -p cip.db.prev.gz -D rollback
Copy-Item rollback\cip.db.prev.gz rollback\cip.db.gz
gh release upload data-store rollback\cip.db.gz --clobber
```

## 6. 라이선스
소스코드 라이선스는 아직 지정하지 않았다(지정 전에는 저작권자 외 재사용 권리 없음). 데이터 출처 라이선스는 README 참조.
