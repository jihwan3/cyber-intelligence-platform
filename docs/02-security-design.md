# 보안 설계 (Phase 1 범위)

## 수집 보안 (§30.2)
| 통제 | 구현 위치 |
|---|---|
| HTTPS 전용, 호스트 허용목록 | `cip/http.py` `validate_url`, `ALLOWED_HOSTS` |
| 리다이렉트도 허용목록 재검증 | `_SafeRedirect` |
| 내부망 접근 차단(SSRF) — DNS 결과가 사설/루프백/링크로컬/메타데이터 주소면 거부 | `_is_public_ip` |
| URL 내 인증정보·비표준 포트 거부 | `validate_url` |
| 응답 크기 제한(기본 64MB), 압축 해제 크기 제한(256MB) | `HttpClient.max_bytes`, `epss.MAX_DECOMPRESSED` |
| 요청 타임아웃, 제한적 재시도(최대 4회), 지수 백오프+지터, Retry-After 준수(최대 300s) | `HttpClient.get` |
| TLS 검증 비활성화 금지 | 코드에 검증 우회 경로 없음 |
| 파일 실행·HTML 렌더링 없음 (Phase 1은 JSON/CSV만 처리) | — |
| SQL Injection: 모든 값은 파라미터 바인딩 | 전 모듈 |

DNS 검증과 실제 연결 사이의 재해석(TOCTOU): Phase 5에서 연결된 소켓의 peer 주소를 다시 검사하도록 보완했다(`_PeerCheckedHTTPSConnection`, 테스트 `PeerCheckTests`). HTTP 프록시를 거치는 경우에는 peer가 프록시이므로 이 검사를 건너뛴다(GitHub Actions 기본 환경은 프록시 없음). 뉴스 피드는 별도 허용목록(`news_sources.json`의 호스트만)을 쓰며, 다른 호스트로의 리다이렉트는 따라가지 않는다.

## Secret 관리 (§30.3)
- 유일한 비밀값: `NVD_API_KEY`(선택). 환경변수/GitHub Actions Secrets로만 주입, 로그 출력 없음.
- `.env`는 `.gitignore`에 포함, `.env.example`만 저장소에 둔다.

## 공급망 (§30.4)
- 수집 엔진은 **Python 표준 라이브러리만** 사용 → 서드파티 의존성 0.
- 워크플로 권한 `contents: read` 기본. 외부 Action은 배포 전 **커밋 SHA 고정** 필요(현재 초안은 태그 사용 — 미해결 목록에 기재).

## 데이터 보호 (§30.5)
- 공개 위협 인텔리전스만 처리. 내부 자산·피해 정보·개인정보 저장 없음.
- 웹 UI에는 관리자 API를 두지 않고, 재수집은 GitHub `workflow_dispatch`(GitHub 계정 권한)로만 실행.
