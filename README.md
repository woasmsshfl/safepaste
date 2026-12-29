# SafePaste — AI에 붙여넣기 전 개인정보 즉시 마스킹

> **AI에 로그 붙여넣기 전에, 개인정보부터 가리기 — 서버 전송 0인 무료 마스킹 도구**

운영 로그·SQL 결과를 ChatGPT·이슈트래커에 붙일 때 주민번호·전화·계좌·카드·토큰이 그대로 들어가는 게 찝찝해서 만들었습니다.
SafePaste는 입력을 **브라우저 밖으로 0바이트도 보내지 않습니다**(CSP `connect-src 'none'`, 소스에 네트워크 호출 없음 — F12 Network 탭에서 직접 확인 가능).
주민등록번호·전화·이메일·카드·계좌·사업자번호·비밀번호·JWT·API 키·PEM 키를 `[RRN_1]` 같은 일관 토큰으로 바꿔 줍니다.
**붙여넣기 전 1차 필터, 최종 확인은 본인** — 자동 감지가 놓친 값이 있을 수 있으니 공유 전 결과를 직접 확인하세요.
가입·광고·결제·수집 없이 무료로 공개 중입니다. 개인정보·익명 집계·피드백을 수집하지 않습니다.

- 공개 URL: **https://safepaste-kr.pages.dev/**
- 단일 HTML 파일: [`safepaste.html`](./safepaste.html) — 내려받아 더블클릭(`file://`)으로 실행 (외부 요청 0)

## 무엇을 가리나요

한국 업무 문서에서 자주 섞이는 12종을 기본으로 감지하고, IP 주소는 선택으로 켭니다.
같은 값은 같은 번호의 토큰으로 바뀌어 문맥이 유지됩니다(예: 주민등록번호 `900101-1234567` → `[RRN_1]`).

- 기본(12종): 주민등록번호 · 전화번호 · 이메일 · 카드번호 · 계좌번호 · 사업자등록번호 · PEM 개인키 블록 · Authorization 헤더 토큰 · JWT 토큰 · 클라우드·API 키 · 비밀번호·토큰 값(영문 키 / 한글 키)
- 선택: IP 주소
- 그 밖에: 원문은 저장하지 않음(새로고침하면 사라짐) · 누적 횟수는 브라우저 `localStorage`에만 기록

## Zero-PII

- 100% 브라우저 로컬 처리 · 서버 전송 0바이트 · 가입 없음 · 트래커 0 · 쿠키 0 · 입력 원문 저장 0
- 응답 헤더 CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`
- 수집 폼·분석 스크립트·서버 카운터 없음 · 결제·광고 없음

## 직접 확인하는 방법

1. 브라우저에서 https://safepaste-kr.pages.dev/ 를 엽니다
2. F12 → Network 탭을 연 상태로 마스킹하기를 누릅니다
3. 요청이 0개인지 확인합니다 (이 페이지는 외부 리소스도 불러오지 않습니다)

## 저장소 구성

| 파일 | 설명 |
|---|---|
| `index.html`, `styles.css`, `mask-engine.js`, `app.js`, `local-stats.js`, `favicon.svg` | https://safepaste-kr.pages.dev/ 공개 배포와 같은 정적 파일 |
| `robots.txt`, `sitemap.xml`, `_headers` | 검색 노출용 + 보안 헤더(CSP 등) |
| `safepaste.html` | 위 파일들을 하나로 인라인한 단일 파일 빌드(로컬 실행용) |
| `manifest.json` | 배포 파일별 SHA-256 해시(`sha256_lf` 정규화 LF · `sha256_raw` 원본 바이트) |

## 한계

- 자동 마스킹은 **보조 수단**입니다. 규칙에 없는 형식의 민감값은 놓칠 수 있습니다.
- **붙여넣기 전 1차 필터, 최종 확인은 본인** — 복사·공유 전에 결과를 직접 확인하세요.
