# ALLSEER Project Guidelines for Gemini

## 언어 및 출력 규칙 ( 최우선 적용 )
- 모든 Pull Request 코드 리뷰 요약(Summary), 줄 단위 인라인 코멘트(Inline Review Comments), 이슈 답변은 반드시 **한국어**로 작성합니다.
- PR 리뷰 시 기본 심각도 아이콘(`🔴` Critical, `🟠` High, `🟡` Medium, `🟢` Low)은 그대로 유지하되, 문제 원인과 수정 코드 제안 설명은 한국어로 간결하게 작성합니다.

## 프로젝트 컨텍스트
- AWS 3-Tier 망분리 인프라 기반 서버 취약점 진단(KISA U-01~U-67, OWASP Top 10:2025), 안전 자동 조치(하드닝), 재검증 및 위험도 스코어링 자동화 플랫폼입니다.
- 대상 자산(WEB, DB, FTPS)별 실행 안정성과 조치 전·후 비교 정합성이 최우선입니다.

## 중점 보안 리뷰 기준
1. **Shell 스크립트 (`.sh`)**: 변수 참조 시 큰따옴표(`"`) 누락, 명령어 인젝션 가능성, 설정 변경 전 백업 및 멱등성(Idempotency) 보장 여부
2. **Python 스크립트 (`.py`)**: 비밀번호·웹훅·API 키 등 민감 정보 하드코딩, `subprocess`의 `shell=True` 남용, 파일·네트워크 예외 처리 누락 여부