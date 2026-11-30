# ALLSEER — 서버 취약점 분석 및 보안 사전 예방 자동화 플랫폼

> **kt cloud TECH UP 사이버보안 3기 기본 프로젝트 (3팀 ALLSEER)**  
> 독립 AWS 3계정 기반 3-Tier 망분리 인프라 구축, KISA(U-01~U-67)·OWASP Top 10:2025 전수 진단 및 패치,  
> 그리고 진단 → 안전 자동 조치 → 재검증 → 위험도 스코어링까지 연계한 보안 사전 예방 플랫폼입니다.

---

## 1. 프로젝트 개요 및 아키텍처

* **수행 기간:** 2026.11.04 ~ 2026.11.30 (최종 발표: 2026.12.01)
* **운영 환경:** AWS EC2 (독립 3계정), Ubuntu 24.04 LTS, Apache 2.4 / PHP 8.3 / MariaDB 10.11 / vsFTPd 3.0.5
* **네트워크 격리:** 외부망 ↔ DMZ(WEB / FTPS) ↔ Private(DB) 3-Tier 분리 + Tailscale ZTNA 사설 관리망
* **주요 서비스 링크:**
  * 웹 서비스: `https://allseer1234.duckdns.org/`
  * DMZ FTPS: `allseer1234-ftps.duckdns.org` (TLSv1.3 STARTTLS 강제, Passive 50000~50100)

---

## 2. 팀원 역할 분담 (6인)

| 팀원 | 주요 담당 영역 |
| :--- | :--- |
| **엄정필 (팀장)** | 웹 애플리케이션(게시판 API·로그인) 패치, 중복 취약점 매트릭스 총괄, 통합 플랫폼(`allseer_v8`) |
| **전성진** | 웹 모의침투(SQLi·인증·IDOR), 최종 보고서·발표·시연 총괄 |
| **오현석** | 외부/내부망 포트 스캔, Fail2ban·중앙 rsyslog 연동, KISA `U-49~U-67` 및 위험도 스코어링(`score_risk.py`) |
| **김지훈** | DMZ FTPS(vsFTPd TLSv1.3·패시브 포트) 구축 및 보안 통제 하드닝 |
| **곽용민** | FTPS 검증, 내부망/Egress 접근 통제 점검 및 A09 로깅 분석 |
| **김찬우** | KISA 인프라 자동 진단, A03 공급망(APT 서명), A08 AIDE 무결성 감시 및 오탐 튜닝 |

---

## 3. 저장소 구조

* `allseer_v8.py`, `hardening.py`, `security.py` : 자산별(`web`/`db`/`ftps`) 통합 진단·하드닝 실행기
* `scripts/common/` : 통합 위험도 스코어링(`score_risk.py`), 중앙 로그 포워더(`setup_log_forwarder.sh`), 세션 쿠키 하드닝(`harden_session_cookies.sh`)
* `scripts/u01_u13/` ~ `scripts/u49_u67/` : KISA 인프라 취약점 4개 영역별 진단·조치 모듈
* `docs/` : 아키텍처 구성도, OWASP Top 10:2025 및 KISA 점검 보고서
* `results/` : 서버별 조치 전/후 CSV 진단 결과 및 위험도 비교 산출물

---

## 4. 위험도 스코어링 기준 (자체 우선순위 모델)

공식 CVSS/KISA 점수가 아닌, 조치 우선순위 도출을 위해 팀에서 정의한 자체 산정 모델입니다.

* **항목 중요도:** 상(`H`) = `3.0` / 중(`M`) = `2.0` / 하(`L`) = `1.0`
* **점검 상태 계수:** 취약(`N`) = `1.0` / 확인필요(`P`) = `0.5` / 양호(`Y`)·`N/A` = `0.0`
* **자산 가중치:** DB `1.5` / WEB `1.2` / FTPS `1.0` (`--weight` 옵션으로 조정 가능)
* **항목별 위험 점수:** `중요도 × 상태 계수 × 자산 가중치`

---

## 5. 빠른 실행 가이드 (재현 방법)

### 5.1 KISA 통합 전수 진단 (읽기 전용 · 서버 변경 없음)
```bash
# 대상 자산 선택: web | db | ftps
sudo python3 allseer_v8.py --asset ftps --check