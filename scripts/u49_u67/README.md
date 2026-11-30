# ALLSEER U-49 ~ U-67 위험 점수 기반 자동 조치 및 재확인 스크립트

6번 담당(오현석) 영역인 KISA 2026 Unix 서버 `U-49 ~ U-67` 항목을 대상으로, 기존 통합 진단 스크립트(`ALLSEER_U01_U67_INTEGRATED_V2.sh`)와 연계해 위험 점수 산출, 안전한 자동 조치, 백업/롤백, 재확인, 전·후 점수 비교까지 수행하는 제출용 모듈입니다.

---

## 1. 파일 구성

- `remediate_u49_u67.sh`: `U-49 ~ U-67` 사전 진단 + 위험 점수 산정 + 백업/롤백 + 자동 조치 + 재확인 통합 스크립트 (Ubuntu 24.04 LTS)
- `score_risk.py`: 기존 `ALLSEER_INTEGRATED_*.csv` 및 본 스크립트 결과 CSV를 읽어 KISA 2026 중요도(`상=3, 중=2, 하=1`)와 자산 가중치(`DB=1.5, WEB=1.2, FTPS=1.0`) 기반으로 위험 점수를 계산하고 조치 전/후 감소율을 비교 출력하는 유틸리티
- `verify_kali_u49_u67.sh`: Kali Linux에서 대상 서버 IP를 향해 `DNS(U-49~51)`, `Telnet(U-52)`, `FTP/FTPS(U-53~57)`, `SNMP(U-58~61)`, `SSH 배너(U-62)` 적용 결과를 원격 검증하는 스크립트

---

## 2. 핵심 설계 포인트 (시연 및 운영 안전성)

1. 기본 동작 `--dry-run`: 옵션 없이 실행하면 서버 설정을 전혀 변경하지 않고 사전 진단, 위험 점수, 실행 예정 조치만 출력합니다.
2. 시연용 WEB 서버 보호 가드: 팀 합의에 따라 WEB 서버(`100.118.73.115` 또는 `--asset web`)에서는 `--apply`를 기본 차단하며, 실제 시연 촬영 시에만 `--allow-web-demo` 플래그로 허용합니다.
3. 백업 및 원복(`--rollback`): `--apply` 실행 시 수정 대상 파일과 서비스 상태를 `/var/backups/allseer/u49_u67_<HOST>_<STAMP>/`에 자동 저장하며, `--rollback <DIR>` 한 줄로 원복할 수 있어 시연 리허설 초기화에 활용할 수 있습니다.
4. `V2` 스크립트 오탐/특이사항 보완:
   - `part4` `U-49`의 `grep -c` 빈 문자열 오판 버그를 수정해 DNS 가동 서버에서도 정확한 패치 상태를 판정합니다.
   - `U-42~U-67` CSV 내 `미표기` 중요도를 2026 KISA 기준(`상/중/하`)으로 자동 보정해 위험 점수를 계산합니다.
   - `U-55`(FTP 전용 계정), `U-67`(Ubuntu `syslog:adm` 로그 소유권) 등 서비스·SSH 잠김 위험이 있는 항목은 기본 안전 모드 + 명시적 플래그(`--ftp-restrict-users`, `--fix-u67-syslog-owner`) 방식으로 보호합니다.

---

## 3. 실행 예시

### 3.1 기존 V2 CSV 결과 위험 점수 확인 (2번 파이프라인 연동)

```bash
python3 scripts/score_risk.py ALLSEER_INTEGRATED_web_20261117.csv --asset web
```

### 3.2 사전 점검 드라이런 (서버 변경 없음)

```bash
sudo bash scripts/remediate_u49_u67.sh --dry-run --asset db
```

### 3.3 DB 서버 자동 조치 및 전/후 점수 비교

```bash
sudo bash scripts/remediate_u49_u67.sh --apply --asset db --establish-log-policy
```

### 3.4 DMZ-FTPS 서버 자동 조치 (FTP 전용 계정 `ftpuser` 셸 제한 포함)

```bash
sudo bash scripts/remediate_u49_u67.sh --apply --asset ftps \
  --ftp-restrict-users ftpuser \
  --harden-ftp-acl
```

### 3.5 최종 시연 영상용 WEB 서버 적용 및 리허설 후 원복

```bash
# 시연 적용 (사전 진단 -> 위험점수 -> 자동조치 -> 재확인 -> 감소율 비교)
sudo bash scripts/remediate_u49_u67.sh --apply --asset web --allow-web-demo --establish-log-policy

# 리허설 후 시연 전 상태로 복구 (출력된 백업 경로 사용)
sudo bash scripts/remediate_u49_u67.sh --rollback /var/backups/allseer/u49_u67_ubuntu_YYYYMMDD_HHMMSS
```

### 3.6 Kali Linux 원격 재확인 증적 확보

```bash
bash scripts/verify_kali_u49_u67.sh 100.118.73.115 --dns --dns-domain allseer.local --ssh-user ohs
bash scripts/verify_kali_u49_u67.sh 100.97.234.83 --ftp --ssh-user ohs
```
