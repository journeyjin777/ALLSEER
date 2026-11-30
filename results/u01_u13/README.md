# U-01~U-13 조치 전/후 결과

| 파일 | 내용 |
| --- | --- |
| `ALLSEER_U01_U13_BEFORE_<호스트>_<시각>.csv` | 첫 `fix_u01_u13.sh apply` 직전 판정 (서버 `/root/allseer_backup/u01_u13_*/before.csv` 중 가장 오래된 것) |
| `ALLSEER_U01_U13_AFTER_<호스트>_<시각>.csv` | 수동 조치(U-07·U-08·U-09)와 예외 승인까지 반영한 최신 `verify` 판정 |
| `manual_actions.md` | U-06~U-09 수동 조치 내역 (계정명·IP 비공개) |

- 열: 항목, 항목명, 중요도, 결과, 요약, 위험점수 / 마지막 행: 합계(위험지수·위험등급·건수)
- 위험점수: 중요도(상 3 · 중 2 · 하 1) × 결과(취약 1.0 · 확인필요 0.5 · 양호·N/A 0). 자산 가중치(DB 1.5) 적용 점수는 `scripts/common/score_risk.py`
- `scripts/common/score_risk.py`는 U- 로 시작하는 행만 읽으므로 마지막 `합계` 행과 `위험점수` 열이 있어도 그대로 사용 가능
- 생성: 서버에서 `sudo bash scripts/u01_u13/export_results.sh` → `/tmp/u01_u13_results/`, 실행은 `ssh -t`로
- 근거 파일: 서버 `/root/allseer_evidence_u07_*`, `u08_*`, `u09_*` (서버 시간 UTC)
