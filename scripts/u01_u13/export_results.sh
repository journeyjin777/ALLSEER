#!/usr/bin/env bash
# export_results.sh — fix_u01_u13.sh 조치 전/후 CSV를 results/u01_u13 형식으로 추출
#
#   사용 : sudo bash export_results.sh [출력디렉터리]   (기본: /tmp/u01_u13_results)
#   결과 : ALLSEER_U01_U13_BEFORE_<호스트>_<시각>.csv  = 첫 apply 직전 판정 (/root/allseer_backup/u01_u13_*/before.csv 중 가장 오래된 것)
#          ALLSEER_U01_U13_AFTER_<호스트>_<시각>.csv  = 지금 시점 verify 판정 (수동 조치·예외 승인 반영)
#   두 파일 모두 위험점수를 팀 척도(상 3 · 중 2 · 하 1 × 취약 1.0 / 확인필요 0.5, score_risk.py와 동일)로 다시 계산하고
#   마지막에 합계 행(위험지수·등급)을 붙인다. before.csv가 예전 척도로 저장돼 있어도 같은 기준으로 비교된다.
set -u
(( EUID == 0 )) || { echo "sudo로 실행하세요" >&2; exit 3; }
OUT="${1:-/tmp/u01_u13_results}"
FIX="${FIX:-/root/fix_u01_u13.sh}"
[ -f "$FIX" ] || { echo "$FIX 없음 (FIX=경로 로 지정)" >&2; exit 2; }
FIRST=$(ls -d /root/allseer_backup/u01_u13_* 2>/dev/null | sort | head -1)
[ -n "$FIRST" ] && [ -f "$FIRST/before.csv" ] || { echo "apply 백업(before.csv) 없음" >&2; exit 2; }

mkdir -p -- "$OUT"
TMP=$(mktemp -d); trap 'rm -rf -- "$TMP"' EXIT
bash "$FIX" verify -o "$TMP" >/dev/null
AFTER_SRC=$(ls -t "$TMP"/*.csv | head -1)

cat > "$TMP/conv.py" <<'PY'
import csv, sys
src, dst, origin = sys.argv[1:4]
W = {'상': 3, '중': 2, '하': 1}
F = {'취약': 1.0, '확인필요': 0.5}
rows = [r for r in csv.reader(open(src, encoding='utf-8-sig')) if r and r[0].startswith('U-')]
tot = mx = 0.0; high = 0; cnt = {}
out = []
for r in rows:
    code, name, lvl, st, why = (r + [''] * 5)[:5]
    w = W.get(lvl, 3); s = w * F.get(st, 0.0)
    if st != 'N/A': mx += w; tot += s
    if lvl == '상' and st == '취약': high += 1
    cnt[st] = cnt.get(st, 0) + 1
    out.append([code, name, lvl, st, why, f'{s:.1f}'])
idx = round(tot * 100 / mx) if mx else 0
grade = '높음' if (high >= 2 or idx >= 40) else '보통' if (high == 1 or idx >= 15) else '낮음'
with open(dst, 'w', encoding='utf-8-sig', newline='') as f:
    w_ = csv.writer(f)
    w_.writerow(['항목', '항목명', '중요도', '결과', '요약', '위험점수'])
    w_.writerows(out)
    w_.writerow(['합계', f'위험지수 {idx}/100 · 위험등급 {grade}', '', '',
                 f'양호 {cnt.get("양호",0)} / 취약 {cnt.get("취약",0)} / 확인필요 {cnt.get("확인필요",0)} / N/A {cnt.get("N/A",0)}; 상 항목 취약 {high}개; 출처 {origin}',
                 f'{tot:.1f}'])
print(f'{dst}: 위험지수 {idx}/100 ({grade}), 점수 {tot:.1f}/{mx:.1f}')
PY
BTS=$(basename "$FIRST" | sed "s/^u01_u13_//")
BEF="$OUT/ALLSEER_U01_U13_BEFORE_$(hostname)_${BTS}.csv"
AFT="$OUT/ALLSEER_U01_U13_AFTER_$(hostname)_$(date +%Y%m%d_%H%M%S).csv"
python3 "$TMP/conv.py" "$FIRST/before.csv" "$BEF" "$FIRST/before.csv"
python3 "$TMP/conv.py" "$AFTER_SRC" "$AFT" "verify $(date '+%F %T %Z')"
chmod 644 "$BEF" "$AFT"
echo "저장: $BEF"
echo "      $AFT"
echo "팀 공식 점수 비교: python3 scripts/common/score_risk.py 사용법은 README 4장 참고 (DB 가중치 1.5)"
