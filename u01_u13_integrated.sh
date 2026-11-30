#!/usr/bin/env bash
# ==========================================================================
#  fix_u01_u13.sh — ALLSEER KISA 2026 U-01~U-13 계정 항목 자동 조치
#  대상 : Ubuntu Server 24.04 (DB 서버 / FTPS 서버)
#  기준 : ALLSEER_U01_U67_INTEGRATED_V2.sh part1 + 3단계 검토 문서 보완 판정
#
#  사용 :
#    sudo bash fix_u01_u13.sh plan     [옵션]   변경 없이 현재 판정 + 조치 예정 내용 출력
#    sudo bash fix_u01_u13.sh apply    [옵션]   백업 → 조치 → 재확인
#    sudo bash fix_u01_u13.sh verify   [옵션]   보완된 판정 로직으로 재확인 (CSV 저장)
#    sudo bash fix_u01_u13.sh rollback <백업디렉터리>
#
#  통합 옵션: --asset db|web|ftps, --only U-01, --csv-out PATH
#  apply는 단일 항목 및 --approve-account-changes 필수.
#  옵션 :
#    -i 01,02,...        조치 대상 (기본: 01,02,03,04,06,11,12,13)
#                        05·07·08·09·10은 수동 항목이라 지정해도 보고만 함
#    -o DIR              verify CSV 저장 위치 (기본: 현재 디렉터리)
#    --su-users a,b      U-06 wheel 그룹에 넣을 계정 (없으면 U-06 조치 건너뜀)
#    --keep-shell a,b    U-11에서 셸을 유지할 서비스 계정
#    --admin-allow a,b   U-08 허용 관리자 (없으면 /etc/allseer/admin_allowlist)
#    --deny N            U-03 실패 허용 횟수 (기본 5)
#    --unlock N          U-03 잠금 해제 시간(초) (기본 600)
#    --tmout N           U-12 TMOUT(초) (기본 600)
#    --expire-weak       U-13 취약 해시 계정에 passwd -e 적용 (기본: 목록만 보고)
#
#  위험점수 : 항목 = 중요도(상3/중2/하1) × 결과(취약1.0/확인필요0.5/양호0)
#             위험지수 = 합계 ÷ 최대(N/A 제외) × 100, 등급 높음/보통/낮음 (아래 '위험 점수' 참고)
#  종료코드 : 0 취약 없음 / 1 취약 남음 / 2 옵션 오류 / 3 root 아님 / 4 롤백 실패
#  백업     : /root/allseer_backup/u01_u13_<시각>/ (files/, undo.sh, apply.log)
# ==========================================================================
set -u
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH

MODE="${1:-}"; [ $# -gt 0 ] && shift
ITEMS="01,02,03,04,06,11,12,13"
OUTDIR="."
ASSET=""; ASSET_WEIGHT=1
CSV_OUT=""; APPROVED=0
SU_USERS=""; KEEP_SHELL=""; ADMIN_ALLOW=""
DENY=5; UNLOCK=600; TMOUT_SEC=600; EXPIRE_WEAK=0
ROLLBACK_DIR=""

usage() { awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"; }

case "$MODE" in
  plan|apply|verify) ;;
  rollback) ROLLBACK_DIR="${1:-}"; [ $# -gt 0 ] && shift ;;
  -h|--help) usage; exit 0 ;;
  *) usage; exit 2 ;;
esac
while [ $# -gt 0 ]; do
  case "$1" in
    --asset) ASSET="${2:?}"; shift 2 ;;
    --csv-out) CSV_OUT="${2:?}"; shift 2 ;;
    --approve-account-changes) APPROVED=1; shift ;;
    -i|--only) ITEMS="${2:?}"; shift 2 ;;
    -o) OUTDIR="${2:?}"; shift 2 ;;
    --su-users) SU_USERS="${2:?}"; shift 2 ;;
    --keep-shell) KEEP_SHELL="${2:?}"; shift 2 ;;
    --admin-allow) ADMIN_ALLOW="${2:?}"; shift 2 ;;
    --deny) DENY="${2:?}"; shift 2 ;;
    --unlock) UNLOCK="${2:?}"; shift 2 ;;
    --tmout) TMOUT_SEC="${2:?}"; shift 2 ;;
    --expire-weak) EXPIRE_WEAK=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "알 수 없는 옵션: $1" >&2; exit 2 ;;
  esac
done
case "$ASSET" in db) ASSET_WEIGHT=3;; web) ASSET_WEIGHT=2;; ftps|ftp) ASSET_WEIGHT=1; ASSET=ftps;; *) echo "--asset db|web|ftps 필수" >&2; exit 2;; esac
ITEMS=${ITEMS//U-/}
[[ "$ITEMS" =~ ^(0[1-9]|1[0-3])(,(0[1-9]|1[0-3]))*$ ]] || exit 2
if [ "$MODE" = apply ]; then
  [[ "$ITEMS" != *,* ]] || { echo "apply는 단일 항목만 허용" >&2; exit 2; }
  (( APPROVED )) || { echo "계정 변경 승인 옵션 필요" >&2; exit 2; }
fi
for n in "$DENY" "$UNLOCK" "$TMOUT_SEC"; do [[ "$n" =~ ^[0-9]+$ ]] || { echo "숫자 옵션 오류: $n" >&2; exit 2; }; done
(( DENY >= 1 && DENY <= 5 )) || { echo "--deny는 1~5" >&2; exit 2; }
(( TMOUT_SEC >= 1 && TMOUT_SEC <= 600 )) || { echo "--tmout은 1~600" >&2; exit 2; }
(( EUID == 0 )) || { echo "root 권한으로 실행하세요: sudo bash $0 $MODE" >&2; exit 3; }

want() { [[ ",$ITEMS," == *",$1,"* ]]; }
csv_has() { [[ ",$1," == *",$2,"* ]]; }

# --------------------------------------------------------------------------
# 출력 / 실행 / 백업 / 되돌리기
# --------------------------------------------------------------------------
DRY=1; [ "$MODE" = apply ] && DRY=0
TS=$(date +%Y%m%d_%H%M%S)_$$
BK=""; LOG=/dev/null
declare -A BACKED=()

say()  { printf '%s\n' "$*" | tee -a "$LOG"; }
head_(){ say ""; say "==== [$1] $2 ===="; }
info() { say "  - $*"; }
skip() { say "  · 건너뜀: $*"; }
warn() { say "  ! 확인필요: $*"; }

# 명령 실행: plan에서는 출력만, apply에서는 실행
run() {
  if (( DRY )); then say "  [예정] $*"; return 0; fi
  say "  [실행] $*"
  "$@" >>"$LOG" 2>&1
  local rc=$?; (( rc )) && say "    → 실패(rc=$rc)"
  return $rc
}
# 되돌리기 명령을 undo.sh에 기록 (rollback 때 역순 실행)
undo() { (( DRY )) && return 0; { printf '%q ' "$@"; echo; } >> "$BK/undo.sh" || { say "롤백 기록 실패"; exit 5; }; }
# 파일 백업 (한 파일 1회). 없던 파일이면 rollback 때 삭제
backup_file() {
  local f="$1"
  (( DRY )) && return 0
  [ -n "${BACKED[$f]:-}" ] && return 0
  BACKED[$f]=1
  if [ -e "$f" ]; then
    cp -a --parents -- "$f" "$BK/files/" || { say "백업 실패: $f"; exit 5; }
    undo cp -a -- "$BK/files$f" "$f"
  else
    undo rm -f -- "$f"
  fi
}
# key = value 형식 설정 (pwquality.conf, faillock.conf)
set_kv_eq() {
  local f="$1" k="$2" v="$3"
  run sed -Ei "/^[[:space:]]*#?[[:space:]]*${k}[[:space:]]*=/d" "$f" || return 1
  if (( DRY )); then say "  [예정] echo '$k = $v' >> $f"; else say "  [실행] echo '$k = $v' >> $f"; echo "$k = $v" >> "$f"; fi
}
# key value 형식 설정 (login.defs)
set_kv_ws() {
  local f="$1" k="$2" v="$3"
  if grep -Eq "^[[:space:]]*${k}[[:space:]]" "$f"; then
    run sed -Ei "s|^[[:space:]]*${k}[[:space:]].*|${k}\t${v}|" "$f"
  elif (( DRY )); then say "  [예정] echo '$k $v' >> $f"
  else say "  [실행] echo '$k $v' >> $f"; printf '%s\t%s\n' "$k" "$v" >> "$f"; fi
}

# --------------------------------------------------------------------------
# 판정 보조 함수 (검토 문서의 보완 로직)
# --------------------------------------------------------------------------
# key = value / key value 모두 읽음. 주석·빈 줄 무시, 마지막 값 사용
active_value() {
  [ -f "$1" ] || return 1
  awk -v k="$2" '
    /^[[:space:]]*(#|$)/ {next}
    { line=$0; sub(/^[[:space:]]+/, "", line)
      if (match(line, "^" k "[[:space:]]*=")) v=substr(line, RLENGTH+1)
      else { n=split(line, f, /[[:space:]]+/); if (n>=2 && f[1]==k) v=f[2]; else next }
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); val=v }
    END { if (val != "") print val }' "$1"
}
# 권한 비트가 기준 이하인지 (606은 644 이하가 아님)
perm_le() { local a; a=$(stat -Lc %a -- "$1" 2>/dev/null) || return 1; (( (8#$a & ~8#$2 & 8#7777) == 0 )); }
is_nologin() { [[ "$1" =~ (nologin|false)$ ]]; }
FIXED_CMD_RE='^(sync|shutdown|halt)$'
today() { echo $(( $(date +%s) / 86400 )); }
pam_mod() { find /lib /usr/lib -path '*/security/*' -name "$1" 2>/dev/null | head -1; }

# root 외에 SSH/콘솔 로그인 가능한 관리자 계정 (sudo/admin/wheel 그룹, 셸 있음, 비밀번호 또는 키 보유)
login_admins() {
  local g u home sh hash out=""
  for g in sudo admin wheel; do
    getent group "$g" >/dev/null || continue
    for u in $(getent group "$g" | cut -d: -f4 | tr ',' ' ') \
             $(awk -F: -v gid="$(getent group "$g" | cut -d: -f3)" '$4==gid{print $1}' /etc/passwd); do
      [ "$u" = root ] && continue
      IFS=: read -r _ _ _ _ _ home sh < <(getent passwd "$u") || continue
      is_nologin "$sh" && continue
      hash=$(awk -F: -v u="$u" '$1==u{print $2}' /etc/shadow)
      if [[ "$hash" == \$* ]] || [ -s "$home/.ssh/authorized_keys" ]; then
        [[ " $out " == *" $u "* ]] || out="$out $u"
      fi
    done
  done
  echo "${out# }"
}
sshd_bin() { command -v sshd 2>/dev/null || { [ -x /usr/sbin/sshd ] && echo /usr/sbin/sshd; }; }
ssh_running() {
  systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null ||
  systemctl is-active --quiet ssh.socket 2>/dev/null ||
  port22_listen
}
port22_listen() {
  if command -v ss >/dev/null 2>&1; then ss -Hltn 'sport = :22' 2>/dev/null | grep -q .
  else cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '$2 ~ /:0016$/ && $4=="0A" {f=1} END{exit !f}'; fi
}
# 로그인 불필요 시스템 계정 중 셸 보유 (고정 명령·유지 목록 제외)
shell_candidates() {
  awk -F: '$3<1000 && $1!="root" && $7 !~ /(nologin|false)$/ {print $1":"$7}' /etc/passwd |
  while IFS=: read -r u sh; do
    [[ "$u" =~ $FIXED_CMD_RE ]] && continue
    csv_has "$KEEP_SHELL" "$u" && continue
    echo "$u:$sh"
  done
}
empty_groups() {
  awk -F: 'NR==FNR{p[$4]=1;next} $3>=1000 && $3!=65534 && $4=="" && !p[$3]{print $1":"$3}' /etc/passwd /etc/group
}
weak_hash_users() {
  awk -F: '$2 ~ /^\$(1|2a|2x)\$/ {print $1; next}
           $2 ~ /^[A-Za-z0-9.\/]{13}$/ {print $1}' /etc/shadow   # $1$=MD5, 13자=DES
}
effective_tmout() { env -i HOME=/nonexistent TERM=dumb bash -lc 'printf "%s" "${TMOUT-}"' 2>/dev/null; }

# --------------------------------------------------------------------------
# 판정 (verify / plan / apply 후 재확인 공통)
# 결과: R_STAT[U-xx]=양호|취약|확인필요|N/A, R_WHY[U-xx]=근거
# --------------------------------------------------------------------------
declare -A R_STAT=() R_WHY=() R_NAME=() R_LVL=()
setr() { R_STAT[$1]=$2; R_WHY[$1]=$3; }
R_NAME=( [U-01]="root 계정 원격 접속 제한" [U-02]="비밀번호 관리정책 설정" [U-03]="계정 잠금 임계값 설정"
         [U-04]="비밀번호 파일 보호" [U-05]="root 이외의 UID가 0 금지" [U-06]="사용자 계정 su 기능 제한"
         [U-07]="불필요한 계정 제거" [U-08]="관리자 그룹에 최소한의 계정 포함" [U-09]="계정이 존재하지 않는 GID 금지"
         [U-10]="동일한 UID 금지" [U-11]="사용자 shell 점검" [U-12]="세션 종료 시간 설정"
         [U-13]="안전한 비밀번호 암호화 알고리즘 사용" )
R_LVL=( [U-01]=상 [U-02]=상 [U-03]=상 [U-04]=상 [U-05]=상 [U-06]=상 [U-07]=하 [U-08]=중
        [U-09]=하 [U-10]=중 [U-11]=하 [U-12]=하 [U-13]=중 )

judge_u01() {
  local b v; b=$(sshd_bin)
  if [ -z "$b" ]; then setr U-01 양호 "sshd 미설치"; return; fi
  v=$("$b" -T 2>/dev/null | awk '$1=="permitrootlogin"{print $2; exit}')
  if [ -z "$v" ]; then setr U-01 확인필요 "sshd -T 실패 (설정 문법 확인)"
  elif [ "$v" = no ]; then setr U-01 양호 "PermitRootLogin no"
  elif ssh_running; then setr U-01 취약 "PermitRootLogin $v, SSH 동작 중(ssh.service/ssh.socket/22번)"
  else setr U-01 양호 "PermitRootLogin $v 이나 SSH 비활성"; fi
}
judge_u02() {
  local pwq=/etc/security/pwquality.conf pam=/etc/pam.d/common-password ld=/etc/login.defs bad=() k v
  grep -Eq '^[[:space:]]*password[[:space:]].*pam_pwquality\.so' "$pam" 2>/dev/null || bad+=("pam_pwquality 미적용")
  v=$(active_value "$pwq" minlen); [[ "${v:-}" =~ ^[0-9]+$ ]] && (( v >= 8 )) || bad+=("minlen=${v:-미설정}")
  for k in dcredit ucredit lcredit ocredit; do
    v=$(active_value "$pwq" $k); [[ "${v:-}" =~ ^-?[0-9]+$ ]] && (( v <= -1 )) || bad+=("$k=${v:-미설정}")
  done
  local mx mn; mx=$(active_value "$ld" PASS_MAX_DAYS); mn=$(active_value "$ld" PASS_MIN_DAYS)
  [[ "${mx:-}" =~ ^[0-9]+$ ]] && (( mx <= 90 )) || bad+=("PASS_MAX_DAYS=${mx:-미설정}")
  [[ "${mn:-}" =~ ^[0-9]+$ ]] && (( mn >= 1 )) || bad+=("PASS_MIN_DAYS=${mn:-미설정}")
  local acct; acct=$(awk -F: '$2 ~ /^\$/ && ($5=="" || $5>90 || $4=="" || $4<1) {printf "%s(min=%s,max=%s) ", $1, $4, $5}' /etc/shadow)
  [ -n "$acct" ] && bad+=("기존 계정 기간 미적용: ${acct% }")
  if (( ${#bad[@]} )); then setr U-02 취약 "$(IFS=';'; echo "${bad[*]}")"
  else setr U-02 양호 "pwquality 적용, minlen=$(active_value "$pwq" minlen), 복잡도 4종, MIN=$mn MAX=$mx, 기존 계정 적용"; fi
}
judge_u03() {
  local ca=/etc/pam.d/common-auth d
  if ! grep -Eq '^[[:space:]]*auth[[:space:]].*pam_faillock\.so.*preauth' "$ca" 2>/dev/null ||
     ! grep -Eq '^[[:space:]]*auth[[:space:]].*pam_faillock\.so.*authfail' "$ca" 2>/dev/null; then
    setr U-03 취약 "common-auth에 pam_faillock(preauth+authfail) 없음"; return
  fi
  d=$(grep -Eo '^[[:space:]]*auth[[:space:]].*pam_faillock\.so.*deny=[0-9]+' "$ca" | grep -Eo 'deny=[0-9]+' | tail -1 | cut -d= -f2)
  [ -z "$d" ] && d=$(active_value /etc/security/faillock.conf deny)
  [ -z "$d" ] && d=3   # pam_faillock 기본값
  if (( d >= 1 && d <= DENY )); then setr U-03 양호 "pam_faillock 적용, deny=$d, unlock_time=$(active_value /etc/security/faillock.conf unlock_time || true)"
  else setr U-03 취약 "pam_faillock 적용, deny=$d (기준 1~$DENY)"; fi
}
judge_u04() {
  local po so; po=$(stat -c %U:%G /etc/passwd); so=$(stat -c %U:%G /etc/shadow)
  local ev="/etc/passwd=$po $(stat -c %a /etc/passwd), /etc/shadow=$so $(stat -c %a /etc/shadow)"
  if [ "$po" = root:root ] && perm_le /etc/passwd 644 &&
     [[ "$so" == root:root || "$so" == root:shadow ]] && perm_le /etc/shadow 640; then setr U-04 양호 "$ev"
  else setr U-04 취약 "$ev"; fi
}
judge_u05() {
  local l; l=$(awk -F: '$3==0 && $1!="root"{printf "%s ", $1}' /etc/passwd)
  [ -z "$l" ] && setr U-05 양호 "root 외 UID 0 없음" || setr U-05 취약 "UID 0 계정: ${l% } (수동 조치)"
}
judge_u06() {
  local line g mem
  line=$(grep -E '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so' /etc/pam.d/su 2>/dev/null | tail -1)
  if [ -z "$line" ]; then
    if grep -Eq '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_wheel\.so' /etc/pam.d/su 2>/dev/null; then
      setr U-06 취약 "pam_wheel이 sufficient(trust)로만 설정 — su 제한 아님"
    else setr U-06 취약 "/etc/pam.d/su에 pam_wheel.so 없음"; fi
    return
  fi
  g=$(grep -Eo 'group=[^[:space:]]+' <<<"$line" | cut -d= -f2); g=${g:-wheel}
  if ! getent group "$g" >/dev/null; then setr U-06 확인필요 "pam_wheel group=$g 그룹 없음 (모든 사용자 su 불가)"; return; fi
  mem=$(getent group "$g" | cut -d: -f4)
  setr U-06 양호 "pam_wheel 적용(group=$g), 구성원: ${mem:-없음}"
}
judge_u07() {
  local a b c
  a=$(shell_candidates | tr '\n' ' ')
  b=$(lastlog -b 90 -u 1000-59999 2>/dev/null | awk 'NR>1{print $1}' | while read -r u; do
        is_nologin "$(getent passwd "$u" | cut -d: -f7)" || printf '%s ' "$u"; done)
  c=$(for u in lp uucp nuucp news games; do getent passwd "$u" | awk -F: '$7 !~ /(nologin|false)$/{printf "%s ", $1}'; done)
  if [ -z "$a$b$c" ]; then setr U-07 양호 "로그인 가능한 불필요 시스템 계정·90일 미접속 일반 계정 없음"
  else setr U-07 확인필요 "셸 보유 시스템 계정: ${a:-없음}/ 90일 미접속: ${b:-없음}/ 기본 계정: ${c:-없음} (사용 여부 수동 확인)"; fi
}
judge_u08() {
  local allow="$ADMIN_ALLOW" mem="" extra="" g u
  [ -z "$allow" ] && [ -r /etc/allseer/admin_allowlist ] && allow=$(grep -Ev '^[[:space:]]*(#|$)' /etc/allseer/admin_allowlist | tr '\n' ',' )
  for g in sudo admin wheel root; do
    getent group "$g" >/dev/null || continue
    for u in $( { getent group "$g" | cut -d: -f4 | tr ',' '\n'; getent passwd | awk -F: -v gid="$(getent group "$g" | cut -d: -f3)" '$4==gid {print $1}'; } | sort -u); do mem="$mem $g:$u"; csv_has "$allow" "$u" || extra="$extra $u"; done
  done
  if [ -z "$allow" ]; then setr U-08 확인필요 "허용 목록 없음. 관리자 그룹 구성원:${mem:- 없음} (--admin-allow 또는 /etc/allseer/admin_allowlist 지정)"
  elif [ -n "$extra" ]; then setr U-08 취약 "허용 목록 외 관리자:$extra"
  else setr U-08 양호 "관리자 그룹 구성원이 허용 목록 이내:${mem:- 없음}"; fi
}
judge_u09() {
  local l; l=$(empty_groups | tr '\n' ' ')
  [ -z "$l" ] && setr U-09 양호 "GID≥1000 빈 그룹 없음" || setr U-09 취약 "구성원 없는 그룹: ${l% } (소유 파일 확인 후 groupdel, 수동)"
}
judge_u10() {
  local l; l=$(awk -F: '{c[$3]++; u[$3]=u[$3] "," $1} END{for(i in c) if(c[i]>1) printf "UID=%s:%s ", i, substr(u[i],2)}' /etc/passwd)
  [ -z "$l" ] && setr U-10 양호 "중복 UID 없음" || setr U-10 취약 "${l% } (수동 조치)"
}
judge_u11() {
  local l; l=$(shell_candidates | tr '\n' ' ')
  if [ -n "$l" ]; then setr U-11 취약 "로그인 불필요 계정 셸: ${l% }"
  elif [ -n "$KEEP_SHELL" ]; then setr U-11 양호 "유지 예외: $KEEP_SHELL (sync·shutdown·halt 고정 명령 제외)"
  else setr U-11 양호 "로그인 불필요 시스템 계정에 셸 없음 (sync·shutdown·halt 제외)"; fi
}
judge_u12() {
  local t; t=$(effective_tmout)
  if [[ "$t" =~ ^[0-9]+$ ]] && (( t >= 1 && t <= 600 )); then setr U-12 양호 "로그인 셸 TMOUT=$t"
  else setr U-12 취약 "로그인 셸 TMOUT=${t:-미설정} (1~600 필요)"; fi
}
judge_u13() {
  local em pu w algos bad=()
  em=$(active_value /etc/login.defs ENCRYPT_METHOD)
  [[ "${em^^}" =~ ^(SHA512|YESCRYPT)$ ]] || bad+=("ENCRYPT_METHOD=${em:-미설정}")
  pu=$(grep -E '^[[:space:]]*password[[:space:]].*pam_unix\.so' /etc/pam.d/common-password 2>/dev/null)
  grep -Eqw 'md5|bigcrypt|blowfish' <<<"$pu" && bad+=("pam_unix 취약 옵션")
  w=$(weak_hash_users | tr '\n' ' '); [ -n "$w" ] && bad+=("취약 해시 계정: ${w% }")
  algos=$(awk -F: '$2 ~ /^\$/ {split($2,a,"$"); c[a[2]]++} END{for(k in c) printf "%s=%d ", k, c[k]}' /etc/shadow)
  if (( ${#bad[@]} )); then setr U-13 취약 "$(IFS=';'; echo "${bad[*]}")"
  else setr U-13 양호 "ENCRYPT_METHOD=$em, 해시 분포: ${algos:-비밀번호 계정 없음}"; fi
}

judge_all() { local i; for i in 01 02 03 04 05 06 07 08 09 10 11 12 13; do "judge_u$i"; done; }

# --------------------------------------------------------------------------
# 위험 점수
#   항목 점수 = 중요도 가중치(상 3 / 중 2 / 하 1) × 결과 계수(취약 1.0 / 확인필요 0.5 / 양호·N/A 0)
#   위험지수  = 항목 점수 합 ÷ 최대 점수(N/A 제외) × 100
#   위험등급  = 높음: 상 항목 취약 2개 이상 또는 지수 ≥ 40
#               보통: 상 항목 취약 1개 또는 지수 ≥ 15
#               낮음: 그 외
#   (내부 계산은 0.5 단위를 피하려고 2배 정수로 함)
# --------------------------------------------------------------------------
W_HIGH=3; W_MID=2; W_LOW=1; GRADE_HIGH=40; GRADE_MID=15
lvl_w() { case "$1" in 상) echo $W_HIGH;; 중) echo $W_MID;; *) echo $W_LOW;; esac; }
# 항목 점수 ×2 (정수)
risk2() {
  local c=$1 w; w=$(lvl_w "${R_LVL[$c]}")
  case "${R_STAT[$c]}" in 취약) echo $((w*2*ASSET_WEIGHT));; 확인필요) echo "$((w*ASSET_WEIGHT))";; *) echo 0;; esac
}
half() { printf '%d.%d' $(( $1 / 2 )) $(( ($1 % 2) * 5 )); }
# 결과: RISK_SUM2, RISK_MAX2, RISK_IDX, RISK_GRADE, RISK_HIGH_VULN
risk_calc() {
  local i c
  RISK_SUM2=0; RISK_MAX2=0; RISK_HIGH_VULN=0
  for i in 01 02 03 04 05 06 07 08 09 10 11 12 13; do
    c=U-$i
    [ "${R_STAT[$c]}" = N/A ] && continue
    RISK_MAX2=$(( RISK_MAX2 + $(lvl_w "${R_LVL[$c]}") * 2 * ASSET_WEIGHT ))
    RISK_SUM2=$(( RISK_SUM2 + $(risk2 $c) ))
    [ "${R_LVL[$c]}" = 상 ] && [ "${R_STAT[$c]}" = 취약 ] && RISK_HIGH_VULN=$((RISK_HIGH_VULN+1))
  done
  (( RISK_MAX2 )) && RISK_IDX=$(( (RISK_SUM2 * 100 + RISK_MAX2 / 2) / RISK_MAX2 )) || RISK_IDX=0
  if (( RISK_HIGH_VULN >= 2 || RISK_IDX >= GRADE_HIGH )); then RISK_GRADE=높음
  elif (( RISK_HIGH_VULN == 1 || RISK_IDX >= GRADE_MID )); then RISK_GRADE=보통
  else RISK_GRADE=낮음; fi
}
risk_line() { risk_calc; echo "위험지수 ${RISK_IDX}/100 (점수 $(half $RISK_SUM2)/$(half $RISK_MAX2)) | 위험등급 ${RISK_GRADE} | 상 항목 취약 ${RISK_HIGH_VULN}개"; }

print_results() {
  local i c bad=0 cnt_v=0 cnt_m=0 cnt_g=0 cnt_n=0
  say ""; say "---------------- 판정 결과 ($1) ----------------"
  for i in 01 02 03 04 05 06 07 08 09 10 11 12 13; do
    c=U-$i
    say "[$c] (${R_LVL[$c]}) ${R_NAME[$c]} | ${R_STAT[$c]} | 위험점수 $(half "$(risk2 $c)")"
    say "       근거: ${R_WHY[$c]}"
    case "${R_STAT[$c]}" in 취약) cnt_v=$((cnt_v+1));; 확인필요) cnt_m=$((cnt_m+1));; 양호) cnt_g=$((cnt_g+1));; *) cnt_n=$((cnt_n+1));; esac
  done
  bad=$cnt_v
  say "------------------------------------------------"
  say "양호 $cnt_g / 취약 $cnt_v / 확인필요 $cnt_m / N/A $cnt_n"
  say "$(risk_line)"
  return $(( bad > 0 ))
}
write_csv() {
  local f="$1" i c w
  mkdir -p -- "$(dirname "$f")" || return 1
  printf '\357\273\277항목,항목명,중요도,결과,요약,위험점수,자산\n' > "$f" || return 1
  for i in 01 02 03 04 05 06 07 08 09 10 11 12 13; do
    c=U-$i; w=${R_WHY[$c]//\"/\"\"}
    printf '%s,"%s",%s,%s,"%s",%s,%s\n' "$c" "${R_NAME[$c]}" "${R_LVL[$c]}" "${R_STAT[$c]}" "$w" "$(half "$(risk2 $c)")" "$ASSET" >> "$f" || return 1
  done
  risk_calc
  printf '합계,"위험지수 %s/100 · 위험등급 %s",,,"상 항목 취약 %s개",%s\n' "$RISK_IDX" "$RISK_GRADE" "$RISK_HIGH_VULN" "$(half $RISK_SUM2)" >> "$f"
  chmod 600 "$f"
}

# --------------------------------------------------------------------------
# 조치 함수 (자동 / 조건부 자동)
# --------------------------------------------------------------------------
fix_u01() {
  head_ U-01 "root 계정 원격 접속 제한"
  [ "${R_STAT[U-01]}" = 양호 ] && { skip "이미 양호 (${R_WHY[U-01]})"; return; }
  local b admins F=/etc/ssh/sshd_config.d/00-allseer-u01.conf
  b=$(sshd_bin) || true; [ -z "$b" ] && { skip "sshd 없음"; return; }
  grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config 2>/dev/null ||
    { warn "sshd_config에 sshd_config.d Include 없음 → 수동 조치"; return; }
  admins=$(login_admins)
  [ -z "$admins" ] && { warn "root 외 로그인 가능한 sudo 계정 없음 → 잠김 위험으로 건너뜀"; return; }
  info "root 대신 접속할 관리자: $admins"
  backup_file "$F"
  if (( DRY )); then say "  [예정] echo 'PermitRootLogin no' > $F"
  else say "  [실행] echo 'PermitRootLogin no' > $F"; printf '# ALLSEER U-01 %s\nPermitRootLogin no\n' "$TS" > "$F"; chmod 600 "$F"; fi
  if ! run "$b" -t; then
    (( DRY )) || { rm -f -- "$F"; warn "sshd -t 실패 → 파일 제거, 수동 조치"; }; return
  fi
  if (( ! DRY )); then
    if systemctl is-active --quiet ssh 2>/dev/null; then run systemctl reload ssh || run systemctl restart ssh
    else info "ssh.service 미동작(ssh.socket 기동 또는 중지) → 다음 sshd 기동부터 적용"; fi
  fi
  info "※ 새 터미널에서 '$admins' 계정 SSH 접속을 확인한 뒤 기존 세션을 닫으세요"
}

fix_u02() {
  head_ U-02 "비밀번호 관리정책 설정"
  local pwq=/etc/security/pwquality.conf pam=/etc/pam.d/common-password kv k v
  if ! dpkg-query -W -f='${Status}' libpam-pwquality 2>/dev/null | grep -q 'ok installed'; then
    backup_file "$pam"
    if ! run env DEBIAN_FRONTEND=noninteractive apt-get install -y libpam-pwquality; then
      warn "libpam-pwquality 설치 실패(네트워크/저장소 확인) → PAM 적용 안 됨. 설치 후 다시 실행"
    fi
  else info "libpam-pwquality 설치됨"; fi
  if [ -f "$pwq" ] || (( DRY )); then
    backup_file "$pwq"
    for kv in minlen=8 dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1; do set_kv_eq "$pwq" "${kv%%=*}" "${kv#*=}"; done
  else warn "$pwq 없음 → 복잡도 설정 건너뜀"; fi
  backup_file /etc/login.defs
  set_kv_ws /etc/login.defs PASS_MAX_DAYS 90
  set_kv_ws /etc/login.defs PASS_MIN_DAYS 1
  # 기존 계정: 해시 보유 + 마지막 변경 90일 이내만 chage (그 외는 즉시 만료되어 키 로그인까지 막힐 수 있음)
  backup_file /etc/shadow
  local t u last mn mx age risky=""
  t=$(today)
  while IFS=: read -r u last mn mx; do
    [[ "$last" =~ ^[0-9]+$ ]] && (( last > 0 )) || { risky="$risky $u(변경일 없음)"; continue; }
    age=$(( t - last ))
    if (( age >= 90 )); then risky="$risky $u(${age}일 경과)"; continue; fi
    run chage -M 90 -m 1 "$u" && undo chage -M "${mx:--1}" -m "${mn:-0}" "$u"
  done < <(awk -F: '$2 ~ /^\$/ && ($5=="" || $5>90 || $4=="" || $4<1) {print $1":"$3":"$4":"$5}' /etc/shadow)
  [ -n "$risky" ] && warn "즉시 만료 위험으로 제외:$risky → passwd로 재설정 후 'chage -M 90 -m 1 <계정>'"
  return 0
}

fix_u03() {
  head_ U-03 "계정 잠금 임계값 설정"
  [ "${R_STAT[U-03]}" = 양호 ] && { skip "이미 양호 (${R_WHY[U-03]})"; return; }
  [ -z "$(pam_mod pam_faillock.so)" ] && { warn "pam_faillock.so 모듈 없음 → 수동"; return; }
  local fc=/etc/security/faillock.conf P1=/usr/share/pam-configs/allseer-faillock P2=/usr/share/pam-configs/allseer-faillock-notify f
  for f in /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password \
           /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive "$fc" "$P1" "$P2"; do backup_file "$f"; done
  [ -f "$fc" ] || { (( DRY )) || : > "$fc"; }
  set_kv_eq "$fc" deny "$DENY"
  set_kv_eq "$fc" unlock_time "$UNLOCK"
  if (( DRY )); then say "  [예정] $P1, $P2 프로파일 생성 후 pam-auth-update --enable"
  else
    say "  [실행] $P1, $P2 생성"
    printf 'Name: ALLSEER faillock (authfail/authsucc)\nDefault: no\nPriority: 0\nAuth-Type: Primary\nAuth:\n\t[default=die]\tpam_faillock.so authfail\n\tsufficient\tpam_faillock.so authsucc\n' > "$P1"
    printf 'Name: ALLSEER faillock (preauth)\nDefault: no\nPriority: 1024\nAuth-Type: Primary\nAuth:\n\trequisite\tpam_faillock.so preauth\n' > "$P2"
    chmod 644 "$P1" "$P2"
  fi
  run env DEBIAN_FRONTEND=noninteractive pam-auth-update --enable allseer-faillock allseer-faillock-notify
  undo bash -c 'DEBIAN_FRONTEND=noninteractive pam-auth-update --disable allseer-faillock allseer-faillock-notify || true'
  (( DRY )) && return 0
  # 안전 점검: preauth → pam_unix → authfail → authsucc 순서, pam_unix 유지
  local order; order=$(grep -nE '^[[:space:]]*auth' /etc/pam.d/common-auth | grep -Eo 'pam_faillock\.so (preauth|authfail|authsucc)|pam_unix\.so' | tr '\n' '|')
  if [[ "$order" != *"pam_faillock.so preauth|pam_unix.so|pam_faillock.so authfail|pam_faillock.so authsucc"* ]]; then
    warn "common-auth 순서 이상($order) → U-03 변경 되돌림 (pam-auth-update 로컬 수정 감지 가능성, 수동 조치)"
    for f in /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive; do
      [ -e "$BK/files$f" ] && cp -a -- "$BK/files$f" "$f"
    done
    rm -f -- "$P1" "$P2"
  else info "common-auth 순서 확인: $order"; fi
}

fix_u04() {
  head_ U-04 "비밀번호 파일 보호"
  [ "${R_STAT[U-04]}" = 양호 ] && { skip "이미 양호 (${R_WHY[U-04]})"; return; }
  local f
  for f in /etc/passwd /etc/shadow; do
    backup_file "$f"
    (( DRY )) || undo chown "$(stat -c %U:%G "$f")" "$f"
    (( DRY )) || undo chmod "$(stat -c %a "$f")" "$f"
  done
  [ "$(stat -c %U:%G /etc/passwd)" = root:root ] || run chown root:root /etc/passwd
  perm_le /etc/passwd 644 || run chmod 644 /etc/passwd
  # U-18 조치(root:root 400)가 된 서버는 유지
  local so; so=$(stat -c %U:%G /etc/shadow)
  if [[ "$so" == root:root || "$so" == root:shadow ]]; then perm_le /etc/shadow 640 || run chmod 640 /etc/shadow
  else run chown root:shadow /etc/shadow; perm_le /etc/shadow 640 || run chmod 640 /etc/shadow; fi
}

fix_u06() {
  head_ U-06 "사용자 계정 su 기능 제한"
  [ "${R_STAT[U-06]}" = 양호 ] && { skip "이미 양호 (${R_WHY[U-06]})"; return; }
  [ -z "$SU_USERS" ] && { warn "--su-users 미지정 → 건너뜀 (예: --su-users ubuntu)"; return; }
  local u ok=""
  for u in ${SU_USERS//,/ }; do getent passwd "$u" >/dev/null && ok="$ok $u" || warn "계정 없음: $u"; done
  [ -z "$ok" ] && { warn "유효한 su 허용 계정 없음 → 건너뜀"; return; }
  grep -Eq '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_rootok\.so' /etc/pam.d/su ||
    { warn "/etc/pam.d/su에 pam_rootok 줄 없음 → 수동"; return; }
  backup_file /etc/pam.d/su
  backup_file /etc/group
  backup_file /etc/gshadow
  if ! getent group wheel >/dev/null; then run groupadd wheel && undo groupdel wheel; fi
  for u in $ok; do
    if ! id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -qx wheel; then run gpasswd -a "$u" wheel && undo gpasswd -d "$u" wheel; fi
  done
  backup_file /etc/pam.d/su
  run sed -Ei '/^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_rootok\.so/a auth       required   pam_wheel.so use_uid group=wheel' /etc/pam.d/su
  info "wheel 구성원:$ok (sudo는 영향 없음)"
}

fix_u11() {
  head_ U-11 "사용자 shell 점검"
  local u sh n=0
  backup_file /etc/passwd
  while IFS=: read -r u sh; do
    [ -z "$u" ] && continue
    run usermod -s /usr/sbin/nologin "$u" && undo usermod -s "$sh" "$u"; n=$((n+1))
  done < <(shell_candidates)
  (( n )) || skip "대상 계정 없음 (sync·shutdown·halt${KEEP_SHELL:+, $KEEP_SHELL} 제외)"
}

fix_u12() {
  head_ U-12 "세션 종료 시간 설정"
  [ "${R_STAT[U-12]}" = 양호 ] && { skip "이미 양호 (${R_WHY[U-12]})"; return; }
  local F=/etc/profile.d/99-allseer-tmout.sh
  if grep -Eqs '^[[:space:]]*readonly[[:space:]]+TMOUT' /etc/profile /etc/bash.bashrc /etc/profile.d/*.sh; then
    warn "다른 파일에서 TMOUT을 readonly로 고정 중 → 해당 파일 값 수동 수정"; return
  fi
  backup_file "$F"
  if (( DRY )); then say "  [예정] $F 생성 (TMOUT=$TMOUT_SEC, readonly, export)"
  else
    say "  [실행] $F 생성 (TMOUT=$TMOUT_SEC)"
    printf '# ALLSEER U-12 %s\nTMOUT=%s\nreadonly TMOUT\nexport TMOUT\n' "$TS" "$TMOUT_SEC" > "$F"; chmod 644 "$F"
  fi
}

fix_u13() {
  head_ U-13 "안전한 비밀번호 암호화 알고리즘 사용"
  local em; em=$(active_value /etc/login.defs ENCRYPT_METHOD)
  if [[ "${em^^}" =~ ^(SHA512|YESCRYPT)$ ]]; then info "ENCRYPT_METHOD=$em 유지"
  else backup_file /etc/login.defs; set_kv_ws /etc/login.defs ENCRYPT_METHOD YESCRYPT; fi
  if grep -E '^[[:space:]]*password[[:space:]].*pam_unix\.so' /etc/pam.d/common-password 2>/dev/null | grep -Eqw 'md5|bigcrypt|blowfish'; then
    backup_file /etc/pam.d/common-password
    run sed -Ei '/^[[:space:]]*password[[:space:]].*pam_unix\.so/ s/[[:space:]](md5|bigcrypt|blowfish)\b/ yescrypt/' /etc/pam.d/common-password
  fi
  local w u last; w=$(weak_hash_users | tr '\n' ' ')
  if [ -z "$w" ]; then info "취약 해시 계정 없음"
  elif (( EXPIRE_WEAK )); then
    backup_file /etc/shadow
    for u in $w; do
      last=$(awk -F: -v u="$u" '$1==u{print $3}' /etc/shadow)
      run passwd -e "$u" && undo chage -d "${last:--1}" "$u"
    done
    info "다음 로그인 때 비밀번호 변경 강제:$w (키 로그인 계정은 관리자가 직접 재설정)"
  else warn "취약 해시 계정: ${w% } → passwd로 재설정 (또는 --expire-weak)"; fi
}

report_manual() {
  head_ "U-05·07·08·09·10" "수동 조치 항목 (변경하지 않음)"
  local c; for c in U-05 U-07 U-08 U-09 U-10; do info "[$c] ${R_STAT[$c]} — ${R_WHY[$c]}"; done
  info "조치 방법은 3단계 검토 문서의 해당 항목 참고"
}

# --------------------------------------------------------------------------
# rollback
# --------------------------------------------------------------------------
do_rollback() {
  local d="$ROLLBACK_DIR"
  [ -n "$d" ] && [ -f "$d/undo.sh" ] || { echo "백업 디렉터리가 아니거나 undo.sh 없음: ${d:-미지정}" >&2; exit 2; }
  LOG="$d/rollback.log"; : > "$LOG"
  say "롤백: $d ($(wc -l < "$d/undo.sh")개 작업, 역순 실행)"
  local line fail=0
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    say "  [되돌림] $line"
    eval "$line" >>"$LOG" 2>&1 || { fail=1; say "    → 실패"; }
  done < <(tac "$d/undo.sh")
  local b; b=$(sshd_bin) || true
  if [ -n "$b" ] && systemctl is-active --quiet ssh 2>/dev/null; then "$b" -t && systemctl reload ssh; fi
  (( fail )) && { say "일부 되돌림 실패 — $LOG 확인"; exit 4; }
  say "롤백 완료. 참고: apt로 설치한 libpam-pwquality는 제거하지 않음"
  exit 0
}

# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
[ "$MODE" = rollback ] && do_rollback

if [ "$MODE" = apply ]; then
  BK="/root/allseer_backup/u01_u13_$TS"
  mkdir -p -- "$BK/files" || exit 2
  : > "$BK/undo.sh"; LOG="$BK/apply.log"; : > "$LOG"
fi

say "ALLSEER U-01~U-13 자동 조치 | 모드=$MODE | $(hostname) | $(date '+%F %T')"
say "OS: $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}") | 대상 항목: $ITEMS"
judge_all

if [ "$MODE" = verify ]; then
  print_results "재확인"; rc=$?
  csv="${CSV_OUT:-$OUTDIR/fix_u01_u13_verify_$(hostname)_$TS.csv}"; write_csv "$csv" || exit 5
  say ""; say "CSV: $csv"; exit $rc
fi

print_results "조치 전" >/dev/null
risk_calc; BEFORE_IDX=$RISK_IDX; BEFORE_GRADE=$RISK_GRADE
[ "$MODE" = apply ] && write_csv "$BK/before.csv"
(( DRY )) && { print_results "현재"; say ""; say "======== 조치 예정 (plan: 변경 없음) ========"; }

for i in 01 02 03 04 06 11 12 13; do
  if want "$i" && [ "${R_STAT[U-$i]}" = 취약 ]; then "fix_u$i"; fi
done
report_manual

if [ "$MODE" = apply ]; then
  judge_all
  print_results "조치 후"; rc=$?
  write_csv "$BK/after.csv" || exit 5
  if [ -n "$CSV_OUT" ]; then write_csv "$CSV_OUT" || exit 5; fi
  say ""; say "위험도 변화: 조치 전 ${BEFORE_IDX}/100 (${BEFORE_GRADE}) → 조치 후 ${RISK_IDX}/100 (${RISK_GRADE})"
  say ""; say "백업·되돌리기: $BK"
  say "  조치 전/후 CSV: $BK/before.csv, $BK/after.csv"
  say "  롤백: sudo bash $0 rollback $BK"
  exit $rc
fi
exit 0
