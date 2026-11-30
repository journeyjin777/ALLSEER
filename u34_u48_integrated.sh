#!/usr/bin/env bash
# ALLSEER U-34~U-48: read-only default; only explicitly approved narrow fixes.
set -u
umask 077
MODE=--check; ASSET=web; ONLY=; CSV_OUT=
while (($#)); do
 case "$1" in
 --check|--fix) MODE=$1;;
 --asset|--only|--csv-out) opt=$1; shift; (($#)) || exit 2; case "$opt" in --asset) ASSET=$1;; --only) ONLY=$1;; --csv-out) CSV_OUT=$1;; esac;;
 *) echo "Unknown option: $1" >&2; exit 2;;
 esac; shift
done
case "$ASSET" in db) ASSET_WEIGHT=3;; web) ASSET_WEIGHT=2;; ftps|ftp) ASSET=ftps; ASSET_WEIGHT=1;; *) exit 2;; esac
[[ -z "$ONLY" || "$ONLY" =~ ^U-(3[4-9]|4[0-8])$ ]] || exit 2
[[ "$MODE" != --fix || -n "$ONLY" ]] || { echo '--fix requires --only U-xx' >&2; exit 2; }
[[ $(id -u) == 0 ]] || exit 1
for cmd in ss systemctl stat find grep awk ps apt; do command -v "$cmd" >/dev/null || { echo "Missing $cmd" >&2; exit 3; }; done
ss -tulnp >/dev/null 2>&1 || exit 3
systemctl list-units --no-pager >/dev/null 2>&1 || exit 3
CSV_OUT=${CSV_OUT:-./u34_u48_$(date +%Y%m%d_%H%M%S).csv}
BEFORE_CSV="$CSV_OUT.before.csv"
mkdir -p -- "$(dirname "$CSV_OUT")" || exit 5
for f in "$CSV_OUT" "$BEFORE_CSV"; do printf '\357\273\277항목,항목명,중요도,결과,요약,위험점수,자산\n' > "$f" || exit 5; done
FAILED=0
BACKUP_DIR=
log(){ printf '%s\n' "$*" >&2; }
backup_file(){
 [[ -f "$1" && ! -L "$1" ]] || return 1
 if [[ -z "$BACKUP_DIR" ]]; then BACKUP_DIR=$(mktemp -d /var/backups/allseer_u34_u48.XXXXXXXX) || return 1; fi
 cp -a --parents -- "$1" "$BACKUP_DIR" || return 1
}
check_U34() {
  local port_open xinetd_on inetd_on
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':79\b' || true)
  xinetd_on=$(grep -iE 'disable.*=.*no' /etc/xinetd.d/finger 2>/dev/null || true)
  inetd_on=$(grep -E '^finger\b' /etc/inetd.conf 2>/dev/null || true)
  [ -z "$port_open" ] && [ -z "$xinetd_on" ] && [ -z "$inetd_on" ]
}

check_U35() {
  local ftp_anon smb_anon
  ftp_anon=$(grep -iE '^\s*anonymous_enable\s*=\s*YES' /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf 2>/dev/null || true)
  smb_anon=$(grep -iE '^\s*guest ok\s*=\s*yes' /etc/samba/smb.conf 2>/dev/null || true)
  [ -z "$ftp_anon" ] && [ -z "$smb_anon" ]
}

check_U36() {
  local port_open xinetd_on
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':(512|513|514)\b' || true)
  xinetd_on=$(grep -iE 'disable.*=.*no' /etc/xinetd.d/rsh /etc/xinetd.d/rlogin /etc/xinetd.d/rexec 2>/dev/null || true)
  [ -z "$port_open" ] && [ -z "$xinetd_on" ]
}

check_U37() {
  local f perm owner
  for f in /etc/crontab /etc/cron.allow /etc/cron.deny; do
    if [ -f "$f" ]; then
      perm=$(stat -c "%a" "$f")
      owner=$(stat -c "%U" "$f")
      if [ "$owner" != "root" ] || (( (8#$perm & ~0640) != 0 )); then
        return 1
      fi
    fi
  done
  # Executable and spool policy require separate review; do not change SGID.
  return 0
}

check_U38() {
  local port_open xinetd_on
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':(7|9|13|19)\b' || true)
  xinetd_on=$(grep -iE 'disable.*=.*no' /etc/xinetd.d/echo* /etc/xinetd.d/discard* /etc/xinetd.d/daytime* /etc/xinetd.d/chargen* 2>/dev/null || true)
  [ -z "$port_open" ] && [ -z "$xinetd_on" ]
}

check_U39() {
  local proc port_open
  proc=$(ps -ef | grep -E '\[nfsd\]|rpc\.mountd' | grep -v grep || true)
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':2049\b' || true)
  [ -z "$proc" ] && [ -z "$port_open" ]
}

check_U40() {
  if [ -f /etc/exports ]; then
    local perm owner star
    perm=$(stat -c "%a" /etc/exports)
    owner=$(stat -c "%U" /etc/exports)
    star=$(grep -vE '^\s*#|^\s*$' /etc/exports | grep '\*' || true)
    if [ "$owner" != "root" ] || [ "$perm" -gt 644 ] || [ -n "$star" ]; then
      return 1
    fi
  fi
  return 0
}

check_U41() {
  local active proc
  active=$(systemctl is-active autofs 2>/dev/null | grep -w "active" || true)
  proc=$(ps -ef | grep -E 'automount|autofs' | grep -v grep || true)
  [ -z "$active" ] && [ -z "$proc" ]
}

check_U42() {
  local port_open
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':111\b' || true)
  [ -z "$port_open" ]
}

check_U43() {
  local proc
  proc=$(ps -ef | grep -E 'ypserv|ypbind|ypxfrd|rpc\.yppasswdd|rpc\.ypupdated' | grep -v grep || true)
  [ -z "$proc" ]
}

check_U44() {
  local port_open xinetd_on
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':(69|517|518)\b' || true)
  xinetd_on=$(grep -iE 'disable.*=.*no' /etc/xinetd.d/tftp /etc/xinetd.d/talk /etc/xinetd.d/ntalk 2>/dev/null || true)
  [ -z "$port_open" ] && [ -z "$xinetd_on" ]
}

check_U45() {
  if command -v postfix >/dev/null 2>&1; then
    local upgradable
    upgradable=$(apt list --upgradable 2>/dev/null | grep -E '^postfix/' || true)
    [ -z "$upgradable" ]
  else
    return 0
  fi
}

check_U46() {
  if [ -f /etc/mail/sendmail.cf ]; then
    grep -qE '^O PrivacyOptions=.*restrictqrun' /etc/mail/sendmail.cf || return 1
  fi
  if command -v postconf >/dev/null 2>&1 && [ -f /etc/postfix/main.cf ]; then
    [[ "$(postconf -h authorized_submit_users 2>/dev/null)" == root ]] || return 1
    return 0
  fi
  if [ -f /usr/sbin/postsuper ]; then
    local perm
    perm=$(stat -c "%a" /usr/sbin/postsuper)
    [ $((perm % 10)) -eq 0 ] || return 1
  fi
  return 0
}

check_U47() {
  if command -v postconf >/dev/null 2>&1; then
    postconf -h smtpd_relay_restrictions smtpd_recipient_restrictions 2>/dev/null | grep -Eq "(^|[[:space:],])(reject_unauth_destination|defer_unauth_destination)([[:space:],]|$)" || return 1
  fi
  return 0
}

check_U48() {
  if [ -f /etc/mail/sendmail.cf ]; then
    grep -qE '^O PrivacyOptions=.*(noexpn|goaway)' /etc/mail/sendmail.cf || return 1
    grep -qE '^O PrivacyOptions=.*(novrfy|goaway)' /etc/mail/sendmail.cf || return 1
  fi
  if command -v postconf >/dev/null 2>&1; then
    postconf disable_vrfy_command 2>/dev/null | grep -qw "yes" || return 1
  fi
  return 0
}


fix_U37(){
 local f
 # Back up all targets before any modification. Preserve executable cron scripts and spool owners.
 for f in /etc/crontab /etc/cron.allow /etc/cron.deny; do
   [[ ! -e "$f" && ! -L "$f" ]] && continue
   backup_file "$f" || return 1
 done
 for f in /etc/crontab /etc/cron.allow /etc/cron.deny; do
   [[ -f "$f" && ! -L "$f" ]] || continue
   chown root:root "$f" && chmod 640 "$f" || return 1
 done
}
status_for(){
 local code=$1 rc
 "check_$code"; rc=$?
 if ((rc==0)); then STATUS=양호; else STATUS=취약; fi
 # Original checks are incomplete for these policy/version-dependent items.
 case "$code" in U37|U45|U47) [[ "$STATUS" != 양호 ]] || STATUS=확인필요;; esac
}
csv_row(){
 local file=$1 code=$2 name=$3 sev=$4 status=$5 reason=$6 pts=3 factor risk
 [[ "$sev" == M ]] && pts=2
 case "$status" in 취약) factor=1;; 확인필요) factor=0.5;; *) factor=0;; esac
 risk=$(awk -v p="$pts" -v w="$ASSET_WEIGHT" -v f="$factor" 'BEGIN{print p*w*f}')
 printf 'U-%s,"%s",%s,%s,"%s",%s,%s\n' "${code#U}" "${name//\"/\"\"}" "$sev" "$status" "${reason//\"/\"\"}" "$risk" "$ASSET" >> "$file" || exit 5
}
run_item(){
 local code=$1 sev=$2 name=$3 before reason='기존 제한적 진단 기준; 서비스 의존성 별도 확인'
 [[ -z "$ONLY" || "$ONLY" == U-${code#U} ]] || return 0
 status_for "$code"; before=$STATUS
 if [[ "$code" == U45 ]]; then
   local installed candidate cache now
   installed=$(dpkg-query -W -f='${Version}' postfix 2>/dev/null || true)
   candidate=$(apt-cache policy postfix 2>/dev/null | awk '/Candidate:/ {print $2; exit}')
   cache=$(stat -c %Y /var/lib/apt/periodic/update-success-stamp 2>/dev/null || echo 0)
   now=$(date +%s)
   STATUS=확인필요
   if [[ -n "$installed" && -n "$candidate" && "$candidate" != '(none)' ]] && (( now >= cache && now-cache <= 86400 )) && apt-cache policy postfix | grep -q 'noble-security'; then
     if dpkg --compare-versions "$installed" lt "$candidate"; then STATUS=취약
     elif dpkg --compare-versions "$installed" eq "$candidate"; then STATUS=양호; fi
   fi
   reason="Postfix 설치=$installed; 후보=$candidate; APT 갱신 stamp=$cache; 24시간 이내 갱신 및 보안 저장소 후보 기준; 벤더 권고 별도 확인"
   before=$STATUS
 fi
 csv_row "$BEFORE_CSV" "$code" "$name" "$sev" "$before" "$reason"
 if [[ "$MODE" == --fix && "$before" == 취약 ]]; then
   case "$code" in
     U37) if fix_U37; then status_for "$code"; reason='cron 설정 파일만 조치; 실행파일 및 spool 수동 확인'; else reason='백업 또는 조치 실패'; FAILED=1; fi;;
     *) reason='서비스 영향 검토 및 수동 승인 필요'; FAILED=1;;
   esac
 fi
 csv_row "$CSV_OUT" "$code" "$name" "$sev" "$STATUS" "$reason"
 log "U-${code#U}: $before -> $STATUS ($reason)"
}
run_item "U34" "H" "Finger 서비스 비활성화"
run_item "U35" "H" "공유 서비스에 대한 익명 접근 제한 설정"
run_item "U36" "H" "r 계열 서비스 비활성화"
run_item "U37" "H" "crontab 설정파일 권한 설정 미흡"
run_item "U38" "H" "DoS 공격에 취약한 서비스 비활성화"
run_item "U39" "H" "불필요한 NFS 서비스 비활성화"
run_item "U40" "H" "NFS 접근 통제"
run_item "U41" "H" "불필요한 automountd 제거"
run_item "U42" "H" "불필요한 RPC 서비스 비활성화"
run_item "U43" "H" "NIS, NIS+ 점검"
run_item "U44" "H" "tftp, talk 서비스 비활성화"
run_item "U45" "H" "메일 서비스 버전 점검 (Postfix 유지)"
run_item "U46" "H" "일반 사용자의 메일 서비스 실행 방지"
run_item "U47" "H" "스팸 메일 릴레이 제한"
run_item "U48" "M" "expn, vrfy 명령어 제한"
case "$ASSET" in web) services=(apache2 ssh tailscaled);; db) services=(mariadb ssh tailscaled);; ftps) services=(vsftpd ssh tailscaled);; esac
for svc in "${services[@]}"; do log "Service $svc: $(systemctl is-active "$svc" 2>/dev/null || true)"; done
[[ -z "$BACKUP_DIR" ]] || log "Backup: $BACKUP_DIR"
exit "$FAILED"
