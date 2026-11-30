#!/bin/bash
# ==============================================================================
# KISA 주요정보통신기반시설 기술적 취약점 분석·평가 (Unix/Linux)
# 서비스 관리 항목 (U-34 ~ U-48) 통합 점검·자동조치·점수산출 스크립트 (WEB 서버용)
#
# 사용법:
#   sudo bash kisa_u34_u48_web.sh --check   (점검 및 점수 산출만 수행)
#   sudo bash kisa_u34_u48_web.sh --fix     (점검 -> 백업 -> 자동조치 -> 재확인 -> 점수 비교)
# ==============================================================================

set -u

if [ "$(id -u)" -ne 0 ]; then
  echo -e "\033[1;31m[ERROR] root 권한(sudo)으로 실행해야 합니다.\033[0m"
  exit 1
fi

MODE="${1:---fix}"
ASSET_GRADE=1   # 자산등급 설정 (1등급: 3점, 2등급: 2점, 3등급: 1점)

case "$ASSET_GRADE" in
  1) ASSET_WEIGHT=3 ;;
  2) ASSET_WEIGHT=2 ;;
  3) ASSET_WEIGHT=1 ;;
  *) ASSET_WEIGHT=3 ;;
esac

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
BACKUP_DIR="/var/backup/kisa_u34_u48_${TIMESTAMP}"
LOG_FILE="/var/log/kisa_u34_u48_${TIMESTAMP}.log"

# 색상 정의
RED='\033[1;31m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
CYAN='\033[1;36m'
BOLD='\033[1m'
NC='\033[0m'

# 카운터 및 점수 변수
CNT_GOOD=0
CNT_VULN=0
CNT_FIXED=0
CNT_MANUAL=0

MAX_SCORE=0
BEFORE_SCORE=0
AFTER_SCORE=0
BEFORE_RISK=0
AFTER_RISK=0

log() {
  echo -e "$1" | tee -a "$LOG_FILE"
}

backup_file() {
  local target="$1"
  if [ -f "$target" ]; then
    mkdir -p "$BACKUP_DIR"
    cp -a --parents "$target" "$BACKUP_DIR" 2>/dev/null
  fi
}

# ------------------------------------------------------------------------------
# U-34: Finger 서비스 비활성화
# ------------------------------------------------------------------------------
check_U34() {
  local port_open xinetd_on inetd_on
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':79\b' || true)
  xinetd_on=$(grep -iE 'disable.*=.*no' /etc/xinetd.d/finger 2>/dev/null || true)
  inetd_on=$(grep -E '^finger\b' /etc/inetd.conf 2>/dev/null || true)
  [ -z "$port_open" ] && [ -z "$xinetd_on" ] && [ -z "$inetd_on" ]
}

fix_U34() {
  backup_file /etc/xinetd.d/finger
  backup_file /etc/inetd.conf
  [ -f /etc/xinetd.d/finger ] && sed -i 's/disable.*=.*/disable = yes/i' /etc/xinetd.d/finger && systemctl restart xinetd 2>/dev/null || true
  [ -f /etc/inetd.conf ] && sed -i '/^finger/s/^/#/' /etc/inetd.conf
  systemctl disable --now finger.socket 2>/dev/null || true
}

# ------------------------------------------------------------------------------
# U-35: 공유 서비스 익명 접근 제한 (FTP / Samba)
# ------------------------------------------------------------------------------
check_U35() {
  local ftp_anon smb_anon
  ftp_anon=$(grep -iE '^\s*anonymous_enable\s*=\s*YES' /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf 2>/dev/null || true)
  smb_anon=$(grep -iE '^\s*guest ok\s*=\s*yes' /etc/samba/smb.conf 2>/dev/null || true)
  [ -z "$ftp_anon" ] && [ -z "$smb_anon" ]
}

fix_U35() {
  for f in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
    if [ -f "$f" ]; then
      backup_file "$f"
      sed -i 's/^\s*anonymous_enable\s*=.*/anonymous_enable=NO/i' "$f"
      grep -qi '^anonymous_enable=' "$f" || echo 'anonymous_enable=NO' >> "$f"
      systemctl restart vsftpd 2>/dev/null || true
    fi
  done
  if [ -f /etc/samba/smb.conf ]; then
    backup_file /etc/samba/smb.conf
    sed -i 's/guest ok\s*=\s*yes/guest ok = no/gi' /etc/samba/smb.conf
    systemctl restart smbd 2>/dev/null || true
  fi
}

# ------------------------------------------------------------------------------
# U-36: r 계열 서비스 비활성화
# ------------------------------------------------------------------------------
check_U36() {
  local port_open xinetd_on
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':(512|513|514)\b' || true)
  xinetd_on=$(grep -iE 'disable.*=.*no' /etc/xinetd.d/rsh /etc/xinetd.d/rlogin /etc/xinetd.d/rexec 2>/dev/null || true)
  [ -z "$port_open" ] && [ -z "$xinetd_on" ]
}

fix_U36() {
  for svc in rsh rlogin rexec; do
    if [ -f "/etc/xinetd.d/$svc" ]; then
      backup_file "/etc/xinetd.d/$svc"
      sed -i 's/disable.*=.*/disable = yes/i' "/etc/xinetd.d/$svc"
    fi
    systemctl disable --now "${svc}.socket" 2>/dev/null || true
  done
  systemctl restart xinetd 2>/dev/null || true
}

# ------------------------------------------------------------------------------
# U-37: crontab 설정파일 권한 설정
# ------------------------------------------------------------------------------
check_U37() {
  local f perm owner
  for f in /etc/crontab /etc/cron.allow /etc/cron.deny; do
    if [ -f "$f" ]; then
      perm=$(stat -c "%a" "$f")
      owner=$(stat -c "%U" "$f")
      if [ "$owner" != "root" ] || [ "$perm" -gt 640 ]; then
        return 1
      fi
    fi
  done
  if [ -f /usr/bin/crontab ]; then
    perm=$(stat -c "%a" /usr/bin/crontab)
    if [ $((perm % 10)) -ne 0 ]; then
      return 1
    fi
  fi
  return 0
}

fix_U37() {
  [ -f /usr/bin/crontab ] && chmod o-rwx /usr/bin/crontab
  for f in /etc/crontab /etc/cron.allow /etc/cron.deny; do
    if [ -f "$f" ]; then
      backup_file "$f"
      chown root:root "$f"
      chmod 640 "$f"
    fi
  done
  for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron/crontabs; do
    if [ -d "$d" ]; then
      chown -R root:root "$d" 2>/dev/null || true
      find "$d" -maxdepth 1 -type f -exec chmod 640 {} \; 2>/dev/null || true
    fi
  done
}

# ------------------------------------------------------------------------------
# U-38: DoS 공격에 취약한 서비스 비활성화
# ------------------------------------------------------------------------------
check_U38() {
  local port_open xinetd_on
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':(7|9|13|19)\b' || true)
  xinetd_on=$(grep -iE 'disable.*=.*no' /etc/xinetd.d/echo* /etc/xinetd.d/discard* /etc/xinetd.d/daytime* /etc/xinetd.d/chargen* 2>/dev/null || true)
  [ -z "$port_open" ] && [ -z "$xinetd_on" ]
}

fix_U38() {
  for svc in echo discard daytime chargen; do
    for f in /etc/xinetd.d/${svc}*; do
      if [ -f "$f" ]; then
        backup_file "$f"
        sed -i 's/disable.*=.*/disable = yes/i' "$f"
      fi
    done
  done
  systemctl restart xinetd 2>/dev/null || true
}

# ------------------------------------------------------------------------------
# U-39: 불필요한 NFS 서비스 비활성화
# ------------------------------------------------------------------------------
check_U39() {
  local proc port_open
  proc=$(ps -ef | grep -E '\[nfsd\]|rpc\.mountd' | grep -v grep || true)
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':2049\b' || true)
  [ -z "$proc" ] && [ -z "$port_open" ]
}

fix_U39() {
  systemctl disable --now nfs-server nfs-kernel-server nfs-mountd 2>/dev/null || true
}

# ------------------------------------------------------------------------------
# U-40: NFS 접근 통제
# ------------------------------------------------------------------------------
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

fix_U40() {
  if [ -f /etc/exports ]; then
    backup_file /etc/exports
    chown root:root /etc/exports
    chmod 644 /etc/exports
    if grep -vE '^\s*#|^\s*$' /etc/exports | grep -q '\*'; then
      log "  ${CYAN}[수동확인] /etc/exports에 '*' 허용 설정이 있습니다. 허용 IP를 수동 지정하세요.${NC}"
      return 2
    fi
  fi
  return 0
}

# ------------------------------------------------------------------------------
# U-41: 불필요한 automountd 제거
# ------------------------------------------------------------------------------
check_U41() {
  local active proc
  active=$(systemctl is-active autofs 2>/dev/null | grep -w "active" || true)
  proc=$(ps -ef | grep -E 'automount|autofs' | grep -v grep || true)
  [ -z "$active" ] && [ -z "$proc" ]
}

fix_U41() {
  systemctl disable --now autofs 2>/dev/null || true
}

# ------------------------------------------------------------------------------
# U-42: 불필요한 RPC 서비스 비활성화
# ------------------------------------------------------------------------------
check_U42() {
  local port_open
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':111\b' || true)
  [ -z "$port_open" ]
}

fix_U42() {
  systemctl disable --now rpcbind rpcbind.socket 2>/dev/null || true
}

# ------------------------------------------------------------------------------
# U-43: NIS, NIS+ 점검
# ------------------------------------------------------------------------------
check_U43() {
  local proc
  proc=$(ps -ef | grep -E 'ypserv|ypbind|ypxfrd|rpc\.yppasswdd|rpc\.ypupdated' | grep -v grep || true)
  [ -z "$proc" ]
}

fix_U43() {
  for svc in ypserv ypbind ypxfrd yppasswdd; do
    systemctl disable --now "$svc" 2>/dev/null || true
  done
}

# ------------------------------------------------------------------------------
# U-44: tftp, talk 서비스 비활성화
# ------------------------------------------------------------------------------
check_U44() {
  local port_open xinetd_on
  port_open=$(ss -tulnp 2>/dev/null | grep -E ':(69|517|518)\b' || true)
  xinetd_on=$(grep -iE 'disable.*=.*no' /etc/xinetd.d/tftp /etc/xinetd.d/talk /etc/xinetd.d/ntalk 2>/dev/null || true)
  [ -z "$port_open" ] && [ -z "$xinetd_on" ]
}

fix_U44() {
  for svc in tftp talk ntalk; do
    if [ -f "/etc/xinetd.d/$svc" ]; then
      backup_file "/etc/xinetd.d/$svc"
      sed -i 's/disable.*=.*/disable = yes/i' "/etc/xinetd.d/$svc"
    fi
    systemctl disable --now "${svc}.socket" "${svc}.service" tftpd-hpa 2>/dev/null || true
  done
  systemctl restart xinetd 2>/dev/null || true
}

# ------------------------------------------------------------------------------
# U-45: 메일 서비스 버전 점검 (Postfix 유지, APT 업데이트 대상 여부만 점검)
# ------------------------------------------------------------------------------
check_U45() {
  if command -v postfix >/dev/null 2>&1; then
    local upgradable
    upgradable=$(apt list --upgradable 2>/dev/null | grep -E '^postfix/' || true)
    [ -z "$upgradable" ]
  else
    return 0
  fi
}

fix_U45() {
  log "  ${CYAN}[수동확인] Postfix 서비스 유지를 위해 자동 중지하지 않습니다. 'apt upgrade postfix'로 수동 패치하세요.${NC}"
  return 2
}

# ------------------------------------------------------------------------------
# U-46: 일반 사용자의 메일 서비스 실행 방지
# ------------------------------------------------------------------------------
check_U46() {
  if [ -f /etc/mail/sendmail.cf ]; then
    grep -qE '^O PrivacyOptions=.*restrictqrun' /etc/mail/sendmail.cf || return 1
  fi
  if [ -f /usr/sbin/postsuper ]; then
    local perm
    perm=$(stat -c "%a" /usr/sbin/postsuper)
    [ $((perm % 10)) -eq 0 ] || return 1
  fi
  return 0
}

fix_U46() {
  if [ -f /etc/mail/sendmail.cf ]; then
    backup_file /etc/mail/sendmail.cf
    grep -q "restrictqrun" /etc/mail/sendmail.cf || sed -i '/^O PrivacyOptions=/s/$/,restrictqrun/' /etc/mail/sendmail.cf
    systemctl restart sendmail 2>/dev/null || true
  fi
  if [ -f /usr/sbin/postsuper ]; then
    chmod o-x /usr/sbin/postsuper
  fi
}

# ------------------------------------------------------------------------------
# U-47: 스팸 메일 릴레이 제한
# ------------------------------------------------------------------------------
check_U47() {
  if command -v postconf >/dev/null 2>&1; then
    postconf smtpd_recipient_restrictions 2>/dev/null | grep -q "reject_unauth_destination" || return 1
  fi
  return 0
}

fix_U47() {
  if command -v postconf >/dev/null 2>&1; then
    backup_file /etc/postfix/main.cf
    postconf -e "mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128"
    postconf -e "smtpd_recipient_restrictions = permit_mynetworks, reject_unauth_destination"
    systemctl restart postfix 2>/dev/null || true
  fi
}

# ------------------------------------------------------------------------------
# U-48: expn, vrfy 명령어 제한 (Postfix disable_vrfy_command = yes 자동 조치)
# ------------------------------------------------------------------------------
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

fix_U48() {
  if [ -f /etc/mail/sendmail.cf ]; then
    backup_file /etc/mail/sendmail.cf
    grep -q "noexpn" /etc/mail/sendmail.cf || sed -i '/^O PrivacyOptions=/s/$/,noexpn,novrfy/' /etc/mail/sendmail.cf
    systemctl restart sendmail 2>/dev/null || true
  fi
  if command -v postconf >/dev/null 2>&1; then
    backup_file /etc/postfix/main.cf
    postconf -e "disable_vrfy_command = yes"
    systemctl restart postfix 2>/dev/null || true
  fi
}

# ------------------------------------------------------------------------------
# 공통 실행 및 점수 산출 엔진
# ------------------------------------------------------------------------------
run_item() {
  local code="$1"
  local sev="$2"    # H(3점) 또는 M(2점)
  local name="$3"
  local pts=3
  [ "$sev" = "M" ] && pts=2

  local item_risk=$((ASSET_WEIGHT * pts))
  MAX_SCORE=$((MAX_SCORE + pts))

  if "check_${code}"; then
    log "${GREEN}[양호]${NC} ${code} (${sev}/${pts}점) - ${name} | 위험점수: 0"
    ((CNT_GOOD++))
    BEFORE_SCORE=$((BEFORE_SCORE + pts))
    AFTER_SCORE=$((AFTER_SCORE + pts))
  else
    log "${RED}[취약]${NC} ${code} (${sev}/${pts}점) - ${name} | 위험점수: ${RED}${item_risk}${NC}"
    ((CNT_VULN++))
    BEFORE_RISK=$((BEFORE_RISK + item_risk))

    if [ "$MODE" = "--fix" ]; then
      log "  ${YELLOW}└─ [조치] 자동 조치 실행 중...${NC}"
      "fix_${code}"
      local fix_rc=$?

      if [ "$fix_rc" -eq 2 ]; then
        ((CNT_MANUAL++))
        AFTER_RISK=$((AFTER_RISK + item_risk))
      elif "check_${code}"; then
        log "  ${GREEN}└─ [재확인] 조치 완료 -> 양호 전환됨 (획득 +${pts}점, 위험점수 ${item_risk} -> 0)${NC}"
        ((CNT_FIXED++))
        AFTER_SCORE=$((AFTER_SCORE + pts))
      else
        log "  ${RED}└─ [재확인] 자동 조치 후에도 취약 상태 (수동 확인 필요)${NC}"
        ((CNT_MANUAL++))
        AFTER_RISK=$((AFTER_RISK + item_risk))
      fi
    else
      AFTER_RISK=$((AFTER_RISK + item_risk))
    fi
  fi
}

# ==============================================================================
# 메인 실행
# ==============================================================================
log "======================================================================"
log " KISA Unix/Linux 서비스 항목 (U-34 ~ U-48) 점검·조치·위험평가 스크립트"
log " 모드: ${MODE} | 호스트: $(hostname) | 자산등급: ${ASSET_GRADE}등급(가중치 ${ASSET_WEIGHT})"
log " 실행 시각: ${TIMESTAMP}"
log "======================================================================"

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

# 백분율 계산
BEFORE_PCT=$(awk "BEGIN {printf \"%.1f\", (${BEFORE_SCORE}/${MAX_SCORE})*100}")
AFTER_PCT=$(awk "BEGIN {printf \"%.1f\", (${AFTER_SCORE}/${MAX_SCORE})*100}")

log "----------------------------------------------------------------------"
log "${BOLD} [점검 및 조치 현황]${NC}"
log "  - 최초 양호: ${GREEN}${CNT_GOOD}개${NC} | 최초 취약: ${RED}${CNT_VULN}개${NC} | 자동조치 성공: ${YELLOW}${CNT_FIXED}개${NC} | 수동확인: ${CYAN}${CNT_MANUAL}개${NC}"
log ""
log "${BOLD} [보안 점수 변화 (총 ${MAX_SCORE}점 만점)]${NC}"
log "  - 조치 전 획득 점수: ${BEFORE_SCORE} / ${MAX_SCORE} (${BEFORE_PCT}%)"
log "  - 조치 후 획득 점수: ${GREEN}${AFTER_SCORE} / ${MAX_SCORE} (${AFTER_PCT}%)${NC}"
log ""
log "${BOLD} [위험 평가 점수 변화 (자산등급 ${ASSET_GRADE}등급 기준)]${NC}"
log "  - 조치 전 위험 점수: ${RED}${BEFORE_RISK}점${NC}"
log "  - 조치 후 위험 점수: ${GREEN}${AFTER_RISK}점${NC}"
log "----------------------------------------------------------------------"
[ -d "$BACKUP_DIR" ] && log " [백업 경로] ${BACKUP_DIR}"
log " [로그 파일] ${LOG_FILE}"

# WEB 서버 핵심 서비스 무중단 확인 (Apache2, Postfix, SSH)
APACHE_STATUS=$(systemctl is-active apache2 2>/dev/null || echo "inactive")
POSTFIX_STATUS=$(systemctl is-active postfix 2>/dev/null || echo "inactive")
SSH_STATUS=$(systemctl is-active ssh 2>/dev/null || systemctl is-active sshd 2>/dev/null || echo "inactive")
log " [서비스 정상 확인] Apache2: ${GREEN}${APACHE_STATUS}${NC} | Postfix: ${GREEN}${POSTFIX_STATUS}${NC} | SSH: ${GREEN}${SSH_STATUS}${NC}"
log "======================================================================"