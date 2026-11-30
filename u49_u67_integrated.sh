#!/usr/bin/env bash
# ==============================================================================
# ALLSEER / KISA 2026 U-49 ~ U-67
# 진단 + 위험 점수 산출 + 자동 조치 + 백업/롤백 + 재확인 통합 모듈 (Ubuntu 24.04 LTS)
# 작성: 6번 담당 (오현석) | 프로젝트 마감 제출용(11/30 18:00)
# ==============================================================================
set -u
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH
export LC_ALL=C.UTF-8 2>/dev/null || export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCORE_SCRIPT="${SCRIPT_DIR}/score_risk.py"

MODE="dry-run"            # dry-run | apply | verify-only | rollback
ASSET="default"           # web | db | ftps | default
ASSET_WEIGHT=""           # optional float override
ALLOW_WEB_DEMO=0
ALLOW_PKG_UPGRADE=0
CLEAN_UFW_TELNET=0
DNS_TRANSFER_ALLOW="none"
FTP_RESTRICT_USERS=""
FTP_ALLOW_USERS=""
HARDEN_FTP_ACL=0
SNMP_MODE="keep"        # unused | keep
CENTRAL_LOG_SERVER=""
ESTABLISH_LOG_POLICY=0
FIX_U67_SYSLOG_OWNER=0
ONLY_ITEMS=""
OUTDIR="."
BACKUP_ROOT="/var/backups/allseer"
ROLLBACK_DIR=""

HOST="$(hostname)"
STAMP="$(date +%Y%m%d_%H%M%S_%N)"
ALLSEER_LOG_POLICY="${ALLSEER_LOG_POLICY:-absent}"

usage() {
  cat <<'EOF'
사용법:
  sudo bash u49_u67_integrated.sh [옵션]

실행 모드 (기본값: --dry-run):
  --dry-run                  변경 없이 사전 진단, 위험 점수, 실행 예정 조치만 출력 (기본)
  --apply                    사전 진단 -> 백업 -> 자동 조치 -> 재확인 -> 전후 점수 비교 실행
  --verify-only              U-49 ~ U-67 재확인 진단 및 위험 점수 출력만 수행
  --rollback <DIR>           백업 디렉터리 기준으로 설정 파일 및 권한 원복

자산 및 시연 보호 옵션:
  --asset <web|db|ftps>      자산 가중치 지정 (web=2, db=3, ftps=1.0)
  --weight <값>              자산 가중치 직접 지정 (예: 1.5)
  --allow-web-demo           시연용 WEB 서버(***)에서 --apply 허용

세부 제어 옵션:
  --only <U-50,U-53,...>     특정 항목만 선택 실행
  --outdir <경로>            CSV/TXT 결과 저장 디렉터리 (기본: 현재 디렉터리)
  --backup-root <경로>       백업 저장 루트 (기본: /var/backups/allseer)
  --allow-package-upgrade    U-49(bind9), U-64(apt upgrade) 실제 패키지 업그레이드 허용
  --dns-transfer-allow <IP>  U-50 allow-transfer 허용 대상 (기본: none)
  --ftp-restrict-users <목록> U-55 /usr/sbin/nologin 적용할 FTP 전용 계정(쉼표 구분, 예: ftpuser)
  --ftp-allow-users <목록>   U-56 /etc/vsftpd.user_list 화이트리스트 계정(쉼표 구분)
  --harden-ftp-acl           U-56 chroot_local_user=YES 및 userlist_enable=YES 활성화
  --clean-ufw-telnet         U-52 조치 시 UFW 23/tcp 허용 규칙도 함께 삭제
  --snmp-mode <unused|keep>  U-58~61 미사용 시 snmpd 중지(unused 또는 keep, 기본 keep) 또는 유지(keep)
  --central-log-server <IP>  U-66 rsyslog 중앙 수집 서버 Tailscale IP 지정
  --establish-log-policy     U-66 로그 관리 정책 문서(/etc/allseer/logging_policy.md) 생성 및 수립 처리
  --fix-u67-syslog-owner     U-67 Ubuntu syslog:adm 파일을 rsyslog/logrotate와 함께 root:adm 일괄 전환
  -h, --help                 도움말 출력
EOF
}

while (( $# > 0 )); do
  case "$1" in
    --dry-run) MODE="dry-run"; shift ;;
    --apply) MODE="apply"; shift ;;
    --verify-only) MODE="verify-only"; shift ;;
    --rollback)
      MODE="rollback"
      ROLLBACK_DIR="${2:-}"
      [[ -z "$ROLLBACK_DIR" ]] && { echo "[오류] --rollback 경로가 필요합니다." >&2; exit 2; }
      shift 2
      ;;
    --asset) ASSET="${2:-default}"; shift 2 ;;
    --weight) ASSET_WEIGHT="${2:-}"; shift 2 ;;
    --allow-web-demo) ALLOW_WEB_DEMO=1; shift ;;
    --allow-package-upgrade) ALLOW_PKG_UPGRADE=1; shift ;;
    --clean-ufw-telnet) CLEAN_UFW_TELNET=1; shift ;;
    --dns-transfer-allow) DNS_TRANSFER_ALLOW="${2:-none}"; shift 2 ;;
    --ftp-restrict-users) FTP_RESTRICT_USERS="${2:-}"; shift 2 ;;
    --ftp-allow-users) FTP_ALLOW_USERS="${2:-}"; shift 2 ;;
    --harden-ftp-acl) HARDEN_FTP_ACL=1; shift ;;
    --snmp-mode) SNMP_MODE="${2:-unused}"; shift 2 ;;
    --central-log-server) CENTRAL_LOG_SERVER="${2:-}"; shift 2 ;;
    --establish-log-policy) ESTABLISH_LOG_POLICY=1; ALLSEER_LOG_POLICY="established"; shift ;;
    --fix-u67-syslog-owner) FIX_U67_SYSLOG_OWNER=1; shift ;;
    --only) ONLY_ITEMS="${2:-}"; shift 2 ;;
    --outdir) OUTDIR="${2:-.}"; shift 2 ;;
    --backup-root) BACKUP_ROOT="${2:-/var/backups/allseer}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[오류] 알 수 없는 옵션: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$ASSET_WEIGHT" ]]; then
  case "$ASSET" in
    db) ASSET_WEIGHT="3" ;;
    web) ASSET_WEIGHT="2" ;;
    ftps|ftp|default) ASSET_WEIGHT="1.0" ;;
    *) echo "[오류] 지원하지 않는 --asset 값: $ASSET" >&2; exit 2 ;;
  esac
fi

if [[ "$MODE" == "apply" || "$MODE" == "rollback" ]] && (( EUID != 0 )) && [[ "${ALLSEER_ALLOW_NONROOT:-0}" != "1" ]]; then
  echo "[오류] --apply 및 --rollback 은 root 권한(sudo bash ...)으로 실행해야 합니다." >&2
  exit 3
fi

mkdir -p "$OUTDIR" || exit 2
OUTDIR="$(cd "$OUTDIR" && pwd)"

LOG_FILE="${OUTDIR}/ALLSEER_U49_U67_RUN_${HOST}_${STAMP}.log"
BEFORE_CSV="${OUTDIR}/ALLSEER_U49_U67_BEFORE_${HOST}_${STAMP}.csv"
AFTER_CSV="${OUTDIR}/ALLSEER_U49_U67_AFTER_${HOST}_${STAMP}.csv"
VERIFY_CSV="${OUTDIR}/ALLSEER_U49_U67_VERIFY_${HOST}_${STAMP}.csv"

log_msg() {
  printf '%s\n' "$1" | tee -a "$LOG_FILE"
}

item_selected() {
  local code="$1"
  [[ -z "$ONLY_ITEMS" ]] && return 0
  echo ",$ONLY_ITEMS," | tr '[:lower:]' '[:upper:]' | grep -q ",${code},"
}

is_service_active() {
  local svc="$1"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl is-active --quiet "$svc" 2>/dev/null && return 0
  fi
  pgrep -x "$svc" >/dev/null 2>&1 && return 0
  return 1
}

detect_dns_active() {
  if is_service_active "named" || is_service_active "bind9" || ps -ef 2>/dev/null | grep -v grep | grep -qw "named"; then
    return 0
  fi
  return 1
}

detect_ftp_active() {
  if is_service_active "vsftpd" || is_service_active "proftpd"; then
    return 0
  fi
  if command -v ss >/dev/null 2>&1 && ss -tuln 2>/dev/null | grep -qE ":21\b"; then
    return 0
  fi
  return 1
}

detect_snmp_active() {
  if is_service_active "snmpd"; then
    return 0
  fi
  if command -v ss >/dev/null 2>&1 && ss -uln 2>/dev/null | grep -qE ":161\b"; then
    return 0
  fi
  return 1
}

find_vsftpd_conf() {
  local f
  for f in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
    [[ -f "$f" ]] && { echo "$f"; return 0; }
  done
  return 1
}

find_bind_options_file() {
  local f
  for f in /etc/bind/named.conf.options /etc/bind/named.conf /etc/named.conf; do
    [[ -f "$f" ]] && { echo "$f"; return 0; }
  done
  return 1
}

upper() {
  printf '%s' "$1" | tr '[:lower:]' '[:upper:]'
}

setting_val() {
  local file="$1" key="$2"
  [[ -r "$file" ]] || return 1
  awk -v k="$key" 'BEGIN{IGNORECASE=1} /^[[:space:]]*[#;]/ {next} {gsub(/[[:space:]]/,"",$1); if($1 ~ "^"k"="){sub(/^[^=]*=/,"",$0);gsub(/^[[:space:]]+|[[:space:]]+$/,"",$0);v=$0}} END{if(v!="")print v}' "$file"
}

notice_ok() {
  local f="$1"
  [[ -f "$f" && -r "$f" ]] || return 1
  grep -Eiq '(unauthori[sz]ed|prohibited|authorized users|access.*(denied|restricted)|무단|비인가|접근[[:space:]]*금지|허가된[[:space:]]*사용자|불법[[:space:]]*접근)' "$f"
}

# ==============================================================================
# WEB 시연 서버 오실행 방지 가드
# ==============================================================================
check_web_demo_guard() {
  [[ "$MODE" != "apply" ]] && return 0
  (( ALLOW_WEB_DEMO == 1 )) && return 0

  local is_web=0
  if [[ "$ASSET" == "web" ]]; then
    is_web=1
  elif ip -4 addr 2>/dev/null | grep -q '100\.118\.73\.115'; then
    is_web=1
  elif [[ "$HOST" == "ubuntu" ]] && is_service_active "apache2" && detect_dns_active; then
    is_web=1
  fi

  if (( is_web == 1 )); then
    log_msg "[차단] 현재 대상은 최종 시연용 WEB 서버로 판별되었습니다 (host=${HOST}, asset=${ASSET})."
    log_msg "       팀 합의(시연 영상 촬영 전 WEB 서버 선조치 금지)에 따라 --apply 를 중단합니다."
    log_msg "       사전 점검만 확인하려면 --dry-run 을, 실제 시연 촬영 시 적용하려면 --allow-web-demo 를 추가하세요."
    exit 4
  fi
}

# ==============================================================================
# 백업 및 롤백 유틸리티
# ==============================================================================
BACKUP_DIR=""

init_backup_dir() {
  BACKUP_DIR="${BACKUP_ROOT}/u49_u67_${HOST}_${STAMP}"
  mkdir -p "${BACKUP_DIR}/files" || exit 2
  printf 'exists\towner\tgroup\tmode\tpath\n' > "${BACKUP_DIR}/manifest.tsv" || exit 2
  : > "${BACKUP_DIR}/.backed_up" || exit 2
  : > "${BACKUP_DIR}/services.tsv" || exit 2

  local svc act en
  for svc in named bind9 telnet.socket inetd xinetd vsftpd proftpd snmpd ssh postfix chrony rsyslog apt-daily.timer apt-daily-upgrade.timer; do
    act="inactive"; is_service_active "$svc" && act="active"
    en="$(systemctl is-enabled "$svc" 2>/dev/null || echo unknown)"
    printf '%s\t%s\t%s\n' "$svc" "$act" "$en" >> "${BACKUP_DIR}/services.tsv"
  done
  log_msg "[백업] 백업 경로 초기화: ${BACKUP_DIR}"
}

backup_path() {
  local target="$1" owner group mode rel_dest
  [[ -n "$BACKUP_DIR" ]] || exit 2
  grep -Fxq "$target" "${BACKUP_DIR}/.backed_up" 2>/dev/null && return 0
  if [[ -e "$target" || -L "$target" ]]; then
    owner="$(stat -c '%U' "$target")" || exit 2
    group="$(stat -c '%G' "$target")" || exit 2
    mode="$(stat -c '%a' "$target")" || exit 2
    rel_dest="${BACKUP_DIR}/files${target}"
    mkdir -p "$(dirname "$rel_dest")" || exit 2
    cp -a "$target" "$rel_dest" || exit 2
    printf '1\t%s\t%s\t%s\t%s\n' "$owner" "$group" "$mode" "$target" >> "${BACKUP_DIR}/manifest.tsv" || exit 2
  else
    printf '0\t-\t-\t-\t%s\n' "$target" >> "${BACKUP_DIR}/manifest.tsv" || exit 2
  fi
  echo "$target" >> "${BACKUP_DIR}/.backed_up" || exit 2
}

perform_rollback() {
  local dir="$1"
  local manifest="${dir}/manifest.tsv"
  if [[ ! -f "$manifest" ]]; then
    echo "[오류] 백업 매니페스트를 찾을 수 없습니다: $manifest" >&2
    exit 2
  fi
  log_msg "[롤백] 백업 디렉터리에서 복구 시작: $dir"
  local exists owner group mode path src
  while IFS=$'\t' read -r exists owner group mode path; do
    [[ "$exists" == "exists" ]] && continue
    if [[ "$exists" == "1" ]]; then
      src="${dir}/files${path}"
      if [[ -e "$src" ]]; then
        cp -a "$src" "$path"
        chown "${owner}:${group}" "$path" 2>/dev/null || true
        chmod "$mode" "$path" 2>/dev/null || true
        log_msg "  -> 복구: $path (${owner}:${group} ${mode})"
      fi
    elif [[ "$exists" == "0" ]]; then
      if [[ -e "$path" ]]; then
        rm -f "$path"
        log_msg "  -> 신규 생성 파일 삭제: $path"
      fi
    fi
  done < "$manifest"

  if [[ -f "${dir}/services.tsv" ]] && command -v systemctl >/dev/null 2>&1; then
    local svc act en
    while IFS=$'\t' read -r svc act en; do
      [[ -z "$svc" ]] && continue
      if [[ "$en" == "enabled" ]]; then
        systemctl enable "$svc" >/dev/null 2>&1 || true
      elif [[ "$en" == "disabled" ]]; then
        systemctl disable "$svc" >/dev/null 2>&1 || true
      fi
      if [[ "$act" == "active" ]]; then
        systemctl restart "$svc" >/dev/null 2>&1 || systemctl start "$svc" >/dev/null 2>&1 || true
      elif [[ "$act" == "inactive" ]]; then
        systemctl stop "$svc" >/dev/null 2>&1 || true
      fi
    done < "${dir}/services.tsv"
  fi
  log_msg "[롤백] 완료. 필요 시 --verify-only 로 상태를 재확인하세요."
}

# ==============================================================================
# CSV 출력 유틸리티 (ALLSEER_INTEGRATED CSV 규격 호환)
# ==============================================================================
CURRENT_CSV=""

init_csv() {
  local path="$1"
  CURRENT_CSV="$path"
  printf '\357\273\277항목,항목명,중요도,결과,요약\n' > "$CURRENT_CSV"
}

emit_result() {
  local code="$1" name="$2" level="$3" status="$4" summary="$5"
  local clean_sum
  clean_sum="${summary//$'\n'/; }"
  clean_sum="${clean_sum//\"/\"\"}"
  printf '%s,"%s",%s,%s,"%s"\n' "$code" "$name" "$level" "$status" "$clean_sum" >> "$CURRENT_CSV"
  log_msg "  [${code}] (${level}) ${name} : [${status}] ${clean_sum}"
}

# ==============================================================================
# U-49 ~ U-67 진단 함수 (V2 U-49 grep -c 버그 보완 포함)
# ==============================================================================
check_u49() {
  if ! detect_dns_active; then
    emit_result "U-49" "DNS 보안 버전 패치" "상" "양호" "해당없음 - DNS(named) 서비스 미사용"
    return
  fi
  local ver upg_cnt
  ver="$(named -v 2>/dev/null | head -n1 || echo 'BIND version unknown')"
  upg_cnt="$(apt list --upgradable 2>/dev/null | grep -Ec '^bind9/' || true)"
  if [[ "$upg_cnt" == "0" || -z "$upg_cnt" ]]; then
    emit_result "U-49" "DNS 보안 버전 패치" "상" "양호" "${ver}; bind9 대기 보안 패치 없음"
  else
    emit_result "U-49" "DNS 보안 버전 패치" "상" "취약" "${ver}; bind9 업그레이드 후보 ${upg_cnt}건 존재"
  fi
}

check_u50() {
  if ! detect_dns_active; then
    emit_result "U-50" "DNS Zone Transfer 설정" "상" "양호" "해당없음 - DNS(named) 서비스 미사용"
    return
  fi
  local conf
  conf="$(grep -rn "allow-transfer" /etc/bind/ /etc/named.conf 2>/dev/null | grep -vE ':[[:space:]]*(#|//)' || true)"
  if [[ -z "$conf" ]]; then
    emit_result "U-50" "DNS Zone Transfer 설정" "상" "취약" "allow-transfer 제한 설정 누락"
  elif echo "$conf" | grep -qE '\bany\b'; then
    emit_result "U-50" "DNS Zone Transfer 설정" "상" "취약" "allow-transfer에 any 허용됨: ${conf}"
  else
    emit_result "U-50" "DNS Zone Transfer 설정" "상" "양호" "allow-transfer 제한 적용됨: ${conf}"
  fi
}

check_u51() {
  if ! detect_dns_active; then
    emit_result "U-51" "DNS 서비스의 취약한 동적 업데이트 설정 금지" "중" "양호" "해당없음 - DNS(named) 서비스 미사용"
    return
  fi
  local conf
  conf="$(grep -rn "allow-update" /etc/bind/ /etc/named.conf 2>/dev/null | grep -vE ':[[:space:]]*(#|//)' || true)"
  if [[ -z "$conf" ]] || echo "$conf" | grep -qE '\bnone\b'; then
    emit_result "U-51" "DNS 서비스의 취약한 동적 업데이트 설정 금지" "중" "양호" "동적 업데이트 비활성화됨 (${conf:-기본값 none})"
  elif echo "$conf" | grep -qE '\bany\b'; then
    emit_result "U-51" "DNS 서비스의 취약한 동적 업데이트 설정 금지" "중" "취약" "allow-update에 any 허용됨: ${conf}"
  else
    emit_result "U-51" "DNS 서비스의 취약한 동적 업데이트 설정 금지" "중" "양호" "지정된 대상에만 동적 업데이트 제한: ${conf}"
  fi
}

check_u52() {
  local active=""
  if command -v systemctl >/dev/null 2>&1; then
    active="$(systemctl list-units --type=service --type=socket --state=active --no-pager 2>/dev/null | grep -i telnet || true)"
  fi
  if [[ -z "$active" ]]; then
    active="$(ps -ef 2>/dev/null | grep -v grep | grep -E '\b(in\.telnetd|telnetd)\b' || true)"
  fi
  if [[ -z "$active" ]] && command -v ss >/dev/null 2>&1; then
    active="$(ss -tuln 2>/dev/null | grep -E ':23\b' || true)"
  fi
  if [[ -z "$active" ]]; then
    emit_result "U-52" "Telnet 서비스 비활성화" "중" "양호" "Telnet 서비스 및 23/tcp 포트 비활성화됨"
  else
    emit_result "U-52" "Telnet 서비스 비활성화" "중" "취약" "Telnet 또는 23/tcp 포트 활성 탐지"
  fi
}

check_u53() {
  if ! detect_ftp_active; then
    emit_result "U-53" "FTP 서비스 정보 노출 제한" "하" "양호" "해당없음 - FTP 서비스 미사용"
    return
  fi
  local conf banner=""
  conf="$(find_vsftpd_conf || true)"
  if [[ -n "$conf" ]]; then
    banner="$(grep -E '^[[:space:]]*ftpd_banner=' "$conf" 2>/dev/null | tail -n1 || true)"
    if [[ -n "$banner" ]] && ! echo "$banner" | grep -qiE 'vsftpd|ubuntu|debian|3\.0\.'; then
      emit_result "U-53" "FTP 서비스 정보 노출 제한" "하" "양호" "커스텀 배너 설정됨 (${banner})"
    else
      emit_result "U-53" "FTP 서비스 정보 노출 제한" "하" "취약" "ftpd_banner 미설정 또는 기본 버전 정보 노출 (${banner:-미설정})"
    fi
  else
    emit_result "U-53" "FTP 서비스 정보 노출 제한" "하" "취약" "vsftpd 설정 파일 미확인"
  fi
}

check_u54() {
  if ! detect_ftp_active; then
    emit_result "U-54" "암호화되지 않는 FTP 서비스 비활성화" "중" "양호" "해당없음 - FTP 서비스 미사용"
    return
  fi
  local conf ssl_on fl fd
  conf="$(find_vsftpd_conf || true)"
  if [[ -n "$conf" ]]; then
    ssl_on="$(setting_val "$conf" ssl_enable || true)"
    fl="$(setting_val "$conf" force_local_logins_ssl || true)"
    fd="$(setting_val "$conf" force_local_data_ssl || true)"
    if [[ "$(upper "$ssl_on")" == "YES" && "$(upper "$fl")" == "YES" && "$(upper "$fd")" == "YES" ]]; then
      emit_result "U-54" "암호화되지 않는 FTP 서비스 비활성화" "중" "양호" "FTPS TLS 암호화 강제 설정 완료"
    else
      emit_result "U-54" "암호화되지 않는 FTP 서비스 비활성화" "중" "취약" "평문 FTP 허용 상태 (ssl_enable=${ssl_on:-no}, force_login=${fl:-no}, force_data=${fd:-no})"
    fi
  else
    emit_result "U-54" "암호화되지 않는 FTP 서비스 비활성화" "중" "취약" "암호화되지 않은 FTP 서비스 실행 중"
  fi
}

check_u55() {
  if ! detect_ftp_active; then
    emit_result "U-55" "FTP 계정 Shell 제한" "중" "양호" "해당없음 - vsftpd 미실행"
    return
  fi
  local targets=() u bad_list="" checked_list=""
  if getent passwd ftp >/dev/null 2>&1; then
    targets+=("ftp")
  fi
  if [[ -n "$FTP_RESTRICT_USERS" ]]; then
    IFS=',' read -ra extra <<< "$FTP_RESTRICT_USERS"
    for u in "${extra[@]}"; do
      u="${u// /}"
      [[ -n "$u" ]] && getent passwd "$u" >/dev/null 2>&1 && targets+=("$u")
    done
  fi
  if (( ${#targets[@]} == 0 )); then
    emit_result "U-55" "FTP 계정 Shell 제한" "중" "확인필요" "ftp 기본 계정 없음; --ftp-restrict-users 로 실제 FTP 전용 계정 지정 필요"
    return
  fi
  for u in "${targets[@]}"; do
    local entry shell
    entry="$(getent passwd "$u")"
    shell="${entry##*:}"
    checked_list+="${u}=${shell} "
    case "$shell" in
      */nologin|*/false) ;;
      *) bad_list+="${u}(${shell}) " ;;
    esac
  done
  if [[ -z "$bad_list" ]]; then
    emit_result "U-55" "FTP 계정 Shell 제한" "중" "양호" "대상 계정 셸 제한 완료 (${checked_list% })"
  else
    emit_result "U-55" "FTP 계정 Shell 제한" "중" "취약" "로그인 셸 허용 계정 존재: ${bad_list% }"
  fi
}

check_u56() {
  if ! detect_ftp_active; then
    emit_result "U-56" "FTP 서비스 접근 제어 설정" "하" "양호" "해당없음 - vsftpd 미실행"
    return
  fi
  local conf ue chroot bad_perm="" f own mode
  conf="$(find_vsftpd_conf || true)"
  ue="$(setting_val "${conf:-}" userlist_enable || echo '미설정')"
  chroot="$(setting_val "${conf:-}" chroot_local_user || echo '미설정')"
  for f in /etc/ftpusers /etc/vsftpd.user_list; do
    if [[ -f "$f" ]]; then
      own="$(stat -c '%U' "$f" 2>/dev/null || echo unknown)"
      mode="$(stat -c '%a' "$f" 2>/dev/null || echo 777)"
      if [[ "$own" != "root" ]] || ! [[ "$mode" =~ ^[0-7]{3,4}$ ]] || (( (8#$mode & 0137) != 0 )); then
        bad_perm+="${f}(${own}:${mode}) "
      fi
    fi
  done
  if [[ -n "$bad_perm" ]]; then
    emit_result "U-56" "FTP 서비스 접근 제어 설정" "하" "취약" "접근제어 파일 소유자/권한 기준 위반: ${bad_perm% }"
  else
    emit_result "U-56" "FTP 서비스 접근 제어 설정" "하" "확인필요" "파일권한 양호; userlist_enable=${ue}, chroot_local_user=${chroot}; IP 제한(UFW/SG/Tailscale ACL) 수동 증적 확인 필요"
  fi
}

check_u57() {
  if ! detect_ftp_active; then
    emit_result "U-57" "Ftpusers 파일 설정" "중" "양호" "해당없음 - vsftpd 미실행"
    return
  fi
  local conf pam
  conf="$(find_vsftpd_conf || true)"
  pam="$(setting_val "${conf:-}" pam_service_name || echo vsftpd)"
  if [[ -r "/etc/pam.d/$pam" ]] && grep -Eq '^[[:space:]]*[^#].*pam_listfile\.so' "/etc/pam.d/$pam" && grep -Eq '^[[:space:]]*root([[:space:]]*(#.*)?)?$' /etc/ftpusers 2>/dev/null; then
    emit_result "U-57" "Ftpusers 파일 설정" "중" "양호" "PAM listfile(${pam}) 활성 및 /etc/ftpusers root 차단 확인"
  else
    emit_result "U-57" "Ftpusers 파일 설정" "중" "취약" "/etc/ftpusers 내 root 미포함 또는 /etc/pam.d/${pam} listfile 설정 미흡"
  fi
}

check_u58() {
  if detect_snmp_active; then
    emit_result "U-58" "불필요한 SNMP 서비스 구동 점검" "중" "취약" "snmpd 실행 또는 161/udp 수신 중"
  else
    emit_result "U-58" "불필요한 SNMP 서비스 구동 점검" "중" "양호" "SNMP 서비스 미사용"
  fi
}

check_u59() {
  if ! detect_snmp_active; then
    emit_result "U-59" "안전한 SNMP 버전 사용" "상" "양호" "해당없음 - snmpd 미실행"
    return
  fi
  local sc="/etc/snmp/snmpd.conf"
  if [[ ! -r "$sc" ]]; then
    emit_result "U-59" "안전한 SNMP 버전 사용" "상" "확인필요" "${sc} 읽기 불가"
  elif grep -Eq '^[[:space:]]*(rocommunity|rwcommunity|com2sec)[[:space:]]+' "$sc"; then
    emit_result "U-59" "안전한 SNMP 버전 사용" "상" "취약" "SNMP v1/v2c community 설정 감지"
  else
    emit_result "U-59" "안전한 SNMP 버전 사용" "상" "확인필요" "SNMPv3 전용 여부 수동 확인 필요"
  fi
}

check_u60() {
  if ! detect_snmp_active; then
    emit_result "U-60" "SNMP Community String 복잡성 설정" "중" "양호" "해당없음 - snmpd 미실행"
    return
  fi
  local sc="/etc/snmp/snmpd.conf"
  if [[ ! -r "$sc" ]]; then
    emit_result "U-60" "SNMP Community String 복잡성 설정" "중" "확인필요" "${sc} 읽기 불가"
  elif grep -E '^[[:space:]]*(rocommunity|rwcommunity|com2sec)[[:space:]]+' "$sc" | grep -Eiq '(^|[[:space:]])(public|private)([[:space:]]|$)'; then
    emit_result "U-60" "SNMP Community String 복잡성 설정" "중" "취약" "기본 community(public/private) 감지"
  else
    emit_result "U-60" "SNMP Community String 복잡성 설정" "중" "확인필요" "community 복잡성 기준 충족 여부 확인 필요"
  fi
}

check_u61() {
  if ! detect_snmp_active; then
    emit_result "U-61" "SNMP Access Control 설정" "상" "양호" "해당없음 - snmpd 미실행"
    return
  fi
  emit_result "U-61" "SNMP Access Control 설정" "상" "확인필요" "snmpd 실행 중 - 허용 대역 ACL 및 방화벽 확인 필요"
}

check_u62() {
  local ssh_ok=0 console_ok=0 notes="" banner=""
  if command -v sshd >/dev/null 2>&1 || [[ -x /usr/sbin/sshd ]]; then
    local sshd_bin eff
    sshd_bin="$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)"
    eff="$("$sshd_bin" -T 2>/dev/null || true)"
    banner="$(awk 'tolower($1)=="banner"{print $2; exit}' <<< "$eff")"
    if [[ -n "$banner" && "$banner" != "none" ]] && notice_ok "$banner"; then
      ssh_ok=1
      notes+="SSH=${banner} "
    else
      notes+="SSH=${banner:-none}(미흡) "
    fi
  fi
  if notice_ok /etc/issue && notice_ok /etc/issue.net && notice_ok /etc/motd; then
    console_ok=1
    notes+="Console(issue/issue.net/motd)=OK "
  else
    notes+="Console=미흡 "
  fi

  local extra_warn=0
  if is_service_active "postfix" && command -v postconf >/dev/null 2>&1; then
    local pb
    pb="$(postconf -h smtpd_banner 2>/dev/null || true)"
    if echo "$pb" | grep -Eiq '(Authorized|prohibited|warning|접근)'; then
      notes+="Postfix=OK "
    else
      notes+="Postfix=미흡 "
      extra_warn=1
    fi
  fi
  if detect_dns_active; then
    if grep -rqE '^[[:space:]]*version[[:space:]]+"' /etc/bind/ /etc/named.conf 2>/dev/null; then
      notes+="DNS_version=hidden "
    else
      notes+="DNS_version=미은닉 "
      extra_warn=1
    fi
  fi

  if (( ssh_ok == 1 && console_ok == 1 && extra_warn == 0 )); then
    emit_result "U-62" "로그인 시 경고 메시지 설정" "하" "양호" "구동 서비스 전체 경고 배너 적용됨 (${notes% })"
  elif (( ssh_ok == 1 || console_ok == 1 )); then
    emit_result "U-62" "로그인 시 경고 메시지 설정" "하" "확인필요" "일부 배너 미흡 (${notes% })"
  else
    emit_result "U-62" "로그인 시 경고 메시지 설정" "하" "취약" "로그인 경고 배너 미설정 (${notes% })"
  fi
}

check_u63() {
  if [[ ! -e /etc/sudoers ]]; then
    emit_result "U-63" "sudo 명령어 접근 관리" "중" "확인필요" "/etc/sudoers 없음"
    return
  fi
  local owner mode extra=""
  owner="$(stat -c '%U' /etc/sudoers 2>/dev/null || echo unknown)"
  mode="$(stat -c '%a' /etc/sudoers 2>/dev/null || echo unknown)"
  if grep -RhE '^[[:space:]]*[^#].*NOPASSWD[[:space:]]*:[[:space:]]*ALL' /etc/sudoers /etc/sudoers.d 2>/dev/null | grep -q .; then
    extra="; 참고: NOPASSWD:ALL 설정 존재(별도 검토 필요)"
  fi
  if [[ "$owner" == "root" && "$mode" =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 0137) == 0 )); then
    emit_result "U-63" "sudo 명령어 접근 관리" "중" "양호" "owner=${owner} mode=${mode} (기준 충족)${extra}"
  else
    emit_result "U-63" "sudo 명령어 접근 관리" "중" "취약" "owner=${owner} mode=${mode} (root / 640이하 위반)${extra}"
  fi
}

check_u64() {
  local auto periodic reboot="no" run_k inst_k sim
  auto="$(systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null || echo disabled)"
  periodic="$(apt-config dump 2>/dev/null | grep -E 'APT::Periodic::Unattended-Upgrade[[:space:]]+"1"' | head -n1 || true)"
  [[ -f /run/reboot-required ]] && reboot="yes"
  run_k="$(uname -r 2>/dev/null || echo unknown)"
  inst_k="$(dpkg-query -W -f='${Package} ${Status}\n' 'linux-image-*-aws' 2>/dev/null | awk '$2=="install" && $3=="ok" && $4=="installed" {sub(/^linux-image-(unsigned-)?/, "", $1); print $1}' | sort -V | tail -n1 || true)"
  sim="$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst ' || true)"

  if [[ "$auto" == "enabled" && -n "$periodic" && "$reboot" == "no" ]] && { [[ -z "$inst_k" ]] || [[ "$run_k" == "$inst_k" ]]; }; then
    emit_result "U-64" "주기적 보안 패치 및 벤더 권고사항 적용" "상" "양호" "자동보안패치 활성(${auto}), 커널=${run_k}, 재부팅대기=${reboot}, upgrade후보=${sim}건"
  elif [[ "$auto" != "enabled" || -z "$periodic" ]]; then
    emit_result "U-64" "주기적 보안 패치 및 벤더 권고사항 적용" "상" "취약" "자동업데이트 미흡(timer=${auto}, unattended=$([[ -n "$periodic" ]] && echo on || echo off)), upgrade후보=${sim}건"
  else
    emit_result "U-64" "주기적 보안 패치 및 벤더 권고사항 적용" "상" "확인필요" "자동업데이트 활성; 재부팅대기=${reboot}, 실행커널=${run_k}, 설치커널=${inst_k:-N/A}, upgrade후보=${sim}건"
  fi
}

check_u65() {
  local sync active
  sync="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)"
  active="$(timedatectl show -p NTP --value 2>/dev/null || echo unknown)"
  if [[ "$sync" == "yes" && "$active" == "yes" ]]; then
    emit_result "U-65" "NTP 및 시각 동기화 설정" "중" "양호" "NTP=${active}, NTPSynchronized=${sync}"
  elif [[ "$sync" == "no" && "$active" == "no" ]]; then
    emit_result "U-65" "NTP 및 시각 동기화 설정" "중" "취약" "NTP 비활성 및 미동기화"
  else
    emit_result "U-65" "NTP 및 시각 동기화 설정" "중" "확인필요" "NTP=${active}, NTPSynchronized=${sync}"
  fi
}

check_u66() {
  local lp="${ALLSEER_LOG_POLICY:-absent}"
  if ! is_service_active "rsyslog"; then
    if is_service_active "syslog-ng" || is_service_active "systemd-journald"; then
      emit_result "U-66" "정책에 따른 시스템 로깅 설정" "중" "확인필요" "rsyslog 비활성 (대체 로깅 데몬 확인 필요)"
    else
      emit_result "U-66" "정책에 따른 시스템 로깅 설정" "중" "취약" "시스템 로깅 데몬 미실행"
    fi
    return
  fi
  local rc rules logs="" f
  rsyslogd -N1 >/dev/null 2>&1; rc=$?
  rules="$(grep -hE '^[[:space:]]*([^#[:space:]]+\.[^[:space:]]+[[:space:]]+[^[:space:]]+|if[[:space:]]+.*then[[:space:]]+)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null | wc -l | tr -d ' ')"
  for f in /var/log/syslog /var/log/auth.log /var/log/kern.log; do
    [[ -s "$f" ]] && logs+="$(basename "$f") "
  done
  if (( rc != 0 )); then
    emit_result "U-66" "정책에 따른 시스템 로깅 설정" "중" "취약" "rsyslogd -N1 문법 검증 실패"
  elif [[ "$lp" == "established" ]] && (( rules > 0 )) && [[ -n "$logs" ]]; then
    emit_result "U-66" "정책에 따른 시스템 로깅 설정" "중" "양호" "로그 정책 수립 및 rsyslog 정상 기록 확인 (규칙=${rules}, 파일=${logs% })"
  else
    emit_result "U-66" "정책에 따른 시스템 로깅 설정" "중" "확인필요" "rsyslog active(규칙=${rules}, 파일=${logs:-없음}); 정책=${lp}; 승인된 로그 정책 및 실제 기록/보관 일치 여부 확인 필요"
  fi
}

check_u67() {
  local count=0 bad=0 examples="" f uid mode
  while IFS= read -r -d '' f; do
    ((count+=1))
    uid="$(stat -c '%u' "$f" 2>/dev/null || echo -1)"
    mode="$(stat -c '%a' "$f" 2>/dev/null || echo 777)"
    if [[ "$mode" =~ ^[0-7]{3,4}$ ]] && (( uid != 0 || (8#$mode & 0133) != 0 )); then
      ((bad+=1))
      [[ ${#examples} -lt 160 ]] && examples+="$(basename "$f")(${uid},${mode}) "
    fi
  done < <(find /var/log -maxdepth 1 -type f -print0 2>/dev/null)

  if (( bad > 0 )); then
    emit_result "U-67" "로그 디렉터리 소유자 및 권한 설정" "중" "취약" "/var/log 1depth 파일 ${count}개 중 ${bad}개 기준(root, 644이하) 미충족: ${examples% }"
  else
    emit_result "U-67" "로그 디렉터리 소유자 및 권한 설정" "중" "양호" "/var/log 1depth 파일 ${count}개 모두 root 소유 및 644 이하 충족"
  fi
}

run_all_checks() {
  local out_csv="$1"
  init_csv "$out_csv"
  item_selected "U-49" && check_u49
  item_selected "U-50" && check_u50
  item_selected "U-51" && check_u51
  item_selected "U-52" && check_u52
  item_selected "U-53" && check_u53
  item_selected "U-54" && check_u54
  item_selected "U-55" && check_u55
  item_selected "U-56" && check_u56
  item_selected "U-57" && check_u57
  item_selected "U-58" && check_u58
  item_selected "U-59" && check_u59
  item_selected "U-60" && check_u60
  item_selected "U-61" && check_u61
  item_selected "U-62" && check_u62
  item_selected "U-63" && check_u63
  item_selected "U-64" && check_u64
  item_selected "U-65" && check_u65
  item_selected "U-66" && check_u66
  item_selected "U-67" && check_u67
}

# ==============================================================================
# BIND options 안전 편집 헬퍼 (U-50, U-51, U-62 공통)
# ==============================================================================
update_bind_option_directive() {
  local file="$1" directive="$2" value_block="$3"
  python3 - "$file" "$directive" "$value_block" <<'PY'
import re, sys
from pathlib import Path

path = Path(sys.argv[1])
directive = sys.argv[2]
val = sys.argv[3]
text = path.read_text(encoding="utf-8", errors="replace")

pattern = re.compile(rf'(?m)^([ \t]*){re.escape(directive)}[ \t]+(?:\{{[^}}]*\}}|"[^"]*"|[^;\n]+);')
replacement = rf'\g<1>{directive} {val};'
if pattern.search(text):
    new_text = pattern.sub(replacement, text)
else:
    m = re.search(r'(?m)^([ \t]*options\s*\{)', text)
    if m:
        insert_pos = m.end()
        new_text = text[:insert_pos] + f"\n\t{directive} {val};" + text[insert_pos:]
    else:
        new_text = text.rstrip() + f"\noptions {{\n\t{directive} {val};\n}};\n"

path.write_text(new_text, encoding="utf-8")
PY
}

# ==============================================================================
# U-49 ~ U-67 자동 조치 함수
# ==============================================================================
remediate_u49() {
  if ! detect_dns_active; then
    if command -v systemctl >/dev/null 2>&1; then
      if [[ "$MODE" == "dry-run" ]]; then
        log_msg "  [U-49 예정] DNS 미사용 상태 확인; named/bind9 비활성 상태 유지"
      else
        systemctl disable --now named bind9 >/dev/null 2>&1 || true
      fi
    fi
    return
  fi

  local upg_cnt
  upg_cnt="$(apt list --upgradable 2>/dev/null | grep -Ec '^bind9/' || true)"
  if [[ "$upg_cnt" != "0" ]]; then
    if (( ALLOW_PKG_UPGRADE == 1 )); then
      if [[ "$MODE" == "dry-run" ]]; then
        log_msg "  [U-49 예정] apt-get update && apt-get install --only-upgrade -y bind9 bind9-utils && named-checkconf && systemctl restart named"
      else
        log_msg "  [U-49 조치] bind9 보안 업그레이드 적용 중..."
        apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y bind9 bind9-utils && named-checkconf && systemctl restart named
      fi
    else
      log_msg "  [U-49 보류] DNS 가동 중 bind9 업그레이드 후보 ${upg_cnt}건 존재 (서비스 영향 방지를 위해 --allow-package-upgrade 지정 시에만 업그레이드)"
    fi
  fi
}

remediate_u50() {
  detect_dns_active || return 0
  local opt_file
  opt_file="$(find_bind_options_file || true)"
  [[ -z "$opt_file" ]] && { log_msg "  [U-50 경고] BIND 설정 파일을 찾을 수 없어 건너뜁니다."; return 0; }

  local conf
  conf="$(grep -rn "allow-transfer" /etc/bind/ /etc/named.conf 2>/dev/null | grep -vE ':[[:space:]]*(#|//)' || true)"
  if [[ -n "$conf" ]] && ! echo "$conf" | grep -qE '\bany\b'; then
    return 0
  fi

  if [[ "$MODE" == "dry-run" ]]; then
    log_msg "  [U-50 예정] ${opt_file} 에 allow-transfer { ${DNS_TRANSFER_ALLOW}; }; 설정 후 named-checkconf 검증 및 named 재시작"
    return 0
  fi

  backup_path "$opt_file"
  update_bind_option_directive "$opt_file" "allow-transfer" "{ ${DNS_TRANSFER_ALLOW}; }"
  if named-checkconf >/dev/null 2>&1; then
    systemctl reload named >/dev/null 2>&1 || systemctl restart named >/dev/null 2>&1 || true
    log_msg "  [U-50 조치] ${opt_file} allow-transfer { ${DNS_TRANSFER_ALLOW}; }; 적용 및 검증 완료"
  else
    cp -a "${BACKUP_DIR}/files${opt_file}" "$opt_file"
    log_msg "  [U-50 복구] named-checkconf 실패로 ${opt_file} 원본 복구"
  fi
}

remediate_u51() {
  detect_dns_active || return 0
  local opt_file
  opt_file="$(find_bind_options_file || true)"
  [[ -z "$opt_file" ]] && return 0

  local conf
  conf="$(grep -rn "allow-update" /etc/bind/ /etc/named.conf 2>/dev/null | grep -vE ':[[:space:]]*(#|//)' || true)"
  if [[ -z "$conf" ]] || ! echo "$conf" | grep -qE '\bany\b'; then
    # 이미 any가 없으면 기본적으로 양호이나, 명시적 { none; }; 이 필요할 때만 보완
    grep -qE '^[[:space:]]*allow-update[[:space:]]+' "$opt_file" 2>/dev/null && return 0
  fi

  if [[ "$MODE" == "dry-run" ]]; then
    log_msg "  [U-51 예정] ${opt_file} 에 allow-update { none; }; 설정 후 named-checkconf 검증 및 named 재시작"
    return 0
  fi

  backup_path "$opt_file"
  update_bind_option_directive "$opt_file" "allow-update" "{ none; }"
  if named-checkconf >/dev/null 2>&1; then
    systemctl reload named >/dev/null 2>&1 || systemctl restart named >/dev/null 2>&1 || true
    log_msg "  [U-51 조치] ${opt_file} allow-update { none; }; 적용 및 검증 완료"
  else
    cp -a "${BACKUP_DIR}/files${opt_file}" "$opt_file"
    log_msg "  [U-51 복구] named-checkconf 실패로 ${opt_file} 원본 복구"
  fi
}

remediate_u52() {
  local need=0
  if command -v systemctl >/dev/null 2>&1; then
    systemctl list-units --type=service --type=socket --state=active --no-pager 2>/dev/null | grep -qi telnet && need=1
  fi
  ps -ef 2>/dev/null | grep -v grep | grep -qE '\b(in\.telnetd|telnetd)\b' && need=1
  ss -tuln 2>/dev/null | grep -qE ':23\b' && need=1

  if (( need == 0 )) && (( CLEAN_UFW_TELNET == 0 )); then
    return 0
  fi

  if [[ "$MODE" == "dry-run" ]]; then
    log_msg "  [U-52 예정] telnet.socket / telnetd / inetd / xinetd 중지·비활성화 및 설정 파일 주석 처리"
    (( CLEAN_UFW_TELNET == 1 )) && log_msg "  [U-52 예정] UFW 23/tcp 허용 규칙 삭제"
    return 0
  fi

  if (( need == 1 )); then
    systemctl stop telnet.socket telnetd inetd xinetd >/dev/null 2>&1 || true
    systemctl disable telnet.socket telnetd >/dev/null 2>&1 || true
    if [[ -f /etc/inetd.conf ]] && grep -Eq '^[[:space:]]*telnet[[:space:]]+' /etc/inetd.conf; then
      backup_path /etc/inetd.conf
      sed -i 's/^[[:space:]]*\(telnet[[:space:]]\)/# \1/' /etc/inetd.conf
    fi
    if [[ -f /etc/xinetd.d/telnet ]]; then
      backup_path /etc/xinetd.d/telnet
      sed -i 's/^[[:space:]]*disable[[:space:]]*=.*/\tdisable\t\t= yes/' /etc/xinetd.d/telnet
    fi
    log_msg "  [U-52 조치] Telnet 서비스 및 관련 소켓 중지·비활성화 완료"
  fi

  if (( CLEAN_UFW_TELNET == 1 )) && command -v ufw >/dev/null 2>&1; then
    ufw delete allow 23/tcp >/dev/null 2>&1 || true
    log_msg "  [U-52 조치] UFW 23/tcp 허용 규칙 정리 시도 완료"
  fi
}

remediate_u53() {
  detect_ftp_active || return 0
  local conf banner
  conf="$(find_vsftpd_conf || true)"
  [[ -z "$conf" ]] && return 0

  banner="$(grep -E '^[[:space:]]*ftpd_banner=' "$conf" 2>/dev/null | tail -n1 || true)"
  if [[ -n "$banner" ]] && ! echo "$banner" | grep -qiE 'vsftpd|ubuntu|debian|3\.0\.'; then
    return 0
  fi

  if [[ "$MODE" == "dry-run" ]]; then
    log_msg "  [U-53 예정] ${conf} 백업 후 ftpd_banner 보안 문구 설정 및 vsftpd 재시작"
    return 0
  fi

  backup_path "$conf"
  sed -i '/^[[:space:]]*#*[[:space:]]*ftpd_banner=/d' "$conf"
  printf '\nftpd_banner=Authorized users only. All activity may be monitored.\n' >> "$conf"
  systemctl restart vsftpd >/dev/null 2>&1 || true
  log_msg "  [U-53 조치] ${conf} ftpd_banner 은닉 적용 및 vsftpd 재시작 완료"
}

remediate_u54() {
  if ! detect_ftp_active; then
    if [[ "$MODE" == "apply" ]] && command -v systemctl >/dev/null 2>&1; then
      systemctl disable vsftpd proftpd >/dev/null 2>&1 || true
    fi
    return 0
  fi

  local conf ssl_on fl fd cert key
  conf="$(find_vsftpd_conf || true)"
  [[ -z "$conf" ]] && return 0

  ssl_on="$(setting_val "$conf" ssl_enable || true)"
  fl="$(setting_val "$conf" force_local_logins_ssl || true)"
  fd="$(setting_val "$conf" force_local_data_ssl || true)"
  if [[ "$(upper "$ssl_on")" == "YES" && "$(upper "$fl")" == "YES" && "$(upper "$fd")" == "YES" ]]; then
    return 0
  fi

  cert="$(setting_val "$conf" rsa_cert_file || echo '/etc/ssl/certs/ssl-cert-snakeoil.pem')"
  key="$(setting_val "$conf" rsa_private_key_file || echo '/etc/ssl/private/ssl-cert-snakeoil.key')"
  if [[ ! -r "$cert" || ! -r "$key" ]]; then
    log_msg "  [U-54 보류] TLS 인증서/개인키(${cert}, ${key}) 미확인으로 ssl_enable 자동 적용을 건너뜁니다."
    return 0
  fi

  if [[ "$MODE" == "dry-run" ]]; then
    log_msg "  [U-54 예정] ${conf} 백업 후 ssl_enable=YES, force_local_logins_ssl=YES, force_local_data_ssl=YES 적용"
    return 0
  fi

  backup_path "$conf"
  sed -i -E '/^[[:space:]]*(ssl_enable|force_local_logins_ssl|force_local_data_ssl|ssl_sslv2|ssl_sslv3|rsa_cert_file|rsa_private_key_file)=/d' "$conf"
  cat >> "$conf" <<EOF
ssl_enable=YES
force_local_logins_ssl=YES
force_local_data_ssl=YES
ssl_sslv2=NO
ssl_sslv3=NO
rsa_cert_file=${cert}
rsa_private_key_file=${key}
EOF
  systemctl restart vsftpd >/dev/null 2>&1 || true
  log_msg "  [U-54 조치] FTPS TLS 강제 설정 적용 완료"
}

remediate_u55() {
  detect_ftp_active || return 0
  local targets=() u
  getent passwd ftp >/dev/null 2>&1 && targets+=("ftp")
  if [[ -n "$FTP_RESTRICT_USERS" ]]; then
    IFS=',' read -ra extra <<< "$FTP_RESTRICT_USERS"
    for u in "${extra[@]}"; do
      u="${u// /}"
      [[ -n "$u" ]] && getent passwd "$u" >/dev/null 2>&1 && targets+=("$u")
    done
  fi
  if (( ${#targets[@]} == 0 )); then
    log_msg "  [U-55 안내] 기본 ftp 계정 없음; 관리 계정(예: gym) 보호를 위해 --ftp-restrict-users 로 FTP 전용 계정 지정 시에만 nologin 자동 변경"
    return 0
  fi

  for u in "${targets[@]}"; do
    local shell
    shell="$(getent passwd "$u" | awk -F: '{print $7}')"
    case "$shell" in
      */nologin|*/false) continue ;;
    esac
    if [[ "$MODE" == "dry-run" ]]; then
      log_msg "  [U-55 예정] usermod -s /usr/sbin/nologin ${u} (현재: ${shell})"
    else
      usermod -s /usr/sbin/nologin "$u"
      log_msg "  [U-55 조치] ${u} 로그인 셸을 /usr/sbin/nologin 으로 제한 완료"
    fi
  done
}

remediate_u56() {
  detect_ftp_active || return 0
  local conf f own mode
  conf="$(find_vsftpd_conf || true)"

  for f in /etc/ftpusers /etc/vsftpd.user_list; do
    [[ -f "$f" ]] || continue
    own="$(stat -c '%U' "$f" 2>/dev/null || echo unknown)"
    mode="$(stat -c '%a' "$f" 2>/dev/null || echo 777)"
    if [[ "$own" != "root" ]] || ! [[ "$mode" =~ ^[0-7]{3,4}$ ]] || (( (8#$mode & 0137) != 0 )); then
      if [[ "$MODE" == "dry-run" ]]; then
        log_msg "  [U-56 예정] ${f} chown root:root && chmod 0640"
      else
        backup_path "$f"
        chown root:root "$f" && chmod 0640 "$f"
        log_msg "  [U-56 조치] ${f} 소유권/권한(root:root 0640) 교정 완료"
      fi
    fi
  done

  if (( HARDEN_FTP_ACL == 1 )) && [[ -n "$conf" ]]; then
    if [[ "$MODE" == "dry-run" ]]; then
      log_msg "  [U-56 예정] ${conf} chroot_local_user=YES, userlist_enable=YES 적용"
      [[ -n "$FTP_ALLOW_USERS" ]] && log_msg "  [U-56 예정] /etc/vsftpd.user_list 화이트리스트(${FTP_ALLOW_USERS}) + userlist_deny=NO 적용"
    else
      backup_path "$conf"
      sed -i -E '/^[[:space:]]*(chroot_local_user|userlist_enable)=/d' "$conf"
      printf 'chroot_local_user=YES\nuserlist_enable=YES\n' >> "$conf"
      if [[ -n "$FTP_ALLOW_USERS" ]]; then
        backup_path /etc/vsftpd.user_list
        : > /etc/vsftpd.user_list
        IFS=',' read -ra wl <<< "$FTP_ALLOW_USERS"
        local u
        for u in "${wl[@]}"; do
          u="${u// /}"
          [[ -n "$u" ]] && printf '%s\n' "$u" >> /etc/vsftpd.user_list
        done
        chown root:root /etc/vsftpd.user_list && chmod 0640 /etc/vsftpd.user_list
        sed -i -E '/^[[:space:]]*userlist_deny=/d' "$conf"
        printf 'userlist_deny=NO\n' >> "$conf"
      fi
      systemctl restart vsftpd >/dev/null 2>&1 || true
      log_msg "  [U-56 조치] vsftpd chroot 및 userlist 접근 제어 적용 완료"
    fi
  fi
}

remediate_u57() {
  detect_ftp_active || return 0
  if [[ ! -f /etc/ftpusers ]]; then
    if [[ "$MODE" == "dry-run" ]]; then
      log_msg "  [U-57 예정] /etc/ftpusers 생성 및 root 등록 (root:root 0640)"
    else
      backup_path /etc/ftpusers
      printf 'root\n' > /etc/ftpusers
      chown root:root /etc/ftpusers && chmod 0640 /etc/ftpusers
      log_msg "  [U-57 조치] /etc/ftpusers 생성 및 root 차단 등록 완료"
    fi
    return 0
  fi

  if ! grep -Eq '^[[:space:]]*root([[:space:]]*(#.*)?)?$' /etc/ftpusers; then
    if [[ "$MODE" == "dry-run" ]]; then
      log_msg "  [U-57 예정] /etc/ftpusers 내 root 활성화 및 권한 0640 적용"
    else
      backup_path /etc/ftpusers
      sed -i 's/^[[:space:]]*#[[:space:]]*root[[:space:]]*$/root/' /etc/ftpusers
      grep -Eq '^[[:space:]]*root([[:space:]]*(#.*)?)?$' /etc/ftpusers || printf 'root\n' >> /etc/ftpusers
      chown root:root /etc/ftpusers && chmod 0640 /etc/ftpusers
      systemctl restart vsftpd >/dev/null 2>&1 || true
      log_msg "  [U-57 조치] /etc/ftpusers root 차단 및 권한(0640) 적용 완료"
    fi
  fi
}

remediate_u58_to_u61() {
  if ! detect_snmp_active; then
    return 0
  fi
  if [[ "$SNMP_MODE" == "unused" ]]; then
    if [[ "$MODE" == "dry-run" ]]; then
      log_msg "  [U-58~61 예정] 미사용 SNMP(snmpd) 서비스 중지 및 비활성화"
    else
      systemctl stop snmpd >/dev/null 2>&1 || true
      systemctl disable snmpd >/dev/null 2>&1 || true
      log_msg "  [U-58~61 조치] snmpd 중지 및 비활성화 완료"
    fi
  else
    log_msg "  [U-58~61 안내] --snmp-mode=keep 상태입니다. SNMPv3 전환 및 Community/ACL 설정은 NMS 동기화 후 수동 적용하세요."
  fi
}

remediate_u62() {
  local msg="Authorized users only. All activity may be monitored and reported. Unauthorized access is prohibited."
  local f

  if [[ "$MODE" == "dry-run" ]]; then
    log_msg "  [U-62 예정] /etc/issue, /etc/issue.net, /etc/motd 경고 문구 적용 (0644)"
    log_msg "  [U-62 예정] /etc/ssh/sshd_config.d/99-allseer-banner.conf (Banner /etc/issue.net) 생성 후 sshd -t 검증·reload"
    is_service_active "postfix" && log_msg "  [U-62 예정] Postfix smtpd_banner 경고 문구 적용"
    detect_dns_active && log_msg "  [U-62 예정] BIND9 version \"not disclosed\"; 적용"
    return 0
  fi

  for f in /etc/issue /etc/issue.net /etc/motd; do
    if ! notice_ok "$f"; then
      backup_path "$f"
      printf '%s\n' "$msg" > "$f"
      chown root:root "$f" 2>/dev/null || true
      chmod 0644 "$f"
    fi
  done

  if command -v sshd >/dev/null 2>&1 || [[ -x /usr/sbin/sshd ]]; then
    local sshd_bin eff cur_banner
    sshd_bin="$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)"
    eff="$("$sshd_bin" -T 2>/dev/null || true)"
    cur_banner="$(awk 'tolower($1)=="banner"{print $2; exit}' <<< "$eff")"
    if [[ -z "$cur_banner" || "$cur_banner" == "none" ]] || ! notice_ok "$cur_banner"; then
      local dropin="/etc/ssh/sshd_config.d/99-allseer-banner.conf"
      mkdir -p /etc/ssh/sshd_config.d
      backup_path "$dropin"
      printf 'Banner /etc/issue.net\n' > "$dropin"
      chmod 0644 "$dropin"
      if "$sshd_bin" -t >/dev/null 2>&1; then
        systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1 || true
        log_msg "  [U-62 조치] SSH Banner(/etc/issue.net) 적용 및 sshd -t 검증 완료"
      else
        if [[ -e "${BACKUP_DIR}/files${dropin}" ]]; then
          cp -a "${BACKUP_DIR}/files${dropin}" "$dropin"
        else
          rm -f "$dropin"
        fi
        log_msg "  [U-62 복구] sshd -t 검증 실패로 SSH 배너 설정 원복"
      fi
    fi
  fi

  if is_service_active "postfix" && command -v postconf >/dev/null 2>&1; then
    local pb
    pb="$(postconf -h smtpd_banner 2>/dev/null || true)"
    if ! echo "$pb" | grep -Eiq '(Authorized|prohibited|warning|접근)'; then
      backup_path /etc/postfix/main.cf
      postconf -e 'smtpd_banner = $myhostname ESMTP Authorized users only'
      systemctl reload postfix >/dev/null 2>&1 || true
      log_msg "  [U-62 조치] Postfix smtpd_banner 경고 문구 적용"
    fi
  fi

  if detect_dns_active; then
    if ! grep -rqE '^[[:space:]]*version[[:space:]]+"' /etc/bind/ /etc/named.conf 2>/dev/null; then
      local opt_file
      opt_file="$(find_bind_options_file || true)"
      if [[ -n "$opt_file" ]]; then
        backup_path "$opt_file"
        update_bind_option_directive "$opt_file" "version" '"not disclosed"'
        if named-checkconf >/dev/null 2>&1; then
          systemctl reload named >/dev/null 2>&1 || systemctl restart named >/dev/null 2>&1 || true
          log_msg "  [U-62 조치] BIND9 version \"not disclosed\"; 적용 완료"
        else
          cp -a "${BACKUP_DIR}/files${opt_file}" "$opt_file"
          log_msg "  [U-62 복구] named-checkconf 실패로 BIND version 설정 원복"
        fi
      fi
    fi
  fi
}

remediate_u63() {
  [[ -e /etc/sudoers ]] || return 0
  local owner mode
  owner="$(stat -c '%U' /etc/sudoers 2>/dev/null || echo unknown)"
  mode="$(stat -c '%a' /etc/sudoers 2>/dev/null || echo unknown)"
  if [[ "$owner" == "root" && "$mode" =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 0137) == 0 )); then
    return 0
  fi

  if [[ "$MODE" == "dry-run" ]]; then
    log_msg "  [U-63 예정] /etc/sudoers 백업 후 chown root:root && chmod 0440 && visudo -c 검증"
    return 0
  fi

  backup_path /etc/sudoers
  chown root:root /etc/sudoers
  chmod 0440 /etc/sudoers
  if visudo -cf /etc/sudoers >/dev/null 2>&1; then
    log_msg "  [U-63 조치] /etc/sudoers 소유자/권한(root:root 0440) 교정 및 visudo 검증 완료"
  else
    cp -a "${BACKUP_DIR}/files/etc/sudoers" /etc/sudoers
    log_msg "  [U-63 복구] visudo 검증 실패로 /etc/sudoers 원복"
  fi
}

remediate_u64() {
  local auto periodic
  auto="$(systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null || echo disabled)"
  periodic="$(apt-config dump 2>/dev/null | grep -E 'APT::Periodic::Unattended-Upgrade[[:space:]]+"1"' | head -n1 || true)"

  if [[ "$auto" != "enabled" || -z "$periodic" ]]; then
    if [[ "$MODE" == "dry-run" ]]; then
      log_msg "  [U-64 예정] /etc/apt/apt.conf.d/20auto-upgrades 설정 및 apt-daily*.timer 활성화"
    else
      backup_path /etc/apt/apt.conf.d/20auto-upgrades
      cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
      chmod 0644 /etc/apt/apt.conf.d/20auto-upgrades
      systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
      log_msg "  [U-64 조치] 20auto-upgrades 및 apt-daily-upgrade.timer 활성화 완료"
    fi
  fi

  if (( ALLOW_PKG_UPGRADE == 1 )); then
    if [[ "$MODE" == "dry-run" ]]; then
      log_msg "  [U-64 예정] apt-get update && apt-get upgrade -y 실행"
    else
      log_msg "  [U-64 조치] 패키지 보안 업데이트 적용 중..."
      apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y
      if [[ -f /run/reboot-required ]]; then
        log_msg "  [U-64 안내] 커널 업데이트 등으로 /run/reboot-required 생성됨 (팀원 공지 후 재부팅 필요)"
      fi
    fi
  fi
}

remediate_u65() {
  local sync active
  sync="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo no)"
  active="$(timedatectl show -p NTP --value 2>/dev/null || echo no)"
  if [[ "$sync" == "yes" && "$active" == "yes" ]]; then
    return 0
  fi

  if [[ "$MODE" == "dry-run" ]]; then
    log_msg "  [U-65 예정] timedatectl set-ntp true 및 chrony 서비스 활성화/동기화 확인"
    return 0
  fi

  if [[ -f /etc/chrony/chrony.conf ]] && ! grep -Eq '^[[:space:]]*(server|pool)[[:space:]]+' /etc/chrony/chrony.conf; then
    backup_path /etc/chrony/chrony.conf
    printf '\nserver 169.254.169.123 prefer iburst minpoll 4 maxpoll 4\npool ntp.ubuntu.com iburst\n' >> /etc/chrony/chrony.conf
  fi
  timedatectl set-ntp true >/dev/null 2>&1 || true
  if systemctl list-unit-files 2>/dev/null | grep -q '^chrony\.service'; then
    systemctl enable --now chrony >/dev/null 2>&1 || true
    systemctl restart chrony >/dev/null 2>&1 || true
    chronyc makestep >/dev/null 2>&1 || true
  fi
  sleep 1
  log_msg "  [U-65 조치] NTP 시각 동기화 활성화 완료"
}

remediate_u66() {
  local need_restart=0
  if [[ "$MODE" == "dry-run" ]]; then
    if ! is_service_active "rsyslog"; then
      log_msg "  [U-66 예정] rsyslog 활성화 및 rsyslogd -N1 문법 검증"
    fi
    [[ -n "$CENTRAL_LOG_SERVER" ]] && log_msg "  [U-66 예정] /etc/rsyslog.d/90-allseer-remote.conf 중앙 수집(${CENTRAL_LOG_SERVER}:514) 적용"
    (( ESTABLISH_LOG_POLICY == 1 )) && log_msg "  [U-66 예정] /etc/allseer/logging_policy.md 정책 문서 생성 및 ALLSEER_LOG_POLICY=established 반영"
    return 0
  fi

  if ! is_service_active "rsyslog"; then
    systemctl enable --now rsyslog >/dev/null 2>&1 || true
    need_restart=1
  fi

  if [[ -n "$CENTRAL_LOG_SERVER" ]]; then
    local remote_conf="/etc/rsyslog.d/90-allseer-remote.conf"
    mkdir -p /etc/rsyslog.d
    backup_path "$remote_conf"
    printf '*.* @@%s:514\n' "$CENTRAL_LOG_SERVER" > "$remote_conf"
    chmod 0644 "$remote_conf"
    need_restart=1
  fi

  if (( ESTABLISH_LOG_POLICY == 1 )); then
    mkdir -p /etc/allseer
    backup_path /etc/allseer/logging_policy.md
    cat > /etc/allseer/logging_policy.md <<EOF
# ALLSEER System Logging Policy
- Standard: KISA 2026 Unix U-66 / U-67
- Daemon: rsyslog (auth/authpriv, kern, syslog, cron, *.emerg)
- Retention: daily rotate 14 (logrotate)
- EstablishedAt: $(date '+%Y-%m-%d %H:%M:%S %z')
EOF
    chmod 0644 /etc/allseer/logging_policy.md
    ALLSEER_LOG_POLICY="established"
  fi

  if (( need_restart == 1 )); then
    if rsyslogd -N1 >/dev/null 2>&1; then
      systemctl restart rsyslog >/dev/null 2>&1 || true
      logger "ALLSEER_U66_REMEDIATE_VERIFY" >/dev/null 2>&1 || true
      log_msg "  [U-66 조치] rsyslog 설정 검증·재시작 및 logger 기록 확인 완료"
    else
      if [[ -n "$CENTRAL_LOG_SERVER" ]]; then
        rm -f /etc/rsyslog.d/90-allseer-remote.conf
      fi
      log_msg "  [U-66 복구] rsyslogd -N1 실패로 원격 수집 설정 제거"
    fi
  fi
}

remediate_u67() {
  local perm_targets=() syslog_targets=() other_owner_targets=() f uid mode uname_f
  while IFS= read -r -d '' f; do
    uid="$(stat -c '%u' "$f" 2>/dev/null || echo -1)"
    uname_f="$(stat -c '%U' "$f" 2>/dev/null || echo unknown)"
    mode="$(stat -c '%a' "$f" 2>/dev/null || echo 777)"
    if [[ "$mode" =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 0133) != 0 )); then
      perm_targets+=("$f")
    fi
    if (( uid != 0 )); then
      if [[ "$uname_f" == "syslog" ]]; then
        syslog_targets+=("$f")
      else
        other_owner_targets+=("$f")
      fi
    fi
  done < <(find /var/log -maxdepth 1 -type f -print0 2>/dev/null)

  if (( ${#perm_targets[@]} > 0 )); then
    if [[ "$MODE" == "dry-run" ]]; then
      log_msg "  [U-67 예정] /var/log 내 644 초과 파일 ${#perm_targets[@]}개 권한 0640 으로 하향"
    else
      mkdir -p "${BACKUP_DIR}"
      printf 'mode\towner\tgroup\tpath\n' > "${BACKUP_DIR}/u67_perm_snapshot.tsv"
      for f in "${perm_targets[@]}"; do
        printf '%s\t%s\t%s\t%s\n' "$(stat -c '%a' "$f")" "$(stat -c '%U' "$f")" "$(stat -c '%G' "$f")" "$f" >> "${BACKUP_DIR}/u67_perm_snapshot.tsv"
        chmod 0640 "$f"
      done
      log_msg "  [U-67 조치] /var/log 내 644 초과 파일 ${#perm_targets[@]}개 권한(0640) 축소 완료"
    fi
  fi

  if (( ${#other_owner_targets[@]} > 0 )); then
    if [[ "$MODE" == "dry-run" ]]; then
      log_msg "  [U-67 예정] 비표준 계정 소유 로그 ${#other_owner_targets[@]}개 chown root:adm 처리"
    else
      for f in "${other_owner_targets[@]}"; do
        chown root:adm "$f" 2>/dev/null || chown root "$f"
      done
      log_msg "  [U-67 조치] 비표준 계정 소유 로그 ${#other_owner_targets[@]}개 root 소유 변경 완료"
    fi
  fi

  if (( ${#syslog_targets[@]} > 0 )); then
    if (( FIX_U67_SYSLOG_OWNER == 1 )); then
      if [[ "$MODE" == "dry-run" ]]; then
        log_msg "  [U-67 예정] (--fix-u67-syslog-owner) rsyslog PrivDrop/FileOwner=root + logrotate create 0640 root adm + syslog 소유 파일 ${#syslog_targets[@]}개 root:adm 전환"
      else
        [[ -f /etc/rsyslog.conf ]] && backup_path /etc/rsyslog.conf
        [[ -f /etc/logrotate.d/rsyslog ]] && backup_path /etc/logrotate.d/rsyslog
        if [[ -f /etc/rsyslog.conf ]]; then
          sed -i 's/^\(\$PrivDropToUser[[:space:]]\+\)syslog/\1root/' /etc/rsyslog.conf
          sed -i 's/^\(\$FileOwner[[:space:]]\+\)syslog/\1root/' /etc/rsyslog.conf
        fi
        if [[ -f /etc/logrotate.d/rsyslog ]]; then
          sed -i 's/\(create[[:space:]]\+[0-9]\+[[:space:]]\+\)syslog\([[:space:]]\+adm\)/\1root\2/' /etc/logrotate.d/rsyslog
        fi
        for f in "${syslog_targets[@]}"; do
          chown root:adm "$f"
        done
        if rsyslogd -N1 >/dev/null 2>&1; then
          systemctl restart rsyslog >/dev/null 2>&1 || true
          logger "ALLSEER_U67_ROOT_OWNER_TEST" >/dev/null 2>&1 || true
          log_msg "  [U-67 조치] rsyslog/logrotate 정합성 포함 syslog 로그 ${#syslog_targets[@]}개 root:adm 전환 완료"
        else
          [[ -e "${BACKUP_DIR}/files/etc/rsyslog.conf" ]] && cp -a "${BACKUP_DIR}/files/etc/rsyslog.conf" /etc/rsyslog.conf
          [[ -e "${BACKUP_DIR}/files/etc/logrotate.d/rsyslog" ]] && cp -a "${BACKUP_DIR}/files/etc/logrotate.d/rsyslog" /etc/logrotate.d/rsyslog
          for f in "${syslog_targets[@]}"; do
            chown syslog:adm "$f" 2>/dev/null || true
          done
          log_msg "  [U-67 복구] rsyslogd -N1 실패로 syslog 소유권 및 설정 원복"
        fi
      fi
    else
      log_msg "  [U-67 안내] Ubuntu 기본 syslog:adm 소유 파일 ${#syslog_targets[@]}개 감지. rsyslog 장애 방지를 위해 소유권은 유지했습니다(전환 필요 시 --fix-u67-syslog-owner 사용)."
    fi
  fi
}

run_remediations() {
  log_msg "=========================================================================="
  log_msg " [ALLSEER] U-49 ~ U-67 조치 단계 (${MODE})"
  log_msg "=========================================================================="
  item_selected "U-49" && remediate_u49
  item_selected "U-50" && remediate_u50
  item_selected "U-51" && remediate_u51
  item_selected "U-52" && remediate_u52
  item_selected "U-53" && remediate_u53
  item_selected "U-54" && remediate_u54
  item_selected "U-55" && remediate_u55
  item_selected "U-56" && remediate_u56
  item_selected "U-57" && remediate_u57
  { item_selected "U-58" || item_selected "U-59" || item_selected "U-60" || item_selected "U-61"; } && remediate_u58_to_u61
  item_selected "U-62" && remediate_u62
  item_selected "U-63" && remediate_u63
  item_selected "U-64" && remediate_u64
  item_selected "U-65" && remediate_u65
  item_selected "U-66" && remediate_u66
  item_selected "U-67" && remediate_u67
}

run_scorer_single() {
  [[ -z "$ONLY_ITEMS" ]] || return 0
  local csv_path="$1"
  if [[ -f "$SCORE_SCRIPT" ]] && command -v python3 >/dev/null 2>&1; then
    python3 "$SCORE_SCRIPT" "$csv_path" --asset "$ASSET" --weight "$ASSET_WEIGHT" --scope u49-67 | tee -a "$LOG_FILE"
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$csv_path" "$ASSET" "$ASSET_WEIGHT" <<'PY' | tee -a "$LOG_FILE"
import csv, sys
from pathlib import Path
imp_w = {'상':3.0,'H':3.0,'중':2.0,'M':2.0,'하':1.0,'L':1.0}
st_w = {'취약':1.0,'확인필요':0.5,'양호':0.0,'N/A':0.0}
p, asset, w = Path(sys.argv[1]), sys.argv[2].upper(), float(sys.argv[3])
tot = mx = 0.0; cnt = {'양호':0,'취약':0,'확인필요':0,'N/A':0}; risky = []
with p.open(encoding='utf-8-sig', newline='', errors='replace') as fh:
    for r in csv.reader(fh):
        if not r or not r[0].startswith('U-'): continue
        code, name, lv, st = r[0], r[1], r[2], r[3]
        cnt[st] = cnt.get(st, 0) + 1
        iw = imp_w.get(lv, 2.0); sc = round(iw * st_w.get(st, 0.5) * w, 2)
        tot += sc; mx += round(iw * w, 2)
        if sc > 0: risky.append((sc, code, lv, st, name))
print(f"==========================================================================")
print(f" [ALLSEER] U-49~U-67 위험 점수 | 자산: {asset} (가중치 {w:.1f})")
print(f" 양호 {cnt['양호']} | 취약 {cnt['취약']} | 확인필요 {cnt['확인필요']} | 위험점수 {tot:.2f} / {mx:.2f}")
for sc, code, lv, st, name in sorted(risky, key=lambda x: (-x[0], x[1])):
    print(f"  - {code} ({lv}/{st}) {sc:.2f}점 | {name}")
print(f"==========================================================================")
PY
  else
    log_msg "[안내] 결과 CSV: $csv_path"
  fi
}

run_scorer_compare() {
  [[ -z "$ONLY_ITEMS" ]] || return 0
  local before="$1" after="$2"
  if [[ -f "$SCORE_SCRIPT" ]] && command -v python3 >/dev/null 2>&1; then
    python3 "$SCORE_SCRIPT" --compare "$before" "$after" --asset "$ASSET" --weight "$ASSET_WEIGHT" --scope u49-67 | tee -a "$LOG_FILE"
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$before" "$after" "$ASSET" "$ASSET_WEIGHT" <<'PY' | tee -a "$LOG_FILE"
import csv, sys
from pathlib import Path
imp_w = {'상':3.0,'H':3.0,'중':2.0,'M':2.0,'하':1.0,'L':1.0}
st_w = {'취약':1.0,'확인필요':0.5,'양호':0.0,'N/A':0.0}
w = float(sys.argv[4])
def load(path):
    tot = 0.0; m = {}
    with Path(path).open(encoding='utf-8-sig', newline='', errors='replace') as fh:
        for r in csv.reader(fh):
            if not r or not r[0].startswith('U-'): continue
            sc = round(imp_w.get(r[2], 2.0) * st_w.get(r[3], 0.5) * w, 2)
            tot += sc; m[r[0]] = (r[1], r[3], sc)
    return round(tot, 2), m
bt, bm = load(sys.argv[1]); at, am = load(sys.argv[2])
diff = round(bt - at, 2); pct = round((diff / bt) * 100, 1) if bt > 0 else 0.0
print(f"==========================================================================")
print(f" [ALLSEER] 조치 전/후 위험 점수 비교 | 자산: {sys.argv[3].upper()} (가중치 {w:.1f})")
print(f" 조치 전: {bt:.2f}점 -> 조치 후: {at:.2f}점 (감소 -{diff:.2f}점, -{pct:.1f}%)")
for k, (name, bs, bsc) in sorted(bm.items()):
    if k in am and (bs != am[k][1] or bsc != am[k][2]):
        print(f"  - {k} {name}: {bs}({bsc:.2f}) -> {am[k][1]}({am[k][2]:.2f})")
print(f"==========================================================================")
PY
  else
    log_msg "[안내] 전/후 CSV 저장 완료: BEFORE=$before | AFTER=$after"
  fi
}

# ==============================================================================
# 메인 실행 흐름
# ==============================================================================
log_msg "=========================================================================="
log_msg " [ALLSEER] U-49 ~ U-67 위험 점수 기반 자동 조치 모듈"
log_msg " 모드: ${MODE} | 호스트: ${HOST} | 자산: ${ASSET}(가중치 ${ASSET_WEIGHT}) | 시각: ${STAMP}"
log_msg "=========================================================================="

if [[ "$MODE" == "rollback" ]]; then
  perform_rollback "$ROLLBACK_DIR"
  exit 0
fi

if [[ "$MODE" == "verify-only" ]]; then
  run_all_checks "$VERIFY_CSV"
  run_scorer_single "$VERIFY_CSV"
  log_msg "검증 CSV: ${VERIFY_CSV}"
  log_msg "실행 로그: ${LOG_FILE}"
  exit 0
fi

check_web_demo_guard

log_msg "[1단계] 조치 전(Before) U-49 ~ U-67 사전 진단 실행..."
run_all_checks "$BEFORE_CSV"
run_scorer_single "$BEFORE_CSV"

if [[ "$MODE" == "dry-run" ]]; then
  log_msg "[2단계] --dry-run 실행 예정 내역 (실제 파일/서비스 미변경)..."
  run_remediations
  log_msg "--------------------------------------------------------------------------"
  log_msg " 실제 적용하려면 --apply 옵션을 추가해 실행하세요."
  log_msg " 사전 진단 CSV: ${BEFORE_CSV}"
  log_msg " 실행 로그: ${LOG_FILE}"
  exit 0
fi

# --apply
if [[ ! "$ONLY_ITEMS" =~ ^U-(53|54|57|62|63)$ ]]; then
  log_msg "[중단] v3 검토 대상 단일 항목만 허용합니다."
  exit 2
fi
if ! python3 - "$BEFORE_CSV" "$ONLY_ITEMS" <<'PYCSV'
import csv,sys
with open(sys.argv[1],encoding='utf-8-sig',newline='') as f:
    rows=list(csv.reader(f))[1:]
sys.exit(0 if len(rows)==1 and rows[0][0]==sys.argv[2] and rows[0][3]=='취약' else 1)
PYCSV
then
  log_msg "[중단] 취약 판정이 확인되지 않았습니다."
  exit 2
fi
init_backup_dir
log_msg "[2단계] 자동 조치 실행 중..."
run_remediations

log_msg "[3단계] 조치 후(After) U-49 ~ U-67 재확인 진단 실행..."
run_all_checks "$AFTER_CSV"

log_msg "[4단계] 조치 전/후 위험 점수 비교 결과..."
run_scorer_compare "$BEFORE_CSV" "$AFTER_CSV"

log_msg "--------------------------------------------------------------------------"
log_msg " 백업 디렉터리 (롤백 가능): ${BACKUP_DIR}"
log_msg " 롤백 명령: sudo bash ${SCRIPT_DIR}/u49_u67_integrated.sh --rollback ${BACKUP_DIR}"
log_msg " 조치 전 CSV: ${BEFORE_CSV}"
log_msg " 조치 후 CSV: ${AFTER_CSV}"
log_msg " 실행 로그  : ${LOG_FILE}"
