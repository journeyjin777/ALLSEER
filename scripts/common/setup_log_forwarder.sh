#!/usr/bin/env bash
# ==============================================================================
# ALLSEER 5단계 — Web · FTPS · DB 중앙 rsyslog 연동 및 MariaDB 감사 로그 설정 스크립트
# 담당: 오현석 (현) | 대상: Ubuntu 24.04 LTS (DB / DMZ-FTPS / WEB)
# ==============================================================================
set -u
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH

MODE="dry-run"          # dry-run | apply | test | rollback
ROLE=""                 # db | ftps | web
COLLECTOR_IP=""
PORT=""
PROTO="tcp"             # tcp (514) | tls (6514)
CA_CERT=""
BACKUP_ROOT="/var/backups/allseer/rsyslog_fwd"
ROLLBACK_DIR=""
HOST="$(hostname)"
STAMP="$(date +%Y%m%d_%H%M%S)"

usage() {
  cat <<'EOF'
사용법:
  sudo bash setup_log_forwarder.sh --role <db|ftps|web> --collector <TAILSCALE_IP> [옵션]

필수 옵션 (--rollback 제외):
  --role <db|ftps|web>       서버 역할 (db: MariaDB 감사+전송, ftps: vsftpd, web: Apache)
  --collector <IP>           중앙 rsyslog 서버 Tailscale IP

실행 모드 (기본값: --dry-run):
  --dry-run                  변경 없이 생성될 설정 내용과 점검 결과만 출력
  --apply                    백업 -> 서비스/감사 로그 연동 -> rsyslogd -N1 검증 -> 재시작
  --test                     중앙 서버 포트 도달성 확인 및 역할별 샘플 테스트 로그 전송
  --rollback <DIR>           백업 디렉터리 기준으로 추가/변경한 설정 원복

전송 프로토콜 옵션:
  --proto <tcp|tls>          전송 방식 (기본: tcp)
  --port <번호>              수집 포트 (기본: tcp=514, tls=6514)
  --ca-cert <경로>           --proto tls 사용 시 중앙 서버 CA 인증서 경로 (예: /etc/rsyslog.d/ca.pem)
  -h, --help                 도움말 출력

예시:
  # 1) DB 서버 드라이런 -> 적용 -> 테스트 (TCP 514)
  sudo bash setup_log_forwarder.sh --role db --collector 100.x.x.x --dry-run
  sudo bash setup_log_forwarder.sh --role db --collector 100.x.x.x --apply
  sudo bash setup_log_forwarder.sh --role db --collector 100.x.x.x --test

  # 2) FTPS 서버 TLS 6514 적용
  sudo bash setup_log_forwarder.sh --role ftps --collector 100.x.x.x --proto tls --port 6514 --ca-cert /etc/rsyslog.d/ca.pem --apply

  # 3) WEB 서버 (취약점 설정 변경 없이 Apache 로그 읽기 전용 전송만 추가)
  sudo bash setup_log_forwarder.sh --role web --collector 100.x.x.x --apply
EOF
}

while (( $# > 0 )); do
  case "$1" in
    --dry-run) MODE="dry-run"; shift ;;
    --apply) MODE="apply"; shift ;;
    --test) MODE="test"; shift ;;
    --rollback) MODE="rollback"; ROLLBACK_DIR="${2:-}"; shift 2 ;;
    --role) ROLE="${2:-}"; shift 2 ;;
    --collector) COLLECTOR_IP="${2:-}"; shift 2 ;;
    --proto) PROTO="${2:-tcp}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --ca-cert) CA_CERT="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[오류] 알 수 없는 옵션: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$MODE" == "rollback" ]]; then
  if (( EUID != 0 )); then echo "[오류] sudo bash로 실행하세요." >&2; exit 3; fi
  if [[ -z "$ROLLBACK_DIR" || ! -f "${ROLLBACK_DIR}/manifest.tsv" ]]; then
    echo "[오류] 유효한 백업 디렉터리가 아닙니다: $ROLLBACK_DIR" >&2; exit 2
  fi
  echo "[롤백] ${ROLLBACK_DIR} 기준 복구 시작..."
  while IFS=$'\t' read -r exists path; do
    [[ "$exists" == "exists" ]] && continue
    if [[ "$exists" == "1" && -e "${ROLLBACK_DIR}/files${path}" ]]; then
      cp -a "${ROLLBACK_DIR}/files${path}" "$path"
      echo "  -> 원본 복구: $path"
    elif [[ "$exists" == "0" && -e "$path" ]]; then
      rm -f "$path"
      echo "  -> 신규 파일 삭제: $path"
    fi
  done < "${ROLLBACK_DIR}/manifest.tsv"
  rsyslogd -N1 >/dev/null 2>&1 && systemctl restart rsyslog >/dev/null 2>&1 || true
  echo "[롤백] 완료."
  exit 0
fi

case "$ROLE" in
  db|ftps|web) ;;
  *) echo "[오류] --role 은 db, ftps, web 중 하나여야 합니다." >&2; usage >&2; exit 2 ;;
esac

if [[ -z "$COLLECTOR_IP" ]]; then
  echo "[오류] --collector <중앙서버_Tailscale_IP> 를 지정해 주세요." >&2; exit 2
fi

if [[ -z "$PORT" ]]; then
  [[ "$PROTO" == "tls" ]] && PORT="6514" || PORT="514"
fi

if [[ "$PROTO" == "tls" && "$MODE" == "apply" && ( -z "$CA_CERT" || ! -r "$CA_CERT" ) ]]; then
  echo "[오류] --proto tls 적용 시 읽을 수 있는 --ca-cert <경로> 가 필요합니다." >&2; exit 2
fi

if [[ "$MODE" == "apply" ]] && (( EUID != 0 )); then
  echo "[오류] --apply 는 sudo bash로 실행하세요." >&2; exit 3
fi

BACKUP_DIR="${BACKUP_ROOT}/${ROLE}_${HOST}_${STAMP}"

backup_file() {
  local target="$1"
  mkdir -p "${BACKUP_DIR}/files"
  [[ -f "${BACKUP_DIR}/manifest.tsv" ]] || printf 'exists\tpath\n' > "${BACKUP_DIR}/manifest.tsv"
  if [[ -e "$target" ]]; then
    mkdir -p "$(dirname "${BACKUP_DIR}/files${target}")"
    cp -a "$target" "${BACKUP_DIR}/files${target}"
    printf '1\t%s\n' "$target" >> "${BACKUP_DIR}/manifest.tsv"
  else
    printf '0\t%s\n' "$target" >> "${BACKUP_DIR}/manifest.tsv"
  fi
}

generate_forward_conf() {
  if [[ "$PROTO" == "tls" ]]; then
    cat <<EOF
# ALLSEER Central Log Forwarding (${ROLE} -> ${COLLECTOR_IP}:${PORT} TLS)
global(
    DefaultNetstreamDriver="gtls"
    DefaultNetstreamDriverCAFile="${CA_CERT}"
)

auth,authpriv.* action(
    type="omfwd"
    target="${COLLECTOR_IP}"
    port="${PORT}"
    protocol="tcp"
    StreamDriver="gtls"
    StreamDriverMode="1"
    StreamDriverAuthMode="x509/name"
    StreamDriverPermittedPeers="${COLLECTOR_IP}"
    queue.maxDiskSpace="1g"
    queue.type="LinkedList"
    queue.filename="allseer_auth_q"
    queue.saveOnShutdown="on"
    action.resumeRetryCount="-1"
)

local6.* action(
    type="omfwd"
    target="${COLLECTOR_IP}"
    port="${PORT}"
    protocol="tcp"
    StreamDriver="gtls"
    StreamDriverMode="1"
    StreamDriverAuthMode="x509/name"
    StreamDriverPermittedPeers="${COLLECTOR_IP}"
    queue.maxDiskSpace="1g"
    queue.type="LinkedList"
    queue.filename="allseer_svc_q"
    queue.saveOnShutdown="on"
    action.resumeRetryCount="-1"
)
EOF
  else
    cat <<EOF
# ALLSEER Central Log Forwarding (${ROLE} -> ${COLLECTOR_IP}:${PORT} TCP over Tailscale)
auth,authpriv.* action(
    type="omfwd"
    target="${COLLECTOR_IP}"
    port="${PORT}"
    protocol="tcp"
    queue.type="LinkedList"
    queue.filename="allseer_auth_q"
    queue.saveOnShutdown="on"
    action.resumeRetryCount="-1"
)

local6.* action(
    type="omfwd"
    target="${COLLECTOR_IP}"
    port="${PORT}"
    protocol="tcp"
    queue.type="LinkedList"
    queue.filename="allseer_svc_q"
    queue.saveOnShutdown="on"
    action.resumeRetryCount="-1"
)
EOF
  fi
}

generate_role_imfile_conf() {
  if [[ "$ROLE" == "web" ]]; then
    cat <<'EOF'
# ALLSEER WEB (Apache) log collection -> local6 -> central rsyslog
module(load="imfile" PollingInterval="5")

input(
    type="imfile"
    File="/var/log/apache2/access.log"
    Tag="apache-access"
    Severity="info"
    Facility="local6"
)

input(
    type="imfile"
    File="/var/log/apache2/error.log"
    Tag="apache-error"
    Severity="warning"
    Facility="local6"
)
EOF
  elif [[ "$ROLE" == "ftps" ]]; then
    local ftp_log="/var/log/vsftpd.log"
    [[ ! -f "$ftp_log" && -f /var/log/xferlog ]] && ftp_log="/var/log/xferlog"
    cat <<EOF
# ALLSEER DMZ-FTPS (vsftpd) log collection -> local6 -> central rsyslog
module(load="imfile" PollingInterval="5")

input(
    type="imfile"
    File="${ftp_log}"
    Tag="vsftpd"
    Severity="info"
    Facility="local6"
)
EOF
  fi
}

generate_mariadb_audit_cnf() {
  cat <<'EOF'
# ALLSEER MariaDB Audit Plugin (접속 성공/실패 + 계정·권한 변경 + 스키마 변경만 수집)
[mariadb]
plugin_load_add = server_audit
server_audit_logging = ON
server_audit_events = CONNECT,QUERY_DCL,QUERY_DDL
server_audit_output_type = SYSLOG
server_audit_syslog_facility = LOG_LOCAL6
server_audit_syslog_ident = mariadb-audit
server_audit_syslog_priority = LOG_INFO
EOF
}

test_connectivity_and_send() {
  echo "=========================================================================="
  echo " [ALLSEER] 중앙 로그 전송 테스트 | 역할: ${ROLE} | 대상: ${COLLECTOR_IP}:${PORT} (${PROTO})"
  echo "=========================================================================="
  if timeout 3 bash -c "</dev/tcp/${COLLECTOR_IP}/${PORT}" 2>/dev/null; then
    echo "  [OK] 중앙 rsyslog 포트 도달 성공 (${COLLECTOR_IP}:${PORT})"
  else
    echo "  [주의] ${COLLECTOR_IP}:${PORT} TCP 연결 실패 — 용민님 중앙 서버 rsyslog 수신 포트/방화벽 확인 필요"
  fi

  local tag="allseer-${ROLE}"
  [[ "$ROLE" == "web" ]] && tag="apache-access"
  [[ "$ROLE" == "ftps" ]] && tag="vsftpd"
  [[ "$ROLE" == "db" ]] && tag="mariadb-audit"

  logger -p local6.info -t "$tag" "ALLSEER_SAMPLE_LOG role=${ROLE} host=${HOST} ts=${STAMP} msg=central_forwarding_verify"
  logger -p authpriv.warning -t "sshd" "ALLSEER_SAMPLE_AUTH role=${ROLE} host=${HOST} ts=${STAMP} msg=auth_forwarding_verify"
  echo "  [전송] 샘플 로그 2건 발송 완료 (tag=${tag}, sshd)"

  if [[ "$ROLE" == "db" ]]; then
    echo ""
    echo "  [DB 실측 이벤트 발생 참고 명령]"
    echo "  1) 접속 실패 이벤트 생성: mysql -u invalid_audit_user -pWrongPass123 -e 'SELECT 1' 2>&1 || true"
    echo "  2) 권한 변경 이벤트 생성: sudo mariadb -e \"CREATE USER IF NOT EXISTS 'audit_probe'@'127.0.0.1' IDENTIFIED BY 'TmpPass!123'; GRANT SELECT ON *.* TO 'audit_probe'@'127.0.0.1'; DROP USER 'audit_probe'@'127.0.0.1';\""
  fi
}

echo "=========================================================================="
echo " [ALLSEER] 중앙 rsyslog 연동 설정 | 모드: ${MODE} | 역할: ${ROLE} | 대상: ${COLLECTOR_IP}:${PORT} (${PROTO})"
echo "=========================================================================="

if [[ "$MODE" == "test" ]]; then
  test_connectivity_and_send
  exit 0
fi

if [[ "$MODE" == "dry-run" ]]; then
  echo "--- [예정] /etc/rsyslog.d/90-allseer-forward.conf ---"
  generate_forward_conf
  if [[ "$ROLE" == "web" || "$ROLE" == "ftps" ]]; then
    echo "--- [예정] /etc/rsyslog.d/85-allseer-${ROLE}.conf ---"
    generate_role_imfile_conf
  elif [[ "$ROLE" == "db" ]]; then
    echo "--- [예정] /etc/mysql/mariadb.conf.d/90-allseer-audit.cnf ---"
    generate_mariadb_audit_cnf
    if command -v mariadb >/dev/null 2>&1; then
      echo "[확인] DB 버전: $(mariadb --version 2>/dev/null)"
    elif command -v mysql >/dev/null 2>&1; then
      echo "[확인] DB 버전: $(mysql --version 2>/dev/null)"
    fi
    ls -la /usr/lib/mysql/plugin/server_audit.so 2>/dev/null || echo "[참고] server_audit.so 경로는 적용 시 plugin_dir에서 재확인"
  fi
  echo "--------------------------------------------------------------------------"
  echo "실제 적용하려면 --apply 를 붙여 실행하세요."
  exit 0
fi

# --apply
if [[ "$PROTO" == "tls" ]] && ! dpkg -s rsyslog-gnutls >/dev/null 2>&1; then
  echo "[안내] TLS 전송용 rsyslog-gnutls 패키지 설치 중..."
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y rsyslog-gnutls
fi

FWD_CONF="/etc/rsyslog.d/90-allseer-forward.conf"
backup_file "$FWD_CONF"
generate_forward_conf > "$FWD_CONF"
chmod 0644 "$FWD_CONF"

if [[ "$ROLE" == "web" || "$ROLE" == "ftps" ]]; then
  ROLE_CONF="/etc/rsyslog.d/85-allseer-${ROLE}.conf"
  backup_file "$ROLE_CONF"
  generate_role_imfile_conf > "$ROLE_CONF"
  chmod 0644 "$ROLE_CONF"
fi

if [[ "$ROLE" == "db" ]]; then
  DB_CNF="/etc/mysql/mariadb.conf.d/90-allseer-audit.cnf"
  mkdir -p /etc/mysql/mariadb.conf.d
  backup_file "$DB_CNF"
  generate_mariadb_audit_cnf > "$DB_CNF"
  chmod 0644 "$DB_CNF"

  if command -v mariadb >/dev/null 2>&1; then
    echo "[DB] MariaDB server_audit 플러그인 런타임 활성화 시도..."
    mariadb -e "INSTALL SONAME 'server_audit';" 2>/dev/null || true
    mariadb -e "SET GLOBAL server_audit_events='CONNECT,QUERY_DCL,QUERY_DDL'; SET GLOBAL server_audit_output_type='SYSLOG'; SET GLOBAL server_audit_syslog_facility='LOG_LOCAL6'; SET GLOBAL server_audit_syslog_ident='mariadb-audit'; SET GLOBAL server_audit_logging=ON;" 2>/dev/null || echo "[주의] 런타임 활성화 실패 — mariadb 재시작 또는 root 소켓 권한 확인 필요"
    mariadb -e "SHOW GLOBAL VARIABLES LIKE 'server_audit%';" 2>/dev/null | grep -E 'logging|events|output_type|syslog_ident' || true
  fi
fi

if rsyslogd -N1 >/dev/null 2>&1; then
  systemctl enable --now rsyslog >/dev/null 2>&1 || true
  systemctl restart rsyslog
  echo "[성공] rsyslogd -N1 검증 및 재시작 완료"
else
  echo "[오류] rsyslogd -N1 문법 검증 실패 — 추가한 설정을 원복합니다." >&2
  bash "$0" --rollback "$BACKUP_DIR"
  exit 1
fi

test_connectivity_and_send
echo "--------------------------------------------------------------------------"
echo "백업 경로 (원복 가능): ${BACKUP_DIR}"
echo "원복 명령: sudo bash $0 --rollback ${BACKUP_DIR}"
