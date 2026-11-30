#!/usr/bin/env bash
# ==============================================================================
# ALLSEER / Kali Linux 원격 재확인 검증 스크립트 (U-49 ~ U-67 외부/VPN 검증용)
# 사용법: bash verify_kali_u49_u67.sh <TARGET_IP> [옵션]
# ==============================================================================
set -u

TARGET="${1:-}"
DNS_DOMAIN="allseer.local"
SSH_USER=""
CHECK_FTP=0
CHECK_DNS=0
CHECK_SNMP=0
CHECK_TELNET=1
CHECK_SSH=1

if [[ -z "$TARGET" || "$TARGET" == "-h" || "$TARGET" == "--help" ]]; then
  cat <<'EOF'
사용법:
  bash verify_kali_u49_u67.sh <대상_IP> [옵션]

예시:
  # WEB 서버 원격 검증 (DNS + Telnet + SSH 배너)
  bash verify_kali_u49_u67.sh 100.118.73.115 --dns --dns-domain allseer.local --ssh-user ohs

  # DMZ-FTPS 서버 원격 검증 (FTP + Telnet + SSH 배너)
  bash verify_kali_u49_u67.sh 100.97.234.83 --ftp --ssh-user ohs

  # DB 서버 원격 검증 (Telnet + SNMP + SSH 배너)
  bash verify_kali_u49_u67.sh 100.98.60.20 --snmp --ssh-user ohs

옵션:
  --dns                  U-49~51 DNS 버전·AXFR·동적업데이트 검증
  --dns-domain <도메인>  AXFR 테스트 도메인 (기본: allseer.local)
  --ftp                  U-53, U-54, U-57 FTP 배너·TLS·root 차단 검증
  --snmp                 U-58~61 SNMP 161/udp 미응답 검증
  --ssh-user <계정>      U-62 SSH 경고 배너 출력 확인용 계정 (미지정 시 root 로 배너만 확인)
  --no-telnet            U-52 23/tcp 포트 확인 생략
  --no-ssh               U-62 SSH 배너 확인 생략
EOF
  exit 0
fi
shift

while (( $# > 0 )); do
  case "$1" in
    --dns) CHECK_DNS=1; shift ;;
    --dns-domain) DNS_DOMAIN="${2:-allseer.local}"; shift 2 ;;
    --ftp) CHECK_FTP=1; shift ;;
    --snmp) CHECK_SNMP=1; shift ;;
    --ssh-user) SSH_USER="${2:-}"; shift 2 ;;
    --no-telnet) CHECK_TELNET=0; shift ;;
    --no-ssh) CHECK_SSH=0; shift ;;
    *) echo "[오류] 알 수 없는 옵션: $1" >&2; exit 2 ;;
  esac
done

echo "=========================================================================="
echo " [ALLSEER] Kali 원격 재확인 검증 | 대상: ${TARGET} | 시각: $(date '+%Y-%m-%d %H:%M:%S')"
echo "=========================================================================="

if (( CHECK_DNS == 1 )); then
  echo "--- [U-49 / U-62] DNS version.bind 노출 여부 ---"
  if command -v dig >/dev/null 2>&1; then
    dig "@${TARGET}" version.bind chaos txt +time=3 +tries=1 +short || true
    echo "--- [U-50] DNS Zone Transfer(AXFR) 차단 여부 (${DNS_DOMAIN}) ---"
    dig "@${TARGET}" "${DNS_DOMAIN}" axfr +time=3 +tries=1 || true
    echo "--- [U-51] DNS 동적 업데이트(nsupdate) 거부 여부 ---"
    if command -v nsupdate >/dev/null 2>&1; then
      printf 'server %s\nzone %s\nupdate add allseer-verify-u51.%s 60 A 127.0.0.1\nsend\n' "$TARGET" "$DNS_DOMAIN" "$DNS_DOMAIN" | nsupdate -t 3 2>&1 || true
    else
      echo "(nsupdate 미설치 - 생략)"
    fi
  else
    echo "(dig 미설치 - apt install dnsutils 필요)"
  fi
fi

if (( CHECK_TELNET == 1 )); then
  echo "--- [U-52] Telnet 23/tcp 포트 차단 여부 ---"
  if command -v nc >/dev/null 2>&1; then
    nc -zv -w 3 "$TARGET" 23 2>&1 || true
  elif command -v nmap >/dev/null 2>&1; then
    nmap -Pn -p 23 "$TARGET" || true
  fi
fi

if (( CHECK_FTP == 1 )); then
  echo "--- [U-53] FTP 21/tcp 배너 정보 은닉 확인 ---"
  if command -v nc >/dev/null 2>&1; then
    printf 'QUIT\r\n' | nc -w 3 "$TARGET" 21 2>&1 || true
  fi
  echo "--- [U-54] FTPS TLS 강제 / 평문 로그인 차단 확인 ---"
  if command -v openssl >/dev/null 2>&1; then
    printf 'QUIT\r\n' | openssl s_client -connect "${TARGET}:21" -starttls ftp -brief 2>&1 | head -n 15 || true
  fi
  if command -v curl >/dev/null 2>&1; then
    curl -v --max-time 4 "ftp://anonymous:test@${TARGET}/" 2>&1 | grep -E '(< 220|< 530|Connected|Closing)' || true
  fi
  echo "--- [U-57] Ftpusers root 로그인 차단(530) 확인 ---"
  if command -v lftp >/dev/null 2>&1; then
    timeout 6 lftp -u root,invalid_pass -e 'ls; bye' "$TARGET" 2>&1 || true
  elif command -v curl >/dev/null 2>&1; then
    curl -v --ssl-reqd -k --max-time 4 "ftp://root:invalid_pass@${TARGET}/" 2>&1 | grep -E '(< 530|Access denied|Login incorrect)' || true
  fi
fi

if (( CHECK_SNMP == 1 )); then
  echo "--- [U-58~U-61] SNMP 161/udp 비활성 확인 ---"
  if command -v nmap >/dev/null 2>&1; then
    nmap -Pn -sU -p 161 --max-retries 1 "$TARGET" || true
  elif command -v snmpwalk >/dev/null 2>&1; then
    snmpwalk -v2c -c public -t 2 -r 1 "$TARGET" system 2>&1 || true
  fi
fi

if (( CHECK_SSH == 1 )); then
  echo "--- [U-62] SSH 로그인 전 경고 배너 출력 확인 ---"
  local_user="${SSH_USER:-root}"
  ssh -o BatchMode=yes -o ConnectTimeout=4 -o StrictHostKeyChecking=no -o PreferredAuthentications=none "${local_user}@${TARGET}" 2>&1 || true
fi

echo "=========================================================================="
echo " 검증 완료"
echo "=========================================================================="
