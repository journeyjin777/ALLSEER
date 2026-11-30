#!/usr/bin/env bash
# ==============================================================================
# ALLSEER — PHP/Apache 세션 쿠키 보안 속성 하드닝 스크립트 (AUTH-06 / OWASP A07)
# 대상: Ubuntu 24.04 LTS / Apache 2.4 + PHP 8.3 (/etc/php/8.3/apache2/php.ini)
# 기능: session.cookie_httponly=1, session.cookie_secure=1,
#       session.cookie_samesite=Strict, session.use_strict_mode=1
# ==============================================================================
set -u
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH

MODE="dry-run"     # dry-run | apply | verify | rollback
PHP_INI=""
SAMESITE="Strict"
SET_SECURE=1
BACKUP_ROOT="/var/backups/allseer/session_cookies"
ROLLBACK_FILE=""
VERIFY_URL="https://127.0.0.1/"
STAMP="$(date +%Y%m%d_%H%M%S)"

usage() {
  cat <<'EOF'
사용법:
  sudo bash harden_session_cookies.sh [옵션]

실행 모드 (기본값: --dry-run):
  --dry-run                  변경 없이 현재 php.ini 세션 쿠키 설정과 변경 예정 내역만 출력
  --apply                    php.ini 백업 -> 보안 속성 적용 -> apache2ctl 검증 -> apache2 재시작
  --verify                   현재 php.ini 설정 및 로컬 HTTPS Set-Cookie 헤더 확인
  --rollback <백업파일>       백업한 php.ini 파일로 원복 후 apache2 재시작

옵션:
  --php-ini <경로>           대상 php.ini 경로 (미지정 시 /etc/php/*/apache2/php.ini 자동 탐지)
  --samesite <Strict|Lax>    session.cookie_samesite 값 (기본: Strict)
  --http-only-mode           HTTP 테스트 환경일 때 session.cookie_secure=1 생략
  --url <URL>                --verify 시 확인할 URL (기본: https://127.0.0.1/)
  -h, --help                 도움말 출력
EOF
}

while (( $# > 0 )); do
  case "$1" in
    --dry-run) MODE="dry-run"; shift ;;
    --apply) MODE="apply"; shift ;;
    --verify) MODE="verify"; shift ;;
    --rollback) MODE="rollback"; ROLLBACK_FILE="${2:-}"; shift 2 ;;
    --php-ini) PHP_INI="${2:-}"; shift 2 ;;
    --samesite) SAMESITE="${2:-Strict}"; shift 2 ;;
    --http-only-mode) SET_SECURE=0; shift ;;
    --url) VERIFY_URL="${2:-https://127.0.0.1/}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[오류] 알 수 없는 옵션: $1" >&2; usage >&2; exit 2 ;;
  esac
done

detect_php_ini() {
  if [[ -n "$PHP_INI" ]]; then
    echo "$PHP_INI"
    return 0
  fi
  local candidate
  for candidate in /etc/php/8.3/apache2/php.ini /etc/php/8.2/apache2/php.ini /etc/php/8.1/apache2/php.ini /etc/php/*/apache2/php.ini; do
    if [[ -f "$candidate" ]]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

show_current_settings() {
  local ini="$1"
  echo "--- 현재 php.ini 세션 쿠키 설정 (${ini}) ---"
  grep -nE '^[[:space:]]*;?[[:space:]]*(session\.cookie_httponly|session\.cookie_secure|session\.cookie_samesite|session\.use_strict_mode)[[:space:]]*=' "$ini" 2>/dev/null | head -n 20 || true
}

set_ini_key() {
  local ini="$1" key="$2" val="$3"
  if grep -qE "^[[:space:]]*;?[[:space:]]*${key}[[:space:]]*=" "$ini"; then
    sed -i -E "s|^[[:space:]]*;?[[:space:]]*${key}[[:space:]]*=.*|${key} = ${val}|" "$ini"
  else
    printf '\n%s = %s\n' "$key" "$val" >> "$ini"
  fi
}

if [[ "$MODE" == "rollback" ]]; then
  if (( EUID != 0 )); then echo "[오류] sudo bash로 실행하세요." >&2; exit 3; fi
  INI_PATH="$(detect_php_ini || true)"
  if [[ -z "$ROLLBACK_FILE" || ! -f "$ROLLBACK_FILE" || -z "$INI_PATH" ]]; then
    echo "[오류] 백업 파일 또는 대상 php.ini를 찾을 수 없습니다." >&2; exit 2
  fi
  cp -a "$ROLLBACK_FILE" "$INI_PATH"
  apache2ctl configtest && systemctl restart apache2
  echo "[롤백] ${INI_PATH} 원복 및 apache2 재시작 완료"
  exit 0
fi

INI_PATH="$(detect_php_ini || true)"
if [[ -z "$INI_PATH" || ! -f "$INI_PATH" ]]; then
  if [[ "$MODE" == "dry-run" ]]; then
    echo "=========================================================================="
    echo " [ALLSEER] PHP 세션 쿠키 보안 하드닝 (dry-run)"
    echo "=========================================================================="
    echo "[안내] 현재 호스트에서 /etc/php/*/apache2/php.ini 를 찾지 못했습니다."
    echo "적용 예정 설정:"
    echo "  session.cookie_httponly = 1"
    (( SET_SECURE == 1 )) && echo "  session.cookie_secure = 1"
    echo "  session.cookie_samesite = ${SAMESITE}"
    echo "  session.use_strict_mode = 1"
    exit 0
  fi
  echo "[오류] php.ini 파일을 찾을 수 없습니다. --php-ini 로 경로를 지정하세요." >&2
  exit 2
fi

echo "=========================================================================="
echo " [ALLSEER] PHP 세션 쿠키 보안 하드닝 | 모드: ${MODE} | 대상: ${INI_PATH}"
echo "=========================================================================="
show_current_settings "$INI_PATH"

if [[ "$MODE" == "verify" ]]; then
  if command -v curl >/dev/null 2>&1; then
    echo "--- Set-Cookie 응답 헤더 확인 (${VERIFY_URL}) ---"
    curl -skI --max-time 5 "$VERIFY_URL" | grep -iE '^(HTTP/|Set-Cookie:)' || true
  fi
  exit 0
fi

if [[ "$MODE" == "dry-run" ]]; then
  echo "--- 적용 예정 값 ---"
  echo "  session.cookie_httponly = 1"
  (( SET_SECURE == 1 )) && echo "  session.cookie_secure = 1"
  echo "  session.cookie_samesite = ${SAMESITE}"
  echo "  session.use_strict_mode = 1"
  echo "실제 적용하려면 --apply 를 붙여 실행하세요."
  exit 0
fi

# --apply
if (( EUID != 0 )); then echo "[오류] --apply 는 sudo bash로 실행하세요." >&2; exit 3; fi

mkdir -p "$BACKUP_ROOT"
BAK_FILE="${BACKUP_ROOT}/php.ini.bak_${STAMP}"
cp -a "$INI_PATH" "$BAK_FILE"
echo "[백업] ${BAK_FILE}"

set_ini_key "$INI_PATH" "session.cookie_httponly" "1"
(( SET_SECURE == 1 )) && set_ini_key "$INI_PATH" "session.cookie_secure" "1"
set_ini_key "$INI_PATH" "session.cookie_samesite" "$SAMESITE"
set_ini_key "$INI_PATH" "session.use_strict_mode" "1"

if apache2ctl configtest >/dev/null 2>&1; then
  systemctl restart apache2
  echo "[성공] 세션 쿠키 하드닝 적용 및 apache2 재시작 완료"
else
  cp -a "$BAK_FILE" "$INI_PATH"
  echo "[복구] apache2ctl configtest 실패로 원본 php.ini 복구" >&2
  exit 1
fi

show_current_settings "$INI_PATH"
echo "원복 명령: sudo bash $0 --rollback ${BAK_FILE}"
