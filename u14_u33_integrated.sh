#!/usr/bin/env bash
# ==============================================================================
# KISA Unix/Linux 파일·디렉터리 관리 U-14~U-33
# 점검 -> (선택) 백업 -> 제한적 자동조치 -> 재확인 -> 위험점수 비교
# Ubuntu 24.04 우선. 기본 모드는 --check (읽기 전용)
#
# 사용법:
#   sudo bash kisa_u14_u33_linux.sh --check --asset-grade 1
#   sudo bash kisa_u14_u33_linux.sh --fix --asset-grade 1
#   sudo bash kisa_u14_u33_linux.sh --check --asset-grade 2
#
# 위험점수 = KISA 중요도 포인트(상 3, 중 2, 하 1) x 자산가중치
# 자산등급 1/2/3의 가중치는 3/2/1. CVSS 점수가 아닌 프로젝트 우선순위 점수.
# 자동조치는 allowlist 범위의 권한/소유자 설정만 처리하며, 삭제·방화벽 변경은 하지 않음.
# ==============================================================================

set -u
umask 077

RED='\033[1;31m'; GREEN='\033[1;32m'; YELLOW='\033[1;33m'
CYAN='\033[1;36m'; BOLD='\033[1m'; NC='\033[0m'
MODE="--check"
ASSET_GRADE=1
ASSET=""; ONLY=""; CSV_OUT=""; FAILED=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --check|--fix) MODE="$1" ;;
    --asset) ASSET="${2:?}"; shift ;;
    --only) ONLY="${2:?}"; shift ;;
    --csv-out) CSV_OUT="${2:?}"; shift ;;
    --asset-grade)
      shift
      [ "$#" -gt 0 ] || { echo "--asset-grade 값이 필요합니다 (1, 2, 3)."; exit 2; }
      ASSET_GRADE="$1" ;;
    -h|--help)
      sed -n '1,19p' "$0"
      exit 0 ;;
    *) echo "알 수 없는 옵션: $1"; echo "사용법: sudo bash $0 [--check|--fix] [--asset-grade 1|2|3]"; exit 2 ;;
  esac
  shift
done

case "$ASSET" in db) ASSET_GRADE=1;; web) ASSET_GRADE=2;; ftps|ftp) ASSET_GRADE=3; ASSET=ftps;; "") ;; *) exit 2;; esac
case "$ASSET_GRADE" in
  1) ASSET_WEIGHT=3 ;;
  2) ASSET_WEIGHT=2 ;;
  3) ASSET_WEIGHT=1 ;;
  *) echo "자산등급은 1, 2, 3 중 하나여야 합니다."; exit 2 ;;
esac

case "$ASSET_GRADE" in 1) ASSET=db;; 2) ASSET=web;; 3) ASSET=ftps;; esac
[[ -z "$ONLY" || "$ONLY" =~ ^U-(1[4-9]|2[0-9]|3[0-3])$ ]] || exit 2
if [[ "$MODE" == --fix && -z "$ONLY" ]]; then echo "--fix requires --only U-xx" >&2; exit 2; fi
if [ "$(id -u)" -ne 0 ]; then
  echo -e "${RED}[ERROR] root 권한(sudo)으로 실행해야 합니다.${NC}"
  exit 1
fi

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")_$$
BACKUP_DIR="/var/backups/kisa_u14_u33_${TIMESTAMP}"
LOG_FILE="/var/log/kisa_u14_u33_${TIMESTAMP}.log"
: > "$LOG_FILE" || { echo "로그 파일 생성 실패: $LOG_FILE"; exit 1; }

CNT_GOOD=0; CNT_VULN=0; CNT_FIXED=0; CNT_MANUAL=0; CNT_NA=0
MAX_SCORE=0; BEFORE_SCORE=0; AFTER_SCORE=0; BEFORE_RISK=0; AFTER_RISK=0
STATUS="REVIEW"; EVIDENCE=""

log() { echo -e "$*" | tee -a "$LOG_FILE"; }
backup_file() {
  local target="$1"
  [ -f "$target" ] || return 0
  mkdir -p "$BACKUP_DIR" || return 1
  cp -a --parents "$target" "$BACKUP_DIR" 2>/dev/null
}
backup_metadata() {
  local target="$1"
  mkdir -p "$BACKUP_DIR" || return 1
  stat -c '%a:%U:%G:%n' "$target" >> "$BACKUP_DIR/metadata_before.tsv" 2>/dev/null
}

check_file_policy() {
  local expected_owner="$1" expected_group="$2" expected_mode="$3" path
  shift 3
  local present=0 bad=""
  for path in "$@"; do
    [ -e "$path" ] || continue
    [ -L "$path" ] && { bad+="$path is symlink; "; continue; }
    [ -f "$path" ] || continue
    present=1
    local owner group perm
    owner=$(stat -c '%U' "$path" 2>/dev/null || echo unknown)
    group=$(stat -c '%G' "$path" 2>/dev/null || echo unknown)
    perm=$(stat -c '%a' "$path" 2>/dev/null || echo unknown)
    if [ "$owner:$group:$perm" != "$expected_owner:$expected_group:$expected_mode" ]; then
      bad+="$path=$owner:$group:$perm (expected $expected_owner:$expected_group:$expected_mode); "
    fi
  done
  if [ "$present" -eq 0 ]; then STATUS="NA"; EVIDENCE="대상 파일 없음";
  elif [ -n "$bad" ]; then STATUS="VULN"; EVIDENCE="$bad";
  else STATUS="PASS"; EVIDENCE="소유자·그룹·권한이 기준값과 일치"; fi
}

check_item() {
  local code="$1"; STATUS="REVIEW"; EVIDENCE="수동 확인 필요"
  case "$code" in
    U14)
      local files=(/root/.profile /root/.bashrc /root/.bash_profile /etc/profile /etc/bash.bashrc /etc/environment)
      local found=""
      for f in "${files[@]}"; do
        [ -f "$f" ] || continue
        local m
        m=$(grep -nE '^[[:space:]]*(export[[:space:]]+)?PATH=.*(^|:)\.(:|[[:space:]]|$)' "$f" 2>/dev/null || true)
        [ -n "$m" ] && found+="$f: $m; "
      done
      if [ -n "$found" ]; then STATUS="VULN"; EVIDENCE="$found"; else STATUS="PASS"; EVIDENCE="검사한 root/system profile에서 PATH의 현재 디렉터리 항목 미발견"; fi ;;
    U15)
      local hits mounts target fs errors=0 found="" unsupported="" scanned=""
      if ! mounts=$(findmnt -rn -o TARGET,FSTYPE); then STATUS="REVIEW"; EVIDENCE="마운트 조회 실패"; return; fi
      while read -r target fs; do
        case "$fs" in
          ext2|ext3|ext4|xfs|btrfs|zfs|f2fs)
            target=$(printf '%b' "$target")
            scanned+="$target; "
            if hits=$(find "$target" -xdev \( -nouser -o -nogroup \) -print 2>&1); then
              [[ -z "$hits" ]] || found+="$hits; "
            else errors=1; fi ;;
          proc|sysfs|devtmpfs|devpts|tmpfs|securityfs|cgroup*|pstore|efivarfs|bpf|autofs|hugetlbfs|debugfs|tracefs|mqueue|configfs|squashfs|vfat|binfmt_misc|fusectl) ;;
          *) unsupported+="$target:$fs; " ;;
        esac
      done <<< "$mounts"
      if [[ -n "$found" ]]; then STATUS="VULN"; EVIDENCE="미등록 UID/GID: ${found:0:2000}"
      elif ((errors)) || [[ -n "$unsupported" || -z "$scanned" ]]; then STATUS="REVIEW"; EVIDENCE="검사 오류 또는 미지원 마운트: $unsupported; 검사=$scanned"
      else STATUS="PASS"; EVIDENCE="검사=$scanned; 미등록 UID/GID 없음 (가상/읽기전용 이미지 및 FAT 제외)"; fi ;;
    U16) check_file_policy root root 644 /etc/passwd ;;
    U17)
      local hits=""
      for d in /etc/init.d /etc/systemd/system; do
        [ -d "$d" ] || continue
        local x
        x=$(find "$d" -xdev -type f -user root -perm /022 -print 2>/dev/null | head -n 20 || true)
        [ -n "$x" ] && hits+="$x; "
      done
      if [ -n "$hits" ]; then STATUS="VULN"; EVIDENCE="$hits"; else STATUS="PASS"; EVIDENCE="root 소유 시작 파일에 group/other 쓰기 권한 미발견"; fi ;;
    U18)
      if getent group shadow >/dev/null; then check_file_policy root shadow 640 /etc/shadow
      else check_file_policy root root 600 /etc/shadow; fi ;;
    U19) check_file_policy root root 644 /etc/hosts ;;
    U20) check_file_policy root root 600 /etc/inetd.conf /etc/xinetd.conf ;;
    U21) check_file_policy root root 640 /etc/rsyslog.conf ;;
    U22) check_file_policy root root 644 /etc/services ;;
    U23)
      local hits f alt info unknown="" count=0
      if hits=$(find / /boot -xdev -type f \( -perm -4000 -o -perm -2000 \) -print 2>&1); then
        while IFS= read -r f; do
          [[ -n "$f" ]] || continue
          count=$((count+1)); alt="$f"
          case "$f" in /usr/bin/*|/usr/sbin/*|/usr/lib/*) alt="${f#/usr}";; /bin/*|/sbin/*|/lib/*) alt="/usr$f";; esac
          if ! dpkg -S "$f" >/dev/null 2>&1 && ! dpkg -S "$alt" >/dev/null 2>&1; then unknown+="$f; "; fi
        done <<< "$hits"
        STATUS="REVIEW"; EVIDENCE="SUID/SGID 후보=$count; 패키지 미확인=${unknown:-없음}; 승인 권한 기준 및 별도 마운트 확인 필요"
      else STATUS="REVIEW"; EVIDENCE="검색 실패: ${hits:0:500}"; fi ;;
    U24)
      local files=(/etc/profile /etc/bash.bashrc /etc/environment /root/.profile /root/.bashrc /root/.bash_profile)
      shopt -s nullglob
      files+=(/etc/profile.d/*)
      local entry user home name owner perm found=""
      while IFS=: read -r user _ _ _ _ home _; do
        [[ "$home" == /home/* ]] || continue
        for name in .profile .bashrc .bash_profile .bash_login .cshrc .login .kshrc .exrc .netrc; do files+=("$home/$name"); done
      done < <(getent passwd)
      for entry in "${files[@]}"; do
        [ -f "$entry" ] && [ ! -L "$entry" ] || continue
        owner=$(stat -c '%U' "$entry" 2>/dev/null || echo unknown)
        perm=$(stat -c '%a' "$entry" 2>/dev/null || echo 0)
        name=$(basename "$(dirname "$entry")")
        if { [[ "$entry" == /home/* ]] && [ "$owner" != "$name" ] && [ "$owner" != root ]; } || { [[ "$entry" == /root/* || "$entry" == /etc/* ]] && [ "$owner" != root ]; } || find "$entry" -maxdepth 0 -perm /022 -print -quit 2>/dev/null | grep -q .; then
          found+="$entry=$owner:$perm; "
        fi
      done
      if [ -n "$found" ]; then STATUS="VULN"; EVIDENCE="$found"; else STATUS="PASS"; EVIDENCE="확인한 시작·환경 파일에 owner 불일치 또는 group/other 쓰기 미발견"; fi ;;
    U25)
      local hits
      hits=$(find / -xdev -type f -perm -0002 -print 2>/dev/null | head -n 20 || true)
      if [ -n "$hits" ]; then STATUS="VULN"; EVIDENCE="world-writable 일반 파일(최대 20개): $hits"; else STATUS="PASS"; EVIDENCE="현재 파일시스템에서 world-writable 일반 파일 미발견"; fi ;;
    U26)
      local hits owners
      if hits=$(find /dev -type f -print 2>&1) && owners=$(find /dev \( -type b -o -type c \) \( -nouser -o -nogroup \) -print 2>&1); then
        if [[ -n "$hits" || -n "$owners" ]]; then STATUS="REVIEW"; EVIDENCE="일반 파일 후보: ${hits:0:1000}; 미등록 장치 소유자: ${owners:0:1000}"
        else STATUS="PASS"; EVIDENCE="/dev 일반 파일 및 미등록 UID/GID 장치 없음; 검색 정상 완료"; fi
      else STATUS="REVIEW"; EVIDENCE="/dev 검색 오류"; fi ;;
    U27)
      local hits="" x
      while IFS=: read -r _ _ _ _ _ home _; do
        [ -n "$home" ] && [ -f "$home/.rhosts" ] && hits+="$home/.rhosts; "
      done < <(getent passwd)
      [ -e /etc/hosts.equiv ] && hits+="/etc/hosts.equiv; "
      if [ -n "$hits" ]; then STATUS="VULN"; EVIDENCE="$hits"; else STATUS="PASS"; EVIDENCE=".rhosts 및 /etc/hosts.equiv 미발견"; fi ;;
    U28)
      local ufw="미설치"
      command -v ufw >/dev/null 2>&1 && ufw="$(ufw status verbose 2>/dev/null)"
      local listeners
      listeners=$(ss -H -lntu 2>&1) || listeners="리스닝 조회 실패: $listeners"
      STATUS="REVIEW"; EVIDENCE="UFW: $ufw; 리스닝(최대 20행): $(printf '%s\n' "$listeners" | head -n 20); 허용 규칙의 업무 필요성 및 AWS SG/NACL, Tailscale ACL 별도 확인" ;;
    U29) check_file_policy root root 600 /etc/hosts.lpd ;;
    U30)
      local files=(/etc/login.defs /etc/profile /etc/bash.bashrc /root/.profile /root/.bashrc)
      local found="" values="" f line value oct
      while IFS= read -r f; do
        [ -f "$f" ] || continue
        while IFS= read -r line; do
          [[ "$line" =~ ^[[:space:]]*(UMASK|umask)[[:space:]]+([0-7]{3,4}) ]] || continue
          value="${BASH_REMATCH[2]}"; oct=$((8#$value)); values+="$f:umask=$value; "
          (( (oct & 022) == 022 )) || found+="$f:umask=$value; "
        done < "$f"
      done < <(printf '%s\n' "${files[@]}")
      if [ -n "$found" ]; then STATUS="VULN"; EVIDENCE="약한 umask 후보: $found"
      elif [ -n "$values" ]; then STATUS="PASS"; EVIDENCE="설정된 umask가 group/other 쓰기를 제한: $values"
      else STATUS="REVIEW"; EVIDENCE="명시적 UMASK 설정을 찾지 못해 실제 로그인 셸과 배포판 기본값 확인 필요"; fi ;;
    U31)
      local found="" user home shell owner perm
      while IFS=: read -r user _ _ _ _ home shell; do
        [[ "$home" == /home/* ]] && [ -d "$home" ] && [ ! -L "$home" ] || continue
        owner=$(stat -c '%U' "$home" 2>/dev/null || echo unknown); perm=$(stat -c '%a' "$home" 2>/dev/null || echo 0)
        if [ "$owner" != "$user" ] || find "$home" -maxdepth 0 -perm /022 -print -quit 2>/dev/null | grep -q .; then found+="$home=$owner:$perm expected_owner=$user; "; fi
      done < <(getent passwd)
      if [ -n "$found" ]; then STATUS="VULN"; EVIDENCE="$found"; else STATUS="PASS"; EVIDENCE="존재하는 /home 디렉터리 소유자 일치 및 group/other 쓰기 제한 확인"; fi ;;
    U32)
      local missing="" user home shell
      while IFS=: read -r user _ _ _ _ home shell; do
        [[ "$home" == /home/* ]] && [ ! -d "$home" ] && missing+="$user:$home; "
      done < <(getent passwd)
      if [ -n "$missing" ]; then STATUS="VULN"; EVIDENCE="$missing"; else STATUS="PASS"; EVIDENCE="/home을 지정한 계정의 홈 디렉터리 존재 확인"; fi ;;
    U33)
      local hits
      if hits=$(find /home /root /tmp /var/tmp -mindepth 1 -name '.*' -print 2>&1); then
        if [[ -z "$hits" ]]; then STATUS="REVIEW"; EVIDENCE="홈 및 임시 경로 숨김 객체 후보 없음; 전체 기준 및 예외 확인 필요"
        else STATUS="REVIEW"; EVIDENCE="홈 및 임시 경로 숨김 객체 후보 $(printf '%s\n' "$hits" | wc -l)개 (최대 20개): $(printf '%s\n' "$hits" | head -n 20); 승인 기준 비교 필요"; fi
      else STATUS="REVIEW"; EVIDENCE="검색 실패: $(printf '%s\n' "$hits" | head -n 5)"; fi ;;
  esac
}

fix_item() {
  local code="$1" path owner group mode expected_user
  case "$code" in
    U16) path=/etc/passwd; owner=root; group=root; mode=644 ;;
    U18) path=/etc/shadow; owner=root; group=shadow; mode=640
      getent group shadow >/dev/null || { group=root; mode=600; } ;;
    U19) path=/etc/hosts; owner=root; group=root; mode=644 ;;
    U20)
      for path in /etc/inetd.conf /etc/xinetd.conf; do
        [ -f "$path" ] && [ ! -L "$path" ] || continue
        backup_file "$path" || return 1; chown root:root "$path" && chmod 600 "$path" || return 1
      done
      return 0 ;;
    U21) path=/etc/rsyslog.conf; owner=root; group=root; mode=640 ;;
    U22) path=/etc/services; owner=root; group=root; mode=644 ;;
    U29) path=/etc/hosts.lpd; owner=root; group=root; mode=600 ;;
    U17)
      for path in /etc/init.d /etc/systemd/system; do
        [ -d "$path" ] || continue
        while IFS= read -r f; do
          [ -n "$f" ] || continue
          backup_file "$f" || return 1; chmod go-w "$f" || return 1
        done < <(find "$path" -xdev -type f -user root -perm /022 -print 2>/dev/null)
      done
      return 0 ;;
    U24)
      local files=(/etc/profile /etc/bash.bashrc /etc/environment /root/.profile /root/.bashrc /root/.bash_profile)
      shopt -s nullglob; files+=(/etc/profile.d/*)
      local user home shell f actual expected
      while IFS=: read -r user _ _ _ _ home shell; do
        [[ "$home" == /home/* ]] || continue
        for f in .profile .bashrc .bash_profile .bash_login .cshrc .login .kshrc .exrc .netrc; do files+=("$home/$f"); done
      done < <(getent passwd)
      for path in "${files[@]}"; do
        [ -f "$path" ] && [ ! -L "$path" ] || continue
        actual=$(stat -c '%U' "$path" 2>/dev/null || echo unknown)
        expected=root
        [[ "$path" == /home/* ]] && expected=$(basename "$(dirname "$path")")
        if { [ "$actual" = root ] || [ "$actual" = "$expected" ]; } && find "$path" -maxdepth 0 -perm /022 -print -quit 2>/dev/null | grep -q .; then
          backup_file "$path" || return 1; chmod go-w "$path" || return 1
        fi
      done
      return 0 ;;
    U31)
      local user home shell actual
      while IFS=: read -r user _ _ _ _ home shell; do
        [[ "$home" == /home/* ]] && [ -d "$home" ] && [ ! -L "$home" ] || continue
        actual=$(stat -c '%U' "$home" 2>/dev/null || echo unknown)
        if [ "$actual" = "$user" ] && find "$home" -maxdepth 0 -perm /022 -print -quit 2>/dev/null | grep -q .; then
          backup_metadata "$home" || return 1; chmod go-w "$home" || return 1
        fi
      done < <(getent passwd)
      return 0 ;;
    *) return 2 ;;
  esac
  [ -f "$path" ] && [ ! -L "$path" ] || return 2
  local actual_owner actual_group actual_mode
  actual_owner=$(stat -c '%U' "$path" 2>/dev/null || echo unknown)
  actual_group=$(stat -c '%G' "$path" 2>/dev/null || echo unknown)
  actual_mode=$(stat -c '%a' "$path" 2>/dev/null || echo unknown)
  [ "$actual_owner:$actual_group:$actual_mode" = "$owner:$group:$mode" ] && return 0
  backup_file "$path" || return 1
  chown "$owner:$group" "$path" && chmod "$mode" "$path"
}

run_item() {
  local code="$1" severity="$2" points="$3" name="$4" feasibility="$5" action="$6" verify="$7"
  [[ -z "$ONLY" || "$ONLY" == "U-${code#U}" ]] || return 0
  local item_risk=$((ASSET_WEIGHT * points)) fix_rc
  local before_status before_evidence

  MAX_SCORE=$((MAX_SCORE + points))
  check_item "$code"
  before_status=$STATUS; before_evidence=$EVIDENCE
  case "$STATUS" in
    PASS)
      log "${GREEN}[양호]${NC} $code ($severity/$points점) $name | 위험 0점"
      ((CNT_GOOD+=1)); BEFORE_SCORE=$((BEFORE_SCORE + points)); AFTER_SCORE=$((AFTER_SCORE + points)) ;;
    NA)
      log "${CYAN}[대상없음]${NC} $code ($severity/$points점) $name | $EVIDENCE"
      ((CNT_NA+=1)) ;;
    REVIEW)
      item_risk=$(awk -v n="$item_risk" 'BEGIN {print n/2}')
      log "${YELLOW}[수동확인]${NC} $code ($severity/$points점) $name | 잠정위험 ${item_risk}점"
      log "  증적: $EVIDENCE"
      ((CNT_MANUAL+=1)); BEFORE_RISK=$(awk -v a="$BEFORE_RISK" -v b="$item_risk" 'BEGIN {print a+b}'); AFTER_RISK=$(awk -v a="$AFTER_RISK" -v b="$item_risk" 'BEGIN {print a+b}') ;;
    VULN)
      log "${RED}[취약]${NC} $code ($severity/$points점) $name | 위험점수 ${item_risk}점"
      log "  증적: $EVIDENCE"
      ((CNT_VULN+=1)); BEFORE_RISK=$(awk -v a="$BEFORE_RISK" -v b="$item_risk" 'BEGIN {print a+b}')
      if [ "$MODE" = "--fix" ]; then
        log "  ${YELLOW}[조치]${NC} $feasibility — $action"
        fix_item "$code"; fix_rc=$?
        if [ "$fix_rc" -eq 2 ]; then
          log "  ${CYAN}[수동조치 필요]${NC} 자동으로 변경하지 않음"
          ((CNT_MANUAL+=1)); AFTER_RISK=$(awk -v a="$AFTER_RISK" -v b="$item_risk" 'BEGIN {print a+b}')
        elif [ "$fix_rc" -ne 0 ]; then
          FAILED=1
          log "  ${RED}[조치 실패]${NC} 권한/파일 상태를 확인하세요"
          ((CNT_MANUAL+=1)); AFTER_RISK=$(awk -v a="$AFTER_RISK" -v b="$item_risk" 'BEGIN {print a+b}')
        else
          check_item "$code"
          if [ "$STATUS" = PASS ] || [ "$STATUS" = NA ]; then
            log "  ${GREEN}[재확인 통과]${NC} 조치 완료; 위험 ${item_risk} -> 0점"
            ((CNT_FIXED+=1)); AFTER_SCORE=$((AFTER_SCORE + points))
          else
            FAILED=1
            log "  ${RED}[재확인 필요]${NC} 상태=$STATUS | $EVIDENCE"
            ((CNT_MANUAL+=1)); AFTER_RISK=$(awk -v a="$AFTER_RISK" -v b="$item_risk" 'BEGIN {print a+b}')
          fi
        fi
      else
        AFTER_RISK=$(awk -v a="$AFTER_RISK" -v b="$item_risk" 'BEGIN {print a+b}')
      fi ;;
  esac
  if [[ "$MODE" == --fix ]]; then check_item "$code"; fi
  csv_row "$BEFORE_CSV" "$code" "$name" "$severity" "$before_status" "$before_evidence" "$points" || exit 5
  csv_row "$CSV_OUT" "$code" "$name" "$severity" "$STATUS" "$EVIDENCE" "$points" || exit 5
  log "  자동조치 가능 여부: $feasibility"
  log "  재확인 방법: $verify"
}

CSV_OUT=${CSV_OUT:-/var/log/kisa_u14_u33_${TIMESTAMP}.csv}
BEFORE_CSV="${CSV_OUT}.before.csv"
csv_row() {
  local file="$1" code="$2" name="$3" severity="$4" status="$5" evidence="$6" points="$7" factor risk
  case "$status" in PASS) status=양호; factor=0;; NA) status=해당없음; factor=0;; REVIEW) status=확인필요; factor=0.5;; VULN) status=취약; factor=1;; *) return 1;; esac
  risk=$(awk -v p="$points" -v w="$ASSET_WEIGHT" -v f="$factor" 'BEGIN {print p*w*f}')
  name=${name//\"/\"\"}; evidence=${evidence//\"/\"\"}
  printf 'U-%s,"%s",%s,%s,"%s",%s,%s\n' "${code#U}" "$name" "$severity" "$status" "$evidence" "$risk" "$ASSET" >> "$file"
}
for file in "$CSV_OUT" "$BEFORE_CSV"; do
  mkdir -p -- "$(dirname "$file")" || exit 5
  printf '\357\273\277항목,항목명,중요도,결과,요약,위험점수,자산\n' > "$file" || exit 5
done

log "======================================================================"
log " KISA Unix/Linux U-14~U-33 파일·디렉터리 관리 점검 스크립트"
log " 모드: $MODE | 호스트: $(hostname) | 자산등급: ${ASSET_GRADE}등급(가중치 ${ASSET_WEIGHT})"
log " 시각: $TIMESTAMP | 위험점수 = 중요도 포인트 x 자산가중치 (CVSS 아님)"
log "======================================================================"

run_item U14 H 3 "root 홈/PATH 설정" "조건부·수동" "PATH의 '.' 제거 또는 마지막으로 이동" 'sudo -i; printf "%s\\n" "$PATH"; 현재 디렉터리 항목이 앞/중간에 없는지 확인'
run_item U15 H 3 "파일 및 디렉터리 소유자" "기준선 필요" "승인된 소유자 기준선과 비교 후 개별 수정; 재귀 chown 금지" '승인 기준선과 find/stat 소유자 비교'
run_item U16 H 3 "/etc/passwd 소유자·권한" "자동 가능" "root:root 644 적용" 'stat -c "%U:%G %a %n" /etc/passwd'
run_item U17 H 3 "시스템 시작 스크립트 권한" "조건부 자동" "root 소유 시작 파일의 group/other 쓰기 제거" 'find /etc/init.d /etc/systemd/system -type f -perm /022 -ls'
run_item U18 H 3 "/etc/shadow 소유자·권한" "자동 가능" "Ubuntu 기준 root:shadow 640 (shadow 그룹 없으면 root:root 600)" 'stat -c "%U:%G %a %n" /etc/shadow'
run_item U19 H 3 "/etc/hosts 소유자·권한" "자동 가능" "root:root 644 적용" 'stat -c "%U:%G %a %n" /etc/hosts'
run_item U20 H 3 "inetd 설정파일 권한" "자동 가능(파일 존재 시)" "inetd/xinetd 설정 root:root 600 적용" 'stat -c "%U:%G %a %n" /etc/inetd.conf /etc/xinetd.conf'
run_item U21 H 3 "rsyslog 설정파일 권한" "자동 가능" "/etc/rsyslog.conf root:root 640 적용" 'stat -c "%U:%G %a %n" /etc/rsyslog.conf'
run_item U22 H 3 "/etc/services 소유자·권한" "자동 가능" "root:root 644 적용" 'stat -c "%U:%G %a %n" /etc/services'
run_item U23 H 3 "SUID/SGID 파일" "수동 기준선 비교" "정상 패키지 파일 오탐 방지를 위해 개별 승인 후 조치" 'find / -xdev -type f \\( -perm -4000 -o -perm -2000 \\) -ls'
run_item U24 H 3 "시작·환경파일 권한" "조건부 자동" "소유자가 root/해당계정인 알려진 파일의 go-w 제거" 'stat -c "%U:%G %a %n" 대상 환경파일'
run_item U25 H 3 "world-writable 파일" "수동 검토" "용도 확인 후 해당 파일만 o-w; 임시/업로드 디렉터리 일괄 변경 금지" 'find / -xdev -type f -perm -0002 -ls'
run_item U26 H 3 "/dev 장치 파일" "수동 확인" "udev/OS 기준선 확인; 장치 노드 자동 삭제 금지" 'find /dev -type f -ls; ls -l /dev'
run_item U27 H 3 ".rhosts 및 hosts.equiv" "승인 후 수동" "legacy 의존성 확인 후 백업·격리; 자동 삭제 금지" 'find /home /root -name .rhosts -type f -ls; ls -l /etc/hosts.equiv'
run_item U28 H 3 "접속 IP·포트 제한" "AWS/호스트 수동 확인" "보안그룹·NACL·호스트 방화벽 통합 검토; 자동 변경 금지" 'AWS SG/NACL, ufw status, nft list ruleset 확인'
run_item U29 L 1 "hosts.lpd 권한" "자동 가능(파일 존재 시)" "root:root 600 적용" 'stat -c "%U:%G %a %n" /etc/hosts.lpd'
run_item U30 M 2 "UMASK 설정" "정책 합의 후 수동" "022/027 중 정책 선택 후 로그인 경로에 일관 적용" '새 로그인 셸에서 umask; login.defs/profile 확인'
run_item U31 M 2 "홈 디렉터리 소유자·권한" "조건부 자동" "소유자가 계정과 일치하는 홈의 go-w 제거" 'stat -c "%U:%G %a %n" /home/*; passwd 홈 경로와 대조'
run_item U32 M 2 "홈 디렉터리 존재 여부" "수동" "계정 상태 확인 후 계정 DB/경로 개별 정리; 자동 생성 금지" 'getent passwd 홈 경로와 test -d 비교'
run_item U33 L 1 "숨김 파일·디렉터리" "수동 조사" "정상 설정파일과 구분 후 승인된 항목만 격리/삭제" 'find /home -name ".*" -ls; 소유자·수정시각 검토'

TOTAL_POSSIBLE=$((MAX_SCORE * ASSET_WEIGHT))
BEFORE_PCT=$(awk "BEGIN { if ($MAX_SCORE==0) print \"0.0\"; else printf \"%.1f\", ($BEFORE_SCORE/$MAX_SCORE)*100 }")
AFTER_PCT=$(awk "BEGIN { if ($MAX_SCORE==0) print \"0.0\"; else printf \"%.1f\", ($AFTER_SCORE/$MAX_SCORE)*100 }")
log "----------------------------------------------------------------------"
log "${BOLD}[결과 요약]${NC} 양호 $CNT_GOOD | 취약 $CNT_VULN | 자동조치 성공 $CNT_FIXED | 수동확인 $CNT_MANUAL | 대상없음 $CNT_NA"
log "[기준 점수] 총점 $MAX_SCORE | 자산가중 적용 최대 위험점수 $TOTAL_POSSIBLE"
log "[보안 점수] 조치 전 $BEFORE_SCORE/$MAX_SCORE ($BEFORE_PCT%) | 조치 후 $AFTER_SCORE/$MAX_SCORE ($AFTER_PCT%)"
log "[잔여 위험점수] 조치 전 $BEFORE_RISK | 조치 후 $AFTER_RISK (KISA 중요도 포인트 x 자산가중치; CVSS 아님)"
[ -d "$BACKUP_DIR" ] && log "[백업 경로] $BACKUP_DIR"
log "[로그 파일] $LOG_FILE"
log "--fix에서도 수동확인 항목은 자동 변경하지 않았습니다. 운영 적용 전 백업과 변경 내용을 검토하세요."
log "======================================================================"
exit "$FAILED"
