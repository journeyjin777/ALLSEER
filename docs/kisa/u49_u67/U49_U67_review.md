# 6번 담당 검토 결과서: U-49 ~ U-67 서비스·패치·로그 항목

- 작성 기준일: 2026-11-26
- 담당자: 오현석 (6번: U-49~U-67 서비스·패치·로그 항목 검토)
- 검토 근거:
  1. 2026 주요정보통신기반시설 기술적 취약점 분석·평가방법 상세가이드 (Unix 서버 U-49~U-67, pp. 118–171)
  2. 팀 통합 진단 스크립트 ALLSEER_U01_U67_INTEGRATED_V2.sh (part4_u42_u54.sh, part5_u55_u67.sh)
  3. 실서버(WEB · DB · DMZ-FTPS) 점검·조치 보고서 및 Discord 팀 합의 제약

> [!CAUTION]
> 실서버 적용 시 최우선 제약 (2026-11-26 Discord 합의)
> - WEB 서버(100.118.73.115)는 최종 시연 영상 촬영용으로 보존해야 하므로 자동 조치 스크립트를 실행하지 않습니다.
> - 실제 테스트 및 적용은 DB(100.98.60.20) / DMZ-FTPS(100.97.234.83) / 별도 검증 환경 기준으로 진행하고, WEB 항목은 설계·절차·검증 기준만 정리합니다.

---

## 1. 한눈에 보는 검토 요약표 (U-49 ~ U-67, 총 19개 항목)

| 코드 | 점검항목 (중요도) | 실서버 현황 (ALLSEER) | 자동 조치 가능 여부 | 핵심 조치 요약 | 재확인 요약 (내부 / V2 / Kali) |
| --- | --- | --- | --- | --- | --- |
| U-49 | DNS 보안 버전 패치 (상) | WEB: BIND 9.18.39 구동(기존 양호) / DB·FTPS: 미사용 | 조건부 가능 (미사용 중지=자동 / 사용 중 패치=수동·확인 후) | 미사용 시 named 중지·비활성화, 사용 시 bind9 보안 업데이트 적용 (WEB 실행 금지) | named -v, apt list --upgradable \| grep "^bind9/" (V2 grep -c 버그 주의) |
| U-50 | DNS Zone Transfer 설정 (상) | WEB: 기존 취약 (allow-transfer 누락) / DB·FTPS: 미사용 | 가능 | named.conf.options에 allow-transfer { none; }; (또는 보조 DNS IP) 추가 후 named-checkconf 검증·재시작 | grep -rn allow-transfer /etc/bind/, Kali dig @IP <도메인> axfr |
| U-51 | DNS 취약한 동적 업데이트 금지 (중) | WEB: 양호 (allow-update 비활성) / DB·FTPS: 미사용 | 가능 | allow-update { none; }; 명시(필요 시 허용 IP 한정) 후 named-checkconf 검증·재시작 | grep -rn allow-update /etc/bind/, Kali nsupdate REFUSED 확인 |
| U-52 | Telnet 서비스 비활성화 (중) | 기존 WEB: 취약 (23/tcp 활성 이력, UFW 23 허용) / DB·FTPS: 양호 | 가능 | telnet.socket 중지·비활성화 (inetd/xinetd 주석, WEB UFW 23/tcp 삭제 권고) | ss -tuln \| grep :23, systemctl is-active telnet.socket, Kali nc -zv IP 23 |
| U-53 | FTP 서비스 정보 노출 제한 (하) | DMZ-FTPS: 취약 (vsFTPd 3.0.5 배너 노출) / WEB·DB: 미사용 | 가능 | /etc/vsftpd.conf 백업 후 ftpd_banner=Authorized users only... 설정 및 vsftpd 재시작 | grep ftpd_banner /etc/vsftpd.conf, Kali nc -w 3 IP 21 배너 확인 |
| U-54 | 암호화되지 않는 FTP 비활성화 (중) | DMZ-FTPS: 양호 (FTPS TLS 강제) / WEB·DB: 미사용 | 조건부 가능 (인증서 확인 필수) | 미사용 시 vsftpd 중지; 사용 시 인증서 확인 후 ssl_enable=YES, force_local_*_ssl=YES 적용 | grep -E 'ssl_enable\|force_local' /etc/vsftpd.conf, Kali 평문 ftp 530 차단 확인 |
| U-55 | FTP 계정 Shell 제한 (중) | DMZ-FTPS: ftpuser 외 관리용 gym 겸용 확인 | 조건부 가능 (공용/관리 계정 분리 확인 후) | ftp 및 전용 업로드 계정(ftpuser)은 /usr/sbin/nologin 부여 (SSH 겸용 gym은 계정 분리 후 조치) | getent passwd ftp ftpuser, V2(ftp 부재 시 확인필요 출력 → 실제 계정 병기) |
| U-56 | FTP 서비스 접근 제어 설정 (하) | DMZ-FTPS: 패시브 50000~50100, AWS SG/UFW/Tailscale, .ssh 덮어쓰기 이력 | 수동/확인 후 자동 (IP 차단 오작동 주의) | ftpusers/user_list root:root 640, userlist_enable=YES+chroot_local_user=YES, UFW/SG 허용 IP 통제 | stat 권한, grep -E 'userlist\|chroot' /etc/vsftpd.conf, ufw status verbose, Kali 차단 확인 |
| U-57 | Ftpusers 파일 설정 (중) | DMZ-FTPS: vsftpd 운영 중 (점검·보완 대상) / WEB·DB: 미사용 | 가능 | /etc/ftpusers 내 root 추가(#root 해제), chmod 640, /etc/pam.d/vsftpd pam_listfile.so 확인 | grep -E '^[[:space:]]*root' /etc/ftpusers, Kali lftp -u root 거부(530) 확인 |
| U-58 | 불필요한 SNMP 서비스 구동 점검 (중) | WEB·DB·FTPS: 미설치·미사용 (양호) | 가능 | 미사용 시 systemctl disable --now snmpd 및 서비스 제거 | systemctl is-active snmpd, ss -uln \| grep :161 |
| U-59 | 안전한 SNMP 버전 사용 (상) | 3대 서버 SNMP 미사용 (양호) | 조건부 가능 (미사용 중지=자동 / v3 전환=수동) | 미사용 시 중지 유지; 사용 시 rocommunity/rwcommunity 제거 및 SNMPv3(SHA/AES) 계정 생성 | grep -E 'rocommunity\|rwcommunity' /etc/snmp/snmpd.conf, Kali snmpwalk -v2c 거부 |
| U-60 | SNMP Community String 복잡성 (중) | 3대 서버 SNMP 미사용 (양호) | 조건부 가능 (NMS 동기화 필요) | 미사용 시 중지 유지; 사용 시 public/private 제거 및 영문+숫자 10자+(특수 포함 8자+) 변경 | /etc/snmp/snmpd.conf 내 기본 community 미존재 및 복잡도 기준 확인 |
| U-61 | SNMP Access Control 설정 (상) | 3대 서버 SNMP 미사용 (양호) | 조건부 가능 (허용 대역 확인 필요) | 미사용 시 중지 유지; 사용 시 snmpd.conf에 허용 네트워크 CIDR 지정 및 UFW 161/udp 제한 | /etc/snmp/snmpd.conf ACL 및 ufw status verbose 확인 |
| U-62 | 로그인 시 경고 메시지 설정 (하) | SSH Banner none 가능성, DMZ-FTPS 배너 누락, WEB Postfix 배너 확인 필요 | 가능 | /etc/issue, /etc/issue.net, /etc/motd, sshd_config Banner, vsftpd ftpd_banner, Postfix smtpd_banner, BIND version 일괄 적용 | sshd -T \| grep banner, cat /etc/issue.net, postconf -h smtpd_banner, Kali nc/ssh 확인 |
| U-63 | sudo 명령어 접근 관리 (중) | Ubuntu 기본 sudoers 440; DMZ-FTPS gym 무제한 sudo (ALL:ALL) ALL 확인 | 부분 자동 가능 (파일 권한=자동 / 계정 sudo 축소=수동 검토) | chown root:root /etc/sudoers && chmod 0440 /etc/sudoers && visudo -c; NOPASSWD:ALL 및 gym 권한 축소는 검토 후 수동 처리 | stat -c '%U:%G %a' /etc/sudoers, visudo -c, grep -Rn NOPASSWD /etc/sudoers* |
| U-64 | 주기적 보안 패치 및 권고사항 적용 (상) | 커널/패키지 업데이트 대상 발생 이력 (A03: linux-aws 등) | 조건부 가능 (자동 업데이트 활성=자동 / 실제 upgrade·reboot=승인 후 수동) | 20auto-upgrades 및 apt-daily-upgrade.timer 활성화; 실제 apt upgrade -y 및 재부팅은 서비스 영향 확인 후 수행 | uname -r, /run/reboot-required 부재, apt-get -s dist-upgrade \| grep -i security, V2 U-64 |
| U-65 | NTP 및 시각 동기화 설정 (중) | DB·DMZ-FTPS: chronyd 구동 중, 전 서버 KST(+09:00) 확인 | 가능 | chrony 활성화(timedatectl set-ntp true), /etc/chrony/chrony.conf 승인 NTP 서버 지정 후 재시작 | timedatectl status, chronyc tracking, chronyc sources -v, V2 U-65 양호 |
| U-66 | 정책에 따른 시스템 로깅 설정 (중) | rsyslog 정상 작동 중이나 문서화된 정책 부재 (V2 ALLSEER_LOG_POLICY=absent → 확인필요) | 조건부 가능 (rsyslog 설정=자동 / 정책 문서·중앙 IP=협의) | /etc/rsyslog.d/50-default.conf 규칙 점검, 중앙 로그 전송 설정, rsyslogd -N1 검증, 로그 정책 문서 확정 | rsyslogd -N1, logger 테스트 후 /var/log/syslog 확인, ALLSEER_LOG_POLICY=established V2 재확인 |
| U-67 | 로그 디렉터리 소유자 및 권한 설정 (중) | root:adm 640 로테이션 확인(A09); 단 Ubuntu 기본 syslog:adm 파일로 V2 취약 판정 가능 | 조건부 가능 (권한 <=644 하향=자동 / syslog→root 변경=운영 검토 후) | /var/log 내 644 초과 파일 일괄 chmod 640/644; Ubuntu syslog 소유 파일은 rsyslog PrivDrop 정합성 확인 후 chown 또는 예외 처리 | find /var/log -maxdepth 2 -type f \( ! -user root -o -perm /0133 \) -ls, V2 U-67 |

---

## 2. 1·2번 파이프라인 연동 시 반드시 확인할 사항 (기존 통합 스크립트 특이사항)

ALLSEER_U01_U67_INTEGRATED_V2.sh의 part4, part5, PY_NORM 코드를 디코딩해 확인한 핵심 사항입니다. 2번 담당자(CSV 파싱 및 재진단 연결)와 아래 5가지를 맞추면 점수 산정과 재진단 연결이 정확해집니다.

1. 중요도 컬럼 '미표기' 보완
   - PY_NORM에서 U-42~U-54(part4)와 U-55~U-67(part5)은 CSV에 중요도가 '미표기'로 기록됩니다.
   - 위험점수 산정 시 2026 KISA 기준 중요도(상/중/하)를 매핑해야 합니다.
     - 상(3점): U-49, U-50, U-59, U-61, U-64
     - 중(2점): U-51, U-52, U-54, U-55, U-57, U-58, U-60, U-63, U-65, U-66, U-67
     - 하(1점): U-53, U-56, U-62

2. part4 U-49 스크립트 버그 주의 (grep -c 오탐)
   - part4_u42_u54.sh 239~244행에서 upgradable=$(apt list --upgradable 2>/dev/null | grep -c "^bind9/")를 사용한 뒤 [ -z "$upgradable" ]로 검사합니다.
   - grep -c는 매칭이 0건이어도 빈 문자열이 아니라 "0"을 출력하므로, DNS(named)가 켜진 서버에서는 패치가 최신이어도 V2 스크립트가 항상 취약으로 오판합니다. (grep -i "^bind9/" 또는 [ "$upgradable" -eq 0 ]로 보완하거나, 재확인 시 apt list 직접 검증을 병행해야 합니다.)

3. 고정 '확인필요' 항목들의 재진단 처리
   - part5 구조상 U-56(FTP 접근제어)은 vsftpd 실행 시 무조건 '확인필요'를 출력합니다.
   - U-62(경고 배너)는 SSH 배너가 정상이면 '확인필요'(타 서비스 확인 요구)를 출력합니다.
   - U-66(로깅)은 ALLSEER_LOG_POLICY=absent(통합 스크립트 기본값)이면 무조건 '확인필요'를 출력합니다.
   - 따라서 조치 후 재확인 시 V2 CSV 결과와 항목별 개별 검증 명령어 출력을 함께 증적으로 첨부해야 합니다.

4. U-67의 Ubuntu syslog 소유권 함정
   - Ubuntu 24.04의 rsyslog는 기본으로 syslog:adm 권한으로 /var/log/syslog, /var/log/auth.log 등에 기록합니다.
   - V2 스크립트(part5)는 KISA 원문 기준(uid == 0 && perm <= 644)만 검사하므로 syslog 소유 파일이 있으면 취약으로 판정합니다.
   - 사전 설정 없이 무작정 chown root /var/log/* 만 실행하면 rsyslog가 로그를 쓰지 못해 U-66 로깅 장애가 발생하므로, rsyslog 설정($PrivDropToUser root / $FileOwner root)과 logrotate 설정을 동시에 맞추거나 Ubuntu 운영 예외로 분류해야 합니다.

5. 시연·서비스 보호 원칙
   - WEB 서버: 시연 영상 촬영 대상이므로 조치 스크립트 미실행.
   - DMZ-FTPS 서버: vsftpd FTPS(21, 패시브 50000~50100)가 핵심 서비스이므로 U-54·U-55·U-56 조치 시 서비스나 팀원 SSH 접근이 끊기지 않도록 계정 분리(ftpuser vs gym)와 인증서 존재 확인을 선행합니다.

---

## 3. 항목별 상세 검토 (U-49 ~ U-67)

### [U-49] DNS 보안 버전 패치 (상)
- 자동 조치 가능 여부: 조건부 가능 (미사용 서버는 자동 중지 가능 / 사용 서버는 패키지 업그레이드 시 서비스 영향 검토 후 수동·승인 실행)
- 조치 방법:
  1. DNS 미사용 서버(DB, DMZ-FTPS): 불필요 시 서비스 중지·비활성화
     ```bash
     sudo systemctl disable --now named bind9 2>/dev/null || true
     ```
  2. DNS 사용 서버(WEB 참고용, 실행 제외): 백업 후 공식 저장소 보안 패치 적용
     ```bash
     sudo cp -a /etc/bind /root/backup_bind_$(date +%F)
     sudo apt-get update && sudo apt-get install --only-upgrade -y bind9 bind9-utils
     sudo named-checkconf && sudo systemctl restart named
     ```
- 재확인 방법:
  - 서버 내부: `named -v`, `apt list --upgradable 2>/dev/null | grep "^bind9/"`, `systemctl is-active named`
  - Kali 원격: `dig @<대상IP> version.bind chaos txt +short`
  - V2 스크립트: `[U-49]` 확인 (part4 grep -c 버그로 인해 DNS 활성 서버는 apt list 직접 검증 병행)

---

### [U-50] DNS Zone Transfer 설정 (상)
- 자동 조치 가능 여부: 가능 (보조 DNS가 없으면 `{ none; };` 자동 삽입 가능, 보조 DNS 운영 시 허용 IP 인자 필요)
- 조치 방법:
  ```bash
  sudo cp -p /etc/bind/named.conf.options /root/named.conf.options.bak_$(date +%F_%H%M%S)
  # options 블록 내 allow-transfer { none; }; 적용 (보조 DNS가 있으면 { <보조DNS_IP>; }; 지정)
  sudo named-checkconf && sudo systemctl restart named || {
    sudo cp -p /root/named.conf.options.bak_* /etc/bind/named.conf.options
    echo "문법 오류로 원본 복구 완료"
  }
  ```
- 재확인 방법:
  - 서버 내부: `grep -rn "allow-transfer" /etc/bind/ /etc/named.conf 2>/dev/null | grep -v "^[[:space:]]*#"`, `sudo named-checkconf`
  - Kali 원격: `dig @<대상IP> allseer.local axfr` 및 `dig @<대상IP> allseer.lab axfr` → Transfer failed 확인
  - V2 스크립트: `[U-50]` 양호 전환 확인

---

### [U-51] DNS 서비스의 취약한 동적 업데이트 설정 금지 (중)
- 자동 조치 가능 여부: 가능 (`allow-update { any; };` 제거 및 `{ none; };` 강제 자동화 가능)
- 조치 방법:
  ```bash
  sudo cp -p /etc/bind/named.conf.options /root/named.conf.options.u51_$(date +%F_%H%M%S)
  # allow-update { any; } 를 allow-update { none; } 으로 치환하거나 options 내 allow-update { none; }; 명시
  sudo named-checkconf && sudo systemctl restart named
  ```
- 재확인 방법:
  - 서버 내부: `grep -rn "allow-update" /etc/bind/ /etc/named.conf 2>/dev/null | grep -v "^[[:space:]]*#"` → none 또는 허가 IP만 존재 확인
  - Kali 원격: `nsupdate`로 임의 레코드 추가 요청 시 REFUSED 반환 확인
  - V2 스크립트: `[U-51]` 양호 확인

---

### [U-52] Telnet 서비스 비활성화 (중)
- 자동 조치 가능 여부: 가능 (SSH·Tailscale만 사용하는 환경이므로 중지·비활성화 완전 자동화 가능)
- 조치 방법:
  ```bash
  sudo systemctl stop telnet.socket inetd xinetd 2>/dev/null || true
  sudo systemctl disable telnet.socket inetd xinetd 2>/dev/null || true
  # /etc/inetd.conf 또는 /etc/xinetd.d/telnet 존재 시 백업 후 주석/disable=yes 처리
  # WEB 서버 후속 정리(시연 이후): sudo ufw delete allow 23/tcp
  ```
- 재확인 방법:
  - 서버 내부: `systemctl list-units --type=service --type=socket --state=active | grep -i telnet`, `ss -tuln | grep -E ":23\b"`, `sudo ufw status numbered | grep 23`
  - Kali 원격: `nc -zv -w 3 <대상IP> 23` 또는 `nmap -Pn -p 23 <대상IP>` → filtered / closed
  - V2 스크립트: `[U-52]` 양호 확인

---

### [U-53] FTP 서비스 정보 노출 제한 (하)
- 자동 조치 가능 여부: 가능 (DMZ-FTPS 실제 취약 항목; 백업 후 ftpd_banner 치환·재기동 자동화 가능)
- 조치 방법:
  ```bash
  # FTP 미사용 서버(WEB·DB)는 서비스 미구동 상태 유지
  # DMZ-FTPS 서버:
  sudo cp -p /etc/vsftpd.conf /etc/vsftpd.conf.bak_$(date +%F_%H%M%S)
  sudo sed -i '/^[[:space:]]*#*[[:space:]]*ftpd_banner=/d' /etc/vsftpd.conf
  echo 'ftpd_banner=Authorized users only. All activity may be monitored.' | sudo tee -a /etc/vsftpd.conf
  sudo systemctl restart vsftpd
  ```
- 재확인 방법:
  - 서버 내부: `grep -E "^[[:space:]]*ftpd_banner=" /etc/vsftpd.conf`, `systemctl is-active vsftpd`
  - Kali 원격: `nc -w 3 100.97.234.83 21` (또는 allseer1234-ftps.duckdns.org 21) → `220 Authorized users only...` 출력 및 `vsFTPd 3.0.5` 미노출 확인
  - V2 스크립트: `[U-53]` 취약 → 양호 확인

---

### [U-54] 암호화되지 않는 FTP 서비스 비활성화 (중)
- 자동 조치 가능 여부: 조건부 가능 (미사용 시 자동 중지 가능; FTPS 사용 서버는 TLS 인증서 존재 검증 후 적용 필수)
- 조치 방법:
  1. 미사용 시: `sudo systemctl disable --now vsftpd proftpd 2>/dev/null || true`
  2. FTPS 운영 시(DMZ-FTPS는 이미 양호): 인증서 파일 존재 확인 후 `/etc/vsftpd.conf`에 적용
     ```bash
     # ssl_enable=YES / force_local_logins_ssl=YES / force_local_data_ssl=YES
     # ssl_tlsv1=YES / ssl_sslv2=NO / ssl_sslv3=NO
     sudo systemctl restart vsftpd
     ```
- 재확인 방법:
  - 서버 내부: `grep -E "^(ssl_enable|force_local_logins_ssl|force_local_data_ssl)=" /etc/vsftpd.conf`
  - Kali 원격: 평문 `ftp allseer1234-ftps.duckdns.org` 로그인 시 `530 Non-anonymous sessions must use encryption.` 차단 + `openssl s_client -connect 100.97.234.83:21 -starttls ftp` TLSv1.3 확인
  - V2 스크립트: `[U-54]` 양호 확인

---

### [U-55] FTP 계정 Shell 제한 (중)
- 자동 조치 가능 여부: 조건부 가능 (기본 ftp 계정은 자동 제한 가능; 단 DMZ-FTPS의 gym처럼 SSH 관리 겸용 계정은 FTP 전용 계정 분리 후 적용 필요)
- 조치 방법:
  ```bash
  # 1. 기본 ftp 계정이 존재하고 로그인 셸을 가진 경우 자동 제한
  if getent passwd ftp >/dev/null; then
    sudo usermod -s /usr/sbin/nologin ftp
  fi
  # 2. 실운영 FTP 전용 계정(예: ftpuser)이 SSH 접속이 불필요함을 확인한 경우
  sudo usermod -s /usr/sbin/nologin ftpuser
  # 주의: gym 계정은 SSH 관리 계정이라면 shell을 막지 말고 FTP 허용 목록에서 제거(전용 ftpuser만 사용)
  ```
- 재확인 방법:
  - 서버 내부: `getent passwd ftp ftpuser | awk -F: '{print $1, $7}'` → `/usr/sbin/nologin` 또는 `/bin/false`
  - V2 스크립트: part5는 ftp 계정만 조회해 없으면 확인필요를 반환하므로, 위 getent 출력과 계정 분리 증적을 함께 제출

---

### [U-56] FTP 서비스 접근 제어 설정 (하)
- 자동 조치 가능 여부: 수동/확인 후 자동 (ftpusers/user_list 파일 권한 640과 chroot는 조건부 자동 가능하나, IP 기반 ACL 자동 추가는 VPN/관리 경로 차단 위험이 있어 허용 IP 확인 후 적용)
- 조치 방법 (DMZ-FTPS gym 침해 경로 차단 연계):
  1. ftpusers·user_list 소유권/권한 통제 및 허용 계정 화이트리스트화:
     ```bash
     sudo cp -p /etc/vsftpd.conf /etc/vsftpd.conf.u56_$(date +%F_%H%M%S)
     # /etc/vsftpd.user_list 에 순수 FTP 계정(예: ftpuser)만 등록, gym/root 제외
     sudo chown root:root /etc/ftpusers /etc/vsftpd.user_list
     sudo chmod 640 /etc/ftpusers /etc/vsftpd.user_list
     # /etc/vsftpd.conf: userlist_enable=YES, userlist_deny=NO, chroot_local_user=YES 적용 후 재시작
     ```
  2. IP 접근 제어: AWS 보안그룹 + ufw에서 21/tcp 및 패시브 50000:50100/tcp의 허용 출발지 IP(WEB 100.118.73.115 / 허용 관리자 IP) 한정, 또는 /etc/hosts.allow·/etc/hosts.deny 적용
- 재확인 방법:
  - 서버 내부: `stat -c '%U:%G %a %n' /etc/ftpusers /etc/vsftpd.user_list 2>/dev/null`, `grep -E 'userlist|chroot|tcp_wrappers' /etc/vsftpd.conf`, `sudo ufw status verbose`
  - Kali 원격: 비허용 계정(gym) 또는 비인가 IP에서 lftp 로그인 차단 확인
  - V2 스크립트: part5는 항상 확인필요를 출력하므로 UFW/SG/user_list 출력으로 수동 증적 보완

---

### [U-57] Ftpusers 파일 설정 (중)
- 자동 조치 가능 여부: 가능 (/etc/ftpusers 및 user_list 내 root 계정 차단은 서비스 장애 위험 없이 자동화 가능)
- 조치 방법:
  ```bash
  if [ -f /etc/ftpusers ]; then
    sudo cp -p /etc/ftpusers /etc/ftpusers.bak_$(date +%F_%H%M%S)
    sudo sed -i 's/^[[:space:]]*#[[:space:]]*root[[:space:]]*$/root/' /etc/ftpusers
    grep -Eq '^[[:space:]]*root([[:space:]]|$)' /etc/ftpusers || echo 'root' | sudo tee -a /etc/ftpusers
    sudo chown root:root /etc/ftpusers && sudo chmod 640 /etc/ftpusers
  fi
  # /etc/pam.d/vsftpd 에 pam_listfile.so (item=user sense=deny file=/etc/ftpusers) 활성 확인 및 vsftpd 재시작
  ```
- 재확인 방법:
  - 서버 내부: `grep -E '^[[:space:]]*root([[:space:]]|$)' /etc/ftpusers`, `grep 'pam_listfile.so' /etc/pam.d/vsftpd`
  - Kali 원격: `lftp -u root,wrong -e 'ls; bye' 100.97.234.83` → 즉시 `530 Login incorrect` 차단 확인
  - V2 스크립트: `[U-57]` 양호 전환 확인

---

### [U-58] 불필요한 SNMP 서비스 구동 점검 (중)
- 자동 조치 가능 여부: 가능 (ALLSEER 환경은 SNMP 미사용이므로 구동 탐지 시 즉시 중지·비활성화 가능)
- 조치 방법:
  ```bash
  sudo systemctl stop snmpd 2>/dev/null || true
  sudo systemctl disable snmpd 2>/dev/null || true
  ```
- 재확인 방법:
  - 서버 내부: `systemctl is-active snmpd`, `ps -ef | grep -v grep | grep snmpd`, `ss -uln | grep -E ":161\b"` (출력 없음)
  - V2 스크립트: `[U-58]` 양호 확인

---

### [U-59] 안전한 SNMP 버전 사용 (상)
- 자동 조치 가능 여부: 조건부 가능 (미사용 시 U-58 연계 자동 비활성화로 해소; 실제 SNMP v3 사용 전환 시에는 모니터링 NMS와 인증/암호화 키 합의 필요)
- 조치 방법:
  - 미사용 시: snmpd 중지 유지
  - 사용 필수 시: `/etc/snmp/snmpd.conf` 내 rocommunity/rwcommunity/com2sec 제거 후 `sudo net-snmp-create-v3-user -ro -A <인증비밀번호> -X <암호화비밀번호> -a SHA -x AES <SNMPv3계정>` 실행 및 `systemctl restart snmpd`
- 재확인 방법:
  - 서버 내부: `grep -Eq '^[[:space:]]*(rocommunity|rwcommunity|com2sec)[[:space:]]+' /etc/snmp/snmpd.conf` (미검출), `systemctl is-active snmpd`
  - Kali 원격: `snmpwalk -v2c -c public <대상IP>` 응답 거부/타임아웃 확인
  - V2 스크립트: `[U-59]` (snmpd 미실행 시 양호) 확인

---

### [U-60] SNMP Community String 복잡성 설정 (중)
- 자동 조치 가능 여부: 조건부 가능 (미사용 시 U-58로 해소; 사용 시에는 NMS 측 설정과 일치시켜야 하므로 파라미터 입력/수동 확인 필요)
- 조치 방법:
  - 미사용 시 snmpd 비활성 유지. 사용 시 `/etc/snmp/snmpd.conf`에서 public/private 제거하고 영문·숫자 10자 이상(또는 영문·숫자·특수문자 8자 이상)의 복잡한 문자열(v3 전환 권장) 적용 후 재시작
- 재확인 방법:
  - 서버 내부: `grep -E '^[[:space:]]*(rocommunity|rwcommunity|com2sec)[[:space:]]+' /etc/snmp/snmpd.conf | grep -Ei '(public|private)'` (출력 없음)
  - V2 스크립트: `[U-60]` (snmpd 미실행 시 양호) 확인

---

### [U-61] SNMP Access Control 설정 (상)
- 자동 조치 가능 여부: 조건부 가능 (미사용 시 U-58로 해소; 사용 시 허용 NMS IP 대역을 지정받아 자동 반영 가능)
- 조치 방법:
  - 미사용 시 snmpd 비활성 유지. 사용 시 `/etc/snmp/snmpd.conf` 내 `rocommunity <문자열> <허용IP/대역>` 또는 `com2sec` + `view`/`group`/`access` 제한 및 `ufw allow from <NMS_IP> to any port 161 proto udp` 적용
- 재확인 방법:
  - 서버 내부: `/etc/snmp/snmpd.conf` 접근제어 구문 및 `sudo ufw status verbose` 확인
  - V2 스크립트: `[U-61]` (snmpd 미실행 시 양호) 확인

---

### [U-62] 로그인 시 경고 메시지 설정 (하)
- 자동 조치 가능 여부: 가능 (KISA 기준 문구 및 서비스별 배너 설정은 백업·문법검사 후 안전하게 자동화 가능)
- 조치 방법:
  ```bash
  # 1. 콘솔/원격 공통 배너 파일 작성 (644, root:root)
  MSG="Authorized users only. All activity may be monitored and reported. Unauthorized access is prohibited."
  for f in /etc/issue /etc/issue.net /etc/motd; do
    sudo cp -p "$f" "${f}.bak_$(date +%F_%H%M%S)" 2>/dev/null || true
    printf '%s\n' "$MSG" | sudo tee "$f" >/dev/null
    sudo chmod 644 "$f"
  done
  # 2. SSH Banner 적용 (sshd -t 검증 통과 시만 reload)
  echo 'Banner /etc/issue.net' | sudo tee /etc/ssh/sshd_config.d/99-allseer-banner.conf >/dev/null
  sudo sshd -t && sudo systemctl reload ssh
  # 3. 서비스별 배너 (구동 중인 서비스에 한해 적용)
  # - FTPS(vsftpd): U-53과 동일 (ftpd_banner=Authorized users only...)
  # - Mail(Postfix): sudo postconf -e "smtpd_banner = \$myhostname ESMTP Authorized users only" && sudo postfix reload
  # - DNS(BIND9): /etc/bind/named.conf.options options 블록 내 version "not disclosed"; 추가 && sudo named-checkconf && sudo systemctl restart named
  ```
- 재확인 방법:
  - 서버 내부: `sudo sshd -T | grep -i '^banner'`, `cat /etc/issue /etc/issue.net /etc/motd`, `postconf -h smtpd_banner`
  - Kali 원격: `ssh -o PreferredAuthentications=none ohs@<대상IP>` (경고 배너 출력 확인), `nc -w 3 <FTPS_IP> 21`
  - V2 스크립트: `[U-62]` 취약 → 확인필요 전환 확인 (타 서비스 배너는 위 명령어로 보완 증적 첨부)

---

### [U-63] sudo 명령어 접근 관리 (중)
- 자동 조치 가능 여부: 부분 자동 가능 (/etc/sudoers 소유자·권한 교정은 자동화 가능; 단 NOPASSWD:ALL 제거 및 DMZ-FTPS gym 계정의 과도 sudo 축소는 관리자 잠김 위험으로 수동 검토 후 조치)
- 조치 방법:
  1. 자동 조치 가능(/etc/sudoers 소유자·권한 통제 및 문법 검증):
     ```bash
     sudo cp -p /etc/sudoers /root/sudoers.bak_$(date +%F_%H%M%S)
     sudo chown root:root /etc/sudoers && sudo chmod 0440 /etc/sudoers
     sudo visudo -cf /etc/sudoers
     ```
  2. 수동 검토 후 조치(gym 침해 보고서 반영): `sudo grep -RnE 'NOPASSWD|ALL=\(ALL' /etc/sudoers /etc/sudoers.d/` 확인 후 불필요한 NOPASSWD:ALL 제거 및 gym 계정을 sudo 그룹에서 제외하거나 필요 명령만 visudo로 한정 (관리 계정 권한 1개 이상 유지 확인 후 실행)
- 재확인 방법:
  - 서버 내부: `stat -c '%U:%G %a' /etc/sudoers`, `sudo visudo -c`, `sudo -l -U gym 2>/dev/null`
  - V2 스크립트: `[U-63]` 양호 및 NOPASSWD:ALL 참고 경고 미출력 확인

---

### [U-64] 주기적 보안 패치 및 벤더 권고사항 적용 (상)
- 자동 조치 가능 여부: 조건부 가능 (unattended-upgrades 및 자동 업데이트 타이머 활성화는 자동화 가능; 실제 커널·패키지 일괄 업데이트 및 reboot는 운영 서비스 중단 발생으로 사전 공지 후 수동·승인 실행 권장)
- 조치 방법:
  1. 자동 조치 가능(자동 보안 업데이트 설정 활성화):
     ```bash
     cat <<'EOF' | sudo tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null
     APT::Periodic::Update-Package-Lists "1";
     APT::Periodic::Unattended-Upgrade "1";
     EOF
     sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
     ```
  2. 승인 후 수동 실행: `sudo apt-get update && sudo apt-get upgrade -y`, `/run/reboot-required` 생성 시 팀원 공지 후 `sudo reboot`
- 재확인 방법:
  - 서버 내부: `uname -r`, `ls -la /run/reboot-required 2>/dev/null || echo no_reboot`, `sudo apt-get -s dist-upgrade | grep -i security`, `systemctl is-enabled apt-daily-upgrade.timer`, `apt-config dump | grep Unattended-Upgrade`
  - V2 스크립트: `[U-64]` 5개 조건 모두 충족 시 양호 전환 확인

---

### [U-65] NTP 및 시각 동기화 설정 (중)
- 자동 조치 가능 여부: 가능 (DB·DMZ-FTPS에 chronyd가 이미 설치·동작 중이며, 설정 백업·NTP 서버 지정·서비스 재시작 및 동기화 확인까지 안전하게 자동화 가능)
- 조치 방법:
  ```bash
  sudo cp -p /etc/chrony/chrony.conf /etc/chrony/chrony.conf.bak_$(date +%F_%H%M%S)
  # 승인된 NTP 서버(예: AWS Time Sync 169.254.169.123 또는 국내 pool/ntp.ubuntu.com) 설정 확인
  sudo timedatectl set-ntp true
  sudo systemctl enable --now chrony && sudo systemctl restart chrony
  ```
- 재확인 방법:
  - 서버 내부: `timedatectl show -p NTP -p NTPSynchronized`, `chronyc tracking`, `chronyc sources -v`
  - V2 스크립트: `[U-65]` 양호 확인

---

### [U-66] 정책에 따른 시스템 로깅 설정 (중)
- 자동 조치 가능 여부: 조건부 가능 (rsyslog 설정 보강 및 문법 검증·재시작은 자동 가능; 조직 차원의 로그 정책 문서화 및 중앙 로그 서버 Tailscale IP 확정은 관리자 검토·입력 필요)
- 조치 방법:
  1. `/etc/rsyslog.conf`, `/etc/rsyslog.d/50-default.conf` 백업 후 주요 facility(syslog, auth/authpriv, kern, cron, *.emerg) 기록 규칙 점검·유지
  2. 프로젝트 5단계 중앙 관제(Tailscale 경유 rsyslog 중앙 수집) 연동 시 `/etc/rsyslog.d/90-allseer-remote.conf`에 `*.* @@<중앙로그서버_Tailscale_IP>:514` 추가
  3. `sudo rsyslogd -N1` 문법 검증 성공 시 `sudo systemctl enable --now rsyslog && sudo systemctl restart rsyslog`
  4. 로그 기록·보관 정책(daily, rotate 14 등) 문서화
- 재확인 방법:
  - 서버 내부: `sudo rsyslogd -N1`, `systemctl is-active rsyslog`, `logger "ALLSEER_U66_VERIFY" && sudo tail -n 5 /var/log/syslog`
  - V2 스크립트: 정책 수립 완료 후 `ALLSEER_LOG_POLICY=established sudo bash ALLSEER_U01_U67_INTEGRATED_V2.sh` 실행

---

### [U-67] 로그 디렉터리 소유자 및 권한 설정 (중)
- 자동 조치 가능 여부: 조건부 가능 (644 초과 권한 일괄 축소는 안전하게 자동화 가능; 단 Ubuntu의 syslog:adm 소유권 변경은 rsyslog 동작 중단을 유발할 수 있어 사전 검증 후 적용 필요)
- 조치 방법:
  1. 자동 조치 가능(권한 <=644 보정): `/var/log` 내 644 초과 권한 파일 일괄 축소 및 `/var/log` 디렉터리 권한(755) 확인
     ```bash
     sudo find /var/log -maxdepth 2 -type f -perm /0133 -exec chmod 640 {} +
     ```
  2. 주의 필요(소유권 처리):
     - 비표준 일반 계정 소유 로그 파일은 백업 후 `sudo chown root:adm <파일>` 조치
     - Ubuntu syslog:adm 소유 파일(/var/log/syslog, auth.log, kern.log): V2 기준 취약 해소가 목표라면 `/etc/rsyslog.conf`의 `$PrivDropToUser root` / `$FileOwner root` + `/etc/logrotate.d/rsyslog`의 `create 0640 root adm`를 동시에 수정하고 `chown root:adm /var/log/*.log` 후 `rsyslogd -N1 && systemctl restart rsyslog`와 `logger` 쓰기 테스트까지 반드시 검증해야 함 (또는 Ubuntu 기본 syslog 계정을 운영상 예외로 문서화)
- 재확인 방법:
  - 서버 내부: `sudo find /var/log -maxdepth 2 -type f \( ! -user root -o -perm /0133 \) -ls`, `stat -c '%U:%G %a %n' /var/log /var/log/syslog /var/log/auth.log`
  - 로깅 연속성 확인: `logger "ALLSEER_U67_LOG_TEST" && sudo grep "ALLSEER_U67_LOG_TEST" /var/log/syslog`
  - V2 스크립트: `[U-67]` 재실행 결과 확인
