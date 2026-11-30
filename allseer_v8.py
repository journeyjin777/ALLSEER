#!/usr/bin/env python3
import pwd
import re
import shutil
import stat
"""ALLSEER read-only diagnostic integration, first validation release."""
import argparse, csv, os, subprocess, sys, tempfile, json
from pathlib import Path
from datetime import datetime

BASE = Path(__file__).resolve().parent

def main():
    if '--hardening' in sys.argv:
        subprocess.run([sys.executable,str(BASE/'hardening.py'),*[x for x in sys.argv[1:] if x!='--hardening']],check=True)
        return
    if '--security' in sys.argv:
        subprocess.run([sys.executable,str(BASE/'security.py'),*[x for x in sys.argv[1:] if x!='--security']],check=True)
        return
    if '--firewall' in sys.argv:
        subprocess.run([sys.executable,str(BASE/'firewall.py'),*[x for x in sys.argv[1:] if x!='--firewall']],check=True)
        return
    p = argparse.ArgumentParser(description='ALLSEER U-01~U-67 통합 진단')
    p.add_argument('--asset', required=True, choices=['db','web','ftps'])
    modes=p.add_mutually_exclusive_group(required=True)
    modes.add_argument('--check', action='store_true')
    modes.add_argument('--plan', action='store_true')
    modes.add_argument('--apply', action='store_true')
    p.add_argument('--confirm-backup', action='store_true')
    p.add_argument("--allow-web-demo", action="store_true")
    p.add_argument("--approve-cron-config", action="store_true")
    p.add_argument("--approve-web-mail-dns", action="store_true")
    p.add_argument("--su-users", help="승인된 su 계정, 쉼표 구분")
    p.add_argument('--only', choices=[f"U-{i:02d}" for i in range(1,68)])
    a = p.parse_args()
    if os.geteuid() != 0:
        p.error('sudo로 실행하세요')
    if a.apply and (not a.confirm_backup or (a.asset == "web" and not a.allow_web_demo)):
        p.error("--confirm-backup 필수; WEB은 --allow-web-demo 추가")
    os.umask(0o077)
    for name in ['score_risk.py','u01_u13_integrated.sh','u14_u33_integrated.sh','u34_u48_integrated.sh','u49_u67_integrated.sh']:
        if not (BASE/name).is_file():
            p.error(f'파일 누락: {name}')
    root = BASE/'results'
    root.mkdir(mode=0o700, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix=a.asset+'_'+datetime.now().strftime('%Y%m%d_%H%M%S')+'_',dir=root))
    print(f'결과 경로: {out}', flush=True)
    before = diagnose(a.asset, out)
    if a.check: return
    candidates = sorted((i for i in before["items"] if i["status"] == "취약"), key=lambda i:(-i["weighted_risk"],i["code"]))
    with (out/'plan.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f); w.writerow(['항목','상태','위험점수','처리','사유'])
        for i in sorted(before['items'],key=lambda i:(-i['weighted_risk'],i['code'])):
            code=i['code']; status=i['status']; action,reason=policy(a,code,status)
            w.writerow([code,status,i['weighted_risk'],action,reason])
            if status in ('취약','확인필요'): print(code,i['weighted_risk'],action,reason)
    if a.plan: return
    apply_items(a,out,before,candidates)

def diagnose(asset, out):
    out.mkdir(mode=0o700, exist_ok=True)
    rows = []
    for lo,hi,mode in [(1,13,'verify'),(14,33,'--check'),(34,48,'--check'),(49,67,'--verify-only')]:
        label=f'u{lo:02d}_u{hi:02d}'
        folder=out/label
        folder.mkdir()
        target=folder/'diagnosis.csv'
        cmd=['bash',str(BASE/(label+'_integrated.sh')),mode,'--asset',asset]
        cmd += ['--outdir',str(folder)] if lo==49 else ['--csv-out',str(target)]
        if lo==1: cmd += ['-o',str(folder)]
        print(f'[{label}] 진단 중...',flush=True)
        with (folder/'run.log').open('w') as log:
            r=subprocess.run(cmd,cwd=folder,stdout=log,stderr=subprocess.STDOUT,timeout=900)
        if r.returncode not in ({0,1} if lo==1 else {0}):
            raise RuntimeError(f'{label} 종료코드 {r.returncode}: {folder}/run.log 확인')
        if lo==49:
            matches=list(folder.glob('ALLSEER_U49_U67_VERIFY_*.csv'))
            if len(matches)!=1: raise RuntimeError(f'{label}: CSV 생성 오류')
            target=matches[0]
        with target.open(encoding='utf-8-sig',newline='') as f:
            part=[x[:5] for x in csv.reader(f) if x and x[0].startswith('U-')]
        expected={f'U-{i:02d}' for i in range(lo,hi+1)}
        if len(part)!=len(expected) or {x[0] for x in part}!=expected or any(len(x)!=5 for x in part):
            raise RuntimeError(f'{label}: 항목 누락/중복/형식 오류')
        rows.extend(part)
        print(f'[{label}] {len(part)}개 수집 완료',flush=True)
    merged=out/'diagnosis.csv'
    with merged.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f); w.writerow(['항목','항목명','중요도','결과','요약']); w.writerows(rows)
    subprocess.run([sys.executable,str(BASE/'score_risk.py'),str(merged),'--asset',asset,'--top','67','--csv-out',str(out/'risk_sorted.csv'),'--json-out',str(out/'risk.json')],check=True,cwd=out)
    print(f'통합 진단 완료: {out}/risk_sorted.csv')
    data=json.loads((out/'risk.json').read_text())
    counts=data['summary']['counts']; data['summary']['good_including_na']=counts['양호']+counts['N/A']
    (out/'risk.json').write_text(json.dumps(data,ensure_ascii=False,indent=2))
    print(f"양호(해당없음 포함): {data['summary']['good_including_na']}")
    return data


# Explicitly implemented routes; all other items remain visible in plan.csv.
ROUTES = {**{f'U-{i:02d}':('u01_u13','apply') for i in (1,2,3,4,6,12,13)},
          **{f'U-{i:02d}':('u14_u33','--fix') for i in (16,17,18,19,20,21,22,24,29,31)},
          'U-37':('u34_u48','--fix'),
          'U-46':('local','postfix'), 'U-50':('local','dns'), 'U-48':('local','postfix'),
          **{f'U-{i:02d}':('u49_u67','--apply') for i in (53,54,57,62,63)}}
REASONS={'U-05':'불필요 계정 식별 필요','U-06':'su 허용 계정 지정 필요 (--su-users)', 'U-09':'그룹 및 파일 사용 여부 확인', 'U-11':'서비스 계정 셸 의존성 확인', 'U-37':'cron 실행파일 정책과 spool 기준 확정 필요', 'U-49':'패키지 업데이트 및 DNS 운영 확인','U-50':'DNS 전송 허용 대상 결정','U-51':'동적 DNS 업데이트 정책 결정','U-55':'FTP 전용 계정 식별','U-56':'FTP 허용 계정 및 chroot 정책 결정','U-64':'패치 및 재부팅 일정 결정','U-65':'시간 동기화 정책 및 시간 변경 영향 확인','U-66':'로그 보관 및 중앙 수집 정책 결정','U-67':'rsyslog/logrotate 소유권 호환성 확인'}
def u31_manual_reason():
    for account in pwd.getpwall():
        home = Path(account.pw_dir)
        if not str(home).startswith("/home/"):
            continue
        if home.is_symlink() or not home.is_dir():
            continue
        try:
            info = home.stat()
        except OSError:
            return f"{home}: 상태 확인 필요"
        if info.st_uid != account.pw_uid:
            return f"{home}: 소유자 불일치, 서비스 정책 확인 필요"
    return ""

def policy(a,code,status):
    if status in ('양호','N/A'): return '제외','양호 또는 해당없음'
    if status!='취약': return '수동 진단','취약 여부 확정 필요 (diagnosis.csv 증적 참조)'
    if code == "U-31":
        reason = u31_manual_reason()
        if reason:
            return "수동 조치", reason
    if code in ("U-46","U-50") and (a.asset != "web" or not a.approve_web_mail_dns): return "수동 조치", "WEB 전용 메일/DNS 정책 승인 필요"
    if code == "U-37" and not a.approve_cron_config: return "수동 조치", "cron 설정 파일 변경 승인 필요"
    if code in ROUTES and (code!='U-06' or a.su_users): return '자동 조치','기존 조치 함수 또는 명시적 설정 변경'
    return '수동 조치',REASONS.get(code,'운영 정책 또는 조치 함수 추가 검증 필요')

def run(cmd,**kw): return subprocess.run(cmd,check=True,timeout=900,**kw)
def health(asset):
    for service in ['ssh','tailscaled',{'db':'mariadb','web':'apache2','ftps':'vsftpd'}[asset]]:
        run(['systemctl','is-active','--quiet',service])
    run(['sshd','-t']); run(['visudo','-c'])
    if asset=='db': run(['mariadb-admin','ping'])
    if asset=='web': run(['apache2ctl','configtest'])

def apply_web_policy(code, folder):
    if code == 'U-46':
        path=Path('/etc/postfix/main.cf'); service='postfix'
        if Path('/etc/mail/sendmail.cf').exists(): raise RuntimeError('mixed mail environment')
        validate=['postfix','check']
        def change(): run(['postconf','-e','authorized_submit_users = root'])
        def verify():
            if subprocess.check_output(['postconf','-h','authorized_submit_users'],text=True).strip()!='root': raise RuntimeError('mail policy mismatch')
    else:
        path=Path('/etc/bind/named.conf.options'); service='named'
        validate=['named-checkconf']
        def effective(): return subprocess.check_output(['named-checkconf','-p'],text=True)
        def change():
            if re.search(r'\ballow-transfer\b',effective()): raise RuntimeError('existing DNS transfer policy: manual review')
            text=path.read_text(); text,n=re.subn(r'(?m)^(\s*options\s*\{)',r'\1\n    allow-transfer { none; };',text,count=1)
            if n!=1: raise RuntimeError('BIND options not found')
            path.write_text(text)
        def verify():
            values=re.findall(r'\ballow-transfer\s*\{([^}]+)\}',effective())
            if not values or any(re.fullmatch(r'\s*(?:none|"none")\s*;\s*', v) is None for v in values): raise RuntimeError('DNS policy mismatch')
    if path.is_symlink() or not path.is_file(): raise RuntimeError('unexpected configuration path')
    run(['systemctl','is-active','--quiet',service]); run(validate)
    backup=folder/(path.name+'.original'); run(['cp','-a',str(path),str(backup)])
    try:
        change(); run(validate); run(['systemctl','reload',service]); run(['systemctl','is-active','--quiet',service]); verify()
    except Exception:
        run(['cp','-a',str(backup),str(path)]); run(validate); run(['systemctl','reload',service]); raise

def apply_items(a,out,before,candidates):
    health(a.asset)
    current=before
    # Full /etc backup before any change; module-specific backups also retained.
    run(['tar','--acls','--xattrs','-cpf',str(out/'etc-before.tar'),'-C','/','etc'])
    journal=out/'actions.csv'
    with journal.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f); w.writerow(['항목','위험점수','결과','비고']); f.flush()
        try:
            for item in candidates:
                code=item['code']
                if a.only and code!=a.only: continue
                status=next(i['status'] for i in current['items'] if i['code']==code)
                action,reason=policy(a,code,status)
                if action!='자동 조치': w.writerow([code,item['weighted_risk'],action,reason]); f.flush(); continue
                label,mode=ROUTES[code]; folder=out/('apply_'+code); folder.mkdir()
                print(f'[{code}] 조치 시작',flush=True)
                if label=='local' and code in ('U-46','U-50'):
                    apply_web_policy(code,folder)
                    cmd=['true']
                elif label=='local':
                    if Path('/etc/mail/sendmail.cf').exists() or not Path('/etc/postfix/main.cf').is_file():
                        w.writerow([code,item['weighted_risk'],'수동 조치','Postfix 단독 환경 아님']); f.flush(); continue
                    cmd=['postconf','-e','disable_vrfy_command = yes']
                    run(['cp','-a','/etc/postfix/main.cf',str(folder/'main.cf.original')])
                else:
                    cmd=['bash',str(BASE/(label+'_integrated.sh')),mode,'--asset',a.asset,'--only',code]
                    if label=='u49_u67':
                        cmd+=['--outdir',str(folder),'--backup-root',str(folder/'backup')]
                        if a.allow_web_demo: cmd+=['--allow-web-demo']
                    else: cmd+=['--csv-out',str(folder/'after.csv')]
                    if label=='u01_u13':
                        cmd+=['--approve-account-changes','-o',str(folder)]
                        if code=='U-06': cmd+=['--su-users',a.su_users]
                with (folder/'run.log').open('w') as log:
                    r=subprocess.run(cmd,cwd=folder,stdout=log,stderr=subprocess.STDOUT,timeout=900)
                if r.returncode not in ({0,1} if label=='u01_u13' else {0}): raise RuntimeError(f'{code}: 조치 실패; {folder}/run.log')
                if label=='local' and code=='U-48': run(['postfix','check']); run(['systemctl','reload','postfix'])
                health(a.asset)
                current=diagnose(a.asset,folder/'verify')
                status=next(i['status'] for i in current['items'] if i['code']==code)
                w.writerow([code,item['weighted_risk'],status,'재진단']); f.flush()
                if code=='U-37' and status=='확인필요': continue  # narrow fix; remaining policy review retained
                if status!='양호': raise RuntimeError(f'{code}: 재진단 {status}; 후속 조치 중단, 백업 확인')
        except Exception as e:
            w.writerow(['','','중단',str(e)]); f.flush(); raise
    diagnose(a.asset,out/'after')
    run([sys.executable,str(BASE/'score_risk.py'),'--compare',str(out/'diagnosis.csv'),str(out/'after'/'diagnosis.csv'),'--asset',a.asset,'--json-out',str(out/'comparison.json')])

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as e:
        print(f'[중단] {e}',file=sys.stderr); sys.exit(1)
