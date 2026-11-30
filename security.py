#!/usr/bin/env python3
"""ALLSEER WAF, inline IPS and internal firewall deployment."""
import argparse, os, subprocess, tempfile, shutil, re, json
from pathlib import Path

def run(*args, check=True):
    r=subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=900,env={**os.environ,'LC_ALL':'C'})
    print(r.stdout, end='',flush=True)
    if check and r.returncode: raise RuntimeError(f'{args[0]} failed: {r.returncode}')
    return r

def installed(p):
    r=subprocess.run(['dpkg-query','-W','-f=${Status}',p],capture_output=True,text=True)
    return r.returncode==0 and r.stdout=='install ok installed'

def internal_policy(asset):
    blocked = {'web':'21, 3306, 50000-50100', 'db':'21, 80, 443, 50000-50100', 'ftps':'80, 443, 3306'}[asset]
    lines = ['table inet allseer_internal {', ' chain input {', '  type filter hook input priority -20; policy accept;', '  iifname "lo" accept']
    if asset == 'db':
        lines += ['  iifname "tailscale0" ip saddr *** tcp dport 3306 counter accept', '  tcp dport 3306 counter drop']
    lines += ['  tcp dport { '+blocked+' } counter drop', ' }', '}']
    return '\n'.join(lines)+'\n'


def apply_internal(asset, out):
    expected = {'web':'***','db':'***','ftps':'***'}[asset]
    if expected not in run('tailscale','ip','-4').stdout.split():
        raise RuntimeError('자산 IP 불일치: '+expected)
    if not shutil.which('nft'):
        raise RuntimeError('nftables 미설치: 패키지 설치 후 재실행')
    config = Path('/etc/allseer/internal.nft')
    unit = Path('/etc/systemd/system/allseer-internal.service')
    service = 'allseer-internal.service'
    def quiet(*cmd):
        return subprocess.run(cmd,text=True,capture_output=True)
    old = quiet('nft','list','table','inet','allseer_internal')
    if old.returncode and 'No such file or directory' not in old.stderr:
        raise RuntimeError(old.stderr)
    previous = old.stdout if old.returncode == 0 else ''
    (out/'internal-before.nft').write_text(previous)
    for cmd in ('iptables-save','ip6tables-save'):
        (out/(cmd+'.txt')).write_text(run(cmd).stdout)
    backups = {}
    for path in (config,unit):
        if path.exists():
            dest=out/(path.name+'.original'); shutil.copy2(path,dest); backups[path]=dest
    active = quiet('systemctl','is-active',service).stdout.strip() == 'active'
    state = quiet('systemctl','is-enabled',service).stdout.strip()
    if state not in ('enabled','disabled','not-found',''):
        raise RuntimeError('기존 서비스 상태 수동 확인: '+state)
    policy = internal_policy(asset)
    candidate = out/'internal-candidate.nft'
    candidate.write_text(('delete table inet allseer_internal\n' if previous else '')+policy)
    run('nft','-c','-f',str(candidate))
    try:
        config.parent.mkdir(parents=True,exist_ok=True)
        config.write_text(policy)
        unit.write_text('[Unit]\nDescription=ALLSEER Internal Network Firewall\nAfter=network-online.target ufw.service tailscaled.service\n[Service]\nType=oneshot\nExecStartPre=-/usr/sbin/nft delete table inet allseer_internal\nExecStart=/usr/sbin/nft -f /etc/allseer/internal.nft\nExecStop=-/usr/sbin/nft delete table inet allseer_internal\nRemainAfterExit=yes\n[Install]\nWantedBy=multi-user.target\n')
        run('systemctl','daemon-reload')
        run('systemctl','restart',service)
        run('systemctl','enable',service)
        run('systemctl','is-active','--quiet',service)
        (out/'internal-after.nft').write_text(run('nft','list','table','inet','allseer_internal').stdout)
        print('내부 방화벽 적용 완료. 실제 서비스 통신 및 재부팅 검증 별도 필요.')
    except BaseException:
        run('systemctl','stop',service,check=False)
        run('systemctl','disable',service,check=False)
        for path in (config,unit):
            if path in backups: shutil.copy2(backups[path],path)
            else: path.unlink(missing_ok=True)
        run('systemctl','daemon-reload',check=False)
        if state == 'enabled': run('systemctl','enable',service,check=False)
        if active: run('systemctl','start',service,check=False)
        current=quiet('nft','list','table','inet','allseer_internal')
        restore=out/'internal-restore.nft'
        restore.write_text(('delete table inet allseer_internal\n' if current.returncode==0 else '')+previous)
        if restore.read_text(): run('nft','-f',str(restore),check=False)
        print('복원 시도 완료: 상태 확인 필요')
        raise


def main():
    p=argparse.ArgumentParser(); p.add_argument('--asset',required=True,choices=['web','db','ftps']); p.add_argument('--component',choices=['waf','ips','internal','all'],default='all')
    g=p.add_mutually_exclusive_group(required=True)
    for m in ['check','plan','apply']: g.add_argument('--'+m,action='store_true')
    p.add_argument('--confirm-backup',action='store_true'); p.add_argument('--allow-web-demo',action='store_true'); p.add_argument('--waf-mode',choices=['DetectionOnly','On'],default='DetectionOnly'); p.add_argument('--confirm-waf-tested',action='store_true')
    a=p.parse_args()
    if os.geteuid()!=0: p.error('sudo required')
    if a.apply and (not a.confirm_backup or (a.asset=='web' and not a.allow_web_demo)): p.error('backup approval required')
    if a.apply and a.component not in ('waf','ips','internal'): p.error('apply는 개별 component 지정 필요')
    if a.apply and a.component in ('waf','ips') and a.asset!='web': p.error('WAF is WEB only')
    if a.apply and a.component=='waf' and a.waf_mode=='On' and not a.confirm_waf_tested: p.error('탐지 모드 서비스 검증 후 --confirm-waf-tested 필요')
    os.umask(0o077); root=Path(__file__).resolve().parent/'results'; root.mkdir(exist_ok=True); out=Path(tempfile.mkdtemp(prefix='security_'+a.asset+'_',dir=root)); print('결과:',out)
    def capture(name,*cmd):
        r=run(*cmd,check=False); (out/(name+'.txt')).write_text(r.stdout); return r
    if a.component in ('all','internal'):
        for name,cmd in [('ufw',['ufw','status','verbose']),('listeners',['ss','-tulnp']),('tailscale',['tailscale','status']),('iptables',['iptables','-S']),('ip6tables',['ip6tables','-S'])]: capture(name,*cmd)
        print(internal_policy(a.asset))
        if a.apply:
            apply_internal(a.asset,out)
            return
        print('계획/진단: 변경 없음. SSH 및 로그 정책 유지.')
    if a.component in ('all','ips'):
        print('Suricata 설치:',installed('suricata')); capture('memory','free','-h'); capture('interfaces','ip','-br','link'); print('IPS: WEB NFQUEUE 인라인 검사 정책')
    if a.component == 'ips' and a.apply:
        import time
        for package in ('suricata', 'nftables'):
            if not installed(package):
                run('apt-get', 'install', '-y', package)
        devices = {r['dev'] for r in json.loads(run('ip','-j','route','show','default').stdout) if 'dev' in r}
        if len(devices) != 1:
            raise RuntimeError('기본 인터페이스 확인 필요')
        iface = devices.pop()
        if iface in ('lo','tailscale0') or not re.fullmatch(r'[A-Za-z0-9_.-]+',iface):
            raise RuntimeError('인터페이스 확인 필요')
        cfg = Path('/etc/suricata/suricata.yaml')
        rules = Path('/var/lib/suricata/rules/suricata.rules')
        drop = Path('/etc/suricata/drop.conf')
        override = Path('/etc/systemd/system/suricata.service.d/ips.conf')
        nft = Path('/etc/allseer/ips.nft')
        unit = Path('/etc/systemd/system/allseer-ips.service')
        paths = [cfg,rules,drop,override,nft,unit,Path('/var/lib/suricata/rules/classification.config')]
        backups = {}
        for i,path in enumerate(paths):
            if path.exists():
                backup = out / (str(i)+'_'+path.name)
                shutil.copy2(path,backup)
                backups[path] = backup
        services = ['suricata','allseer-ips']
        active = {s: subprocess.run(['systemctl','is-active','--quiet',s]).returncode==0 for s in services}
        enabled = {s: subprocess.run(['systemctl','is-enabled','--quiet',s]).returncode==0 for s in services}
        old = subprocess.run(['nft','list','table','inet','allseer_ips'],capture_output=True,text=True)
        table_backup = out/'ips-table-before.nft'
        if old.returncode == 0: table_backup.write_text(old.stdout)
        sids = {2034566,2034172,2034173,2034174,2034124,2034125,2034128,2013000,2012998,2019957,2069060}
        try:
            run('modprobe','nfnetlink_queue')
            run('systemctl','stop','allseer-ips',check=False)
            if subprocess.run(['nft','list','table','inet','allseer_ips'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:
                run('nft','delete','table','inet','allseer_ips')
            run('systemctl','stop','suricata')
            existing = drop.read_text() if drop.exists() else ''
            additions = sorted(str(s) for s in sids if str(s) not in {x.strip() for x in existing.splitlines()})
            if additions: drop.write_text(existing.rstrip()+'\n'+'\n'.join(additions)+'\n')
            run('suricata-update','--drop-conf',str(drop))
            blocked = {int(m.group(1)) for line in rules.read_text().splitlines() if line.startswith('drop ') for m in [re.search(r'\bsid:\s*(\d+);',line)] if m}
            if sids-blocked: raise RuntimeError('차단 규칙 누락: '+str(sorted(sids-blocked)))
            print('전체 차단 규칙:',len(blocked))
            run('suricata','-T','-c',str(cfg),'--init-errors-fatal')
            override.parent.mkdir(parents=True,exist_ok=True)
            override.write_text('[Service]\nExecStart=\nExecStart=/usr/bin/suricata -D -q 0 -c /etc/suricata/suricata.yaml --pidfile /run/suricata.pid\n')
            nft.parent.mkdir(parents=True,exist_ok=True)
            nft.write_text('table inet allseer_ips {\n'
                ' chain input {\n type filter hook input priority -10; policy accept;\n'
                f' iifname "{iface}" tcp dport {{ 80, 443 }} queue num 0 bypass\n }}\n'
                ' chain output {\n type filter hook output priority -10; policy accept;\n'
                f' oifname "{iface}" tcp sport {{ 80, 443 }} queue num 0 bypass\n }}\n}}\n')
            run('nft','-c','-f',str(nft))
            unit.write_text('[Unit]\nDescription=ALLSEER IPS NFQUEUE Firewall\nAfter=network-online.target suricata.service ufw.service\nRequires=suricata.service\nPartOf=suricata.service\n[Service]\nType=oneshot\nExecStartPre=-/usr/sbin/nft delete table inet allseer_ips\nExecStart=/usr/sbin/nft -f /etc/allseer/ips.nft\nExecStop=-/usr/sbin/nft delete table inet allseer_ips\nRemainAfterExit=yes\n[Install]\nWantedBy=multi-user.target\n')
            run('systemctl','daemon-reload')
            run('systemctl','reset-failed','suricata')
            run('systemctl','start','suricata')
            queue = Path('/proc/net/netfilter/nfnetlink_queue')
            for _ in range(90):
                pid = subprocess.check_output(['systemctl','show','suricata','-p','MainPID','--value'],text=True).strip()
                if pid.isdigit() and pid!='0' and queue.exists() and any(x.split()[:2]==['0',pid] for x in queue.read_text().splitlines()):
                    break
                time.sleep(2)
            else: raise RuntimeError('NFQUEUE 초기화 실패')
            run('systemctl','is-active','--quiet','suricata')
            run('systemctl','enable','suricata')
            run('systemctl','enable','--now','allseer-ips')
            run('systemctl','is-active','--quiet','allseer-ips')
            run('nft','list','table','inet','allseer_ips')
            capture('ips_firewall_after','nft','list','table','inet','allseer_ips')
            capture('ips_queue_after','cat',str(queue))
            print('IPS 인라인 설정 완료. 정상 서비스 및 차단 검증 별도 필요.')
        except BaseException:
            print('IPS 구축 실패: 복원 시도')
            run('systemctl','stop','allseer-ips',check=False)
            run('systemctl','stop','suricata',check=False)
            run('nft','delete','table','inet','allseer_ips',check=False)
            for path in paths:
                if path in backups: shutil.copy2(backups[path],path)
                else: path.unlink(missing_ok=True)
            run('systemctl','daemon-reload')
            for service in services:
                run('systemctl','enable' if enabled[service] else 'disable',service,check=False)
                if active[service]: run('systemctl','start',service,check=False)
            if table_backup.exists():
                run('nft','delete','table','inet','allseer_ips',check=False)
                run('nft','-f',str(table_backup),check=False)
            print('복원 시도 완료. 서비스 상태 확인 필요.')
            raise
        return

    if a.component not in ('all','waf') or a.asset!='web': return
    packages=['libapache2-mod-security2','modsecurity-crs']; missing=[x for x in packages if not installed(x)]; print('WAF 미설치 패키지:',missing)
    capture('apache_modules_before','apache2ctl','-M'); capture('apache_includes_before','apache2ctl','-t','-D','DUMP_INCLUDES')
    cfg=Path('/etc/modsecurity/modsecurity.conf'); recommended=Path('/etc/modsecurity/modsecurity.conf-recommended')
    if cfg.exists(): print('현재 모드:',re.findall(r'^\s*SecRuleEngine\s+\S+',cfg.read_text(),re.M))
    print('WAF 목표:',a.waf_mode)
    if not a.apply: return
    run('apache2ctl','configtest'); run('systemctl','is-active','--quiet','apache2')
    paths=[x for x in ['etc/apache2','etc/modsecurity','etc/modsecurity-crs'] if Path('/'+x).exists()]; run('tar','-cpf',str(out/'waf-before.tar'),'-C','/',*paths)
    # Installation is a separate transaction; do not claim package rollback.
    if missing: run('apt-get','install','-y',*missing)
    existed=cfg.exists(); original=out/'modsecurity.conf.original'
    if existed: shutil.copy2(cfg,original)
    was_enabled=Path('/etc/apache2/mods-enabled/security2.load').exists()
    exclusion=Path('/etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf')
    exclusion_original=out/'crs-exclusion.original'
    shutil.copy2(exclusion,exclusion_original)
    marker='# ALLSEER BOARD METHOD POLICY'
    try:
        if marker not in exclusion.read_text():
            rule = """
# ALLSEER BOARD METHOD POLICY
SecRule REQUEST_URI "@rx ^/api/board(?:[?].*)?$" "id:1001001,phase:1,pass,nolog,t:none,chain"
    SecRule REQUEST_METHOD "@rx ^(?:PUT|DELETE)$" "t:none,ctl:ruleRemoveById=911100"
"""
            with exclusion.open('a') as f:
                f.write(rule)
        source=cfg if existed else recommended; content=source.read_text(); pattern=r'(?m)^\s*SecRuleEngine\s+(?:On|Off|DetectionOnly)\s*$'
        if len(re.findall(pattern,content))!=1: raise RuntimeError('SecRuleEngine 설정 모호함')
        updated=re.sub(pattern,'SecRuleEngine '+a.waf_mode,content)
        if not existed or updated!=content: cfg.write_text(updated)
        if not was_enabled: run('a2enmod','security2')
        run('apache2ctl','configtest'); includes=run('apache2ctl','-t','-D','DUMP_INCLUDES').stdout
        if 'modsecurity.conf' not in includes or not re.search(r'REQUEST-9\d\d[^\n]*\.conf',includes): raise RuntimeError('CRS/config include not verified')
        run('systemctl','reload','apache2'); run('systemctl','is-active','--quiet','apache2')
        if 'security2_module' not in run('apache2ctl','-M').stdout: raise RuntimeError('module not active')
        print('WAF 설정 검증 완료. 실제 웹 로그인/게시판 및 탐지·차단 테스트 별도 필요.')
    except BaseException:
        shutil.copy2(exclusion_original,exclusion)
        if existed: shutil.copy2(original,cfg)
        else: cfg.unlink(missing_ok=True)
        if not was_enabled: run('a2dismod','security2',check=False)
        run('apache2ctl','configtest'); run('systemctl','reload','apache2'); print('WAF 설정 복원 시도 완료. 설치 패키지는 유지됨.'); raise
if __name__=='__main__': main()
