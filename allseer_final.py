#!/usr/bin/env python3
"""Asset-scoped orchestration; stop on failure, retain evidence."""
import argparse, os, sys, subprocess, json, tempfile, ipaddress, re
from pathlib import Path
from datetime import datetime
import allseer_v8 as core
BASE=Path(__file__).resolve().parent
IPS={'web':'***','db':'***','ftps':'***'}
def command(asset, mode, module=None, component=None, extra=()):
    return [sys.executable,str(BASE/'allseer_v8.py'),'--asset',asset,'--'+mode]+(['--'+module] if module else [])+(['--component',component] if component else [])+list(extra)
def stages(asset, mode, flags, ssh, waf):
    result=[('kisa',command(asset,mode,extra=flags))]
    if asset=='web':
        result += [('ufw',command(asset,mode,'firewall',extra=flags[:2])),('waf',command(asset,mode,'security','waf',flags[:2]+['--waf-mode',waf]+(['--confirm-waf-tested'] if waf=='On' else []))),('ips',command(asset,mode,'security','ips',flags[:2]))]
    result += [('internal',command(asset,mode,'security','internal',flags[:2]))]
    if asset in ('web','ftps'): result += [(asset+'_hardening',command(asset,mode,'hardening',asset,flags[:2]))]
    result += [('fail2ban',command(asset,mode,'hardening','fail2ban',flags[:2]))]
    if ssh: result += [('ssh',command(asset,mode,'hardening','ssh',flags[:2]+['--confirm-key-login']))]
    return result

def main():
    p=argparse.ArgumentParser(); p.add_argument('--asset',choices=IPS,required=True); g=p.add_mutually_exclusive_group(required=True)
    for m in ('check','plan','apply'): g.add_argument('--'+m,action='store_true')
    for x in ('confirm-backup','allow-web-demo','confirm-key-login','confirm-waf-tested','skip-ssh','approve-cron-config','approve-web-mail-dns'): p.add_argument('--'+x,action='store_true')
    p.add_argument('--su-users'); a=p.parse_args(); mode='apply' if a.apply else 'plan' if a.plan else 'check'
    if os.geteuid()!=0: p.error('sudo required')
    os.chdir(BASE); os.umask(0o077)
    if IPS[a.asset] not in subprocess.check_output(['tailscale','ip','-4'],text=True).split(): p.error('asset mismatch')
    cfg=json.loads((BASE/'hardening.json').read_text())[a.asset]; nets=cfg.get('ssh_sources',[])
    if a.apply:
        if not a.confirm_backup or (a.asset=='web' and not a.allow_web_demo): p.error('backup approval required')
        if not a.skip_ssh:
            peer=os.environ.get('SSH_CONNECTION','').split()
            if not a.confirm_key_login or not peer or not any(ipaddress.ip_address(peer[0]) in ipaddress.ip_network(n) for n in nets): p.error('approved current SSH source and second key login required; or --skip-ssh')
            if Path('/etc/systemd/system/allseer-ssh.service').exists() or subprocess.run(['nft','list','table','inet','allseer_ssh'],capture_output=True).returncode==0: p.error('existing SSH ACL: review and use --skip-ssh')
        if a.asset=='web':
            if not a.confirm_waf_tested: p.error('WEB apply requires prior WAF test approval; use individual DetectionOnly setup first')
            log=Path('/var/log/apache2/access.log')
            if not log.exists() or not re.search(r'"POST /auth/login HTTP/[0-9.]+" 401\s',log.read_text(errors='replace')): p.error('one real failed test login must exist in current Apache access.log')
    flags=['--confirm-backup','--allow-web-demo'] if a.apply else []
    if a.su_users: flags+=['--su-users',a.su_users]
    if a.approve_cron_config: flags+=['--approve-cron-config']
    if a.approve_web_mail_dns: flags+=['--approve-web-mail-dns']
    # Only KISA receives su-users; security flags must not accidentally include it in read-only mode.
    root=BASE/'results'; root.mkdir(exist_ok=True); out=Path(tempfile.mkdtemp(prefix='final_'+a.asset+'_',dir=root)); print('FINAL:',out,flush=True)
    report={'asset':a.asset,'mode':mode,'stages':[], 'manual':['AWS security group','central log actual receipt','functional login/file transfer and ban tests','reboot verification']}
    if a.skip_ssh: report['manual'].append('SSH ACL skipped by operator')
    if a.asset=='ftps': report['manual'].append('vsftpd jail disabled pending real log verification')
    if a.asset=='db': report['manual'].append('MariaDB auth journal review only; no automatic ban')
    if a.asset=='web' and not a.confirm_waf_tested: report['manual'].append('WAF DetectionOnly; blocking requires approved test')
    def save(): (out/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
    def step(name,cmd):
        print('STAGE:',name,flush=True); record={'stage':name,'status':'running','log':name+'.log'}; report['stages'].append(record); save()
        with (out/record['log']).open('w') as f:
            r=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT)
        record['status']='ok' if r.returncode==0 else 'failed'; record['exit_code']=r.returncode; save()
        if r.returncode: raise RuntimeError(f'{name} failed: {out/record["log"]}')
    try:
        if a.apply:
            core.health(a.asset); step('etc_backup',['tar','--acls','--xattrs','-cpf',str(out/'etc-before.tar'),'-C','/','etc'])
            core.diagnose(a.asset,out/'before')
        for name,cmd in stages(a.asset,mode,flags if a.apply else [],not a.skip_ssh,'On' if a.confirm_waf_tested else 'DetectionOnly'):
            if name=='kisa' and not a.apply:
                if a.su_users: cmd+=['--su-users',a.su_users]
                if a.approve_cron_config: cmd+=['--approve-cron-config']
                if a.approve_web_mail_dns: cmd+=['--approve-web-mail-dns']
            step(name,cmd)
            if a.apply: core.health(a.asset)
        if a.apply:
            if a.asset=='web':
                step('https',['curl','-fsS','--max-time','15','-o','/dev/null','https://***/']); step('db_tcp',['nc','-z','-w','5',IPS['db'],'3306']); step('log_tcp',['nc','-z','-w','5','***','6514'])
            core.diagnose(a.asset,out/'after')
            step('comparison',[sys.executable,str(BASE/'score_risk.py'),'--compare',str(out/'before'/'diagnosis.csv'),str(out/'after'/'diagnosis.csv'),'--asset',a.asset,'--json-out',str(out/'comparison.json')])
        report['status']='completed_with_manual_checks'; save()
    except BaseException as e:
        report['status']='stopped'; report['error']=str(e); save(); print('STOP:',e,'Prior successful changes retained; inspect module backups.',file=sys.stderr); return 1
    print('Completed:',out/'report.json'); return 0
if __name__=='__main__': sys.exit(main())
