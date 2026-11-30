#!/usr/bin/env python3
"""Conservative UFW audit and explicit cleanup of unused WEB rules."""
import argparse, subprocess, os, re, json, tempfile
from pathlib import Path

def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=60, env={**os.environ,'LC_ALL':'C'})

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--asset',required=True,choices=['web','db','ftps'])
    g=p.add_mutually_exclusive_group(required=True)
    for m in ('check','plan','apply'): g.add_argument('--'+m,action='store_true')
    p.add_argument('--confirm-backup',action='store_true')
    p.add_argument('--allow-web-demo',action='store_true')
    a=p.parse_args()
    if os.geteuid()!=0: p.error('sudo required')
    if a.apply and (a.asset!='web' or not a.confirm_backup or not a.allow_web_demo): p.error('현재 자동 변경은 승인된 WEB 규칙 정리만 지원')
    os.umask(0o077)
    root=Path(__file__).resolve().parent/'results'; root.mkdir(exist_ok=True)
    out=Path(tempfile.mkdtemp(prefix='firewall_'+a.asset+'_',dir=root))
    def collect(label):
        d={}
        for name,cmd in {'ufw':['ufw','status','numbered'],'defaults':['ufw','status','verbose'],'listeners':['ss','-H','-tuln'],'ipv4':['iptables','-S'],'ipv6':['ip6tables','-S']}.items():
            d[name]=run(*cmd); (out/(label+'_'+name+'.txt')).write_text(d[name])
        return d
    def plan(d):
        rules=[]
        if a.asset=='web' and 'Status: active' in d['ufw']:
            for line in d['ufw'].splitlines():
                m=re.fullmatch(r'\s*\[\s*(\d+)\]\s+(23/tcp|21/tcp|40000:40100/tcp)(?: \(v6\))?(?: on tailscale0)?\s+ALLOW IN\s+Anywhere(?: \(v6\))?\s*',line)
                if not m: continue
                port=m[2].split('/')[0]; lo,_,hi=port.partition(':')
                listening=any(int(lo)<=int(x)<=int(hi or lo) for x in re.findall(r':(\d+)\s',d['listeners']))
                if not listening: rules.append((int(m[1]),line.strip()))
        return rules
    before=collect('before'); rules=plan(before)
    print(before['ufw']); print(before['defaults'])
    print('자동 정리 후보:',rules)
    print('수동 검토: SSH 허용 IP, DNS/SMTP 접근, AWS SG, Tailscale ACL 및 서버별 정책')
    if '-A ts-input -i tailscale0 -j ACCEPT' in before['ipv4'] or '-A ts-input -i tailscale0 -j ACCEPT' in before['ipv6']:
        print('주의: Tailscale ACCEPT 규칙 존재; UFW만으로 내부망 차단 보장 불가')
    (out/'plan.json').write_text(json.dumps(rules,ensure_ascii=False,indent=2))
    print('결과:',out)
    if not a.apply or not rules: return
    def health():
        for s in ('ssh','apache2','tailscaled','postfix','bind9','rsyslog'): run('systemctl','is-active','--quiet',s)
        run('sshd','-t'); run('apache2ctl','configtest'); run('nc','-z','-w','5','***','3306')
    health()
    backup=out/'ufw-before.tar'; run('tar','-cpf',str(backup),'-C','/','etc/ufw','etc/default/ufw')
    (out/'iptables-before.txt').write_text(run('iptables-save')); (out/'ip6tables-before.txt').write_text(run('ip6tables-save'))
    if collect('preapply')['ufw']!=before['ufw']: raise RuntimeError('규칙 변경 감지: 다시 계획 실행')
    try:
        for _,line in sorted(rules,reverse=True):
            now=collect('current'); matches=[(n,l) for n,l in plan(now) if re.sub(r'^\[\s*\d+\]','',l)==re.sub(r'^\[\s*\d+\]','',line)]
            if len(matches)!=1: raise RuntimeError('규칙 변경 또는 리스너 감지')
            result=run('ufw','--force','delete',str(matches[0][0])); print(result)
            with (out/'actions.log').open('a') as f: f.write(line+'\n'+result+'\n')
            health()
        after=collect('after')
        if plan(after): raise RuntimeError('정리 후보 잔존')
    except BaseException:
        run('tar','-xpf',str(backup),'-C','/'); run('ufw','reload'); print('UFW 설정 복원 실행; 접속 재확인 필요'); raise
    print('정리 완료. 새 SSH 연결 및 웹 로그인 별도 검증 필요.')
if __name__=='__main__': main()
