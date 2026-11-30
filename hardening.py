#!/usr/bin/env python3
"""Explicit, asset-scoped hardening; no cloud credentials stored."""
import argparse, ipaddress, json, os, re, shutil, subprocess, tempfile
from pathlib import Path
from security import run, installed
IPS={'web':'***','db':'***','ftps':'***'}

def main():
    p=argparse.ArgumentParser(); p.add_argument('--asset',choices=IPS,required=True); p.add_argument('--config',default='hardening.json'); p.add_argument('--component',choices=['all','web','ssh','fail2ban','ftps','aws'],default='all'); g=p.add_mutually_exclusive_group(required=True)
    for x in ('plan','check','apply'): g.add_argument('--'+x,action='store_true')
    p.add_argument('--confirm-backup',action='store_true'); p.add_argument('--allow-web-demo',action='store_true'); p.add_argument('--confirm-key-login',action='store_true'); a=p.parse_args()
    if os.geteuid()!=0: p.error('sudo required')
    if a.apply and (not a.confirm_backup or (a.asset=='web' and not a.allow_web_demo)): p.error('backup approval required')
    if a.apply and a.component=='all': p.error('apply each component after reviewing plan and recovery')
    if IPS[a.asset] not in run('tailscale','ip','-4').stdout.split(): p.error('asset mismatch')
    c=json.loads(Path(a.config).read_text())[a.asset]; parts=([a.asset] if a.asset in ('web','ftps') else [])+['fail2ban','ssh','aws'] if a.component=='all' else [a.component]
    if any(x in ('web','ftps') and x!=a.asset for x in parts): p.error('component/asset mismatch')
    os.umask(0o077); root=Path(__file__).resolve().parent/'results'; root.mkdir(exist_ok=True); out=Path(tempfile.mkdtemp(prefix='hardening_'+a.asset+'_',dir=root)); print(out)
    for part in parts:
        print('COMPONENT',part)
        if part=='aws':
            print('MANUAL: AWS account owner must review SG rules; no cloud changes performed. SSH approved CIDRs only; WEB 80/443; FTPS 21 and 50000-50100 approved clients; DB no public 3306. Preserve Tailscale transport and other approved services.'); continue
        if part=='web':
            domain='***'; conf=Path('/etc/apache2/sites-available/allseer-hardening-redirect.conf'); php=Path('/etc/php/8.3/apache2/conf.d/99-allseer-session.ini')
            run('apache2ctl','-S'); run('curl','-fsSI','--max-time','15','https://'+domain+'/')
            if not a.apply: continue
            # Global rewrite applies before application routing, without replacing existing vhosts.
            conf=Path('/etc/apache2/conf-available/allseer-hardening.conf')
            changes={conf:'RewriteEngine On\nRewriteCond %{HTTPS} !=on\nRewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/\nRewriteRule ^ https://'+domain+'%{REQUEST_URI} [R=301,L,NE]\n',php:'session.cookie_secure=1\nsession.cookie_httponly=1\nsession.cookie_samesite=Strict\n'}
            # Main-server rewrite inheritance is not guaranteed: use explicit vhost inclusion instead.
            vhost=c.get('http_vhost');
            if not vhost: raise RuntimeError('http_vhost required: exact active port 80 vhost file')
            v=Path(vhost).resolve(); s=v.read_text(); matches=list(re.finditer(r'(?im)^\s*<VirtualHost\s+[^>]*:80\s*>\s*$',s));
            if len(matches)!=1: raise RuntimeError('ambiguous HTTP vhost')
            marker='# ALLSEER HTTPS REDIRECT'; snippet='\n'+marker+'\nRewriteEngine On\nRewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/\nRewriteRule ^ https://'+domain+'%{REQUEST_URI} [R=301,L,NE]\n'
            changes={v:s if marker in s else s[:matches[0].end()]+snippet+s[matches[0].end():],php:changes[php]}
            run('apache2ctl','-M');
            if 'rewrite_module' not in run('apache2ctl','-M').stdout: raise RuntimeError('enable rewrite module first')
            def validate():
                run('apache2ctl','configtest'); run('systemctl','reload','apache2'); r=run('curl','-sSI','--max-time','15','http://'+domain+'/').stdout
                if not re.search(r'(?im)^location: https://'+re.escape(domain)+r'/',r): raise RuntimeError('redirect not verified')
                r=run('curl','-fsSI','--max-time','15','https://'+domain+'/').stdout
                if not re.search(r'(?im)^set-cookie: PHPSESSID=.*;\s*secure(?:;|\s*$)',r): raise RuntimeError('Secure cookie not verified')
            transaction(changes,out,part,validate,lambda:run('systemctl','reload','apache2',check=False))
        elif part=='ftps':
            v=Path('/etc/vsftpd.conf'); cert=c.get('tls_cert'); key=c.get('tls_key'); print('TLS cert/key:',cert,key)
            if not a.apply: continue
            if not cert or not key or not Path(cert).is_file() or not Path(key).is_file(): raise RuntimeError('existing certificate and key required')
            run('openssl','x509','-in',cert,'-noout','-checkend','0')
            opts={'ssl_enable':'YES','force_local_logins_ssl':'YES','force_local_data_ssl':'YES','allow_anon_ssl':'NO','rsa_cert_file':cert,'rsa_private_key_file':key}
            if any('\n' in x or '\r' in x for x in opts.values()): raise RuntimeError('invalid config')
            s=v.read_text(); s='\n'.join(line for line in s.splitlines() if not any(re.match(r'^\s*'+k+r'\s*=',line) for k in opts))+'\n'+'\n'.join(k+'='+x for k,x in opts.items())+'\n'
            def validate():
                run('systemctl','restart','vsftpd'); run('systemctl','is-active','--quiet','vsftpd'); r=subprocess.run(['openssl','s_client','-starttls','ftp','-connect','127.0.0.1:21','-brief'],input='',text=True,capture_output=True,timeout=15)
                if r.returncode or 'CONNECTION ESTABLISHED' not in r.stderr: raise RuntimeError('FTPS handshake failed')
            transaction({v:s},out,part,validate,lambda:run('systemctl','restart','vsftpd',check=False))
        elif part=='fail2ban':
            print('sshd jail: 5 failures / 10 min / 1 hour ban; systemd backend')
            v=Path('/etc/fail2ban/jail.d/99-allseer.local')
            s='[sshd]\nenabled = true\nbackend = systemd\nmaxretry = 5\nfindtime = 600\nbantime = 3600\nbanaction = nftables-multiport\n'
            changes={v:s}; jails=['sshd']
            if a.asset=='web':
                print('WEB: POST /auth/login 401; 10 failures / 10 min / 1 hour ban')
                log=Path('/var/log/apache2/access.log')
                f=Path('/etc/fail2ban/filter.d/allseer-web-login.conf')
                regex=r'^<HOST> \S+ \S+\s+(?:\[[^\]]*\]\s*)?"POST /auth/login HTTP/[0-9.]+" 401\s'
                changes[f]='[Definition]\nfailregex = '+regex+'\nignoreregex =\n'
                changes[v]+='\n[allseer-web-login]\nenabled = true\nfilter = allseer-web-login\nbackend = polling\nlogpath = /var/log/apache2/access.log\nport = http,https\nmaxretry = 10\nfindtime = 600\nbantime = 3600\nbanaction = nftables-multiport\n'
                jails.append('allseer-web-login')
            elif a.asset=='ftps':
                print('FTPS: vsftpd syslog/journal filter; owner must verify real failed-login match before activation')
                changes[v]+='\n[vsftpd]\nenabled = false\nbackend = systemd\nport = ftp\nmaxretry = 5\nfindtime = 600\nbantime = 3600\nbanaction = nftables-multiport\n'
            else:
                print('DB: MariaDB authentication log review only; no database IP ban')
                run('journalctl','-u','mariadb','--since','24 hours ago','--no-pager','-g','Access denied',check=False)
            if not a.apply: continue
            if a.asset=='web' and not log.is_file(): raise RuntimeError('Apache access log missing')
            if not installed('fail2ban'): run('apt-get','install','-y','fail2ban','python3-systemd')
            if not shutil.which('nft'): raise RuntimeError('nft required')
            def validate():
                if a.asset=='web':
                    r=run('fail2ban-regex',str(log),str(f)).stdout
                    m=re.search(r'Failregex:\s*(\d+) total',r)
                    if not m or int(m.group(1))<1: raise RuntimeError('No verified WEB login failure match')
                run('fail2ban-client','-t'); run('systemctl','enable','--now','fail2ban'); run('systemctl','restart','fail2ban')
                import time
                deadline = time.monotonic() + 45
                while True:
                    ready = subprocess.run(['fail2ban-client','ping'], capture_output=True, text=True, timeout=5)
                    if ready.returncode == 0:
                        checks = [subprocess.run(['fail2ban-client','status',jail], capture_output=True, text=True, timeout=5) for jail in jails]
                        if all(r.returncode == 0 for r in checks):
                            for r in checks: print(r.stdout)
                            break
                    if time.monotonic() >= deadline:
                        run('journalctl','-u','fail2ban','-n','40','--no-pager',check=False)
                        raise RuntimeError('Fail2ban or required jails not ready within 45 seconds')
                    time.sleep(1)
            transaction(changes,out,part,validate,lambda:run('systemctl','restart','fail2ban',check=False))
        elif part=='ssh':
            run('sshd','-T'); print('Approved SSH source CIDRs:',c.get('ssh_sources',[]))
            if not a.apply: continue
            if not a.confirm_key_login: raise RuntimeError('test a second key-only SSH connection and confirm first')
            nets=[ipaddress.ip_network(x,strict=False) for x in c.get('ssh_sources',[])]; peer=os.environ.get('SSH_CONNECTION','').split()
            if not nets or not peer or not any(ipaddress.ip_address(peer[0]) in n for n in nets): raise RuntimeError('current SSH source not approved or SSH_CONNECTION missing')
            if any(n.prefixlen==0 for n in nets): raise RuntimeError('unrestricted source')
            v=Path('/etc/ssh/sshd_config.d/00-allseer.conf'); main=Path('/etc/ssh/sshd_config'); s='PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthenticationMethods publickey\n'
            # DenyUsers source restriction via negated AllowUsers is error-prone; use nft source ACL separately.
            # Preserve existing SSH daemon access rules; enforce source allowlist with a dedicated table.
            if not shutil.which('nft'): raise RuntimeError('nft required')
            rules='table inet allseer_ssh {\n chain input {\n type filter hook input priority -21; policy accept;\n iifname "lo" accept\n'
            for n in nets: rules+=f' {"ip" if n.version==4 else "ip6"} saddr {n} tcp dport 22 accept\n'
            rules+=' tcp dport 22 counter drop\n }\n}\n'
            old=subprocess.run(['nft','list','table','inet','allseer_ssh'],capture_output=True,text=True); prev=old.stdout if old.returncode==0 else ''
            if old.returncode and 'No such file or directory' not in old.stderr: raise RuntimeError(old.stderr)
            candidate=out/'ssh.nft'; candidate.write_text(('delete table inet allseer_ssh\n' if prev else '')+rules); run('nft','-c','-f',str(candidate))
            unit=Path('/etc/systemd/system/allseer-ssh.service'); cfg=Path('/etc/allseer/ssh.nft'); cfg.parent.mkdir(exist_ok=True)
            unittext='[Unit]\nAfter=network-online.target ufw.service tailscaled.service\n[Service]\nType=oneshot\nExecStartPre=-/usr/sbin/nft delete table inet allseer_ssh\nExecStart=/usr/sbin/nft -f /etc/allseer/ssh.nft\nExecStop=-/usr/sbin/nft delete table inet allseer_ssh\nRemainAfterExit=yes\n[Install]\nWantedBy=multi-user.target\n'
            # Do not replace an existing managed SSH ACL automatically.
            if prev or unit.exists(): raise RuntimeError('existing SSH ACL: review before reapply')
            def validate():
                run('sshd','-t'); effective=run('sshd','-T').stdout
                for line in ('passwordauthentication no','kbdinteractiveauthentication no','authenticationmethods publickey'):
                    if line not in effective.splitlines(): raise RuntimeError('effective SSH policy mismatch: '+line)
                run('systemctl','reload','ssh'); run('systemctl','daemon-reload'); run('systemctl','enable','--now','allseer-ssh'); run('nft','list','table','inet','allseer_ssh')
            def rollback():
                run('systemctl','disable','--now','allseer-ssh',check=False); run('nft','delete','table','inet','allseer_ssh',check=False); run('systemctl','daemon-reload',check=False); run('systemctl','reload','ssh',check=False)
            transaction({v:s,cfg:rules,unit:unittext},out,part,validate,rollback)
        print(part,'applied; functional verification required' if a.apply else 'read-only')

def transaction(changes,out,label,validate,rollback):
    backups={}
    for i,p in enumerate(changes):
        if p.exists():
            b=out/f'{label}-{i}.bak'; shutil.copy2(p,b); backups[p]=b
    (out/f'{label}-paths.json').write_text(json.dumps({str(p):str(backups[p]) if p in backups else None for p in changes},indent=2))
    try:
        for p,s in changes.items(): p.write_text(s)
        validate()
    except BaseException:
        for p in changes:
            if p in backups: shutil.copy2(backups[p],p)
            else: p.unlink(missing_ok=True)
        rollback(); raise
if __name__=='__main__': main()
