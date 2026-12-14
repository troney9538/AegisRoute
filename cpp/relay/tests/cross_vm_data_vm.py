#!/usr/bin/env python3
"""Administrative VM setup/verification. Application runtime is unprivileged."""
import hashlib, json, os, pathlib, pwd, re, socket, subprocess, sys, tarfile, time

assert os.geteuid() == 0
host = socket.gethostname().split('.')[0]
roles = {'aegisroute-client': ('client','aegis-client','10.51.0.10','10.51.0.1'),
         'aegisroute-destination': ('destination','aegis-destination','10.52.0.10','10.52.0.1')}
assert host in roles
role, account, address, server = roles[host]
user = pwd.getpwnam(account)
home = pathlib.Path('/var/lib') / account
receipt = pathlib.Path('/run/aegis-cross-vm-vm-'+role+'.json')
binary = '/usr/local/libexec/aegisroute/aegis-native-remote-data-peer-v1'

def run(args, **kw): return subprocess.run(args, check=True, **kw)
def routes(): return [subprocess.check_output(['ip', family, 'route', 'show', 'default'], text=True) for family in ['-4','-6']]

mode = sys.argv[1]
if mode == 'start':
    before = routes()
    if receipt.exists():
        old = json.loads(receipt.read_text())
        assert re.fullmatch(r'aegis-xvm-boundary-[a-f0-9]{12}',old['unit'])
        assert subprocess.run(['systemctl','is-active','--quiet',old['unit']]).returncode != 0, 'Previous VM window still active'
    archive = pathlib.Path('/home/troney/cross-vm-data-public.tar.gz')
    assert archive.is_file() and not archive.is_symlink() and archive.stat().st_size <= 16384
    with tarfile.open(archive,'r:gz') as tar:
        members = tar.getmembers()
        assert len(members)==3 and {m.name for m in members}=={'authority.pub','grant.pub','window.json'}
        assert all(m.isfile() and 0<m.size<=4096 for m in members)
        contents = {m.name:tar.extractfile(m).read() for m in members}
    meta = json.loads(contents['window.json'])
    tag = meta['tag']; assert re.fullmatch('[a-f0-9]{12}',tag)
    for key in ['authority','grant']:
        assert len(contents[key+'.pub'])==1984 and hashlib.sha256(contents[key+'.pub']).hexdigest()==meta[key+'_sha256']
    pin_dir = pathlib.Path('/etc/aegisroute/cross-vm-data')/tag
    pin_dir.mkdir(parents=True,mode=0o755,exist_ok=False)
    for name,body in contents.items():
        p=pin_dir/name;p.write_bytes(body);p.chmod(0o644)
    route=json.loads(subprocess.check_output(['ip','-j','route','get',server,'from',address],text=True))
    assert route[0]['dev']=='eth0','Lab traffic must use eth0'
    logs=pathlib.Path('/run')/('aegis-cross-vm-vm-'+role+'-'+tag);logs.mkdir(mode=0o700,exist_ok=False)
    log=logs/'boundary.log'
    rule=None;zone=None;unit='aegis-xvm-boundary-'+tag
    try:
        if subprocess.run(['systemctl','is-active','--quiet','firewalld']).returncode==0:
            zone=subprocess.check_output(['firewall-cmd','--get-zone-of-interface=eth0'],text=True).strip()
            if not zone or zone=='no zone':zone=subprocess.check_output(['firewall-cmd','--get-default-zone'],text=True).strip()
            candidate=f'rule family="ipv4" source address="{server}/32" destination address="{address}/32" port port="17443" protocol="tcp" accept'
            query=subprocess.run(['firewall-cmd','--zone='+zone,'--query-rich-rule='+candidate],capture_output=True)
            assert query.returncode in (0,1)
            if query.returncode==1:
                run(['firewall-cmd','--zone='+zone,'--add-rich-rule='+candidate,'--timeout=900']);rule=candidate
        data={'tag':tag,'unit':unit,'log':str(log),'pins':str(pin_dir),'routes':before,'zone':zone,'rule':rule,'role':role}
        receipt.write_text(json.dumps(data)+'\n');receipt.chmod(0o600)
        run(['systemd-run','--unit='+unit,'--property=User='+account,'--property=Group='+account,
            '--property=WorkingDirectory='+str(home),'--property=NoNewPrivileges=yes','--property=ProtectHome=yes',
            '--property=ProtectSystem=strict','--property=ReadWritePaths='+str(home)+' '+str(logs),'--property=UMask=0077',
            '--property=RuntimeMaxSec=900','--property=RemainAfterExit=yes',
            '--property=StandardOutput=append:'+str(log),'--property=StandardError=append:'+str(log),
            binary,'boundary',role,tag,str(pin_dir)])
        end=time.monotonic()+12
        while time.monotonic()<end:
            if log.exists() and 'BOUNDARY_LISTENER_READY' in log.read_text(errors='replace'):break
            time.sleep(.1)
        else:raise RuntimeError('VM boundary listener failed: '+(log.read_text(errors='replace') if log.exists() else 'no log'))
        pid=int(subprocess.check_output(['systemctl','show',unit,'-p','MainPID','--value'],text=True))
        assert pid>0
        status=pathlib.Path('/proc')/str(pid)/'status'
        uid_line=next(line for line in status.read_text().splitlines() if line.startswith('Uid:'))
        assert all(int(value)==user.pw_uid for value in uid_line.split()[1:])
        assert routes()==before
        print('VM_BOUNDARY_READY role='+role+' eth0='+address+' internet_defaults=unchanged',flush=True)
    except BaseException:
        subprocess.run(['systemctl','stop',unit],check=False)
        if rule:subprocess.run(['firewall-cmd','--zone='+zone,'--remove-rich-rule='+rule],check=False)
        raise
elif mode in ('verify-stop','stop'):
    if not receipt.exists():sys.exit(0 if mode=='stop' else 1)
    data=json.loads(receipt.read_text());assert re.fullmatch(r'aegis-xvm-boundary-[a-f0-9]{12}',data['unit'])
    try:
        if mode=='verify-stop':
            end=time.monotonic()+12
            while time.monotonic()<end:
                text=pathlib.Path(data['log']).read_text(errors='replace')
                if 'CROSS_VM_BOUNDARY_PAYLOAD_PASS' in text:break
                time.sleep(.2)
            assert text.count('CROSS_VM_BOUNDARY_PAYLOAD_PASS')==1 and 'CROSS_VM_DATA_FAILED' not in text,text
            assert routes()==data['routes'],'Internet default routes changed'
            import tempfile
            fd,evidence=tempfile.mkstemp(prefix='aegis-cross-vm-'+role+'-'+data['tag']+'-',suffix='.log',dir='/home/troney')
            with os.fdopen(fd,'w') as out:out.write(text)
            deployment=pwd.getpwnam('troney');os.chown(evidence,deployment.pw_uid,deployment.pw_gid)
            print(text,flush=True)
            print('VM_EVIDENCE='+evidence,flush=True)
            print('VM_EXACT_ONE_RECORD_AND_TERMINAL_RETIREMENT_PASS role='+role,flush=True)
    finally:
        subprocess.run(['systemctl','stop',data['unit']],check=False)
        if data['rule']:subprocess.run(['firewall-cmd','--zone='+data['zone'],'--remove-rich-rule='+data['rule']],check=False)
else:raise SystemExit('mode start|verify-stop|stop')
