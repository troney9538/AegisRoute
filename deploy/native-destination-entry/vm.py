#!/usr/bin/env python3
"""Install the persistent service-owned boundary readiness endpoint, payload off."""
import hashlib,json,os,re,pathlib,pwd,shutil,socket,subprocess,sys,tarfile,tempfile,time
assert os.geteuid()==0
host=socket.gethostname().split('.')[0]
roles={'aegisroute-client':('client','edge','aegis-client','10.51.0.10','10.51.0.1','native-edge-v1'),
       'aegisroute-destination':('destination','exit','aegis-destination','10.52.0.10','10.52.0.1','native-exit-v1')}
assert host in roles
role,boundary,account,address,server,instance=roles[host]
user=pwd.getpwnam(account);mode=sys.argv[1]
root=pathlib.Path('/etc/aegisroute/native-boundary');receipt=root/'receipt.json'
unit='aegis-native-boundary.service'
def run(args,**kw):return subprocess.run(list(map(str,args)),check=True,**kw)
def out(*args):return subprocess.check_output(list(map(str,args)),text=True)

def firewall_zone(interface):
    result=subprocess.run(['firewall-cmd','--get-zone-of-interface='+interface],capture_output=True,text=True)
    answer=result.stdout.strip();diagnostic=result.stderr.strip()
    if result.returncode==0 and answer and answer!='no zone':zone=answer
    elif (result.returncode==2 and ((answer=='no zone' and not diagnostic) or (diagnostic=='no zone' and not answer))) or (result.returncode==0 and answer in ('','no zone')):
        zone=out('firewall-cmd','--get-default-zone').strip()
    else:raise RuntimeError('Firewall zone query failed: interface='+interface+' exit='+str(result.returncode)+' '+result.stderr.strip())
    assert re.fullmatch(r'[A-Za-z0-9_-]+',zone),'Invalid firewall zone'
    print('FIREWALL_ZONE interface='+interface+' zone='+zone,flush=True)
    return zone
def directory(path):
    if path.exists():
        st=path.lstat();assert not path.is_symlink() and st.st_uid==0 and not st.st_mode&0o022
    else:directory(path.parent);path.mkdir(mode=0o755);path.chmod(0o755)
def file(path,body,permissions=0o644,identical=False):
    directory(path.parent)
    if path.exists():
        assert not path.is_symlink() and path.stat().st_uid==0 and not path.stat().st_mode&0o022
        assert not identical or path.read_bytes()==body,'Existing public pin differs: '+str(path)
        if identical:return
    fd,temp=tempfile.mkstemp(prefix='.native-',dir=path.parent)
    with os.fdopen(fd,'wb') as f:f.write(body)
    os.chmod(temp,permissions);os.replace(temp,path)
def defaults():
    rows=[]
    for family in ['-4','-6']:
        for row in json.loads(out('ip','-j',family,'route','show','default')):
            rows.append((family,{k:row.get(k) for k in ['dst','gateway','dev','metric','protocol','table','prefsrc']}))
    return json.dumps(rows,sort_keys=True)
def wait_application():
    expected='/usr/local/libexec/aegisroute/aegis-native-boundary-service-v1'
    end=time.monotonic()+8;last='not started'
    while time.monotonic()<end:
        pid=int(out('systemctl','show',unit,'-p','MainPID','--value'))
        try:
            process=pathlib.Path('/proc')/str(pid)
            fields={line.split(':',1)[0]:line.split(':',1)[1].strip() for line in (process/'status').read_text().splitlines() if ':' in line}
            executable=os.readlink(process/'exe')
            last=f"pid={pid} executable={executable} uid={fields.get('Uid')} gid={fields.get('Gid')}"
            if executable==expected and all(int(v)==user.pw_uid for v in fields['Uid'].split()) and all(int(v)==user.pw_gid for v in fields['Gid'].split()):
                assert int(out('systemctl','show',unit,'-p','MainPID','--value'))==pid
                print('VERIFIED APPLICATION '+last,flush=True);return
        except (FileNotFoundError,ProcessLookupError,PermissionError):pass
        time.sleep(.1)
    raise RuntimeError('Application UID/executable startup check failed: '+last)

if mode=='prepare':
    prior=None
    if receipt.exists():
        st=receipt.lstat();assert not receipt.is_symlink() and st.st_uid==0 and st.st_mode&0o777==0o600
        prior=json.loads(receipt.read_text())
        assert prior['unit']==unit and prior['role']==role and prior['defaults']==defaults(),'Prior deployment differs'
        assert subprocess.run(['systemctl','is-active','--quiet',unit]).returncode!=0,'Existing active boundary requires inspection'
        assert subprocess.run(['systemctl','is-enabled','--quiet',unit]).returncode!=0,'Existing enabled boundary requires inspection'
        print('RESUMING STOPPED BOUNDARY PREPARATION; existing artifacts must match bundle',flush=True)
    else:assert not pathlib.Path('/etc/systemd/system/'+unit).exists(),'Existing boundary unit requires inspection'
    archive=pathlib.Path('/home/troney/aegis-native-mesh-vm-bundle.tar.gz')
    assert archive.is_file() and not archive.is_symlink() and archive.stat().st_size<64*1024*1024
    with tarfile.open(archive,'r:gz') as tar:
        entries=tar.getmembers();assert len(entries)==6
        assert {e.name for e in entries}=={'boundary-service','path-probe','authority.pub','allocation.pub','grant.pub','metadata.json'}
        assert all(e.isfile() and 0<e.size<32*1024*1024 for e in entries)
        body={e.name:tar.extractfile(e).read() for e in entries}
    meta=json.loads(body['metadata.json'])
    for name,digest in meta['files'].items():assert hashlib.sha256(body[name]).hexdigest()==digest
    assert hashlib.sha256(pathlib.Path('/etc/aegisroute/peers/'+host+'.pub').read_bytes()).hexdigest()==meta['peer_hashes'][role]
    for identity,digest in meta['relay_hashes'].items():
        assert hashlib.sha256(pathlib.Path('/etc/aegisroute/native-relays/'+identity+'.pub').read_bytes()).hexdigest()==digest
    for key,target in [('authority','/etc/aegisroute/native-trust/authority.pub'),('allocation','/etc/aegisroute/native-issuers/allocation.pub'),('grant','/etc/aegisroute/native-issuers/grant.pub')]:
        assert len(body[key+'.pub'])==1984
        file(pathlib.Path(target),body[key+'.pub'],identical=True)
    for name in ['boundary-service','path-probe']:
        target=pathlib.Path('/usr/local/libexec/aegisroute/aegis-native-'+name+'-v1')
        if target.exists():
            assert prior is not None,'Existing native binary requires inspection: '+str(target)
            file(target,body[name],0o755,identical=True)
            assert target.stat().st_mode&0o777==0o755
        else:file(target,body[name],0o755)
        linked=out('ldd','-r',target);assert 'not found' not in linked and 'undefined symbol' not in linked,linked
    before=defaults()
    route=json.loads(out('ip','-j','route','get',server,'from',address));assert route[0]['dev']=='eth0'
    fields={'version':'1','mode':'readiness-only-v1','account':account,'role':boundary,'identity':host,'instance':instance,
        'private':'/var/lib/'+account+'/identity/identity.private','public':'/etc/aegisroute/peers/'+host+'.pub','listen':address+':17443'}
    config=root/'service.conf';profile=''.join(k+'='+v+'\n' for k,v in fields.items()).encode()
    if prior is not None:assert config.read_bytes()==profile and prior['entries']==meta['entries'],'Prior profile or entry map differs'
    file(config,profile,identical=True)
    unit_text='[Unit]\nDescription=AegisRoute native boundary readiness\nAfter=network-online.target\nWants=network-online.target\n[Service]\n'
    unit_text+='Type=exec\nUser='+account+'\nGroup='+str(user.pw_gid)+'\nWorkingDirectory=/var/lib/'+account+'\n'
    unit_text+='ExecStart=/usr/local/libexec/aegisroute/aegis-native-boundary-service-v1 '+str(config)+'\n'
    unit_text+='NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nUMask=0077\nRestart=on-failure\nRestartSec=3\n[Install]\nWantedBy=multi-user.target\n'
    unit_path=pathlib.Path('/etc/systemd/system')/unit
    if prior is not None:
        st=unit_path.lstat();assert not unit_path.is_symlink() and st.st_uid==0 and not st.st_mode&0o022
        assert unit_path.read_text() in [unit_text,unit_text.replace('Type=exec\n','')],'Unexpected prior unit contents'
    file(unit_path,unit_text.encode())
    added=[]
    try:
        if subprocess.run(['systemctl','is-active','--quiet','firewalld']).returncode==0:
            zone=firewall_zone('eth0')
            rule=f'rule family="ipv4" source address="{server}/32" destination address="{address}/32" port port="17443" protocol="tcp" accept'
            for permanent in [False,True]:
                args=['firewall-cmd']+(['--permanent'] if permanent else [])+['--zone='+zone]
                query=subprocess.run(args+['--query-rich-rule='+rule],capture_output=True);assert query.returncode in [0,1]
                if query.returncode==1:run(args+['--add-rich-rule='+rule]);added.append({'zone':zone,'rule':rule,'permanent':permanent})
        data={'unit':unit,'rules':added,'defaults':before,'entries':meta['entries'],'role':role}
        file(receipt,(json.dumps(data)+'\n').encode(),0o600)
        run(['systemctl','daemon-reload']);run(['systemctl','start',unit])
        wait_application()
        assert defaults()==before
        print('NATIVE_BOUNDARY_SERVICE_STARTED role='+boundary+' uid='+str(user.pw_uid)+' payload_enabled=0')
    except BaseException:
        subprocess.run(['journalctl','-u',unit,'-n','30','--no-pager'],check=False)
        subprocess.run(['systemctl','stop',unit],check=False)
        for entry in reversed(added):subprocess.run(['firewall-cmd']+(['--permanent'] if entry['permanent'] else [])+['--zone='+entry['zone'],'--remove-rich-rule='+entry['rule']],check=False)
        raise
elif mode=='entry-probe':
    assert role=='client';data=json.loads(receipt.read_text());proofs=[]
    for entry in data['entries']:
        command=['/usr/local/libexec/aegisroute/aegis-native-path-probe-v1','relay',entry['relay_id'],entry['instance'],
            '/etc/aegisroute/native-relays/'+entry['relay_id']+'.pub','10.51.0.1:'+str(entry['port']),address]
        value=subprocess.check_output(command,text=True,cwd='/tmp',user=user.pw_uid,group=user.pw_gid,extra_groups=[])
        print(value,flush=True);proofs.append(value.strip())
        command[1]='deny';value=subprocess.check_output(command,text=True,cwd='/tmp',user=user.pw_uid,group=user.pw_gid,extra_groups=[])
        print(value,flush=True);proofs.append(value.strip())
    assert defaults()==data['defaults']
    result={'status':'ENTRY_PROOFS_AND_DENIAL_PASS','proofs':proofs,'eth0_verified':True,'internet_defaults_unchanged':True}
    fd,temp=tempfile.mkstemp(prefix='aegis-native-entry-',dir='/home/troney')
    with os.fdopen(fd,'w') as f:json.dump(result,f,indent=2)
    deployment=pwd.getpwnam('troney');os.chown(temp,deployment.pw_uid,deployment.pw_gid);os.chmod(temp,0o600)
    os.replace(temp,'/home/troney/aegis-native-entry-result.json')
elif mode=='enable':
    data=json.loads(receipt.read_text());assert defaults()==data['defaults']
    run(['systemctl','is-active','--quiet',unit]);run(['systemctl','enable',unit])
    print('NATIVE_BOUNDARY_SERVICE_ENABLED role='+boundary+' payload_enabled=0')
elif mode=='rollback':
    if not receipt.exists():sys.exit(0)
    data=json.loads(receipt.read_text());assert data['unit']==unit
    subprocess.run(['systemctl','disable','--now',unit],check=False)
    for entry in reversed(data['rules']):subprocess.run(['firewall-cmd']+(['--permanent'] if entry['permanent'] else [])+
        ['--zone='+entry['zone'],'--remove-rich-rule='+entry['rule']],check=False)
else:raise SystemExit('mode prepare|entry-probe|enable|rollback')
