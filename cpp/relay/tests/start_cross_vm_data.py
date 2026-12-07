#!/usr/bin/env python3
"""Root provisioning only; actual runtime uses UID 10001."""
import hashlib,json,os,pathlib,re,secrets,shutil,socket,sqlite3,subprocess,sys,tempfile,time
assert os.geteuid()==0 and socket.gethostname().split('.')[0]=='aegisroute-server'
repo,build,export,manager=map(pathlib.Path,sys.argv[1:])
os.umask(0o077)
root=pathlib.Path(tempfile.mkdtemp(prefix='aegis-cross-vm-data.',dir='/run'));os.chmod(root,0o755)
state=root/'state';state.mkdir(mode=0o700);os.chown(state,10001,10001)
private=root/'private';private.mkdir(mode=0o700);os.chown(private,10001,10001)
trust=state/'trust';trust.mkdir(mode=0o700);os.chown(trust,10001,10001)
def sql(path,name):
    match=re.search(r'\b'+name+r'\s*\[?\]?\s*=\s*R"SQL\((.*?)\)SQL"',path.read_text(),re.S)
    assert match,name
    return match.group(1)
headers=repo/'cpp/persistence/include/aegis/persistence'
v1=sql(headers/'replay_schema.hpp','replay_schema_v1')
v3=v1+sql(headers/'replay_schema_v2.hpp','replay_schema_v2_migration')+sql(headers/'replay_schema_v3.hpp','replay_schema_v3_migration')
inventory=sql(headers/'sqlite_relay_inventory_store.hpp','relay_inventory_schema')
replay=sql(repo/'cpp/controller/src/native_credential_issuer.hpp','native_issuer_replay_schema')
for name,schema,version in [('operational.db',v1,1),('inventory.db',inventory,0),('policy-inventory.db',inventory,0),
    ('health.db',v3,3),('policy-health.db',v3,3),('issuer-trust.db',replay,0)]:
    path=state/name
    with sqlite3.connect(path) as db:db.executescript(schema);db.execute('PRAGMA user_version='+str(version))
    os.chown(path,10001,10001);os.chmod(path,0o600)
for origin,name in [(build/'cpp/controller/aegis-controller','controller'),(build/'cpp/policy/aegis-policy','policy'),
    (build/'cpp/controller/aegis-native-remote-data-fixture','publisher'),(manager,'manager.py'),(build/'cpp/relay/aegis-native-remote-data-worker','worker')]:
    shutil.copyfile(origin,root/name);os.chmod(root/name,0o755 if name!='manager.py' else 0o644)
(root/'storage.conf').write_text('database_owner_uid=10001\n');os.chmod(root/'storage.conf',0o644)
suffix=secrets.token_hex(6);units=[];rules=[]
public_trust=root/'trust';public_trust.mkdir(mode=0o755);os.chmod(public_trust,0o755);os.chown(public_trust,10001,10001)
relay_user=__import__('pwd').getpwnam('aegis-relay')
relay_root=root/'relay';relay_root.mkdir(mode=0o755);os.chmod(relay_root,0o755)
event_logs=root/'relay-events';event_logs.mkdir(mode=0o700)
inventory_rows=json.loads(pathlib.Path('/etc/aegisroute/native-relays/inventory.json').read_text())['relays']
relay_ids=['A1-STAGED','B1-STAGED','C1','D1']
selected=[next(r for r in inventory_rows if r['relay_id']==identity) for identity in relay_ids]
allocation_header=headers/'allocation_replay_schema.hpp'
allocation_sql=sql(allocation_header,'allocation_replay_schema')
allocation_text=allocation_header.read_text()
application=int(re.search(r'allocation_application_id\s*=\s*(0x[0-9A-Fa-f]+|\d+)',allocation_text).group(1),0)
version=int(re.search(r'allocation_schema_version\s*=\s*(\d+)',allocation_text).group(1))
(root/'relay-storage.conf').write_text('database_owner_uid='+str(relay_user.pw_uid)+'\n');os.chmod(root/'relay-storage.conf',0o644)
for row in selected:
    directory=relay_root/row['relay_id'];directory.mkdir(mode=0o700);os.chown(directory,relay_user.pw_uid,relay_user.pw_gid)
    for name in ['allocation.db','trust.db']:
        path=directory/name
        with sqlite3.connect(path) as db:
            if name=='allocation.db':
                db.executescript(allocation_sql);db.execute('PRAGMA user_version='+str(version));db.execute('PRAGMA application_id='+str(application))
            else:
                db.executescript("CREATE TABLE native_trust_sequence(id INTEGER PRIMARY KEY CHECK(id=1),sequence BLOB NOT NULL CHECK(typeof(sequence)='blob' AND length(sequence)=8));CREATE TABLE native_trust_identity(id INTEGER PRIMARY KEY CHECK(id=1),relay_id TEXT NOT NULL,instance_id TEXT NOT NULL);")
                db.execute('INSERT INTO native_trust_identity VALUES(1,?,?)',(row['relay_id'],row['instance_id']))
        os.chown(path,relay_user.pw_uid,relay_user.pw_gid);os.chmod(path,0o600)

def unit(name,args,user="aegis-control",log=None):
    name='aegis-xvm-'+name+'-'+suffix;units.append(name)
    subprocess.run(['systemd-run','--collect','--unit='+name,'--property=User='+user,'--property=Group='+user,
        '--property=WorkingDirectory=/tmp','--property=NoNewPrivileges=yes','--property=ProtectHome=yes',
        '--property=ProtectSystem=strict','--property=ReadWritePaths='+str(root),'--property=UMask=0077',
        '--property=RuntimeMaxSec=900','--property=TimeoutStopSec=15',*(['--property=StandardOutput=append:'+str(log),'--property=StandardError=append:'+str(log)] if log else []),*map(str,args)],check=True)
def wait(path,seconds=20):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if path.exists():return
        time.sleep(.1)
    raise RuntimeError('Readiness timeout '+str(path))
try:
    unit('publisher',[root/'publisher',state]);wait(state/'round')
    for name in ['authority.pub','directory.pub']:
        shutil.copyfile(state/name,root/name);os.chmod(root/name,0o644)
    active=subprocess.run(['systemctl','is-active','--quiet','firewalld']).returncode==0
    for interface,source,target in [('eth1','10.51.0.10','10.51.0.1'),('eth2','10.52.0.10','10.52.0.1')]:
        rows=json.loads(subprocess.check_output(['ip','-j','-4','addr','show','dev',interface],text=True))
        assert any(a.get('local')==target for row in rows for a in row['addr_info']),'Lab interface mismatch'
        if active:
            zone=subprocess.check_output(['firewall-cmd','--get-zone-of-interface='+interface],text=True).strip()
            if not zone or zone=='no zone':zone=subprocess.check_output(['firewall-cmd','--get-default-zone'],text=True).strip()
            rule=f'rule family="ipv4" source address="{source}/32" destination address="{target}/32" port port="17203" protocol="tcp" accept'
            query=subprocess.run(['firewall-cmd','--zone='+zone,'--query-rich-rule='+rule],capture_output=True)
            assert query.returncode in [0,1]
            if query.returncode==1:
                subprocess.run(['firewall-cmd','--zone='+zone,'--add-rich-rule='+rule,'--timeout=900'],check=True);rules.append((zone,rule))
    if active:
        zone=subprocess.check_output(['firewall-cmd','--get-zone-of-interface=eth1'],text=True).strip()
        if not zone or zone=='no zone':zone=subprocess.check_output(['firewall-cmd','--get-default-zone'],text=True).strip()
        for port in range(17710,17714):
            rule=f'rule family="ipv4" source address="10.51.0.10/32" destination address="10.51.0.1/32" port port="{port}" protocol="tcp" accept'
            query=subprocess.run(['firewall-cmd','--zone='+zone,'--query-rich-rule='+rule],capture_output=True)
            assert query.returncode in [0,1]
            if query.returncode==1:
                subprocess.run(['firewall-cmd','--zone='+zone,'--add-rich-rule='+rule,'--timeout=900'],check=True);rules.append((zone,rule))
    unit('manager',['/usr/bin/python3',root/'manager.py',root]);wait(state/'READY',45)
    for index,row in enumerate(selected):
        identity=row['relay_id'];log=event_logs/(identity+'.log')
        unit('relay-'+str(index),[root/'worker','relay',root,identity,row['instance_id'],row['private_key_file'],
            '127.99.0.'+str(11+index),'-1',root/'relay-storage.conf',public_trust/(identity+'.trust')],user='aegis-relay',log=log)
        end=time.monotonic()+10
        while time.monotonic()<end:
            if log.exists() and 'EVENT 0 0 0 0 1' in log.read_text(errors='replace'):break
            time.sleep(.1)
        else:raise RuntimeError('Relay runtime not ready '+identity)

    uid_proofs={}
    for unit_name in units:
        user_name=subprocess.check_output(['systemctl','show',unit_name,'-p','User','--value'],text=True).strip()
        expected=relay_user.pw_uid if user_name=='aegis-relay' else 10001
        assert user_name in ['aegis-relay','aegis-control']
        pid=int(subprocess.check_output(['systemctl','show',unit_name,'-p','MainPID','--value'],text=True))
        assert pid>0
        line=next(line for line in (pathlib.Path('/proc')/str(pid)/'status').read_text().splitlines() if line.startswith('Uid:'))
        assert all(int(value)==expected for value in line.split()[1:])
        uid_proofs[unit_name]={'pid':pid,'uid':expected}
    # Export public material only to the invoking deployment account.
    assert export.is_dir() and export.owner()=='troney' and not export.is_symlink()
    import tarfile,io
    public_meta={'tag':suffix,'authority_sha256':hashlib.sha256((root/'authority.pub').read_bytes()).hexdigest(),
        'grant_sha256':hashlib.sha256(pathlib.Path('/etc/aegisroute/native-issuers/grant.pub').read_bytes()).hexdigest()}
    destination=export/('cross-vm-data-public-'+suffix+'.tar.gz')
    with tarfile.open(destination,'x:gz') as archive:
        for name,body in [('authority.pub',(root/'authority.pub').read_bytes()),
            ('grant.pub',pathlib.Path('/etc/aegisroute/native-issuers/grant.pub').read_bytes()),
            ('window.json',(json.dumps(public_meta)+'\n').encode())]:
            info=tarfile.TarInfo(name);info.size=len(body);info.mode=0o644;archive.addfile(info,io.BytesIO(body))
    os.chmod(destination,0o644);owner=export.stat();os.chown(destination,owner.st_uid,owner.st_gid)
    metadata=public_meta|{'root':str(root),'units':units,'rules':rules,'public_bundle':str(destination),
        'public_bundle_sha256':hashlib.sha256(destination.read_bytes()).hexdigest(),'expires_after_seconds':900,
        'signed_fixtures':True,'vpn_traffic_enabled':False,'relay_ids':relay_ids,'service_uid_proofs':uid_proofs}
    (root/'canary.json').write_text(json.dumps(metadata,indent=2)+'\n');os.chmod(root/'canary.json',0o644)
    receipt=export/'aegis-cross-vm-run.json'
    assert not receipt.is_symlink()
    temporary=export/('aegis-cross-vm-run-'+suffix+'.json')
    with temporary.open('x') as out:out.write(json.dumps(metadata,indent=2)+'\n')
    os.chown(temporary,owner.st_uid,owner.st_gid);os.chmod(temporary,0o600);temporary.replace(receipt)
    print(json.dumps(metadata,indent=2),flush=True)
    print('CROSS_VM_DATA_WINDOW_READY; ALL APPLICATIONS USE SERVICE ACCOUNTS; TIMEOUT=900s',flush=True)

except BaseException:
    for name in units:
        subprocess.run(['journalctl','-u',name,'-n','40','--no-pager'],check=False)
        subprocess.run(['systemctl','stop',name],check=False)
    for zone,rule in rules:subprocess.run(['firewall-cmd','--zone='+zone,'--remove-rich-rule='+rule],check=False)
    raise
