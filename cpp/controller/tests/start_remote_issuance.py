#!/usr/bin/env python3
"""Root provisioning only; actual runtime uses UID 10001."""
import hashlib,json,os,pathlib,re,secrets,shutil,socket,sqlite3,subprocess,sys,tempfile,time
assert os.geteuid()==0 and socket.gethostname().split('.')[0]=='aegisroute-server'
repo,build,export,manager=map(pathlib.Path,sys.argv[1:])
os.umask(0o077)
root=pathlib.Path(tempfile.mkdtemp(prefix='aegis-remote-issuance.',dir='/run'));os.chmod(root,0o755)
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
    (build/'cpp/controller/aegis-native-remote-fixture','publisher'),(manager,'manager.py')]:
    shutil.copyfile(origin,root/name);os.chmod(root/name,0o755 if name!='manager.py' else 0o644)
(root/'storage.conf').write_text('database_owner_uid=10001\n');os.chmod(root/'storage.conf',0o644)
suffix=secrets.token_hex(3);units=[];rules=[]
def unit(name,args):
    name='aegis-remote-'+name+'-'+suffix;units.append(name)
    subprocess.run(['systemd-run','--collect','--unit='+name,'--property=User=aegis-control','--property=Group=aegis-control',
        '--property=WorkingDirectory='+str(state),'--property=NoNewPrivileges=yes','--property=ProtectHome=yes',
        '--property=ProtectSystem=strict','--property=ReadWritePaths='+str(root),'--property=UMask=0077',
        '--property=RuntimeMaxSec=1800','--property=TimeoutStopSec=15',*map(str,args)],check=True)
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
                subprocess.run(['firewall-cmd','--zone='+zone,'--add-rich-rule='+rule,'--timeout=1800'],check=True);rules.append((zone,rule))
    unit('manager',['/usr/bin/python3',root/'manager.py',root]);wait(state/'READY',45)
    # Export public material only to the invoking deployment account.
    assert export.is_dir() and export.owner()=='troney' and not export.is_symlink()
    destination=export/'remote-issuance-authority.pub'
    assert not destination.exists() and not destination.is_symlink()
    shutil.copyfile(root/'authority.pub',destination);os.chmod(destination,0o644)
    owner=export.stat();os.chown(destination,owner.st_uid,owner.st_gid)
    metadata={'root':str(root),'units':units,'authority_sha256':hashlib.sha256(destination.read_bytes()).hexdigest(),
        'expires_after_seconds':1800,'signed_fixtures':True,'vpn_traffic_enabled':False}
    (root/'canary.json').write_text(json.dumps(metadata,indent=2)+'\n');os.chmod(root/'canary.json',0o644)
    print(json.dumps(metadata,indent=2),flush=True)
    print('AUTHORITY_PUBLIC_EXPORT='+str(destination),flush=True)
    print('30-MINUTE REMOTE ISSUANCE WINDOW OPEN; ACTUAL CONTROLLER/POLICY, SIGNED FIXTURE ROUTES/TRUST; VPN REMAINS OFF',flush=True)
except BaseException:
    for name in units:
        subprocess.run(['journalctl','-u',name,'-n','40','--no-pager'],check=False)
        subprocess.run(['systemctl','stop',name],check=False)
    for zone,rule in rules:subprocess.run(['firewall-cmd','--zone='+zone,'--remove-rich-rule='+rule],check=False)
    raise
