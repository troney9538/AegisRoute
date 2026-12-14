#!/usr/bin/env python3
"""Explicit provisioning and bounded checks; leave the publisher unit disabled."""
import hashlib,json,os,pathlib,pwd,re,shutil,socket,sqlite3,stat,subprocess,sys,tempfile

def check(ok,message):
    if not ok:raise RuntimeError(message)

def protected(path,uid=0,mode=None):
    value=path.lstat()
    check(path.resolve()==path and value.st_uid==uid and not value.st_mode&0o022,'Unsafe path: '+str(path))
    if mode is not None:check(stat.S_IMODE(value.st_mode)==mode,'Wrong path mode: '+str(path))

def main():
    check(os.geteuid()==0 and socket.gethostname().split('.')[0]=='aegisroute-server' and len(sys.argv)==4,
          'Run root setup on aegisroute-server: SCRIPT BINARY REPO CHECKPOINT')
    binary,repo,checkpoint=map(pathlib.Path,sys.argv[1:])
    check(checkpoint.is_dir() and checkpoint.owner()=='troney' and not checkpoint.is_symlink(),'Unexpected checkpoint')
    os.umask(0o077)
    for name in ['aegis-control','aegis-relay']:pwd.getpwnam(name)
    check((pwd.getpwnam('aegis-control').pw_uid,pwd.getpwnam('aegis-control').pw_gid)==(10001,10001),'Unexpected control identity')
    private=pathlib.Path('/var/lib/aegis-control/native-trust-publication')
    parent=pathlib.Path('/var/lib/aegis-native-trust')
    output=parent/'snapshots'
    policy=pathlib.Path('/etc/aegisroute/native-trust/publication.conf')
    executable=pathlib.Path('/usr/local/libexec/aegisroute/aegis-native-trust-publish-v1')
    unit=pathlib.Path('/etc/systemd/system/aegisroute-native-trust-publisher.service')
    for path in [private,parent,policy,executable,unit]:check(not os.path.lexists(path),'Existing publication destination; inspect before replacing: '+str(path))
    protected(private.parent,10001,0o700);protected(policy.parent,0,0o755)
    authority=policy.parent/'authority.pub';protected(authority,0,0o644)
    check(hashlib.sha256(authority.read_bytes()).hexdigest()=='3ad2c1a8fc1ee62383e971d49fd950b24c7c4bf445d265d2548817b441abd745','Trust authority pin changed')
    inventory_path=pathlib.Path('/etc/aegisroute/native-relays/inventory.json');protected(inventory_path,0,0o644)
    inventory=json.loads(inventory_path.read_text());records=inventory['relays']
    check(len(records)==12 and len({r['relay_id'] for r in records})==12,'Unexpected relay inventory')
    lines=['version=1','generation=1','issuer_key_id=aegis-native-issuer-v1',
        'authority_config=/etc/aegisroute/native-trust/authority.conf',
        'allocation_pin=/etc/aegisroute/native-issuers/allocation.pub',
        'grant_pin=/etc/aegisroute/native-issuers/grant.pub',
        'client_id=aegisroute-client','client_pin=/etc/aegisroute/remote-peers/aegisroute-client.pub',
        'client_allowed=0','boundaries_enabled=0',
        'edge_id=aegisroute-client','edge_instance=native-edge-v1','edge_address=10.51.0.10','edge_port=17443',
        'edge_pin=/etc/aegisroute/remote-peers/aegisroute-client.pub',
        'exit_id=aegisroute-destination','exit_instance=native-exit-v1','exit_address=10.52.0.10','exit_port=17443',
        'exit_pin=/etc/aegisroute/remote-peers/aegisroute-destination.pub','relay_count=12']
    for index,row in enumerate(records):
        check(re.fullmatch(r'[A-Za-z0-9_-]{1,32}',row['relay_id']) is not None,'Unsafe relay identifier')
        pin=pathlib.Path(row['public_key_file']);protected(pin,0,0o644)
        check(len(pin.read_bytes())==1984 and hashlib.sha256(pin.read_bytes()).hexdigest()==row['public_key_sha256'],'Relay pin mismatch')
        lines.extend([f'relay.{index}.id='+row['relay_id'],f'relay.{index}.instance='+row['instance_id'],f'relay.{index}.pin='+str(pin)])
    for line in lines:
        check(line.count('=')==1 and '\n' not in line,'Unsafe publication policy value')
    schema_source=(repo/'cpp/trust/src/native_publication_sequence.hpp').read_text()
    match=re.search(r'native_publication_schema\[\]\s*=\s*R"SQL\((.*?)\)SQL"',schema_source,re.S)
    check(match is not None,'Missing sequence schema')
    private.mkdir(mode=0o700);os.chown(private,10001,10001)
    parent.mkdir(mode=0o755);os.chmod(parent,0o755)
    output.mkdir(mode=0o755);os.chown(output,10001,10001);os.chmod(output,0o755)
    policy.write_text('\n'.join(lines)+'\n');os.chmod(policy,0o644)
    database=private/'sequences.db'
    with sqlite3.connect(database) as db:
        db.executescript(match.group(1))
        db.execute('INSERT INTO native_publication_identity VALUES(1,?)',(hashlib.sha256(authority.read_bytes()).digest(),))
        db.execute('PRAGMA user_version=1')
    os.chown(database,10001,10001);os.chmod(database,0o600)
    test=pathlib.Path(tempfile.mkdtemp(prefix='aegis-native-publication-check.',dir='/run'));os.chmod(test,0o755)
    tool=test/'publisher';shutil.copyfile(binary,tool);os.chmod(tool,0o755)
    logs=[]
    def run(operation,db_path=database,destination=output,account='aegis-control',ok=True):
        who=pwd.getpwnam(account)
        result=subprocess.run([str(tool),operation,str(policy),str(db_path),str(destination)],cwd='/tmp',
            user=who.pw_uid,group=who.pw_gid,extra_groups=[],env={'PATH':'/usr/bin:/bin','HOME':who.pw_dir},
            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=20)
        logs.append(result.stdout)
        check((result.returncode==0)==ok,'Unexpected publication result: '+result.stdout)
        print(result.stdout,flush=True)
    def sequences(path=database):
        with sqlite3.connect(path) as db:return {row[0]:int.from_bytes(row[1],'big') for row in db.execute('SELECT relay_id,sequence FROM native_publication_sequence')}
    run('publish');run('verify',account='aegis-relay');first=sequences()
    check(len(first)==12 and all(v==1 for v in first.values()),'First publication sequences differ')
    run('publish');run('verify',account='aegis-relay');second=sequences()
    check(all(second[key]==value+1 for key,value in first.items()),'Restart reused a sequence')
    print('PASS: fresh process advances every durable sequence; relay UID independently verifies public records',flush=True)
    for file in output.iterdir():
        info=file.lstat();check(stat.S_ISREG(info.st_mode) and info.st_uid==10001 and stat.S_IMODE(info.st_mode)==0o644 and info.st_nlink==1,'Unsafe public snapshot')
    baseline={file.name:hashlib.sha256(file.read_bytes()).hexdigest() for file in output.iterdir()}
    scratch=test/'state';scratch.mkdir(mode=0o700);os.chown(scratch,10001,10001)
    def copy_db(name):
        path=scratch/name
        with sqlite3.connect(database) as src,sqlite3.connect(path) as dest:src.backup(dest)
        os.chown(path,10001,10001);os.chmod(path,0o600)
        return path
    wrong=copy_db('wrong-authority.db')
    with sqlite3.connect(wrong) as db:db.execute('UPDATE native_publication_identity SET authority_hash=?',(bytes(32),))
    run('publish',wrong,ok=False)
    exhausted=copy_db('exhausted.db')
    with sqlite3.connect(exhausted) as db:db.execute('UPDATE native_publication_sequence SET sequence=? WHERE relay_id=?',(bytes([255])*8,records[0]['relay_id']))
    run('publish',exhausted,ok=False)
    check(baseline=={file.name:hashlib.sha256(file.read_bytes()).hexdigest() for file in output.iterdir()},'Failed reservation replaced public records')
    failed=copy_db('failed-write.db')
    failed_output=test/'failed-output';failed_output.mkdir(mode=0o755);os.chown(failed_output,10001,10001);os.chmod(failed_output,0o755)
    collision=failed_output/(records[0]['relay_id']+'.trust');collision.mkdir(mode=0o755)
    run('publish',failed,failed_output,ok=False)
    check(sequences(failed)[records[0]['relay_id']]==second[records[0]['relay_id']]+1,'Failed write did not reserve sequence first')
    collision.rmdir()
    run('publish',failed,failed_output);run('verify',failed,failed_output,account='aegis-relay')
    check(sequences(failed)[records[0]['relay_id']]==second[records[0]['relay_id']]+2,'Retry reused failed publication sequence')
    print('PASS: wrong authority and exhausted counter fail closed; failed write consumes a sequence before retry',flush=True)
    # Install the permanent executable and unit only after candidate checks pass.
    protected(executable.parent,0)
    shutil.copyfile(binary,executable);os.chmod(executable,0o755)
    unit_text='''[Unit]
Description=AegisRoute Native Trust Snapshot Publisher
After=local-fs.target

[Service]
Type=simple
User=aegis-control
Group=aegis-control
WorkingDirectory=/var/lib/aegis-control
Environment=HOME=/var/lib/aegis-control
ExecStart=/usr/local/libexec/aegisroute/aegis-native-trust-publish-v1 watch /etc/aegisroute/native-trust/publication.conf /var/lib/aegis-control/native-trust-publication/sequences.db /var/lib/aegis-native-trust/snapshots
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/aegis-control/native-trust-publication /var/lib/aegis-native-trust/snapshots
UMask=0077
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
'''
    unit.write_text(unit_text);os.chmod(unit,0o644)
    subprocess.run(['systemctl','daemon-reload'],check=True)
    active=subprocess.run(['systemctl','is-active','--quiet',unit.name]).returncode
    enabled=subprocess.run(['systemctl','is-enabled','--quiet',unit.name]).returncode
    check(active!=0 and enabled!=0,'Publisher unexpectedly active/enabled')
    for name,data in [('publication-check.log','\n'.join(logs)),('publication.conf',policy.read_text()),('publisher-unit.txt',unit_text),
        ('RESULT','PASS\nclient_allowed=0\nboundaries_enabled=0\npublisher_enabled=0\npublisher_active=0\n')]:
        target=checkpoint/name;target.write_text(data);owner=checkpoint.stat();os.chown(target,owner.st_uid,owner.st_gid)
    print('PERMANENT PUBLISHER INSTALLED; UNIT DISABLED AND STOPPED',flush=True)
    print('SIGNED DENY-STATE RECORDS VERIFIED FOR ALL TWELVE REAL RELAY IDENTITIES',flush=True)
    print('LIVE TRUST DATABASE/SERVICE, RELAYS, ROUTES AND STARTUP INTERLOCK: UNCHANGED',flush=True)

if __name__=='__main__':main()
