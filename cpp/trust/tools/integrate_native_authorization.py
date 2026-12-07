#!/usr/bin/env python3
"""Validate native authorization in isolated state, then retain a denied baseline."""
import hashlib,json,os,pathlib,pwd,re,shutil,socket,sqlite3,stat,subprocess,sys,tempfile,time

def require(ok,message):
    if not ok:raise RuntimeError(message)

def schema(path,name):
    match=re.search(r'\b'+name+r'\[\]\s*=\s*R"SQL\((.*?)\)SQL"',path.read_text(),re.S)
    require(match is not None,'Missing schema '+name)
    return match.group(1)

def main():
    require(os.geteuid()==0 and socket.gethostname().split('.')[0]=='aegisroute-server' and len(sys.argv)==5,'Root integration on aegisroute-server: SCRIPT BINARY READ_PROBE REPO CHECKPOINT')
    binary,probe,repo,checkpoint=map(pathlib.Path,sys.argv[1:])
    os.umask(0o077)
    require(checkpoint.is_dir() and checkpoint.owner()=='troney' and not checkpoint.is_symlink(),'Unexpected checkpoint')
    unit='aegisroute-native-trust-publisher.service'
    require(subprocess.run(['systemctl','is-active','--quiet',unit]).returncode!=0 and
        subprocess.run(['systemctl','is-enabled','--quiet',unit]).returncode!=0,'Publisher must remain disabled and stopped')
    root_policy=pathlib.Path('/etc/aegisroute/native-trust/publication.conf')
    original=root_policy.read_bytes();info=root_policy.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o644 and root_policy.resolve()==root_policy,'Unsafe original publication policy')
    values=dict(line.split('=',1) for line in original.decode().splitlines())
    require(values.pop('client_allowed')=='0' and values.pop('boundaries_enabled')=='0','Expected original deny policy')
    private=pathlib.Path('/var/lib/aegis-control/native-trust-publication')
    original_sequences=private/'sequences.db'
    permanent_auth=private/'authorization.db'
    require(not os.path.lexists(permanent_auth),'Existing authorization state; inspect before changing')
    authority=pathlib.Path('/etc/aegisroute/native-trust/authority.pub')
    authority_hash=hashlib.sha256(authority.read_bytes()).digest()
    require(authority_hash.hex()=='3ad2c1a8fc1ee62383e971d49fd950b24c7c4bf445d265d2548817b441abd745','Authority pin changed')
    auth_schema=schema(repo/'cpp/trust/src/native_authorization_state.hpp','native_authorization_schema')
    observation_schema=schema(repo/'cpp/trust/src/native_publication_sequence.hpp','native_authorization_observation_schema')
    with sqlite3.connect(original_sequences) as db:
        require(db.execute("SELECT count(*) FROM sqlite_master WHERE name='native_publication_authorization'").fetchone()[0]==0,'Sequence authorization observations already exist; inspect partial integration')
    fixture=pathlib.Path(tempfile.mkdtemp(prefix='aegis-native-authorization.',dir='/run'));os.chmod(fixture,0o755)
    state=fixture/'state';state.mkdir(mode=0o700);os.chown(state,10001,10001)
    output=fixture/'snapshots';output.mkdir(mode=0o755);os.chown(output,10001,10001);os.chmod(output,0o755)
    tool=fixture/'publisher';shutil.copyfile(binary,tool);os.chmod(tool,0o755)
    read_probe=fixture/'read-probe';shutil.copyfile(probe,read_probe);os.chmod(read_probe,0o755)
    sequences=state/'sequences.db';auth=state/'authorization.db';policy=fixture/'publication.conf'
    def copy_database(source,destination):
        with sqlite3.connect(source) as src,sqlite3.connect(destination) as dst:src.backup(dst)
        os.chown(destination,10001,10001);os.chmod(destination,0o600)
    copy_database(original_sequences,sequences)
    with sqlite3.connect(sequences) as db:db.executescript(observation_schema)
    def create_authorizations(path):
        with sqlite3.connect(path) as db:
            db.executescript(auth_schema)
            db.execute('INSERT INTO native_authorization_identity VALUES(1,?,?)',(authority_hash,int(values['generation']).to_bytes(8,'big')))
            for role in ['client','edge','exit']:
                identity=values[role+'_id'];key=pathlib.Path(values[role+'_pin']).read_bytes()
                db.execute('INSERT INTO native_authorization VALUES(?,?,?,?,?,?)',(role,identity,hashlib.sha256(key).digest(),(1).to_bytes(8,'big'),0,0))
        os.chown(path,10001,10001);os.chmod(path,0o600)
    create_authorizations(auth)
    def policy_bytes(path):
        return ('\n'.join(key+'='+value for key,value in values.items())+'\nauthorization_database='+str(path)+'\n').encode()
    policy.write_bytes(policy_bytes(auth));os.chmod(policy,0o644)
    all_logs=[]
    def run(operation,*args,uid=10001,gid=10001,ok=True,selected_policy=policy,selected_sequences=sequences,selected_output=output):
        result=subprocess.run([str(tool),operation,str(selected_policy),str(selected_sequences),str(selected_output),*map(str,args)],cwd='/tmp',
            user=uid,group=gid,extra_groups=[],env={'PATH':'/usr/bin:/bin','HOME':'/var/lib/aegis-control'},text=True,
            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=15)
        all_logs.append(result.stdout)
        require((result.returncode==0)==ok,'Unexpected authorization result: '+result.stdout)
        print(result.stdout,flush=True)
        return result.stdout
    def authorize(role,version,allowed,expiry=0,**kwargs):return run('authorize',role,version,int(allowed),expiry,uid=0,gid=0,**kwargs)
    relay=pwd.getpwnam('aegis-relay')
    def publish(client,edge,exit):
        run('publish')
        verified=run('verify',uid=relay.pw_uid,gid=relay.pw_gid)
        expected=f'client_allowed={client} edge_allowed={edge} exit_allowed={exit}'
        require(verified.count(expected)==12,'Unexpected signed authorization decisions')
    def remember(name):
        path=state/name;copy_database(auth,path);return path
    def restore(path):
        # No candidate process or unit is running while the fixture is restored.
        shutil.copyfile(path,auth);os.chmod(auth,0o600)
    def fingerprints():return {file.name:hashlib.sha256(file.read_bytes()).hexdigest() for file in output.iterdir()}
    publish(0,0,0)
    until=int(time.time())+120
    authorize('client',2,True,until);publish(1,0,0)
    saved_allow=remember('allowed-v2.db')
    run('authorize','client',3,0,0,ok=False)
    authorize('client',2,False,ok=False)
    authorize('client',1,False,ok=False)
    authorize('edge',2,True,until);authorize('exit',2,True,until);publish(1,1,1)
    authorize('client',3,False);publish(0,1,1)
    print('PASS: explicit administration, independent client/Edge/Exit decisions and revocation',flush=True)
    saved_revoked=remember('revoked-v3.db');baseline=fingerprints()
    restore(saved_allow);run('publish',ok=False);require(fingerprints()==baseline,'Rollback released records')
    restore(saved_revoked)
    with sqlite3.connect(auth) as db:db.execute("UPDATE native_authorization SET allowed=1,expires_at=? WHERE role='client'",(until,))
    run('publish',ok=False);require(fingerprints()==baseline,'Same-version mutation released records')
    restore(saved_revoked)
    with sqlite3.connect(auth) as db:db.execute("UPDATE native_authorization SET key_hash=? WHERE role='client'",(bytes(32),))
    run('publish',ok=False)
    restore(saved_revoked)
    with sqlite3.connect(auth) as db:db.execute("DELETE FROM native_authorization WHERE role='edge'")
    run('publish',ok=False)
    restore(saved_revoked)
    with sqlite3.connect(auth) as db:db.execute('UPDATE native_authorization_identity SET generation=?',((2).to_bytes(8,'big'),))
    run('publish',ok=False)
    restore(saved_revoked)
    require(fingerprints()==baseline,'Invalid authorization state released records')
    print('PASS: restart rejects older authorization backup, same-version edits, wrong key/generation and missing subjects',flush=True)
    authorize('client',2**63,False);publish(0,1,1)
    held=subprocess.Popen([str(read_probe),str(auth),str(authority),values['generation']],cwd='/tmp',user=10001,group=10001,
        extra_groups=[],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        require(held.stdout.readline().strip()=='NATIVE_AUTHORIZATION_READ_LOCK_READY','Read-lock probe failed')
        started=time.monotonic();authorize('exit',3,False)
        require(time.monotonic()-started>=.8,'Writer committed during held authorization read')
        require(held.wait(timeout=5)==0,'Read-lock probe did not finish')
    finally:
        if held.poll() is None:held.kill();held.wait()
    publish(0,1,0)
    authorize('edge',3,True,int(time.time())+2)
    time.sleep(2.1);publish(0,0,0)
    with sqlite3.connect(auth) as db:
        db.execute('INSERT INTO native_authorization VALUES(?,?,?,?,?,?)',('client','another-client',bytes([7])*32,(1).to_bytes(8,'big'),1,until))
    publish(0,0,0)
    print('PASS: full uint64 versions, serialized revocation, expiry and separate subject scope',flush=True)
    # Candidate checks passed. Preserve the current deny baseline in permanent state.
    create_authorizations(permanent_auth)
    with sqlite3.connect(original_sequences) as db:db.executescript(observation_schema)
    backup=checkpoint/'publication.before.conf';backup.write_bytes(original)
    deployed=pathlib.Path('/usr/local/libexec/aegisroute/aegis-native-trust-publish-v1')
    shutil.copyfile(deployed,checkpoint/'publisher.before')
    replacement=deployed.with_name(deployed.name+'.new')
    require(not os.path.lexists(replacement),'Unexpected publisher replacement file')
    shutil.copyfile(binary,replacement);os.chmod(replacement,0o755);replacement.replace(deployed)
    temporary=root_policy.with_name('publication.conf.new')
    require(not os.path.lexists(temporary),'Unexpected publication policy replacement')
    temporary.write_bytes(policy_bytes(permanent_auth));os.chmod(temporary,0o644);temporary.replace(root_policy)
    run('publish',selected_policy=root_policy,selected_sequences=original_sequences,selected_output=pathlib.Path('/var/lib/aegis-native-trust/snapshots'))
    verified=run('verify',uid=relay.pw_uid,gid=relay.pw_gid,selected_policy=root_policy,selected_sequences=original_sequences,
        selected_output=pathlib.Path('/var/lib/aegis-native-trust/snapshots'))
    require(verified.count('client_allowed=0 edge_allowed=0 exit_allowed=0')==12,'Permanent state did not retain denial')
    require(subprocess.run(['systemctl','is-active','--quiet',unit]).returncode!=0 and subprocess.run(['systemctl','is-enabled','--quiet',unit]).returncode!=0,'Publisher unit became active/enabled')
    (checkpoint/'authorization-check.log').write_text('\n'.join(all_logs))
    (checkpoint/'RESULT').write_text('PASS\nauthorization_source=durable_database\nclient=deny\nedge=deny\nexit=deny\npublisher_active=0\npublisher_enabled=0\n')
    for path in checkpoint.iterdir():
        if path.is_file():owner=checkpoint.stat();os.chown(path,owner.st_uid,owner.st_gid)
    print('DURABLE NATIVE AUTHORIZATION AND REVOCATION PUBLICATION PASS',flush=True)
    print('PERMANENT STATE: CLIENT, EDGE AND EXIT DENIED; PUBLISHER UNIT DISABLED/STOPPED',flush=True)
    print('EXISTING TRUST V3 DATABASE, LIVE SERVICES, RELAYS AND ROUTES: UNCHANGED',flush=True)

if __name__=='__main__':main()
