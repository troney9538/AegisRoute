#!/usr/bin/env python3
"""Wire real signed Trust into relay-owned state; do not start listeners."""
import hashlib,json,os,pathlib,pwd,re,shutil,socket,sqlite3,stat,subprocess,sys,tempfile

def require(ok,message):
    if not ok:raise RuntimeError(message)

def main():
    require(os.geteuid()==0 and socket.gethostname().split('.')[0]=='aegisroute-server' and len(sys.argv)==4,
        'Root setup on aegisroute-server: SCRIPT CHECK_BINARY REPO CHECKPOINT')
    binary,repo,checkpoint=map(pathlib.Path,sys.argv[1:])
    require(checkpoint.is_dir() and checkpoint.owner()=='troney' and not checkpoint.is_symlink(),'Unexpected checkpoint')
    os.umask(0o077)
    relay=pwd.getpwnam('aegis-relay');control=pwd.getpwnam('aegis-control')
    require(relay.pw_uid not in [0,1000,10001] and (control.pw_uid,control.pw_gid)==(10001,10001),'Unexpected service identities')
    private=pathlib.Path('/var/lib/aegis-relay/native-runtime')
    configurations=pathlib.Path('/etc/aegisroute/native-relays/runtime')
    executable=pathlib.Path('/usr/local/libexec/aegisroute/aegis-native-relay-runtime-check-v1')
    for path in [private,configurations,executable]:require(not os.path.lexists(path),'Existing relay runtime destination; inspect before replacement: '+str(path))
    for path,owner in [(private.parent,relay.pw_uid),(configurations.parent,0),(executable.parent,0)]:
        info=path.lstat();require(path.resolve()==path and stat.S_ISDIR(info.st_mode) and info.st_uid==owner and not info.st_mode&0o022,'Unsafe parent: '+str(path))
    require(subprocess.run(['systemctl','is-active','--quiet','aegisroute-native-trust-publisher.service']).returncode!=0 and
        subprocess.run(['systemctl','is-enabled','--quiet','aegisroute-native-trust-publisher.service']).returncode!=0,
        'Publisher must remain disabled and stopped during replay-state setup')
    inventory=json.loads(pathlib.Path('/etc/aegisroute/native-relays/inventory.json').read_text())['relays']
    require(len(inventory)==12 and len({row['relay_id'] for row in inventory})==12,'Unexpected relay inventory')
    publication=pathlib.Path('/etc/aegisroute/native-trust/publication.conf')
    policy_values=dict(line.split('=',1) for line in publication.read_text().splitlines())
    require('authorization_database' in policy_values,'Durable native authorization integration required')
    with sqlite3.connect('file:'+policy_values['authorization_database']+'?mode=ro',uri=True) as db:
        for role in ['client','edge','exit']:
            row=db.execute('SELECT allowed FROM native_authorization WHERE role=? AND identity=?',(role,policy_values[role+'_id'])).fetchone()
            require(row is not None and row[0]==0,'Permanent native authorization must remain denied')
    for row in inventory:
        require(re.fullmatch(r'[A-Za-z0-9_-]{1,32}',row['relay_id']) is not None,'Unsafe relay ID')
        public=pathlib.Path(row['public_key_file'])
        require(hashlib.sha256(public.read_bytes()).hexdigest()==row['public_key_sha256'],'Relay public pin changed')
        key=pathlib.Path(row['private_key_file']);info=key.lstat()
        require(key.resolve()==key and stat.S_ISREG(info.st_mode) and info.st_uid==relay.pw_uid and info.st_nlink==1 and
            stat.S_IMODE(info.st_mode)==0o600 and info.st_size==4064,'Unexpected relay key metadata')
    header=(repo/'cpp/persistence/include/aegis/persistence/allocation_replay_schema.hpp').read_text()
    schema=re.search(r'allocation_replay_schema\[\]\s*=\s*R"SQL\((.*?)\)SQL"',header,re.S).group(1)
    application=int(re.search(r'allocation_application_id\s*=\s*(0x[0-9A-Fa-f]+|\d+)',header).group(1),0)
    version=int(re.search(r'allocation_schema_version\s*=\s*(\d+)',header).group(1))
    private.mkdir(mode=0o700);os.chown(private,relay.pw_uid,relay.pw_gid)
    configurations.mkdir(mode=0o755);os.chmod(configurations,0o755)
    storage=configurations/'storage.conf';storage.write_text('database_owner_uid='+str(relay.pw_uid)+'\n');os.chmod(storage,0o644)
    fixture=pathlib.Path(tempfile.mkdtemp(prefix='aegis-relay-trust-delivery.',dir='/run'));os.chmod(fixture,0o755)
    tool=fixture/'runtime-check';shutil.copyfile(binary,tool);os.chmod(tool,0o755)
    probes=fixture/'probes';probes.mkdir(mode=0o755);os.chmod(probes,0o755)
    snapshots=pathlib.Path('/var/lib/aegis-native-trust/snapshots')
    authority=pathlib.Path('/etc/aegisroute/native-trust/authority.pub')
    publisher=pathlib.Path('/usr/local/libexec/aegisroute/aegis-native-trust-publish-v1')
    publication_sequences=pathlib.Path('/var/lib/aegis-control/native-trust-publication/sequences.db')
    logs=[];configs={}
    for row in inventory:
        identity=row['relay_id'];directory=private/identity
        directory.mkdir(mode=0o700);os.chown(directory,relay.pw_uid,relay.pw_gid)
        for name,sql in [('allocation.db',schema),('trust.db',
            "CREATE TABLE native_trust_sequence(id INTEGER PRIMARY KEY CHECK(id=1),sequence BLOB NOT NULL CHECK(typeof(sequence)='blob' AND length(sequence)=8));"
            "CREATE TABLE native_trust_identity(id INTEGER PRIMARY KEY CHECK(id=1),relay_id TEXT NOT NULL,instance_id TEXT NOT NULL);")]:
            path=directory/name
            with sqlite3.connect(path) as db:
                db.executescript(sql)
                if name=='allocation.db':db.execute('PRAGMA user_version='+str(version));db.execute('PRAGMA application_id='+str(application))
                else:db.execute('INSERT INTO native_trust_identity VALUES(1,?,?)',(identity,row['instance_id']))
            os.chown(path,relay.pw_uid,relay.pw_gid);os.chmod(path,0o600)
        fields={'relay_id':identity,'relay_instance_id':row['instance_id'],'client_id':policy_values['client_id'],
            'relay_public_key':row['public_key_file'],'AEGIS_RELAY_HYBRID_KEY_FILE':row['private_key_file'],'AEGIS_RELAY_PROBE_INSTANCE_ID':row['instance_id'],
            'AEGIS_NATIVE_ROUTING':'1','AEGIS_NATIVE_REPLAY_DATABASE':str(directory/'allocation.db'),'AEGIS_NATIVE_STORAGE_POLICY':str(storage),
            'AEGIS_NATIVE_TRUST_AUTHORITY_PIN':str(authority),'AEGIS_NATIVE_TRUST_SNAPSHOT':str(snapshots/(identity+'.trust')),
            'AEGIS_NATIVE_TRUST_REPLAY_DATABASE':str(directory/'trust.db'),'AEGIS_NATIVE_TRUST_GENERATION':policy_values['generation'],
            'AEGIS_NATIVE_TRUST_PUBLISHER_UID':str(control.pw_uid)}
        configs[identity]=fields
        target=configurations/(identity+'.conf');target.write_text(''.join(key+'='+value+'\n' for key,value in fields.items()));os.chmod(target,0o644)
    def publish():
        result=subprocess.run([str(publisher),'publish',str(publication),str(publication_sequences),str(snapshots)],cwd='/tmp',
            user=10001,group=10001,extra_groups=[],env={'PATH':'/usr/bin:/bin','HOME':'/var/lib/aegis-control'},
            text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=True,timeout=20)
        logs.append(result.stdout);print(result.stdout,flush=True)
        for path in snapshots.iterdir():
            info=path.lstat();require(stat.S_ISREG(info.st_mode) and info.st_uid==10001 and stat.S_IMODE(info.st_mode)==0o644,'Unexpected publication file permissions')
    def run(identity,start,changes=None,ok=True):
        fields=dict(configs[identity]);changes=changes or {}
        for key,value in changes.items():
            if value is None:fields.pop(key,None)
            else:fields[key]=value
        path=probes/'probe.conf'
        path.write_text(''.join(key+'='+value+'\n' for key,value in fields.items()));os.chmod(path,0o644)
        result=subprocess.run([str(tool),str(path),str(int(start)),'0','0','no-listener'],cwd='/tmp',user=relay.pw_uid,group=relay.pw_gid,
            extra_groups=[],env={'PATH':'/usr/bin:/bin','HOME':relay.pw_dir},text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=15)
        logs.append(result.stdout);print(result.stdout,flush=True)
        require((result.returncode==0)==ok,'Relay runtime probe failed: '+result.stdout)
    def highwater(identity):
        with sqlite3.connect(private/identity/'trust.db') as db:
            row=db.execute('SELECT sequence FROM native_trust_sequence WHERE id=1').fetchone()
            return int.from_bytes(row[0],'big') if row else 0
    publish();first=inventory[0]['relay_id']
    for bad in [None,'0','not-a-uid','4294967295',str(relay.pw_uid)]:
        run(first,False,{'AEGIS_NATIVE_TRUST_PUBLISHER_UID':bad})
        require(highwater(first)==0,'Rejected source consumed a Trust sequence')
    run(first,False,{'AEGIS_RELAY_HYBRID_KEY_FILE':inventory[1]['private_key_file']},ok=False)
    for row in inventory:run(row['relay_id'],True)
    first_water={row['relay_id']:highwater(row['relay_id']) for row in inventory}
    require(all(value>0 for value in first_water.values()),'Not every relay persisted Trust state')
    for row in inventory:
        identity=row['relay_id'];run(identity,False)
        require(highwater(identity)==first_water[identity],'Restart replay altered sequence')
    print('PASS: explicit cross-UID opt-in, real key proofs, twelve initialized runtimes and restart replay rejection',flush=True)
    publish()
    for index,row in enumerate(inventory):
        identity=row['relay_id'];bad=probes/(identity+'.trust')
        data=bytearray((snapshots/(identity+'.trust')).read_bytes());data[-1]^=1;bad.write_bytes(data);os.chown(bad,10001,10001);os.chmod(bad,0o644)
        run(identity,False,{'AEGIS_NATIVE_TRUST_SNAPSHOT':str(bad)})
        wrong=inventory[(index+1)%len(inventory)]['relay_id']
        run(identity,False,{'AEGIS_NATIVE_TRUST_SNAPSHOT':str(snapshots/(wrong+'.trust'))})
        require(highwater(identity)==first_water[identity],'Tampering or wrong relay consumed a sequence')
        run(identity,True)
        require(highwater(identity)>first_water[identity],'Fresh Trust did not advance durable state')
    print('PASS: tampered and cross-relay snapshots rejected without consuming the valid sequence',flush=True)
    publish()
    run(first,False,{'AEGIS_NATIVE_TRUST_GENERATION':str(int(policy_values['generation'])+1)})
    run(first,False,{'AEGIS_NATIVE_TRUST_AUTHORITY_PIN':policy_values['allocation_pin']})
    probe_file=probes/'writable.trust';probe_file.write_bytes((snapshots/(first+'.trust')).read_bytes());os.chown(probe_file,10001,10001);os.chmod(probe_file,0o666)
    run(first,False,{'AEGIS_NATIVE_TRUST_SNAPSHOT':str(probe_file)})
    os.chmod(probe_file,0o644)
    for row in inventory:run(row['relay_id'],True)
    print('PASS: wrong generation, wrong Authority and writable snapshot rejected; fresh valid records accepted',flush=True)
    shutil.copyfile(binary,executable);os.chmod(executable,0o755)
    receipt={'relay_service_uid':relay.pw_uid,'relay_service_gid':relay.pw_gid,'publisher_uid':10001,
        'listener_opened':False,'client_allowed':False,'boundaries_allowed':False,
        'relay_sequences':{row['relay_id']:highwater(row['relay_id']) for row in inventory}}
    for name,data in [('relay-trust-check.log','\n'.join(logs)),('runtime-receipt.json',json.dumps(receipt,indent=2)+'\n')]:
        path=checkpoint/name;path.write_text(data);owner=checkpoint.stat();os.chown(path,owner.st_uid,owner.st_gid)
    print('TWELVE RELAY-OWNED NATIVE RUNTIMES AND REAL TRUST DELIVERY PASS',flush=True)
    print('RUNTIME CONFIGURATIONS='+str(configurations),flush=True)
    print('NO RELAY LISTENERS STARTED; CLIENT/BOUNDARIES DENIED; EXISTING CONTAINERS AND ROUTES UNCHANGED',flush=True)

if __name__=='__main__':main()
