#!/usr/bin/env python3
"""Shared isolated actual Controller/Policy/local-client setup, derived from delivery regression."""
import os,pathlib,re,shutil,signal,socket,sqlite3,stat,struct,subprocess,sys,tempfile,time

def setup(controller,policy_binary,enroll,generator,fetch,source,relay_ids):
    assert os.geteuid()==0
    root=pathlib.Path(tempfile.mkdtemp(prefix='aegis-native-delivery.',dir='/run'));os.chmod(root,0o755)
    print('DELIVERY_FIXTURE='+str(root),flush=True)
    for src,name in [(controller,'controller'),(policy_binary,'policy'),(enroll,'client-enroll'),(generator,'fixture-generator'),(fetch,'client-fetch')]:
        shutil.copyfile(src,root/name);os.chmod(root/name,0o755)
    state=root/'state';state.mkdir(mode=0o700);os.chown(state,10001,10001)
    private=root/'private';private.mkdir(mode=0o700);os.chown(private,10001,10001)
    client_ipc=root/'client';client_ipc.mkdir();os.chown(client_ipc,10001,984);os.chmod(client_ipc,0o2710)
    headers=source/'cpp/persistence/include/aegis/persistence'
    def sql(file,name):
        match=re.search(r'\b'+name+r'\s*\[?\]?\s*=\s*R"SQL\((.*?)\)SQL"',(headers/file).read_text(),re.S)
        assert match,name
        return match.group(1)
    v1=sql('replay_schema.hpp','replay_schema_v1')
    for name,schema,version in [
        ('operational.db',v1,1),('inventory.db',sql('sqlite_relay_inventory_store.hpp','relay_inventory_schema'),0),
        ('health.db',v1+sql('replay_schema_v2.hpp','replay_schema_v2_migration')+sql('replay_schema_v3.hpp','replay_schema_v3_migration'),3)]:
        p=state/name
        with sqlite3.connect(p) as db:db.executescript(schema);db.execute('PRAGMA user_version='+str(version))
        os.chown(p,10001,10001);os.chmod(p,0o600)
    subprocess.run([str(root/'fixture-generator'),str(state)],cwd=state,user=10001,group=10001,extra_groups=[],check=True,timeout=20)
    for name in ['inventory','health']:
        p=state/('policy-'+name+'.db');shutil.copyfile(state/(name+'.db'),p)
        os.chown(p,10001,10001);os.chmod(p,0o600)
    trust_directory=root/'trust';client_trust=root/'client-trust'
    for directory in [trust_directory,client_trust]:
        directory.mkdir(mode=0o755);os.chmod(directory,0o755);os.chown(directory,10001,10001)
    authority=root/'authority.pub';authority.write_bytes((state/'authority.pub').read_bytes());os.chmod(authority,0o644)
    issuer_replay=state/'issuer-trust.db'
    replay_text=(source/'cpp/controller/src/native_credential_issuer.hpp').read_text()
    replay_schema=re.search(r'native_issuer_replay_schema\[\]\s*=\s*R"SQL\((.*?)\)SQL"',replay_text,re.S).group(1)
    with sqlite3.connect(issuer_replay) as db:db.executescript(replay_schema)
    os.chown(issuer_replay,10001,10001);os.chmod(issuer_replay,0o600)
    def publish_trust(sequence,client=True):
        for directory in ([trust_directory,client_trust] if client else [trust_directory]):
            for relay_id in relay_ids:
                p=directory/(relay_id+'.trust')
                p.write_bytes((state/('trust-'+str(sequence)+'-'+relay_id)).read_bytes())
                os.chown(p,10001,10001);os.chmod(p,0o644)
    pin=root/'directory.pub';pin.write_bytes((state/'directory.pub').read_bytes());os.chmod(pin,0o644)
    storage=root/'storage.conf';storage.write_text('database_owner_uid=10001\n');os.chmod(storage,0o644)
    client_pin=root/'client.pub';client_pin.write_bytes(pathlib.Path('/etc/aegisroute/native-clients/aegis-client.pub').read_bytes());os.chmod(client_pin,0o644)
    client_config=root/'client.conf';client_config.write_text('version=1\ninitiator_id=aegis-client\nauthorized_uid=985\npublic_key_file='+str(client_pin)+'\n');os.chmod(client_config,0o644)
    policy_sock=private/'policy.sock';input_sock=private/'inputs.sock'
    enrollment_sock=client_ipc/'enroll.sock';credential_sock=client_ipc/'credentials.sock'
    base={k:v for k,v in os.environ.items() if not k.startswith('AEGIS_')}
    base['HOME']=str(state)
    policy_env=base|dict(AEGIS_POLICY_SOCKET=str(policy_sock),AEGIS_POLICY_INVENTORY_DATABASE=str(state/'policy-inventory.db'),
        AEGIS_POLICY_DIRECTORY_PIN=str(pin),AEGIS_POLICY_HEALTH_DATABASE=str(state/'policy-health.db'),AEGIS_POLICY_HEALTH_STORAGE_POLICY=str(storage))
    controller_env=base|dict(AEGIS_CONTROL_DATABASE=str(state/'operational.db'),AEGIS_CONTROL_SCHEMA_VERSION='1',
        AEGIS_NATIVE_ROUTE_INPUT_SOCKET=str(input_sock),AEGIS_NATIVE_INVENTORY_DATABASE=str(state/'inventory.db'),
        AEGIS_NATIVE_DIRECTORY_PIN=str(pin),AEGIS_NATIVE_HEALTH_DATABASE=str(state/'health.db'),AEGIS_NATIVE_HEALTH_STORAGE_POLICY=str(storage),
        AEGIS_NATIVE_CREDENTIAL_SOCKET=str(credential_sock),AEGIS_NATIVE_CREDENTIAL_GID='984',
        AEGIS_NATIVE_ENROLLMENT_SOCKET=str(enrollment_sock),AEGIS_NATIVE_CLIENT_CONFIG=str(client_config),
        AEGIS_NATIVE_SESSION_ALLOCATION='1',AEGIS_POLICY_SOCKET=str(policy_sock))
    controller_env.update(AEGIS_NATIVE_ISSUER_CONFIG='/etc/aegisroute/native-issuers/controller.conf',
        AEGIS_NATIVE_TRUST_AUTHORITY_PIN=str(authority),AEGIS_NATIVE_TRUST_DIRECTORY=str(trust_directory),
        AEGIS_NATIVE_TRUST_REPLAY_DATABASE=str(issuer_replay))
    def start(binary,env,sock,log_name):
        with (root/log_name).open('xb') as log:
            p=subprocess.Popen([str(root/binary)],cwd=state,env=env,user=10001,group=10001,extra_groups=[],stdout=log,stderr=subprocess.STDOUT)
        try:
            for _ in range(100):
                assert p.poll() is None,'startup failed: '+log_name
                if sock.exists():return p
                time.sleep(.05)
            raise AssertionError('startup timeout: '+log_name)
        except BaseException:
            if p.poll() is None:p.kill();p.wait()
            raise
    def stop(p):
        p.send_signal(signal.SIGTERM);assert p.wait(timeout=8)==0
    def cleanup(p):
        if p is not None and p.poll() is None:p.kill();p.wait()
    tx_code=r'''
    import pathlib,socket,struct,sys
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
     s.settimeout(8);s.connect(sys.argv[1]);assert struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==10001
     op=int(sys.argv[2]);policy=sys.argv[3]=='policy'
     prefix=(b'AGI1\x01\x01\x00\x00' if op==1 else b'AGH3\x03\x01\x00\x00') if policy else bytes([op])
     s.sendall(prefix+pathlib.Path(sys.argv[4]).read_bytes());s.shutdown(socket.SHUT_WR);result=b''
     while True:
      part=s.recv(4096)
      if not part:break
      result+=part
     if policy:assert result==b'\x00',repr(result)
     else:assert result.startswith(b'code=0 '),repr(result)
    '''
    def publish(op,file,to_policy=False):
        subprocess.run([sys.executable,'-c',tx_code,str(policy_sock if to_policy else input_sock),str(op),
            'policy' if to_policy else 'controller',str(state/file)],cwd='/tmp',user=10001,group=10001,extra_groups=[],check=True,timeout=10)
    def client(status,direction='outbound',hops='3'):
        r=subprocess.run([str(root/'client-enroll'),str(enrollment_sock),'/var/lib/aegis-client/identity','aegis-client',direction,hops],
            cwd='/tmp',user=985,group=984,extra_groups=[],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12)
        assert r.returncode==0,r.stderr
        values=dict(line.split('=',1) for line in r.stdout.splitlines())
        assert values['SESSION_STATUS']==status and values['CREDENTIALS_ISSUED']=='0',r.stdout
        assert re.fullmatch(r'ns-[0-9a-f]{32}',values['SESSION_ID'])
        if status=='ROUTE_ALLOCATED':
            ids=[int(x) for x in values['HOP_CIRCUIT_IDS'].split(',')]
            assert len(ids)==int(hops) and len(set(ids))==len(ids) and min(ids)>0 and values['INVENTORY_GENERATION']=='1'
        else:assert 'HOP_CIRCUIT_IDS' not in values
        return values
    def fetch_credentials(ok=True,mode='outbound',hops='3'):
        r=subprocess.run([str(root/'client-fetch'),str(enrollment_sock),str(credential_sock),'/var/lib/aegis-client/identity',
            'aegis-client',mode,hops,str(authority),str(client_trust)],cwd='/tmp',user=985,group=984,extra_groups=[],
            text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
        assert (r.returncode==0)==ok,r.stdout+r.stderr
        if not ok:return None
        values=dict(line.split('=',1) for line in r.stdout.splitlines())
        assert values['CREDENTIALS_ISSUED']=='1' and values['HOPS']==hops and values['DIRECTION']==mode,r.stdout
        assert re.fullmatch(r'[0-9a-f]{64}',values['DELIVERY_NONCE'])
        assert int(values['EXPIRES_AT'])>int(time.time())
        return values
    return locals()
