#!/usr/bin/env python3
"""Actual Controller-issued credentials through native relay handlers to a boundary."""
import hashlib,json,os,pathlib,pwd,re,select,shutil,signal,socket,sqlite3,struct,subprocess,sys,tempfile,time
from controller_delivery_setup import setup

def require(ok,message):
    if not ok:raise RuntimeError(message)

EVENT=struct.Struct('=QQIIII')
class Child:
    def __init__(self,process,event_descriptor):
        self.process=process;self.read=event_descriptor
    def event(self):
        require(select.select([self.read],[],[],12)[0],'Worker event timeout: '+str(self.process.pid))
        data=os.read(self.read,EVENT.size)
        require(len(data)==EVENT.size,'Worker exited before expected event: '+str(self.process.pid))
        value=EVENT.unpack(data)
        require(value[5]==self.process.pid,'Worker event PID differs')
        return value
    def dispatch(self,kind,allowed,states):
        for _ in range(40):
            value=self.event()
            if value[2]==1 and value[3]==kind:
                require(bool(value[4])==allowed and value[1]==states,'Unexpected native dispatch: '+repr(value))
                return value
        raise RuntimeError('Expected native dispatch absent')
    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:self.process.kill();self.process.wait()
        os.close(self.read)

def listener(address,port=0):
    value=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    value.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    value.bind((address,port));value.listen(16)
    return value

def main():
    require(os.geteuid()==0 and socket.gethostname().split('.')[0]=='aegisroute-server' and len(sys.argv)==4,
        'Root integration on server: SCRIPT REPO BUILD CHECKPOINT')
    repo,build,checkpoint=map(pathlib.Path,sys.argv[1:])
    os.umask(0o077)
    require((pwd.getpwnam('aegis-client').pw_uid,pwd.getpwnam('aegis-client').pw_gid)==(985,984),'Expected local test client identity')
    relay_user=pwd.getpwnam('aegis-relay')
    manifest=json.loads(pathlib.Path('/etc/aegisroute/native-relays/inventory.json').read_text())['relays']
    selected=[next(row for row in manifest if row['domain']==domain) for domain in ['A','B','C','D']]
    names=[row['relay_id'] for row in selected]
    case_root=pathlib.Path(tempfile.mkdtemp(prefix='aegis-controller-circuit.',dir='/run'));os.chmod(case_root,0o755)
    worker=case_root/'worker';client=case_root/'client'
    for source,target in [(build/'cpp/relay/aegis-controller-circuit-worker',worker),(build/'cpp/relay/aegis-controller-circuit-client',client)]:
        shutil.copyfile(source,target);os.chmod(target,0o755)
    cases=[]
    for direction,hops in [('outbound',3),('return',4)]:
        scope=None;controller=None;policy=None;children=[];sockets=[];commands=None
        label=f'{direction}-{hops}hop';print('SCENARIO '+label,flush=True)
        try:
            addresses={row['relay_id']:'127.99.0.'+str(11+i) for i,row in enumerate(selected)}
            listeners={identity:listener(address,7000) for identity,address in addresses.items()};sockets.extend(listeners.values())
            edge=listener('127.0.0.1');exit=listener('127.0.0.1');sockets.extend([edge,exit])
            lines=['edge_port='+str(edge.getsockname()[1]),'exit_port='+str(exit.getsockname()[1])]
            for index,row in enumerate(selected):
                lines.extend([f'relay.{index}.id='+row['relay_id'],f'relay.{index}.instance='+row['instance_id'],f'relay.{index}.address='+addresses[row['relay_id']]])
            config=case_root/(label+'.conf');config.write_text('\n'.join(lines)+'\n');os.chmod(config,0o644)
            os.environ['AEGIS_CONTROLLER_CIRCUIT_FIXTURE_CONFIG']=str(config)
            scope=setup(build/'cpp/controller/aegis-controller',build/'cpp/policy/aegis-policy',build/'cpp/controller/aegis-native-client-enroll',
                build/'cpp/controller/aegis-native-controller-circuit-fixture',build/'cpp/controller/aegis-native-client-fetch',repo,names)
            root=scope['root'];state=scope['state'];scope['publish_trust'](1)
            (root/'relay-addresses').write_text(''.join(identity+' '+address+'\n' for identity,address in addresses.items()));os.chmod(root/'relay-addresses',0o644)
            clients=root/'client-output';clients.mkdir(mode=0o700);os.chown(clients,985,984)
            boundary_private=root/'boundary';boundary_private.mkdir(mode=0o700);os.chown(boundary_private,relay_user.pw_uid,relay_user.pw_gid)
            for identity in ['CONTROLLER-EDGE','CONTROLLER-EXIT']:
                source=state/(identity+'.private');info=source.lstat()
                require(stat_is_private(info),'Unexpected ephemeral boundary key metadata')
                source.rename(boundary_private/(identity+'.private'));os.chown(boundary_private/(identity+'.private'),relay_user.pw_uid,relay_user.pw_gid)
            relay_state=root/'relay';relay_state.mkdir(mode=0o755);os.chmod(relay_state,0o755)
            allocation_header=(repo/'cpp/persistence/include/aegis/persistence/allocation_replay_schema.hpp').read_text()
            allocation_sql=re.search(r'allocation_replay_schema\[\]\s*=\s*R"SQL\((.*?)\)SQL"',allocation_header,re.S).group(1)
            application=int(re.search(r'allocation_application_id\s*=\s*(0x[0-9A-Fa-f]+|\d+)',allocation_header).group(1),0)
            version=int(re.search(r'allocation_schema_version\s*=\s*(\d+)',allocation_header).group(1))
            for row in selected:
                directory=relay_state/row['relay_id'];directory.mkdir(mode=0o700);os.chown(directory,relay_user.pw_uid,relay_user.pw_gid)
                for name in ['allocation.db','trust.db']:
                    path=directory/name
                    with sqlite3.connect(path) as db:
                        if name=='allocation.db':db.executescript(allocation_sql);db.execute('PRAGMA user_version='+str(version));db.execute('PRAGMA application_id='+str(application))
                        else:
                            db.executescript("CREATE TABLE native_trust_sequence(id INTEGER PRIMARY KEY CHECK(id=1),sequence BLOB NOT NULL CHECK(typeof(sequence)='blob' AND length(sequence)=8));CREATE TABLE native_trust_identity(id INTEGER PRIMARY KEY CHECK(id=1),relay_id TEXT NOT NULL,instance_id TEXT NOT NULL);")
                            db.execute('INSERT INTO native_trust_identity VALUES(1,?,?)',(row['relay_id'],row['instance_id']))
                    os.chown(path,relay_user.pw_uid,relay_user.pw_gid);os.chmod(path,0o600)
            storage=root/'relay-storage.conf';storage.write_text('database_owner_uid='+str(relay_user.pw_uid)+'\n');os.chmod(storage,0o644)
            policy=scope['start']('policy',scope['policy_env'],scope['policy_sock'],'policy.log')
            controller=scope['start']('controller',scope['controller_env'],scope['enrollment_sock'],'controller.log')
            scope['fetch_credentials'](False,mode=direction,hops=str(hops))
            for to_policy in [False,True]:
                scope['publish'](1,'inventory.frame',to_policy)
                for i in range(4):scope['publish'](2,f'health-0-{i}.frame',to_policy)
            public_credentials=clients/'credentials.bin'
            fetched=subprocess.run([str(root/'client-fetch'),str(scope['enrollment_sock']),str(scope['credential_sock']),'/var/lib/aegis-client/identity',
                'aegis-client',direction,str(hops),str(root/'authority.pub'),str(scope['client_trust']),str(public_credentials)],cwd='/tmp',
                user=985,group=984,extra_groups=[],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12)
            require(fetched.returncode==0,fetched.stdout+fetched.stderr)
            receipt=dict(line.split('=',1) for line in fetched.stdout.splitlines());require(receipt['CREDENTIALS_ISSUED']=='1','Actual Controller did not issue credentials')
            require(public_credentials.stat().st_uid==985 and public_credentials.stat().st_mode&0o777==0o600,'Unsafe public credential handoff')
            public_hash=hashlib.sha256(public_credentials.read_bytes()).hexdigest()
            repeated=subprocess.run([str(root/'client-fetch'),str(scope['enrollment_sock']),str(scope['credential_sock']),'/var/lib/aegis-client/identity',
                'aegis-client',direction,str(hops),str(root/'authority.pub'),str(scope['client_trust']),str(public_credentials)],cwd='/tmp',
                user=985,group=984,extra_groups=[],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12)
            require(repeated.returncode!=0 and hashlib.sha256(public_credentials.read_bytes()).hexdigest()==public_hash,'Public credential handoff was overwritten')
            copied=root/'credentials.bin';shutil.copyfile(public_credentials,copied);os.chmod(copied,0o644)
            described=subprocess.run([str(client),'describe',str(root),receipt['SESSION_ID'],direction,'-1','-1'],cwd='/tmp',user=985,group=984,
                extra_groups=[],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8)
            require(described.returncode==0,described.stdout+described.stderr)
            route=[]
            for line in described.stdout.splitlines():
                if line.startswith('HOP='):
                    identity,circuit=line[4:].split(',');route.append((identity,int(circuit)))
            require(len(route)==hops and len({x[1] for x in route})==hops and all(x[0] in names and x[1]>0 for x in route),'Invalid actual Controller route description')
            role='CONTROLLER-EXIT' if direction=='outbound' else 'CONTROLLER-EDGE';endpoint=exit if direction=='outbound' else edge
            def start_worker(role_name,identity,instance,key,listen,log):
                read,write=os.pipe()
                with (root/log).open('xb') as output:
                    process=subprocess.Popen([str(worker),role_name,str(root),identity,instance,str(key),str(listen.fileno()),str(write),str(storage),
                        str(root/'trust'/(identity+'.trust')) if role_name=='relay' else '-'],cwd='/tmp',user=relay_user.pw_uid,group=relay_user.pw_gid,
                        extra_groups=[],env={k:v for k,v in os.environ.items() if not k.startswith('AEGIS_')},pass_fds=(listen.fileno(),write),stdout=output,stderr=subprocess.STDOUT)
                os.close(write);child=Child(process,read);children.append(child)
                require(child.event()[2]==0,'Worker startup failed');return child
            boundary=start_worker('boundary',role,role+'-instance',boundary_private/(role+'.private'),endpoint,'boundary.log')
            relays={row['relay_id']:start_worker('relay',row['relay_id'],row['instance_id'],pathlib.Path(row['private_key_file']),listeners[row['relay_id']],row['relay_id']+'.log') for row in selected}
            command_read,commands=os.pipe();event_read,event_write=os.pipe()
            with (root/'client.log').open('xb') as output:
                process=subprocess.Popen([str(client),'run',str(root),receipt['SESSION_ID'],direction,str(event_write),str(command_read)],cwd='/tmp',user=985,group=984,
                    extra_groups=[],env={k:v for k,v in os.environ.items() if not k.startswith('AEGIS_')},pass_fds=(event_write,command_read),stdout=output,stderr=subprocess.STDOUT)
            os.close(event_write);os.close(command_read)
            active=Child(process,event_read);children.append(active)
            established=active.event();require(established[2]==10 and established[4]==1 and established[1]==hops,'Actual native establishment failed')
            require(len({controller.pid,policy.pid,*[child.process.pid for child in children]})==len(children)+2,'Processes are not distinct')
            print('PASS: actual Controller/Policy issuance establishes '+str(hops)+' hops using real client and relay keys; dynamic circuit IDs '+str(route),flush=True)
            def command(value):
                os.write(commands,bytes([value]));event=active.event();require(event[2]==10+value and event[4]==1,'Client command failed')
            entry=relays[route[0][0]]
            command(1);entry.dispatch(3,False,1)
            command(2)
            for identity,circuit in route:require(relays[identity].dispatch(3,True,1)[0]==circuit,'Wrong hop-local data ID')
            require(boundary.event()[2]==2,'Boundary did not receive exact bytes')
            command(3);entry.dispatch(3,False,1)
            command(4);entry.dispatch(11,False,1)
            command(5)
            for identity,circuit in route:require(relays[identity].dispatch(11,True,0)[0]==circuit,'Wrong retirement ID')
            require(boundary.event()[2]==3 and boundary.process.wait(timeout=5)==0,'Boundary did not close cleanly')
            command(6);entry.dispatch(3,False,0);entry.dispatch(11,False,0)
            require(active.process.wait(timeout=5)==0,'Client did not exit successfully')
            print('PASS: exact authenticated payload delivered; tamper/replay rejected; recursive retirement erases every selected circuit',flush=True)
            cases.append({'scenario':label,'fixture':str(root),'session_id':receipt['SESSION_ID'],'route':route,'result':'PASS'})
            scope['stop'](controller);controller=None;scope['stop'](policy);policy=None
        except BaseException:
            if scope:
                for path in scope['root'].glob('*.log'):
                    print('\n=== '+str(path)+' ===\n'+'\n'.join(path.read_text(errors='replace').splitlines()[-35:]),flush=True)
            raise
        finally:
            for child in children:child.close()
            if commands is not None:os.close(commands)
            for item in sockets:item.close()
            if scope:scope['cleanup'](controller);scope['cleanup'](policy)
    output=checkpoint/'controller-circuit-results.json';output.write_text(json.dumps(cases,indent=2)+'\n')
    owner=checkpoint.stat();os.chown(output,owner.st_uid,owner.st_gid)
    print('ACTUAL CONTROLLER CREDENTIALS TO NATIVE CIRCUIT AND PAYLOAD INTEGRATION PASS',flush=True)
    print('SERVER LOOPBACK TEST WITH ISOLATED SIGNED ROUTE/HEALTH/TRUST INPUTS; CROSS-VM DATA STILL PENDING',flush=True)
    print('PERMANENT AUTHORIZATION, LIVE SERVICES, RELAY INTERLOCK AND VM ROUTES: UNCHANGED',flush=True)

def stat_is_private(info):
    import stat
    return stat.S_ISREG(info.st_mode) and info.st_uid==10001 and info.st_nlink==1 and info.st_size==4064 and stat.S_IMODE(info.st_mode)==0o600

if __name__=='__main__':main()
