#!/usr/bin/env python3
"""Unprivileged, bounded actual Controller/Policy fixture manager."""
import os,pathlib,signal,socket,struct,subprocess,sys,time,threading,select
assert os.geteuid()==10001
root=pathlib.Path(sys.argv[1]);state=root/'state';private=root/'private'
running=True
def stop(*_):
    global running
    running=False
signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
base={k:v for k,v in os.environ.items() if not k.startswith('AEGIS_')};base['HOME']=str(state)
policy_env=base|dict(AEGIS_POLICY_SOCKET=str(private/'policy.sock'),AEGIS_POLICY_INVENTORY_DATABASE=str(state/'policy-inventory.db'),
    AEGIS_POLICY_DIRECTORY_PIN=str(root/'directory.pub'),AEGIS_POLICY_HEALTH_DATABASE=str(state/'policy-health.db'),
    AEGIS_POLICY_HEALTH_STORAGE_POLICY=str(root/'storage.conf'))
controller_env=base|dict(AEGIS_CONTROL_DATABASE=str(state/'operational.db'),AEGIS_CONTROL_SCHEMA_VERSION='1',
    AEGIS_NATIVE_ROUTE_INPUT_SOCKET=str(private/'inputs.sock'),AEGIS_NATIVE_INVENTORY_DATABASE=str(state/'inventory.db'),
    AEGIS_NATIVE_DIRECTORY_PIN=str(root/'directory.pub'),AEGIS_NATIVE_HEALTH_DATABASE=str(state/'health.db'),
    AEGIS_NATIVE_HEALTH_STORAGE_POLICY=str(root/'storage.conf'),AEGIS_NATIVE_SESSION_ALLOCATION='1',
    AEGIS_NATIVE_REMOTE_CONTROL='1',AEGIS_POLICY_SOCKET=str(private/'policy.sock'),
    AEGIS_NATIVE_ISSUER_CONFIG='/etc/aegisroute/native-issuers/controller.conf',AEGIS_NATIVE_TRUST_AUTHORITY_PIN=str(root/'authority.pub'),
    AEGIS_NATIVE_TRUST_DIRECTORY=str(root/'trust'),AEGIS_NATIVE_TRUST_REPLAY_DATABASE=str(state/'issuer-trust.db'))
children=[]
def start(name,env,path):
    with (state/(name+'.log')).open('xb') as log:
        child=subprocess.Popen([str(root/name)],cwd=state,env=env,stdout=log,stderr=subprocess.STDOUT)
    children.append(child)
    deadline=time.monotonic()+10
    while time.monotonic()<deadline and running:
        assert child.poll() is None,'Failed '+name
        if path.exists():return
        time.sleep(.05)
    raise RuntimeError('Startup timeout '+name)
def publish(op,body,policy):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(15);s.connect(str(private/('policy.sock' if policy else 'inputs.sock')))
        assert struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]==10001
        prefix=(b'AGI1\x01\x01\x00\x00' if op==1 else b'AGH3\x03\x01\x00\x00') if policy else bytes([op])
        s.sendall(prefix+body);s.shutdown(socket.SHUT_WR);reply=b''
        while True:
            part=s.recv(4096)
            if not part:break
            reply+=part
            assert len(reply)<=4096
        assert reply==b'\0' if policy else reply.startswith(b'code=0 '),repr(reply)
def atomic(path,body):
    temp=path.with_suffix('.new');temp.write_bytes(body);os.chmod(temp,0o644);temp.replace(path)
# These application-level bridges carry the native protocol unchanged; no IP
# forwarding is enabled and no plaintext or identity material is inspected.
bridge_listeners=[]
limit=threading.BoundedSemaphore(24)
def forward(incoming,index):
    outgoing=None
    try:
        incoming.settimeout(10)
        outgoing=socket.create_connection(('127.99.0.'+str(11+index),7000),timeout=5)
        peers={incoming:outgoing,outgoing:incoming}
        end=time.monotonic()+15
        while peers and running and time.monotonic()<end:
            ready,_,_=select.select(list(peers),[],[],.2)
            for src in ready:
                data=src.recv(65536)
                if data:peers[src].sendall(data)
                else:
                    peers[src].shutdown(socket.SHUT_WR);del peers[src]
    except (OSError,ValueError):pass
    finally:
        incoming.close()
        if outgoing:outgoing.close()
        limit.release()
def accept_loop(listener,index):
    listener.settimeout(.5)
    while running:
        try:connection,peer=listener.accept()
        except socket.timeout:continue
        except OSError:return
        if peer[0]!='10.51.0.10' or not limit.acquire(blocking=False):connection.close();continue
        threading.Thread(target=forward,args=(connection,index),daemon=True).start()
try:
    for index in range(4):
        listener=socket.socket();listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.bind(('10.51.0.1',17710+index));listener.listen(16);bridge_listeners.append(listener)
        threading.Thread(target=accept_loop,args=(listener,index),daemon=True).start()
    start('policy',policy_env,private/'policy.sock')
    start('controller',controller_env,private/'inputs.sock')
    inventory=(state/'inventory.frame').read_bytes()
    for policy in [False,True]:publish(1,inventory,policy)
    previous=None;deadline=time.monotonic()+1700
    while running and time.monotonic()<deadline:
        assert all(child.poll() is None for child in children),'Actual service exited'
        assert time.time()-(state/'round').stat().st_mtime<15,'Fixture publisher stopped'
        marker=(state/'round').read_bytes()
        if marker!=previous:
            health=[(state/f'health-{i}.frame').read_bytes() for i in range(4)]
            trust=[(state/f'trust-{i}').read_bytes() for i in range(4)]
            if marker!=(state/'round').read_bytes():continue
            for i,body in enumerate(trust):atomic(root/'trust'/(['A1-STAGED','B1-STAGED','C1','D1'][i]+'.trust'),body)
            for body in health:
                for policy in [False,True]:publish(2,body,policy)
            if previous is None:
                atomic(state/'READY',b'actual Controller and Policy; signed fixtures; no VPN data plane\n')
                print('REMOTE_ENCRYPTED_ISSUANCE_READY',flush=True)
            previous=marker
        time.sleep(.1)
finally:
    for listener in bridge_listeners:listener.close()
    for child in children:
        if child.poll() is None:child.terminate()
    for child in children:
        try:child.wait(timeout=8)
        except subprocess.TimeoutExpired:child.kill();child.wait()
