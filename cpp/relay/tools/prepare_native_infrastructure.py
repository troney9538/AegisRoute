#!/usr/bin/env python3
"""Administrative preparation on existing domains; application checks use UID986."""
import hashlib, ipaddress, json, os, pathlib, pwd, shutil, subprocess, sys, tempfile

assert os.geteuid()==0
repo,build,checkpoint,contract_path=map(pathlib.Path,sys.argv[1:])
contract=json.loads(contract_path.read_text())
relay=pwd.getpwnam('aegis-relay')
assert (relay.pw_uid,relay.pw_gid)==(986,985)
base='localhost/aegis-relay:0.2.1-dualstack'
image='localhost/aegis-relay:native-runtime-v1'
created=[]

def run(args,**kw):return subprocess.run(list(map(str,args)),check=True,**kw)
def output(*args):return subprocess.check_output(list(map(str,args)),text=True)
def exists(name):return subprocess.run(['podman','container','exists',name]).returncode==0
def inspect(name):return json.loads(output('podman','inspect',name))[0]
def write(path,body):
    path.write_text(body);path.chmod(0o644)

rows=contract['relays']
for row in rows:
    item=inspect(row['reference_container'])
    assert item['State']['Running'] and item['Image']==contract['base_image_id']
    assert item.get('Args')==row['reference_arguments'],'Existing startup configuration changed'
    endpoint=item['NetworkSettings']['Networks'][row['network']]
    assert endpoint['IPAddress']==row['reference_ipv4']
    assert not exists(row['container']) and not exists(row['check_container']),'Native candidate name already exists; inspect before replacing'
    network=json.loads(output('podman','network','inspect',row['network']))[0]
    assert network['id']==row['network_id'] and network['internal'] is True
    occupied={a['ipnet'].split('/')[0] for c in network.get('containers',{}).values()
              for i in c.get('interfaces',{}).values() for a in i.get('subnets',[])}
    assert row['ipv4'] not in occupied and row['ipv6'] not in occupied,'Candidate address already occupied'
assert json.loads(output('podman','image','inspect',base))[0]['Id'].removeprefix('sha256:')==contract['base_image_id']

context=checkpoint/'image-context';context.mkdir(mode=0o700)
for source,name in [(repo/'containers/relay/NativeRuntime.Containerfile','Containerfile'),
                    (repo/'containers/relay/check-native-runtime.sh','check-native-runtime.sh'),
                    (build/'cpp/relay/aegis-relay','aegis-relay'),
                    (build/'cpp/relay/aegis-native-relay-runtime-check','aegis-native-relay-runtime-check'),
                    (build/'cpp/relay/aegis-native-network-probe','aegis-native-network-probe')]:
    shutil.copyfile(source,context/name);(context/name).chmod(0o755 if name!='Containerfile' else 0o644)
run(['podman','build','--pull=never','--network=none','--file',context/'Containerfile','--tag',image,context])
assert json.loads(output('podman','image','inspect',base))[0]['Id'].removeprefix('sha256:')==contract['base_image_id']
image_id=json.loads(output('podman','image','inspect',image))[0]['Id']
for binary in ['/usr/local/bin/aegis-relay','/usr/local/libexec/aegisroute/aegis-native-relay-runtime-check']:
    checked=subprocess.run(['podman','run','--rm','--pull=never','--network=none','--read-only','--user=986:985',
        '--cap-drop=ALL','--security-opt=no-new-privileges','--entrypoint=/usr/bin/ldd',image_id,'-r',binary],
        stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    print(checked.stdout,flush=True)
    assert checked.returncode==0,'Runtime library check failed'
    assert 'not found' not in checked.stdout and 'undefined symbol' not in checked.stdout,'Runtime library mismatch'

# Save actual mesh-router startup information for the following transport wiring.
router_names=set()
for row in rows:
    network=json.loads(output('podman','network','inspect',row['network']))[0]
    router_names.update(c['name'] for c in network.get('containers',{}).values() if c['name'].startswith('aegis-router'))
routers=[]
for name in sorted(router_names):
    item=inspect(name)
    routers.append({'name':name,'image':item.get('ImageName'),'executable':item.get('Path'),
        'arguments':item.get('Args'),'user':item['Config'].get('User'),
        'networks':item['NetworkSettings'].get('Networks',{})})
router_receipt={'checkpoint':str(checkpoint),'routers':routers}
write(checkpoint/'router-contract.json',json.dumps(router_receipt,indent=2)+'\n')
fd,router_export=tempfile.mkstemp(prefix='aegis-native-router-export-',dir='/home/troney')
with os.fdopen(fd,'wb') as out:out.write((checkpoint/'router-contract.json').read_bytes())
owner=checkpoint.stat();os.chown(router_export,owner.st_uid,owner.st_gid);os.chmod(router_export,0o600)
os.replace(router_export,'/home/troney/aegis-native-router-contract.json')

policy=pathlib.Path('/etc/aegisroute/native-trust/publication.conf')
sequences=pathlib.Path('/var/lib/aegis-control/native-trust-publication/sequences.db')
snapshots=pathlib.Path('/var/lib/aegis-native-trust/snapshots')
publisher='/usr/local/libexec/aegisroute/aegis-native-trust-publish-v1'
def publish(identity):
    published=run([publisher,'publish',policy,sequences,snapshots],cwd='/tmp',user=10001,group=10001,
        extra_groups=[],env={'PATH':'/usr/bin:/bin','HOME':'/var/lib/aegis-control'},
        stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=25)
    write(checkpoint/(identity+'-publication.log'),published.stdout);print(published.stdout,flush=True)

profiles=[]
targets=[]
for row in rows:
    targets.extend([row['reference_ipv4']+':7000','['+row['reference_ipv6']+']:7000'])
for row in rows:
    identity=row['relay_id']
    config=pathlib.Path('/etc/aegisroute/native-relays/runtime')/(identity+'.conf')
    fields=dict(line.split('=',1) for line in config.read_text().splitlines())
    assert fields['relay_id']==identity and fields['AEGIS_NATIVE_ROUTING']=='1'
    state=pathlib.Path('/var/lib/aegis-relay/native-runtime')/identity
    private=pathlib.Path('/var/lib/aegis-relay/native-identities')/identity
    for directory in [state,private]:
        st=directory.lstat();assert directory.resolve()==directory and st.st_uid==986 and st.st_mode&0o777==0o700
    mounts=[(private,'ro,z'),(state,'rw,z'),
        (pathlib.Path('/etc/aegisroute/native-relays'),'ro,z'),
        (pathlib.Path('/etc/aegisroute/native-trust/authority.pub'),'ro,z'),(snapshots,'ro,z')]
    args=['--pull=never','--network='+row['network'],'--ip='+row['ipv4'],'--ip6='+row['ipv6'],
        '--user=986:985','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges',
        '--tmpfs=/tmp:rw,nosuid,noexec,size=16m','--tmpfs=/run:rw,nosuid,size=16m']
    for path,options in mounts:args+=['--volume',str(path)+':'+str(path)+':'+options]
    publish(identity)
    checked=subprocess.run(list(map(str,['podman','run','--rm','--name='+row['check_container'],*args,
        '--entrypoint=/usr/local/libexec/aegisroute/check-native-runtime.sh',image_id,config,
        row['reference_ipv4']+':7000',*targets])),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=35)
    write(checkpoint/(identity+'-runtime-network.log'),checked.stdout);print(checked.stdout,flush=True)
    assert checked.returncode==0,'Actual-domain runtime or same-domain TCP check failed; see recorded OS errors'
    assert 'RELAY_NATIVE_RUNTIME_READY relay='+identity in checked.stdout
    profiles.append({'relay_id':identity,'container':row['container'],'network':row['network'],
        'ipv4':row['ipv4'],'ipv6':row['ipv6'],'user':'986:985','image_id':image_id,
        'client_allowed':False,'boundaries_allowed':False,'listener_active':False,
        'all_probe_endpoints_connected':'success=0' not in checked.stdout})
    # Prepare the actual native container, stopped. Default startup remains
    # protected by the existing production interlock; there is no legacy fallback.
    command=['podman','create','--name='+row['container'],*args,
        '--label=io.aegisroute.native-prepared=true']
    for key,value in fields.items():
        if key.startswith('AEGIS_'):command+=['--env',key+'='+value]
    command += [image_id,'7000','--relay-id',identity,'--listen-dual-stack']
    run(command);created.append(row['container'])
    write(checkpoint/'prepared-progress.json',json.dumps({'created':created,'profiles':profiles},indent=2)+'\n')
    item=inspect(row['container'])
    assert item['State']['Running'] is False and item['Config']['User']=='986:985'

for row in rows:
    item=inspect(row['reference_container'])
    assert item['State']['Running'] and item['Image']==contract['base_image_id'] and item.get('Args')==row['reference_arguments']
receipt={'checkpoint':str(checkpoint),'status':'PREPARED_STOPPED','image_id':image_id,'profiles':profiles,
    'production_interlock':'retained','requires_fresh_trust_before_start':True,
    'cross_domain_native_routing':'not yet validated; see network and router contracts',
    'publisher_service':'not enabled or started by this preparation'}
write(checkpoint/'infrastructure-result.json',json.dumps(receipt,indent=2)+'\n')
owner=checkpoint.stat()
for name,source in [('aegis-native-infrastructure-result.json',checkpoint/'infrastructure-result.json'),
                    ('aegis-native-router-contract.json',checkpoint/'router-contract.json')]:
    fd,temp=tempfile.mkstemp(prefix='aegis-native-export-',dir='/home/troney')
    with os.fdopen(fd,'wb') as out:out.write(source.read_bytes())
    os.chown(temp,owner.st_uid,owner.st_gid);os.chmod(temp,0o600)
    os.replace(temp,pathlib.Path('/home/troney')/name)
print('ACTUAL DOMAIN NATIVE IMAGE AND FOUR STOPPED CONTAINERS PREPARED',flush=True)
print('CLIENT/BOUNDARIES DENIED; PRODUCTION INTERLOCK RETAINED; EXISTING SERVICES AND ROUTES UNCHANGED',flush=True)
