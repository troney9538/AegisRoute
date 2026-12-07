#!/usr/bin/env python3
"""Root deployment administration; router/relay application UIDs are 987/986."""
import hashlib,io,json,os,pathlib,pwd,re,secrets,shutil,socket,sqlite3,subprocess,sys,tarfile,tempfile,time
assert os.geteuid()==0 and socket.gethostname().split('.')[0]=='aegisroute-server'
mode,repo_s,build_s,checkpoint_s,plan_s=sys.argv[1:]
repo,build,checkpoint,plan_path=map(pathlib.Path,[repo_s,build_s,checkpoint_s,plan_s])
plan=json.loads(plan_path.read_text());home=pathlib.Path('/home/troney')
image='localhost/aegis-relay:native-mesh-v2'
meta_path=pathlib.Path('/etc/aegisroute/native-mesh/deployment.json')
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
def inspect(name):return json.loads(out('podman','inspect',name))[0]
def exists(name):return subprocess.run(['podman','container','exists',name]).returncode==0
def secure_dir(path):
    path=pathlib.Path(path)
    if path.exists():
        st=path.lstat();assert not path.is_symlink() and st.st_uid==0 and not st.st_mode&0o022
    else:secure_dir(path.parent);path.mkdir(mode=0o755);path.chmod(0o755)
def write(path,body,mode=0o644):
    path=pathlib.Path(path)
    if checkpoint in path.parents:
        assert path.parent.resolve().is_relative_to(checkpoint.resolve())
    else:secure_dir(path.parent)
    assert not path.is_symlink()
    fd,temp=tempfile.mkstemp(prefix='.native-',dir=path.parent)
    with os.fdopen(fd,'w') as f:f.write(body)
    os.chmod(temp,mode);os.replace(temp,path)
def export(name,data):
    owner=pwd.getpwnam('troney');fd,temp=tempfile.mkstemp(prefix='aegis-native-',dir=home)
    with os.fdopen(fd,'w') as f:json.dump(data,f,indent=2);f.write('\n')
    os.chown(temp,owner.pw_uid,owner.pw_gid);os.chmod(temp,0o600);os.replace(temp,home/name)
def denied():
    with sqlite3.connect('file:/var/lib/aegis-control/native-trust-publication/authorization.db?mode=ro',uri=True) as db:
        values=db.execute('SELECT role,identity,allowed FROM native_authorization').fetchall()
    assert values and all(v[2]==0 for v in values),'Deployment requires denied client/boundary authorization'
def state_counts():
    counts={}
    for node in plan['nodes']:
        path='/var/lib/aegis-relay/native-runtime/'+node['relay_id']+'/allocation.db'
        with sqlite3.connect('file:'+path+'?mode=ro',uri=True) as db:
            counts[node['relay_id']]=db.execute('SELECT count(*) FROM consumed_native_allocations').fetchone()[0]
    return counts
def firewall(interface,source,target,port,added):
    if subprocess.run(['systemctl','is-active','--quiet','firewalld']).returncode!=0:return
    zone=firewall_zone(interface)
    rule=f'rule family="ipv4" source address="{source}/32" destination address="{target}/32" port port="{port}" protocol="tcp" accept'
    for permanent in [False,True]:
        args=['firewall-cmd']+(['--permanent'] if permanent else [])+['--zone='+zone]
        query=subprocess.run(args+['--query-rich-rule='+rule],capture_output=True)
        assert query.returncode in [0,1]
        if query.returncode==1:
            run(args+['--add-rich-rule='+rule]);added.append({'zone':zone,'rule':rule,'permanent':permanent})
def remove_rules(rules):
    for item in reversed(rules):
        subprocess.run(['firewall-cmd']+(['--permanent'] if item['permanent'] else [])+
            ['--zone='+item['zone'],'--remove-rich-rule='+item['rule']],check=False)
def unit(name,container,relay=False):
    assert re.fullmatch(r'aegis-native-[a-z0-9-]+',name)
    path=pathlib.Path('/etc/systemd/system')/(name+'.service')
    assert not path.exists(),'Existing native unit requires inspection: '+name
    text='[Unit]\nDescription=AegisRoute native '+name+'\nAfter=network-online.target podman-restart.service\nWants=network-online.target\n'
    if relay:text+='Requires=aegisroute-native-trust-publisher.service\nAfter=aegisroute-native-trust-publisher.service\n'
    text+='[Service]\nType=simple\n'
    if relay:text+='ExecStartPre=/usr/bin/sleep 6\n'
    text+='ExecStart=/usr/bin/podman start --attach '+container+'\nExecStop=/usr/bin/podman stop --time 5 '+container+'\nRestart=on-failure\nRestartSec=6\nTimeoutStartSec=30\nTimeoutStopSec=15\n[Install]\nWantedBy=multi-user.target\n'
    write(path,text)
    return name+'.service'
def container_base(name,user,image_id,release):
    assert re.fullmatch(r'aegis-native-[a-z0-9-]+',name) and not exists(name),'Native container already exists: '+name
    return ['podman','create','--name='+name,'--pull=never','--user='+user,'--read-only',
        '--cap-drop=ALL','--security-opt=no-new-privileges','--label=io.aegisroute.native-mesh-release='+release,
        '--tmpfs=/tmp:rw,nosuid,noexec,size=16m','--tmpfs=/run:rw,nosuid,size=16m']
def wait_ready(name,marker):
    end=time.monotonic()+20
    while time.monotonic()<end:
        item=inspect(name)
        text=subprocess.run(['podman','logs',name],capture_output=True,text=True).stdout
        if item['State']['Running'] and marker in text:return
        time.sleep(.2)
    raise RuntimeError('Startup failed '+name+'\n'+out('podman','logs',name))
def app_uid(name,expected):
    item=inspect(name);pid=item['State']['Pid'];assert pid>0
    line=next(v for v in (pathlib.Path('/proc')/str(pid)/'status').read_text().splitlines() if v.startswith('Uid:'))
    assert all(int(v)==expected for v in line.split()[1:]),'Unexpected application host UID'
    return pid
if mode=='prepare':
    assert json.loads(out('podman','image','inspect','localhost/aegis-relay:native-runtime-v1'))[0]['Id'].removeprefix('sha256:')==plan['base_image_id']
    context=checkpoint/'mesh-image';context.mkdir(mode=0o700)
    for source,name in [(repo/'containers/relay/NativeMesh.Containerfile','Containerfile'),
        (build/'cpp/relay/aegis-relay','aegis-relay'),
        (build/'cpp/router/aegis-native-stream-router','aegis-native-stream-router'),
        (build/'cpp/router/aegis-native-path-probe','aegis-native-path-probe')]:
        shutil.copyfile(source,context/name);(context/name).chmod(0o755 if name!='Containerfile' else 0o644)
    run(['podman','build','--pull=never','--network=none','--file',context/'Containerfile','--tag',image,context])
    image_id=json.loads(out('podman','image','inspect',image))[0]['Id']
    for binary in ['/usr/local/bin/aegis-relay','/usr/local/libexec/aegisroute/aegis-native-stream-router','/usr/local/libexec/aegisroute/aegis-native-path-probe']:
        proof=out('podman','run','--rm','--pull=never','--network=none','--read-only','--entrypoint=/usr/bin/ldd',image_id,'-r',binary)
        assert 'not found' not in proof and 'undefined symbol' not in proof,proof
    members={'boundary-service':(build/'cpp/router/aegis-native-boundary-service').read_bytes(),
        'path-probe':(build/'cpp/router/aegis-native-path-probe').read_bytes()}
    for key,path in [('authority','/etc/aegisroute/native-trust/authority.pub'),('allocation','/etc/aegisroute/native-issuers/allocation.pub'),('grant','/etc/aegisroute/native-issuers/grant.pub')]:
        members[key+'.pub']=pathlib.Path(path).read_bytes();assert len(members[key+'.pub'])==1984
    metadata={'image_id':image_id,'peer_hashes':{},'relay_hashes':{},'entries':plan['entries']}
    for role,peer in [('client','aegisroute-client'),('destination','aegisroute-destination')]:
        metadata['peer_hashes'][role]=hashlib.sha256(pathlib.Path('/etc/aegisroute/remote-peers/'+peer+'.pub').read_bytes()).hexdigest()
    for node in plan['nodes']:
        identity=node['relay_id'];body=pathlib.Path('/etc/aegisroute/native-relays/'+identity+'.pub').read_bytes()
        metadata['relay_hashes'][identity]=hashlib.sha256(body).hexdigest()
    metadata['files']={name:hashlib.sha256(body).hexdigest() for name,body in members.items()}
    members['metadata.json']=(json.dumps(metadata,indent=2)+'\n').encode()
    bundle=home/'aegis-native-mesh-vm-bundle.tar.gz'
    fd,temp=tempfile.mkstemp(prefix='aegis-native-bundle-',dir=home);os.close(fd)
    with tarfile.open(temp,'w:gz') as archive:
        for name,body in members.items():
            info=tarfile.TarInfo(name);info.size=len(body);info.mode=0o644;archive.addfile(info,io.BytesIO(body))
    owner=pwd.getpwnam('troney');os.chown(temp,owner.pw_uid,owner.pw_gid);os.chmod(temp,0o600);os.replace(temp,bundle)
    export('aegis-native-mesh-build.json',{'image_id':image_id,'bundle_sha256':hashlib.sha256(bundle.read_bytes()).hexdigest()})
    print('NATIVE_MESH_IMAGE_AND_PUBLIC_VM_BUNDLE_PREPARED; NO LISTENER CHANGES')
elif mode in ('deploy','deploy-server'):
    server_only=mode=='deploy-server'
    denied();baseline=state_counts();release=secrets.token_hex(5)
    image_id=json.loads(out('podman','image','inspect',image))[0]['Id']
    units=[];created=[];renamed=[];rules=[];previous_watch=subprocess.run(['systemctl','is-active','--quiet','aegisroute-native-trust-publisher.service']).returncode==0
    previous_enabled=subprocess.run(['systemctl','is-enabled','--quiet','aegisroute-native-trust-publisher.service']).returncode==0
    before_routes=out('ip','-j','route');before_forward=out('sysctl','-n','net.ipv4.ip_forward')
    reference_state={n['reference_container']:inspect(n['reference_container']) for n in plan['nodes']}
    assert all(x['State']['Running'] for x in reference_state.values())
    try:
        assert not meta_path.exists(),'Native mesh deployment receipt already exists; inspect before replacing'
        for node in plan['nodes']:
            if not node['prepared_base']:
                assert not exists(node['container']);continue
            old=inspect(node['container']);assert not old['State']['Running'] and old['Image'].removeprefix('sha256:')==plan['base_image_id']
            assert old['Config']['User']=='986:985' and old['Config'].get('Labels',{}).get('io.aegisroute.native-prepared')=='true'
        for router in plan['routers']:assert not exists(router['name'])
        for name,identity in plan['network_ids'].items():
            assert json.loads(out('podman','network','inspect',name))[0]['id']==identity,'Network changed: '+name
        profile_dir=pathlib.Path('/etc/aegisroute/native-stream-routers');secure_dir(profile_dir)
        for router in plan['routers']:
            profile=profile_dir/(router['name']+'.conf')
            write(profile,''.join(k+'='+str(v)+'\n' for k,v in router['fields'].items()))
            args=container_base(router['name'],'987:986',image_id,release)
            if router['host_network']:args+=['--network=host']
            else:
                first=router['networks'][0];args+=['--network='+first['name'],'--ip='+first['ipv4'],'--ip6='+first['ipv6']]
            args+=['--volume',str(profile_dir)+':'+str(profile_dir)+':ro,z',
                '--entrypoint=/usr/local/libexec/aegisroute/aegis-native-stream-router',image_id,profile]
            run(args);created.append(router['name'])
            for link in router['networks'][1:]:run(['podman','network','connect','--ip',link['ipv4'],'--ip6',link['ipv6'],link['name'],router['name']])
            units.append(unit(router['name'],router['name']))
            for f in router.get('firewalls',[])+([router['firewall']] if router.get('firewall') else []):
                firewall(f['interface'],f['source'],f['target'],f['port'],rules)
        for node in plan['nodes']:
            identity=node['relay_id'];backup=node['container']+'-before-mesh-'+release
            if node['prepared_base']:
                run(['podman','rename',node['container'],backup]);renamed.append((node['container'],backup))
            table=pathlib.Path('/etc/aegisroute/native-transport')/(identity+'.routes')
            listener=pathlib.Path('/etc/aegisroute/native-listeners')/(identity+'.conf')
            write(table,'version=1\ninstance='+node['instance']+'\n'+''.join(a+'='+b+'\n' for a,b in node['routes'].items()))
            write(listener,'version=1\nrelay_id='+identity+'\ninstance='+node['instance']+'\nuid=986\nmode=authenticated-native-v1\n')
            config=pathlib.Path('/etc/aegisroute/native-relays/runtime')/(identity+'.conf')
            fields=dict(line.split('=',1) for line in config.read_text().splitlines())
            args=container_base(node['container'],'986:985',image_id,release)
            args+=['--network='+node['network'],'--ip='+node['ipv4'],'--ip6='+node['ipv6']]
            volumes=[('/var/lib/aegis-relay/native-identities/'+identity,'ro,z'),('/var/lib/aegis-relay/native-runtime/'+identity,'rw,z'),
                ('/etc/aegisroute/native-relays','ro,z'),('/etc/aegisroute/native-trust/authority.pub','ro,z'),
                ('/var/lib/aegis-native-trust/snapshots','ro,z'),('/etc/aegisroute/native-transport','ro,z'),('/etc/aegisroute/native-listeners','ro,z'),
                ('/etc/aegisroute/remote-peers','ro,z')]
            for path,options in volumes:args+=['--volume',path+':'+path+':'+options]
            for key,value in fields.items():
                if key.startswith('AEGIS_'):args+=['--env',key+'='+value]
            args+=['--env','AEGIS_NATIVE_TRANSPORT_TABLE='+str(table),'--env','AEGIS_NATIVE_LISTENER_POLICY='+str(listener),
                image_id,'7000','--relay-id',identity,'--listen-dual-stack']
            run(args);created.append(node['container']);units.append(unit(node['container'],node['container'],True))
        run(['systemctl','daemon-reload']);run(['systemctl','start','aegisroute-native-trust-publisher.service'])
        for name in units:run(['systemctl','start',name])
        pids={}
        for router in plan['routers']:wait_ready(router['name'],'NATIVE_STREAM_ROUTER_READY');pids[router['name']]=app_uid(router['name'],987)
        for node in plan['nodes']:wait_ready(node['container'],'Listening on');pids[node['container']]=app_uid(node['container'],986)
        proofs=[]
        def probe(node,kind,identity,instance,pin,endpoint):
            value=out('podman','exec','--user','986:985',node['container'],'/usr/local/libexec/aegisroute/aegis-native-path-probe',kind,identity,instance,pin,endpoint)
            print(value,flush=True);proofs.append(value.strip())
        for node in plan['nodes']:
            for target in plan['nodes']:
                pin='/etc/aegisroute/native-relays/'+target['relay_id']+'.pub'
                for endpoint in [target['ipv4']+':7000','['+target['ipv6']+']:7000']:
                    probe(node,'relay',target['relay_id'],target['instance'],pin,endpoint)
            for kind,identity,instance,address in ([] if server_only else [('edge','aegisroute-client','native-edge-v1','10.51.0.10'),('exit','aegisroute-destination','native-exit-v1','10.52.0.10')]):
                pin='/etc/aegisroute/remote-peers/'+identity+'.pub'
                probe(node,kind,identity,instance,pin,address+':17443')
                probe(node,'deny',identity,instance,pin,address+':17443')
            first=next(t for t in plan['nodes'] if t['relay_id']!=node['relay_id'])
            probe(node,'deny',first['relay_id'],first['instance'],'/etc/aegisroute/native-relays/'+first['relay_id']+'.pub',first['ipv4']+':7000')
        denied();assert state_counts()==baseline,'Readiness/negative probes consumed an allocation'
        for name,before in reference_state.items():
            current=inspect(name)
            assert current['State']['Running'] and current['Image']==before['Image'] and current['Args']==before['Args'],'Existing relay changed: '+name
        verified=out('/usr/local/libexec/aegisroute/aegis-native-trust-publish-v1','verify',
            '/etc/aegisroute/native-trust/publication.conf','/var/lib/aegis-control/native-trust-publication/sequences.db','/var/lib/aegis-native-trust/snapshots')
        assert 'client_allowed=1' not in verified and 'edge_allowed=1' not in verified and 'exit_allowed=1' not in verified
        assert out('ip','-j','route')==before_routes and out('sysctl','-n','net.ipv4.ip_forward')==before_forward
        metadata={'status':('SERVER_MESH_VERIFIED_BOUNDARIES_PENDING' if server_only else 'RUNNING_DENY_VERIFIED'),'release':release,'units':units,'containers':created,'renamed':renamed,'rules':rules,
            'previous_watch_active':previous_watch,'previous_watch_enabled':previous_enabled,'image_id':image_id,'proofs':proofs,'pids':pids,'plan':plan,'checkpoint':str(checkpoint),
            'payload_enabled':False,'vm_checks_pending':server_only,'git_push':'pending integrated infrastructure result review'}
        write(meta_path,json.dumps(metadata,indent=2)+'\n',0o600);export('aegis-native-mesh-result.json',metadata)
        print('SERVER MESH VERIFIED; VM ENTRY/BOUNDARY CHECKS PENDING; PAYLOAD DENIED' if server_only else 'ACTUAL NATIVE MESH / ENTRY SERVICES / EDGE AND EXIT PATHS RUNNING; PAYLOAD AUTHORIZATION DENIED')
    except BaseException:
        for name in reversed(created):
            log=subprocess.run(['podman','logs',name],capture_output=True,text=True).stdout
            write(checkpoint/(name+'.log'),log)
        for name in reversed(units):subprocess.run(['systemctl','stop',name],check=False)
        for name in reversed(created):
            if exists(name) and inspect(name)['Config'].get('Labels',{}).get('io.aegisroute.native-mesh-release')==release:
                subprocess.run(['podman','rm','--force',name],check=False)
        for original,backup in reversed(renamed):
            if exists(backup) and not exists(original):subprocess.run(['podman','rename',backup,original],check=False)
        for name in units:
            path=pathlib.Path('/etc/systemd/system')/name
            if path.is_file():path.unlink()
        run(['systemctl','daemon-reload']);remove_rules(rules)
        if not previous_watch:subprocess.run(['systemctl','stop','aegisroute-native-trust-publisher.service'],check=False)
        raise
elif mode in ('enable','enable-server'):
    metadata=json.loads(meta_path.read_text());denied();assert metadata['status']==('SERVER_MESH_VERIFIED_BOUNDARIES_PENDING' if mode=='enable-server' else 'RUNNING_DENY_VERIFIED')
    for name in metadata['units']:run(['systemctl','is-active','--quiet',name])
    run(['systemctl','enable','aegisroute-native-trust-publisher.service',*metadata['units']])
    metadata['status']=('SERVER_MESH_ENABLED_BOUNDARIES_PENDING' if mode=='enable-server' else 'INFRASTRUCTURE_ENABLED_PAYLOAD_DENIED');write(meta_path,json.dumps(metadata,indent=2)+'\n',0o600)
    export('aegis-native-mesh-result.json',metadata);print('NATIVE INFRASTRUCTURE ENABLED; VPN PAYLOAD REMAINS DENIED')
elif mode=='rollback':
    if not meta_path.exists():sys.exit(0)
    metadata=json.loads(meta_path.read_text())
    for name in reversed(metadata['units']):
        assert re.fullmatch(r'aegis-native-[a-z0-9-]+\.service',name)
        subprocess.run(['systemctl','disable','--now',name],check=False)
    for name in reversed(metadata['containers']):
        if exists(name) and inspect(name)['Config'].get('Labels',{}).get('io.aegisroute.native-mesh-release')==metadata['release']:
            subprocess.run(['podman','rm','--force',name],check=False)
    for original,backup in reversed(metadata['renamed']):
        if exists(backup) and not exists(original):run(['podman','rename',backup,original])
    remove_rules(metadata['rules'])
    if not metadata.get('previous_watch_enabled',False):subprocess.run(['systemctl','disable','aegisroute-native-trust-publisher.service'],check=False)
    if not metadata['previous_watch_active']:subprocess.run(['systemctl','stop','aegisroute-native-trust-publisher.service'],check=False)
    metadata['status']='ROLLED_BACK';write(meta_path,json.dumps(metadata,indent=2)+'\n',0o600)
else:raise SystemExit('mode prepare|deploy|enable|rollback')
