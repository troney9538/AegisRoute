import hashlib,json,os,pathlib,pwd,socket,sqlite3,subprocess,sys,tempfile
assert os.geteuid()==0 and socket.gethostname().split('.')[0]=='aegisroute-server'
mode=sys.argv[1]
def out(*args):return subprocess.check_output(list(args),text=True)
def run(*args):subprocess.run(list(args),check=True)
path=pathlib.Path('/etc/aegisroute/native-mesh/deployment.json')
assert not path.is_symlink() and path.stat().st_uid==0 and path.stat().st_mode&0o777==0o600
meta=json.loads(path.read_text())
assert meta['status']=='SERVER_MESH_ENABLED_BOUNDARIES_PENDING' and meta['release']=='91a7d9c25b'
assert not meta['payload_enabled'] and meta['vm_checks_pending']
assert len(meta['plan']['nodes'])==12 and len(meta['units'])==104
for unit in meta['units']:
    run('systemctl','is-active','--quiet',unit)
    run('systemctl','is-enabled','--quiet',unit)
def denied():
    with sqlite3.connect('file:/var/lib/aegis-control/native-trust-publication/authorization.db?mode=ro',uri=True) as db:
        rows=db.execute('SELECT allowed FROM native_authorization').fetchall()
    assert rows and all(row[0]==0 for row in rows),'Authorization must remain denied'
def counts():
    result={}
    for node in meta['plan']['nodes']:
        with sqlite3.connect('file:/var/lib/aegis-relay/native-runtime/'+node['relay_id']+'/allocation.db?mode=ro',uri=True) as db:
            result[node['relay_id']]=db.execute('SELECT count(*) FROM consumed_native_allocations').fetchone()[0]
    return result
denied()
if mode=='preflight':
    print('SERVER RUNNING RELEASE VERIFIED; no services changed')
elif mode=='verify':
    baseline=counts();proofs=[]
    for node in meta['plan']['nodes']:
        item=json.loads(out('podman','inspect',node['container']))[0]
        assert item['State']['Running'] and item['Config']['User']=='986:985'
        assert item['Image']==meta['image_id']
        for kind in ['exit','deny']:
            command=['podman','exec','--user','986:985',node['container'],
                '/usr/local/libexec/aegisroute/aegis-native-path-probe',kind,
                'aegisroute-destination','native-exit-v1','/etc/aegisroute/remote-peers/aegisroute-destination.pub','10.52.0.10:17443']
            proof=out(*command);print(proof,flush=True);proofs.append(proof.strip())
    denied();assert counts()==baseline,'Readiness probes must not consume allocations'
    result={'status':'DESTINATION_TRANSPORT_VERIFIED_CIRCUIT_PAYLOAD_PENDING','release':meta['release'],
        'proofs':proofs,'payload_enabled':False,'circuit_payload_pending':True,
        'server_services_restarted':False,'allocation_counts_unchanged':True}
    owner=pwd.getpwnam('troney')
    fd,temp=tempfile.mkstemp(prefix='aegis-destination-stage-',dir='/home/troney')
    with os.fdopen(fd,'w') as f:json.dump(result,f,indent=2);f.write('\n')
    os.chown(temp,owner.pw_uid,owner.pw_gid);os.chmod(temp,0o600)
    os.replace(temp,'/home/troney/aegis-native-destination-stage-result.json')
    print('TWELVE SERVER-TO-DESTINATION EXIT PROOFS AND TWELVE DATA DENIALS PASS; payload remains off')
else:raise SystemExit('mode preflight|verify')
