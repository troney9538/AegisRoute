#!/usr/bin/env python3
"""Explicit development provisioning; never invoked by relay runtime."""
import hashlib,json,os,pathlib,pwd,re,shutil,socket,stat,subprocess,sys

def require(ok,message):
    if not ok:raise RuntimeError(message)

def protected_directory(path,uid,mode):
    require(path.is_absolute() and path.resolve()==path,'Noncanonical directory: '+str(path))
    info=path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==uid and stat.S_IMODE(info.st_mode)==mode,
            'Unexpected directory ownership/mode: '+str(path))

def main():
    require(os.geteuid()==0 and socket.gethostname().split('.')[0]=='aegisroute-server','Root provisioning on aegisroute-server only')
    require(len(sys.argv)==3,'usage: provision_native_identities.py GENERATOR CHECKPOINT')
    generator,checkpoint=map(pathlib.Path,sys.argv[1:])
    require(generator.is_file() and not generator.is_symlink(),'Missing identity generator')
    require(checkpoint.is_dir() and not checkpoint.is_symlink() and checkpoint.owner()=='troney','Unexpected checkpoint')
    os.umask(0o077)
    account=pwd.getpwnam('aegis-relay')
    require(account.pw_uid not in [0,1000,10001] and account.pw_dir=='/var/lib/aegis-relay','Unexpected relay service account')
    home=pathlib.Path(account.pw_dir)
    protected_directory(home,account.pw_uid,0o700)
    private=home/'native-identities'
    public=pathlib.Path('/etc/aegisroute/native-relays')
    require(not private.exists() and not private.is_symlink(),'Identity directory already exists; refusing key replacement')
    require(not public.exists() and not public.is_symlink(),'Public pin directory already exists; refusing pin replacement')
    protected_directory(public.parent,0,0o755)
    names=['aegis-'+domain+str(i)+('-staged' if domain in 'ab' else '') for domain in 'abcd' for i in range(1,4)]
    items=json.loads(subprocess.check_output(['podman','inspect',*names],text=True))
    require(len(items)==12,'Expected twelve candidate reference containers')
    records=[];ids=set()
    for item in items:
        name=item['Name'].lstrip('/')
        require(name in names and item['State']['Running'],'Missing running reference container: '+name)
        args=item.get('Args',[])
        require(args.count('--relay-id')==1,'Expected explicit relay ID in '+name)
        index=args.index('--relay-id')
        require(index+1<len(args),'Missing relay ID argument')
        relay=args[index+1]
        require(re.fullmatch(r'[A-Za-z0-9_-]{1,32}',relay) is not None and relay not in ids,'Invalid/duplicate relay ID: '+relay)
        ids.add(relay)
        environment=dict(entry.split('=',1) for entry in item['Config'].get('Env',[]) if '=' in entry)
        require('AEGIS_RELAY_HYBRID_KEY_FILE' not in environment and environment.get('AEGIS_NATIVE_ROUTING')!='1',
                'Reference already has native identity/runtime; inspect before provisioning: '+name)
        records.append({'relay_id':relay,'domain':name.removeprefix('aegis-')[0].upper(),
            'reference_container':name,'reference_networks':{network:{'ipv4':cfg.get('IPAddress',''),'ipv6':cfg.get('GlobalIPv6Address','')}
                for network,cfg in item.get('NetworkSettings',{}).get('Networks',{}).items()},
            'instance_id':'native-'+relay+'-v1','native_runtime_active':False})
    # All twelve references and both absent destinations passed before changes.
    private.mkdir(mode=0o700);os.chown(private,account.pw_uid,account.pw_gid)
    public.mkdir(mode=0o755);os.chmod(public,0o755)
    tool=checkpoint/'identity-generator'
    shutil.copyfile(generator,tool);os.chown(tool,0,0);os.chmod(tool,0o755)
    # The service account cannot traverse troney's checkpoint, so use its own home.
    runtime_tool=private/'provisioning-generator'
    shutil.copyfile(tool,runtime_tool);os.chown(runtime_tool,0,0);os.chmod(runtime_tool,0o755)
    require(hashlib.sha256(runtime_tool.read_bytes()).digest()==hashlib.sha256(generator.read_bytes()).digest(),'Generator copy mismatch')
    fingerprints=set()
    for record in records:
        relay=record['relay_id'];directory=private/relay
        directory.mkdir(mode=0o700);os.chown(directory,account.pw_uid,account.pw_gid)
        result=subprocess.run([str(runtime_tool),str(directory)],cwd=home,user=account.pw_uid,group=account.pw_gid,
            extra_groups=[],env={'PATH':'/usr/bin:/bin','HOME':str(home)},text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=True,timeout=15)
        (checkpoint/(relay+'-generation.log')).write_text(result.stdout)
        for name,size in [('identity.private',4064),('identity.pub',1984)]:
            info=(directory/name).lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid==account.pw_uid and info.st_gid==account.pw_gid and
                stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and info.st_size==size,'Generated identity metadata mismatch')
        pin=public/(relay+'.pub')
        public_bytes=subprocess.check_output(['/usr/bin/cat',str(directory/'identity.pub')],cwd=home,
            user=account.pw_uid,group=account.pw_gid,extra_groups=[])
        require(len(public_bytes)==1984,'Invalid public identity length')
        pin.write_bytes(public_bytes);os.chmod(pin,0o644)
        digest=hashlib.sha256(public_bytes).hexdigest()
        require('public_key_sha256='+digest in result.stdout and digest not in fingerprints,'Identity/public pin mismatch or duplicate key')
        fingerprints.add(digest)
        denied=subprocess.run(['/usr/bin/test','-r',str(directory/'identity.private')],cwd='/tmp',user=10001,group=10001,extra_groups=[])
        require(denied.returncode==1,'Control account unexpectedly reads relay private identity')
        again=subprocess.run([str(runtime_tool),str(directory)],cwd=home,user=account.pw_uid,group=account.pw_gid,
            extra_groups=[],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
        require(again.returncode!=0,'Generator unexpectedly permits identity overwrite')
        record.update(service_account='aegis-relay',private_key_file=str(directory/'identity.private'),
                      public_key_file=str(pin),public_key_sha256=digest)
        print('PINNED: '+relay+' sha256='+digest,flush=True)
    manifest={'version':1,'purpose':'native relay candidate identities; not deployed',
              'service_uid':account.pw_uid,'service_gid':account.pw_gid,'relays':records}
    encoded=json.dumps(manifest,indent=2)+'\n'
    (public/'inventory.json').write_text(encoded);os.chmod(public/'inventory.json',0o644)
    (checkpoint/'public-inventory.json').write_text(encoded)
    runtime_tool.unlink()
    for path in checkpoint.iterdir():
        if path.is_file():os.chown(path,checkpoint.stat().st_uid,checkpoint.stat().st_gid)
    print('TWELVE DISTINCT NATIVE RELAY IDENTITIES PROVISIONED AND PUBLIC PINS VERIFIED',flush=True)
    print('PRIVATE KEYS: service-owned mode 0600 below '+str(private),flush=True)
    print('PUBLIC INVENTORY: '+str(public/'inventory.json'),flush=True)
    print('OVERWRITE REJECTION AND CONTROL-UID PRIVATE-KEY ISOLATION: PASS',flush=True)
    print('CONTAINERS, NETWORKING, DATABASES AND STARTUP INTERLOCK: UNCHANGED',flush=True)

if __name__=='__main__':main()
