#!/usr/bin/env python3
"""Provision dormant native Trust signing material; do not modify live Trust."""
import hashlib,os,pathlib,pwd,shutil,socket,stat,subprocess,sys,tempfile

def require(ok,message):
    if not ok:raise RuntimeError(message)

def directory(path,uid,mode):
    info=path.lstat()
    require(path.resolve()==path and stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==uid and
        stat.S_IMODE(info.st_mode)==mode,'Unexpected directory ownership/mode: '+str(path))

def main():
    require(os.geteuid()==0 and socket.gethostname().split('.')[0]=='aegisroute-server' and len(sys.argv) in [3,4],
            'Root provisioning on aegisroute-server: SCRIPT GENERATOR CHECKPOINT [--preflight]')
    require(len(sys.argv)==3 or sys.argv[3]=='--preflight','Unknown operation')
    generator,checkpoint=map(pathlib.Path,sys.argv[1:3])
    require(generator.is_file() and not generator.is_symlink(),'Missing identity generator')
    require(checkpoint.is_dir() and checkpoint.owner()=='troney' and not checkpoint.is_symlink(),'Unexpected checkpoint')
    account=pwd.getpwnam('aegis-control')
    require((account.pw_uid,account.pw_gid)==(10001,10001),'Unexpected control service identity')
    home=pathlib.Path('/var/lib/aegis-control');directory(home,10001,0o700)
    private=home/'native-trust-authority'
    public=pathlib.Path('/etc/aegisroute/native-trust')
    directory(public.parent,0,0o755)
    for path in [private,public]:require(not os.path.lexists(path),'Refusing existing authority destination: '+str(path))
    previous={}
    for name in ['allocation.pub','grant.pub','controller.conf']:
        path=pathlib.Path('/etc/aegisroute/native-issuers')/name
        require(path.is_file() and not path.is_symlink(),'Existing issuer configuration missing')
        previous[path]=hashlib.sha256(path.read_bytes()).hexdigest()
    if len(sys.argv)==4:
        print('NATIVE TRUST AUTHORITY DESTINATIONS AND SERVICE ACCOUNT PREFLIGHT PASS',flush=True)
        return
    os.umask(0o077)
    work=pathlib.Path(tempfile.mkdtemp(prefix='aegis-native-authority-provision.',dir='/run'));os.chmod(work,0o755)
    tool=work/'issuer-tool';shutil.copyfile(generator,tool);os.chmod(tool,0o755)
    private.mkdir(mode=0o700);os.chown(private,10001,10001)
    def run(operation,role='trust-authority',pin=None,ok=True):
        command=[str(tool),operation,role,str(private)]
        if pin:command.append(str(pin))
        result=subprocess.run(command,cwd='/tmp',user=10001,group=10001,extra_groups=[],
            env={'PATH':'/usr/bin:/bin','HOME':str(home)},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=15)
        require((result.returncode==0)==ok,'Authority identity check failed: '+result.stdout)
        return result.stdout
    created=run('create');print(created,flush=True)
    for name,size in [('issuer.private',4064),('issuer.pub',1984)]:
        info=(private/name).lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==10001 and info.st_nlink==1 and
            stat.S_IMODE(info.st_mode)==0o600 and info.st_size==size,'Invalid authority file metadata')
    key=subprocess.check_output(['/usr/bin/cat',str(private/'issuer.pub')],cwd='/tmp',user=10001,group=10001,extra_groups=[])
    digest=hashlib.sha256(key).hexdigest()
    require(len(key)==1984 and 'public_key_sha256='+digest in created,'Authority public proof mismatch')
    require(digest not in previous.values(),'Authority must use a separate key from allocation/grant')
    public.mkdir(mode=0o755);os.chmod(public,0o755)
    def publish(path,data):
        descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o644)
        with os.fdopen(descriptor,'wb') as file:
            file.write(data);file.flush();os.fchmod(file.fileno(),0o644);os.fsync(file.fileno())
    pin=public/'authority.pub';publish(pin,key)
    configuration=('version=1\nauthority_id=aegis-native-trust-v1\nprivate_key_file='+str(private/'issuer.private')+
        '\npublic_key_file='+str(pin)+'\n')
    config=public/'authority.conf';publish(config,configuration.encode())
    descriptor=os.open(public,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:os.fsync(descriptor)
    finally:os.close(descriptor)
    verified=run('verify',pin=pin);require('public_key_sha256='+digest in verified,'Authority verification mismatch')
    print(verified,flush=True)
    run('create',ok=False)
    run('verify',role='allocation',pin=pin,ok=False)
    run('verify',role='grant',pin=pin,ok=False)
    for account_name in ['aegis-client','aegis-relay']:
        other=pwd.getpwnam(account_name)
        result=subprocess.run(['/usr/bin/test','-r',str(private/'issuer.private')],cwd='/tmp',
            user=other.pw_uid,group=other.pw_gid,extra_groups=[])
        require(result.returncode==1,'Unexpected private-key access: '+account_name)
    for path,digest_before in previous.items():require(hashlib.sha256(path.read_bytes()).hexdigest()==digest_before,'Existing issuer configuration changed')
    receipt='authority_id=aegis-native-trust-v1\npublic_key_sha256='+digest+'\nactivated=0\n'
    output=checkpoint/'authority-public-receipt.txt';output.write_text(receipt)
    owner=checkpoint.stat();os.chown(output,owner.st_uid,owner.st_gid)
    print('PASS: distinct Trust key, matching root public pin, overwrite rejection and role separation',flush=True)
    print('PASS: client and relay accounts cannot read authority private key',flush=True)
    print('NATIVE TRUST AUTHORITY IDENTITY PROVISIONED; SIGNING SERVICE NOT ACTIVATED',flush=True)
    print('PUBLIC_PIN='+str(pin),flush=True)
    print('LIVE TRUST SERVICE, DATABASE, ISSUER KEYS AND RELAY INTERLOCK: UNCHANGED',flush=True)

if __name__=='__main__':main()
