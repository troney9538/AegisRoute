#!/usr/bin/env python3
import hashlib,json,os,pathlib,shutil,socket,subprocess,sys,tempfile
assert socket.gethostname().split('.')[0]=='aegisroute-server' and os.geteuid()!=0
os.umask(0o077)
package=pathlib.Path(__file__).resolve().parent
for name,digest in json.loads((package/'package-sha256.json').read_text()).items():
    path=package/name
    assert not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest()==digest,'Package digest mismatch: '+name
repo=pathlib.Path('/home/troney/aegis-git-push.qblnOg/repo')
build=pathlib.Path('/home/troney/aegis-native-credential-listener.XgppIk/build')
mode=sys.argv[1] if len(sys.argv)>1 else 'prepare'
def run(args):return subprocess.run(list(map(str,args)),check=True)
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def git(*args):return subprocess.check_output(['git','-C',str(repo),*args],text=True).strip()
assert git('branch','--show-current')=='feature/native-service-runtime'
assert git('rev-parse','HEAD')=='26496e269cdcb552e9447dddc4145575a3b34133'
relay=repo/'cpp/relay/src/main.cpp';relay_hash=sha(relay)
assert relay.read_text().count('"authenticated circuit dispatch not yet enabled\\n"')==1
guards=json.loads((package/'source-guards.json').read_text())
for name,digest in guards.items():
    assert sha(repo/name)==digest,'Encrypted channel prerequisite source mismatch: '+name
if mode=='prepare':
    checkpoint=pathlib.Path(tempfile.mkdtemp(prefix='aegis-remote-issuance-build.',dir=pathlib.Path.home()))
    print('CHECKPOINT='+str(checkpoint),flush=True)
    manifest=json.loads((package/'server-manifest.json').read_text())
    for name,row in manifest.items():
        target=repo/name;incoming=package/'files'/name
        assert not target.is_symlink() and not incoming.is_symlink()
        assert sha(incoming)==row['after']
        assert (sha(target) if target.exists() else None) in [row['before'],row['after']],'Unexpected source: '+name
    for name,row in manifest.items():
        target=repo/name
        if target.exists():
            backup=checkpoint/'before'/name;backup.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(target,backup)
        target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(package/'files'/name,target)
        print('INSTALLED: '+name,flush=True)
    run(['cmake','-S',repo,'-B',build,'-DBUILD_TESTING=ON'])
    run(['cmake','--build',build,'--target','aegis-controller','aegis-policy','aegis-native-remote-fixture','aegis-native-remote-fetch','aegis-native-remote-channel-test','-j','4'])
    run(['ctest','--test-dir',build,'--no-tests=error','-R','^aegis-native-remote-channel-test$','--output-on-failure','--timeout','120'])
    assert sha(relay)==relay_hash
    run(['git','-C',repo,'diff','--check'])
    print('SERVER REMOTE ISSUANCE BUILD PREPARED; no listeners started')
    print('Prepare both VM tools before opening the 30-minute server window.')
    print('START_COMMAND=python3 '+str(package/'prepare_remote_issuance_server.py')+' start')
elif mode=='start':
    for name,row in json.loads((package/'server-manifest.json').read_text()).items():
        assert sha(repo/name)==row['after'],'Prepare server package before starting: '+name
    checkpoint=pathlib.Path(tempfile.mkdtemp(prefix='aegis-remote-issuance-window.',dir=pathlib.Path.home()))
    run(['sudo','-v'])
    run(['sudo','python3',package/'start_remote_issuance.py',repo,build,checkpoint,package/'remote_issuance_manager.py'])
    export=pathlib.Path.home()/'remote-issuance-authority.pub'
    assert not export.is_symlink()
    shutil.copyfile(checkpoint/'remote-issuance-authority.pub',export)
    print('PUBLIC_AUTHORITY_FOR_VM_TRANSFER='+str(export))
    print('CHECKPOINT='+str(checkpoint))
else:raise SystemExit('usage: prepare_remote_issuance_server.py prepare|start')
