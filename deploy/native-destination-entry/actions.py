import hashlib,json,os,pathlib,shutil,socket,subprocess,sys
assert os.geteuid()!=0
package=pathlib.Path(__file__).resolve().parent
for name,digest in json.loads((package/'SHA256.json').read_text()).items():
    p=package/name;assert not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==digest
mode=sys.argv[1];host=socket.gethostname().split('.')[0]
if host=='aegisroute-server':
    repo=pathlib.Path('/home/troney/aegis-git-push.qblnOg/repo')
    assert subprocess.check_output(['git','-C',str(repo),'branch','--show-current'],text=True).strip()=='feature/native-service-runtime'
    # Persist only public source and orchestration for the later explicit Git push.
    for name in ['server.py','vm.py','actions.py','Connect_AegisRoute_Destination.ps1']:
        target=repo/'deploy/native-destination-entry'/name
        assert not target.is_symlink()
        if target.exists():assert target.read_bytes()==(package/name).read_bytes(),'Existing stage source differs'
    for name in ['server.py','vm.py','actions.py','Connect_AegisRoute_Destination.ps1']:
        target=repo/'deploy/native-destination-entry'/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(package/name,target)
    subprocess.run(['sudo','python3',str(repo/'deploy/native-destination-entry/server.py'),mode],check=True)
elif host=='aegisroute-destination':
    assert mode in ['prepare','enable','rollback']
    subprocess.run(['sudo','python3',str(package/'vm.py'),mode],check=True)
else:raise SystemExit('This stage permits only server and destination; client is excluded')
