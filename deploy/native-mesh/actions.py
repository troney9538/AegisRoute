#!/usr/bin/env python3
import hashlib,json,os,pathlib,socket,subprocess,sys
package=pathlib.Path(__file__).resolve().parent
assert os.geteuid()!=0
for name,digest in json.loads((package/'package-sha256.json').read_text()).items():
    path=package/name;assert not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest()==digest,'Package checksum mismatch: '+name
mode=sys.argv[1];host=socket.gethostname().split('.')[0]
if host=='aegisroute-server':
    if mode=='prepare':subprocess.run(['bash',str(package/'prepare_server.sh')],check=True)
    else:
        repo='/home/troney/aegis-git-push.qblnOg/repo';build='/home/troney/aegis-native-credential-listener.XgppIk/build'
        checkpoint=(pathlib.Path.home()/'aegis-native-mesh-checkpoint').read_text().strip()
        subprocess.run(['sudo','python3',repo+'/cpp/router/tools/native_mesh_server.py',mode,repo,build,checkpoint,str(package/'mesh-plan.json')],check=True)
elif host in ('aegisroute-client','aegisroute-destination'):
    subprocess.run(['sudo','python3',str(package/'files/cpp/router/tools/native_mesh_vm.py'),mode],check=True)
else:raise SystemExit('Unexpected host')
