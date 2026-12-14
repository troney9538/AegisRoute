#!/usr/bin/env python3
import hashlib,json,os,pathlib,pwd,shutil,socket,subprocess,sys,tempfile
host=socket.gethostname().split('.')[0]
roles={'aegisroute-client':('client','aegis-client','10.51.0.10','10.51.0.1','a4c485cba484df882fe66197b5b474d03d2893101eb51e6809465f8e1a95cdad'),
       'aegisroute-destination':('destination','aegis-destination','10.52.0.10','10.52.0.1','dc9d50976f5d9c32af25057d289f10283e066424cacb496317379c92977b07eb')}
assert host in roles and os.geteuid()!=0,'Run as troney on client/destination VM'
role,account,source,server,fingerprint=roles[host]
package=pathlib.Path(__file__).resolve().parent
for name,digest in json.loads((package/'package-sha256.json').read_text()).items():
    path=package/name
    assert not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest()==digest,'Package digest mismatch: '+name
def run(args):return subprocess.run(args,check=True)
def routes():return [subprocess.check_output(['ip',family,'route','show','default'],text=True) for family in ['-4','-6']]
before=routes();identity=pwd.getpwnam(account)
assert hashlib.sha256(pathlib.Path('/etc/aegisroute/peers/'+host+'.pub').read_bytes()).hexdigest()==fingerprint
assert hashlib.sha256(pathlib.Path('/etc/aegisroute/bootstrap-server/allocation.pub').read_bytes()).hexdigest()=='12a93e65c0b42f70b468575671144f7dce360c9878ac856f3ac7c9d94851a0bd'
route=json.loads(subprocess.check_output(['ip','-j','route','get',server,'from',source],text=True))
assert route[0]['dev']=='eth0','Lab path must use eth0'
binary='/usr/local/libexec/aegisroute/aegis-native-remote-fetch-v1'
mode=sys.argv[1] if len(sys.argv)>1 else 'prepare'
if mode=='prepare':
    run(['sudo','-v'])
    if subprocess.run(['pkg-config','--exists','openssl','sqlite3']).returncode!=0:
        run(['sudo','dnf','install','-y','openssl-devel','sqlite-devel'])
    checkpoint=pathlib.Path(tempfile.mkdtemp(prefix='aegis-remote-issuance-vm.',dir=pathlib.Path.home()))
    run(['cmake','-S',str(package/'vm-source'),'-B',str(checkpoint/'build'),'-G','Unix Makefiles'])
    run(['cmake','--build',str(checkpoint/'build'),'-j','4'])
    run([str(checkpoint/'build/aegis-native-remote-channel-test')])
    run(['sudo','install','-o','root','-g','root','-m','0755',str(checkpoint/'build/aegis-native-remote-fetch'),binary])
    assert routes()==before,'Default routes changed'
    print('VM ENCRYPTED CLIENT TOOL PREPARED; no listeners, VPN routes or credentials activated')
    print('CHECKPOINT='+str(checkpoint))
    print('PROBE_COMMAND=python3 '+str(package/'prepare_remote_issuance_vm.py')+' probe')
elif mode=='probe':
    pin=pathlib.Path.home()/'remote-issuance-authority.pub'
    assert pin.is_file() and not pin.is_symlink() and pin.stat().st_size==1984,'Transfer server canary Authority public file first'
    target='/etc/aegisroute/remote-issuance/authority.pub'
    # This public test Authority is selected through the authenticated SSH transfer.
    print('TEST_AUTHORITY_SHA256='+hashlib.sha256(pin.read_bytes()).hexdigest(),flush=True)
    run(['sudo','install','-d','-o','root','-g','root','-m','0755','/etc/aegisroute/remote-issuance'])
    run(['sudo','install','-o','root','-g','root','-m','0644',str(pin),target])
    os.chdir('/tmp')
    run(['sudo','-H','-u',account,'timeout','--signal=TERM','--kill-after=3s','55s',binary,role,target])
    assert routes()==before,'Default routes changed'
    print('ETH0 LAB PATH VERIFIED; ETH1 INTERNET DEFAULTS UNCHANGED; VPN TRAFFIC REMAINS OFF')
else:raise SystemExit('usage: prepare_remote_issuance_vm.py prepare|probe')
