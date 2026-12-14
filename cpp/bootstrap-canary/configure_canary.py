#!/usr/bin/env python3
"""Install the bounded identity canary; authorize only lab endpoints for 20 minutes."""
import hashlib,json,os,pathlib,pwd,secrets,shutil,socket,stat,subprocess,sys,tempfile,time
assert os.geteuid()==0
SERVER_FP='12a93e65c0b42f70b468575671144f7dce360c9878ac856f3ac7c9d94851a0bd'
PEERS={
 'aegisroute-client':dict(role='client',account='aegis-client',uid=966,source='10.51.0.10',server='10.51.0.1',interface='eth1',fingerprint='a4c485cba484df882fe66197b5b474d03d2893101eb51e6809465f8e1a95cdad'),
 'aegisroute-destination':dict(role='destination',account='aegis-destination',uid=987,source='10.52.0.10',server='10.52.0.1',interface='eth2',fingerprint='dc9d50976f5d9c32af25057d289f10283e066424cacb496317379c92977b07eb'),
}
def check(ok,why):
    if not ok:raise RuntimeError(why)
def root_public(path,size=1984):
    path=pathlib.Path(path)
    for parent in reversed(path.parents):
        s=parent.lstat();check(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not(s.st_mode&0o022),'Unsafe public parent')
    s=path.lstat();check(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o644 and s.st_size==size,'Unsafe public pin')
    return path.read_bytes()
def protected_directory(path):
    if not path.exists():
        protected_directory(path.parent);path.mkdir(mode=0o755);os.chmod(path,0o755)
    s=path.lstat();check(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not(s.st_mode&0o022) and (s.st_mode&1),'Unsafe executable/public directory')
def private_metadata(path,uid):
    path=pathlib.Path(path);s=path.lstat();d=path.parent.lstat()
    check(path.resolve()==path and stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600 and s.st_size==4064,'Unsafe private-key metadata')
    check(stat.S_ISDIR(d.st_mode) and d.st_uid==uid and stat.S_IMODE(d.st_mode)==0o700,'Unsafe private key directory')
def interface_has(interface,address):
    rows=json.loads(subprocess.check_output(['ip','-j','-4','address','show','dev',interface],text=True))
    return any(a.get('local')==address for row in rows for a in row['addr_info'])
def rich_rule(peer):
    return 'rule family="ipv4" source address="'+peer['source']+'/32" destination address="'+peer['server']+'/32" port port="17202" protocol="tcp" accept'
def main():
    host=socket.gethostname().split('.')[0];check(host=='aegisroute-server' or host in PEERS,'Unexpected host')
    binary=pathlib.Path(sys.argv[1]);check(binary.is_file() and not binary.is_symlink(),'Candidate binary missing')
    candidate=binary.lstat();check(candidate.st_uid==pwd.getpwnam('troney').pw_uid and candidate.st_nlink==1 and candidate.st_size<5*1024*1024,'Unsafe candidate binary metadata')
    check(binary.read_bytes()[:4]==b'\x7fELF','Candidate is not a Linux ELF executable')
    server=host=='aegisroute-server'
    if server:
        check(pwd.getpwnam('aegis-control').pw_uid==10001,'Wrong control UID')
        own=root_public('/etc/aegisroute/native-issuers/allocation.pub');check(hashlib.sha256(own).hexdigest()==SERVER_FP,'Server signing identity changed')
        private_metadata('/var/lib/aegis-control/native-issuers/allocation/issuer.private',10001)
        for name,peer in PEERS.items():
            check(interface_has(peer['interface'],peer['server']),'Server lab address/interface mismatch')
            check(hashlib.sha256(root_public('/etc/aegisroute/remote-peers/'+name+'.pub')).hexdigest()==peer['fingerprint'],'Registered VM pin mismatch')
        ports=subprocess.check_output(['ss','-H','-lnt','sport = :17202'],text=True)
        check(not ports.strip(),'Canary port 17202 already has a listener; no replacement performed')
    else:
        peer=PEERS[host];entry=pwd.getpwnam(peer['account']);check(entry.pw_uid==peer['uid'],'VM service UID changed')
        check(interface_has('eth0',peer['source']),'VM lab IPv4 is not on eth0')
        route=json.loads(subprocess.check_output(['ip','-j','-4','route','get',peer['server'],'from',peer['source']],text=True))
        check(route and all(row.get('dev')=='eth0' for row in route),'VM canary route must use eth0')
        private_metadata('/var/lib/'+peer['account']+'/identity/identity.private',entry.pw_uid)
        check(hashlib.sha256(root_public('/etc/aegisroute/peers/'+host+'.pub')).hexdigest()==peer['fingerprint'],'VM public identity changed')
        incoming=pathlib.Path(sys.argv[2]);s=incoming.lstat();check(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size==1984,'Unsafe incoming server public pin')
        public=incoming.read_bytes();check(hashlib.sha256(public).hexdigest()==SERVER_FP,'Transferred server fingerprint mismatch')
        parent=pathlib.Path('/etc/aegisroute/bootstrap-server');protected_directory(parent);pin=parent/'allocation.pub'
        if os.path.lexists(pin):check(root_public(pin)==public,'Refusing changed server pin')
        else:
            fd=os.open(pin,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o644)
            with os.fdopen(fd,'wb') as f:f.write(public);f.flush();os.fchmod(f.fileno(),0o644);os.fsync(f.fileno())
        print('PASS: reciprocal root-owned server public pin verified',flush=True)
    parent=pathlib.Path('/usr/local/libexec/aegisroute');protected_directory(parent)
    installed=parent/'aegis-native-bootstrap-canary-v1';data=binary.read_bytes()
    if os.path.lexists(installed):
        s=installed.lstat();check(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o755,'Unexpected existing canary binary')
        if installed.read_bytes()!=data:
            backup=installed.with_name(installed.name+'.before-'+secrets.token_hex(4));shutil.copyfile(installed,backup);os.chmod(backup,0o755)
    fd,temporary=tempfile.mkstemp(prefix='.bootstrap-',dir=parent)
    with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fchmod(f.fileno(),0o755);os.fsync(f.fileno())
    os.replace(temporary,installed)
    if shutil.which('restorecon'):subprocess.run(['restorecon','-F',str(installed)],check=True)
    if not server:
        print('VM_BOOTSTRAP_READY role='+peer['role']+' account='+peer['account']+' interface=eth0',flush=True)
        print('Run run_vm_probes.sh after both server listeners start; internet routes unchanged',flush=True);return
    units=[];rules=[];suffix=secrets.token_hex(3)
    try:
        firewalld=subprocess.run(['systemctl','is-active','--quiet','firewalld']).returncode==0
        for peer in PEERS.values():
            if firewalld:
                zone=subprocess.run(['firewall-cmd','--get-zone-of-interface='+peer['interface']],capture_output=True,text=True).stdout.strip()
                if not zone or zone=='no zone':zone=subprocess.check_output(['firewall-cmd','--get-default-zone'],text=True).strip()
                check(zone and '\n' not in zone,'Invalid interface zone')
                rule=rich_rule(peer)
                query=subprocess.run(['firewall-cmd','--zone='+zone,'--query-rich-rule='+rule],capture_output=True)
                check(query.returncode in [0,1],'Cannot query scoped firewall rule')
                if query.returncode==1:
                    subprocess.run(['firewall-cmd','--zone='+zone,'--add-rich-rule='+rule,'--timeout=1200'],check=True)
                    rules.append((zone,rule))
            unit='aegis-bootstrap-'+peer['role']+'-'+suffix;units.append(unit)
            subprocess.run(['systemd-run','--collect','--unit='+unit,
                '--property=User=aegis-control','--property=Group=aegis-control',
                '--property=WorkingDirectory=/var/lib/aegis-control','--property=NoNewPrivileges=yes',
                '--property=ProtectSystem=strict','--property=ProtectHome=yes',
                '--property=CapabilityBoundingSet=','--property=RuntimeMaxSec=1205',
                '--property=TimeoutStopSec=5','--property=Restart=no',str(installed),'listen',peer['role']],check=True)
            ready=False
            for _ in range(80):
                listeners=subprocess.check_output(['ss','-H','-lnt','sport = :17202'],text=True)
                if peer['server']+':17202' in listeners:ready=True;break
                time.sleep(.05)
            check(ready,'Listener did not start; inspect journal for '+unit)
            print('CANARY_LISTENER_READY role='+peer['role']+' address='+peer['server']+':17202 unit='+unit,flush=True)
        print('CANARY_UNITS_JSON='+json.dumps(units),flush=True)
        print('SERVER BOOTSTRAP WINDOW OPEN: 20 minutes; automatic stop and added firewall-rule expiry',flush=True)
        print('IDENTITY PROOF ONLY: credentials, onion circuits and VPN traffic are not enabled',flush=True)
    except BaseException:
        for unit in units:
            subprocess.run(['journalctl','-u',unit,'-n','30','--no-pager'],check=False)
            subprocess.run(['systemctl','stop',unit],check=False)
        for zone,rule in rules:subprocess.run(['firewall-cmd','--zone='+zone,'--remove-rich-rule='+rule],check=False)
        raise
if __name__=='__main__':main()
