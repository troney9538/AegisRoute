#!/usr/bin/env python3
"""Export/import public relay identities through the authenticated SSH path."""
import gzip,hashlib,io,json,os,pathlib,socket,stat,subprocess,sys,tarfile,tempfile

EXPECTED={
 'A1-STAGED':'ada3e94f95b26b06e38f5569009d9e93719805361b518b67cc3ed4c1f9893d78',
 'A2-STAGED':'03f921b945fc055d575e9025f358b8409f96232f095f4e0f696db15d1e6b11eb',
 'A3-STAGED':'14709922abf79d8af1c311087310b67d75fc23f3fa137fbc0756c517be7b697a',
 'B1-STAGED':'7bb685f39df31108162d48ef570c2f4132f28c6b5916614592e7bcc12772fcf8',
 'B2-STAGED':'b782965b3027ad76cc8d2ed1329a5336117cdf04c9d60684e82c9ecc75849f78',
 'B3-STAGED':'85e5168e07b054b70622abab4815d79c8b5c9c54caa82c5bea27913f9536de3e',
 'C1':'8a996ba066a879bc0aa92bb74418b8250d88bdbbdb23ba7d20f0a8835693e900',
 'C2':'041f04c4c27d3deecf57913e8c56c6d617866b87a13debe625090e42e1042a3d',
 'C3':'91d149931e85c817e5f754e9e593fd3e277ad71b968efac4738ff5ec62a53e5d',
 'D1':'f48a1cbfeadf00d0c7585066367f0a316867f49fbad0b3660a492f69148d7b2e',
 'D2':'b359dc9f92b21b375a294c2a3b448613b278d3ac1a3ffc64d63a2fddf93db51c',
 'D3':'63deda663e96848bdd24f62ffe1052d98c0387badac80c64ba9de974f3b88fbf',
}

def require(ok,message):
    if not ok:raise RuntimeError(message)

def digest(data):return hashlib.sha256(data).hexdigest()

def root_path(path,directory=False):
    require(path.is_absolute() and path.resolve()==path,'Noncanonical root path: '+str(path))
    for parent in [path,*path.parents]:
        info=parent.lstat()
        require(info.st_uid==0 and not info.st_mode&0o022 and not stat.S_ISLNK(info.st_mode),'Unprotected public pin path: '+str(parent))
    info=path.lstat()
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink==1,'Unexpected public pin type')

def validate_files(files):
    require(set(files)=={relay+'.pub' for relay in EXPECTED}|{'relay-pin-inventory.json'},'Unexpected or missing public archive members')
    for relay,expected in EXPECTED.items():
        data=files[relay+'.pub']
        require(len(data)==1984 and digest(data)==expected,'Public relay fingerprint mismatch: '+relay)
    inventory=json.loads(files['relay-pin-inventory.json'])
    require(inventory.get('version')==1 and inventory.get('purpose')=='public relay identity pins; no routing authorization','Unexpected inventory purpose/version')
    records=inventory.get('relays',[])
    require(len(records)==len(EXPECTED),'Unexpected relay count')
    require({row['relay_id'] for row in records}==set(EXPECTED),'Relay identifiers changed')
    for row in records:
        relay=row['relay_id']
        require(row=={'relay_id':relay,'public_key_file':relay+'.pub','public_key_sha256':EXPECTED[relay]},'Unexpected pin metadata')

def read_archive(archive):
    require(archive.is_file() and not archive.is_symlink() and archive.stat().st_size<=100000,'Missing/oversized public archive')
    with gzip.open(archive,'rb') as compressed:
        expanded=compressed.read(65537)
        require(len(expanded)<=65536,'Oversized expanded tar stream')
    files={}
    with tarfile.open(fileobj=io.BytesIO(expanded),mode='r:') as tar:
        total=0
        for member in tar:
            require(member.isfile() and member.name not in files and member.name in {relay+'.pub' for relay in EXPECTED}|{'relay-pin-inventory.json'},'Unsafe, duplicate or unexpected archive member')
            require(0<member.size<=16384,'Oversized archive member')
            total+=member.size
            require(total<=50000,'Oversized expanded archive')
            files[member.name]=tar.extractfile(member).read(member.size+1)
            require(len(files[member.name])==member.size,'Truncated archive member')
    validate_files(files)
    return files

def export(home):
    source=pathlib.Path('/etc/aegisroute/native-relays')
    root_path(source,True)
    inventory=source/'inventory.json';root_path(inventory)
    require(inventory.stat().st_size<=65536,'Unexpected source inventory size')
    records=json.loads(inventory.read_text())['relays']
    require(len(records)==12 and {row['relay_id'] for row in records}==set(EXPECTED),'Provisioned relay IDs changed')
    files={}
    for relay in EXPECTED:
        path=source/(relay+'.pub');root_path(path)
        require(path.stat().st_size==1984,'Unexpected pin size')
        files[relay+'.pub']=path.read_bytes()
    clean={'version':1,'purpose':'public relay identity pins; no routing authorization','relays':[
        {'relay_id':relay,'public_key_file':relay+'.pub','public_key_sha256':value} for relay,value in EXPECTED.items()]}
    files['relay-pin-inventory.json']=(json.dumps(clean,indent=2)+'\n').encode()
    validate_files(files)
    archive=home/'aegis-native-relay-public-pins.tar.gz'
    require(not archive.exists() and not archive.is_symlink(),'Public export already exists; retain it and inspect before replacing')
    with archive.open('xb') as output:
        with tarfile.open(fileobj=output,mode='w:gz') as tar:
            for name,data in files.items():
                info=tarfile.TarInfo(name);info.size=len(data);info.mode=0o644;info.uid=0;info.gid=0;info.mtime=0
                tar.addfile(info,io.BytesIO(data))
    read_archive(archive)
    print('PUBLIC_ARCHIVE='+str(archive),flush=True)
    print('PUBLIC_ARCHIVE_SHA256='+digest(archive.read_bytes()),flush=True)
    print('TWELVE PUBLIC PINS EXPORTED; no private keys read or included',flush=True)

def install(archive):
    require(os.geteuid()==0,'Root installation required')
    files=read_archive(archive)
    destination=pathlib.Path('/etc/aegisroute/native-relays')
    root_path(destination.parent,True)
    if destination.exists() or destination.is_symlink():
        root_path(destination,True)
        require({path.name for path in destination.iterdir()}==set(files),'Existing different pin directory; no changes made')
        for name,data in files.items():
            path=destination/name;root_path(path)
            require(path.read_bytes()==data,'Existing different pin; no changes made: '+name)
        print('IDENTICAL ROOT-OWNED RELAY PINS ALREADY INSTALLED')
        return
    temporary=pathlib.Path(tempfile.mkdtemp(prefix='.relay-public-pins.',dir=destination.parent))
    for name,data in files.items():
        path=temporary/name;path.write_bytes(data);os.chmod(path,0o644)
    os.chmod(temporary,0o755)
    temporary.rename(destination)
    for relay in EXPECTED:print('VERIFIED PUBLIC PIN: '+relay+' '+EXPECTED[relay],flush=True)
    print('TWELVE ROOT-OWNED RELAY PUBLIC PINS INSTALLED; no private keys transferred',flush=True)

def main():
    os.umask(0o077)
    host=socket.gethostname().split('.')[0]
    if len(sys.argv)==3 and sys.argv[1]=='--install':
        require(host in ['aegisroute-client','aegisroute-destination'],'Unexpected destination host')
        install(pathlib.Path(sys.argv[2]));return
    require(os.geteuid()!=0,'Run as troney')
    if host=='aegisroute-server':export(pathlib.Path.home());return
    require(host in ['aegisroute-client','aegisroute-destination'],'Unexpected host')
    archive=pathlib.Path.home()/'aegis-native-relay-public-pins.tar.gz'
    read_archive(archive)
    before=[subprocess.check_output(['ip',family,'route','show','default']) for family in ['-4','-6']]
    subprocess.run(['sudo','python3',str(pathlib.Path(__file__).resolve()),'--install',str(archive)],check=True)
    after=[subprocess.check_output(['ip',family,'route','show','default']) for family in ['-4','-6']]
    require(before==after,'Default routes changed')
    print('VM DEFAULT ROUTES UNCHANGED; no listeners or circuits started',flush=True)

if __name__=='__main__':main()
