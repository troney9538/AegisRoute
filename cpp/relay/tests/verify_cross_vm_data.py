#!/usr/bin/env python3
"""Preserve evidence and stop only units/rules belonging to this bounded run."""
import hashlib,json,os,pathlib,re,subprocess,sys,tempfile
assert os.geteuid()==0
receipt=pathlib.Path('/home/troney/aegis-cross-vm-run.json')
if not receipt.exists():sys.exit(0 if sys.argv[1]=='stop' else 1)
meta=json.loads(receipt.read_text());root=pathlib.Path(meta['root'])
assert re.fullmatch(r'/run/aegis-cross-vm-data\.[A-Za-z0-9_]+',str(root))
assert re.fullmatch('[a-f0-9]{12}',meta['tag'])
assert root.lstat().st_uid==0 and not root.is_symlink()
authoritative=root/'canary.json'
assert authoritative.lstat().st_uid==0 and not authoritative.is_symlink()
assert json.loads(authoritative.read_text())==meta,'Run receipt differs from root-owned test metadata'
assert all(re.fullmatch(r'aegis-xvm-[a-z0-9-]+-'+meta['tag'],unit) for unit in meta['units'])
checkpoint=pathlib.Path(tempfile.mkdtemp(prefix='aegis-cross-vm-data-evidence.',dir='/home/troney'))
owner=receipt.stat();os.chown(checkpoint,owner.st_uid,owner.st_gid)
try:
    if sys.argv[1]=='verify-stop':
        client=pathlib.Path('/home/troney/aegis-cross-vm-client-results.txt')
        assert client.is_file() and not client.is_symlink() and client.stat().st_size<100000
        text=client.read_text();(checkpoint/'client-results.txt').write_text(text)
        routes={'outbound':[],'return':[]}
        for line in text.splitlines():
            if line.startswith('HOP '):
                _,direction,relay,circuit=line.split()
                assert direction in routes and relay in meta['relay_ids'] and int(circuit)>0
                routes[direction].append((relay,int(circuit)))
        assert len(routes['outbound'])==3 and len(routes['return'])==4,'Client did not complete both paths'
        assert len({cid for path in routes.values() for _,cid in path})==7,'Circuit IDs reused'
        events={}
        for relay in meta['relay_ids']:
            log=(root/'relay-events'/(relay+'.log')).read_text(errors='replace')
            (checkpoint/(relay+'.log')).write_text(log)
            events[relay]=[list(map(int,line.split()[1:])) for line in log.splitlines() if line.startswith('EVENT ')]
        for direction,path in routes.items():
            for relay,circuit in path:
                rows=[e for e in events[relay] if e[0]==circuit and e[2]==1]
                assert sum(e[3]==3 and e[4]==1 for e in rows)==1,(relay,'exactly one accepted data cell')
                assert sum(e[3]==11 and e[4]==1 and e[1]==0 for e in rows)==1,(relay,'recursive retirement did not erase circuit')
            relay,circuit=path[0];rows=[e for e in events[relay] if e[0]==circuit and e[2]==1]
            assert sum(e[3]==3 and e[4]==0 for e in rows)==3,'Tamper/replay/post-retirement data rejection missing'
            assert sum(e[3]==11 and e[4]==0 for e in rows)==2,'Tampered/repeated retirement rejection missing'
        controller=(root/'state/controller.log').read_text(errors='replace')
        assert 'REMOTE_BOUNDARY_RESULT role=destination status=0' in controller and 'REMOTE_BOUNDARY_RESULT role=client status=0' in controller
        (checkpoint/'controller.log').write_text(controller)
        (checkpoint/'policy.log').write_bytes((root/'state/policy.log').read_bytes())
        (checkpoint/'result.json').write_text(json.dumps({'result':'PASS','routes':routes,'tag':meta['tag'],
            'scope':'IPv4 eth0 VM payloads through server loopback native relay workers; signed fixture inputs; no TUN VPN'},indent=2)+'\n')
        print('CROSS_VM_NATIVE_DATA_AND_REPLAY_RETIREMENT_PASS outbound=3 return=4',flush=True)
finally:
    for unit in reversed(meta['units']):
        subprocess.run(['systemctl','stop',unit],check=False)
        log=subprocess.run(['journalctl','-u',unit,'--no-pager'],capture_output=True).stdout
        (checkpoint/(unit+'.log')).write_bytes(log)
    for zone,rule in meta['rules']:subprocess.run(['firewall-cmd','--zone='+zone,'--remove-rich-rule='+rule],check=False)
    (checkpoint/'canary.json').write_text(json.dumps(meta,indent=2)+'\n')
    hashes=[]
    for path in checkpoint.iterdir():
        if path.is_file():
            hashes.append(hashlib.sha256(path.read_bytes()).hexdigest()+'  '+path.name)
            os.chown(path,owner.st_uid,owner.st_gid);path.chmod(0o600)
    (checkpoint/'SHA256SUMS').write_text('\n'.join(hashes)+'\n');os.chown(checkpoint/'SHA256SUMS',owner.st_uid,owner.st_gid)
    print('EVIDENCE_CHECKPOINT='+str(checkpoint),flush=True)
