"""Persistent firewall controller for four NetGuard laboratory links."""
import json
import os
import secrets
import socket
import socketserver
import struct
import subprocess
import sys
from pathlib import Path
import pwd
import tempfile
import time
ROOT = Path('/var/lib/netguard35')
DB = ROOT/'isolation.json'
SOCK = '/run/netguard35/control.sock'
ZONES = {
    "staff": ("ng-staff-host", "10.77.10.10"),
    "student": ("ng-stu-host", "10.77.20.10"),
    "guest": ("ng-guest-host", "10.77.30.10"),
    "unknown": ("ng-unk-host", "10.77.40.10"),
}


NFT = ['/usr/sbin/nft']
versions = {z:secrets.token_hex(16) for z in ZONES}


def nft(*args, data=None):
    return subprocess.run(NFT+list(args),input=data,text=True,capture_output=True,
                          check=True,timeout=3).stdout


def table(zone):
    if zone not in ZONES:
        raise ValueError('Invalid lab zone')
    return 'ng34_'+zone


def rules(zone):
    name = table(zone)
    link = ZONES[zone][0]
    lines = [f'create table inet {name}']
    for chain,fields in [('input',['iifname']),('forward',['iifname','oifname']),('output',['oifname'])]:
        lines.append(f'add chain inet {name} {chain} {{ type filter hook {chain} priority -50; policy accept; }}')
        for field in fields:
            lines.append(f'add rule inet {name} {chain} {field} "{link}" counter drop')
    return '\n'.join(lines)+'\n'


def state():
    tables = set(nft('list','tables').splitlines())
    result = {}
    for z,(link,_) in ZONES.items():
        name = table(z)
        blocked = 'table inet '+name in tables
        packets = 0
        if blocked:
            objects = json.loads(nft('-j','list','table','inet',name))['nftables']
            chains = set()
            checks = set()
            for obj in objects:
                if 'chain' in obj:
                    c = obj['chain']
                    if c.get('policy','accept')!='accept' or c['name']!=c['hook'] or c['prio']!=-50 or c['type']!='filter':
                        raise ValueError()
                    chains.add(c['name'])
                if not set(obj)<= {'metainfo','table','chain','rule'}: raise ValueError('Unrecognized object')
                if 'rule' in obj:
                    r = obj['rule']
                    m,c,d = r['expr']
                    match = m['match']
                    if match['op']!='==' or match['right']!=link or d!={'drop':None}:
                        raise ValueError()
                    pair=(r['chain'],match['left']['meta']['key'])
                    if pair in checks: raise ValueError('Duplicate rule')
                    checks.add(pair)
                    packets += c['counter']['packets']
            if chains!={'input','forward','output'} or checks!={('input','iifname'),
                ('forward','iifname'),('forward','oifname'),('output','oifname')}:
                raise ValueError()
        result[z] = dict(blocked=blocked,version=versions[z],packets=packets)
    return result


def batch(zone, action):
    name = table(zone)
    if action not in ('isolate','release'):
        raise ValueError()
    text = rules(zone) if action=='isolate' else f'delete table inet {name}\n'
    if zone!='unknown':
        ip = ZONES[zone][1]
        group = zone+'_sessions'
        contents = nft('-n','list','set','inet','netguard',group)
        import re
        if re.search(r'(?<![\d.])'+re.escape(ip)+r'(?![\d.])',contents):
            text += f'delete element inet netguard {group} {{ {ip} }}\n'
    return text


def save(zones):
    if not set(zones) <= ZONES.keys():
        raise ValueError('Unexpected zone')
    with tempfile.NamedTemporaryFile(dir=ROOT, mode='w',delete=False) as out:
        json.dump({'schema':1,'blocked':sorted(zones)},out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, DB)
    fd=os.open(ROOT,os.O_DIRECTORY|os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read():
    data=json.loads(DB.read_text())
    if (type(data)!=dict or set(data)!= {'schema','blocked'} or data['schema']!=1
            or type(data['blocked'])!=list or not set(data['blocked'])<=ZONES.keys()):
        raise ValueError('Invalid quarantine file')
    return set(data['blocked'])


def blocked(rows):
    return {z for z,row in rows.items() if row['blocked']}


def reconcile():
    desired=read()
    rows=state()
    present=blocked(rows)
    # Adopt verified extra lab blocks. Never release a device during recovery.
    if present-desired:
        save(desired|present)
    missing=desired-present
    if missing:
        nft('-f','-',data=''.join(rules(z) for z in sorted(missing)))
        rows=state()
        if blocked(rows)!=desired|present:
            raise ValueError('Could not verify restored rules')
        for z in missing:
            versions[z]=secrets.token_hex(16)
            rows[z]['version']=versions[z]
        print('Restored',sorted(missing))
    return rows


def execute(action,zone,version):
    if action=='status':
        return dict(ok=True,rows=reconcile())
    if action not in ('isolate','release') or zone not in ZONES:
        raise ValueError('Invalid request')
    current=blocked(reconcile())
    wanted=action=='isolate'
    if version!=versions[zone] or (zone in current)==wanted:
        return dict(ok=False,message='State changed. Refresh before confirming again.')
    script=batch(zone,action)
    nft('-c','-f','-',data=script)
    # Write isolation intent first. For release, keep intent until removal is verified.
    if wanted:
        save(current|{zone})
    versions[zone]=secrets.token_hex(16)
    nft('-f','-',data=script)
    if state()[zone]['blocked']!=wanted:
        raise ValueError('Firewall result unconfirmed')
    if not wanted:
        save(current-{zone})
    print(zone,action,'verified')
    return dict(ok=True,message='Quarantine saved and verified.' if wanted else 'Released. Normal access policy applies.')


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(2)
        _,uid,_=struct.unpack('3i',self.connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid!=self.server.allowed:
            return
        try:
            values=json.loads(self.rfile.readline(256))
            if type(values)!=list or len(values)!=3 or any(type(v)!=str for v in values):
                raise ValueError()
            result=execute(*values)
        except Exception as exc:
            print('Check failed',type(exc).__name__,str(exc)[:180],getattr(exc,'stderr','')[:240])
            result=dict(ok=False,message='Unverified. Check netguard-quarantine35.service before retrying.')
        self.wfile.write(json.dumps(result).encode()+b'\n')


def main():
    os.umask(0o077)
    if sys.argv[1:]==['--init']:
        if not DB.exists():
            save(blocked(state()))
        print('Saved lab zones',sorted(read()))
        return
    if sys.argv[1:]==['--empty']:
        if read() or blocked(state()):
            sys.exit('Release all devices before rollback.')
        return
    if sys.argv[1:]:
        sys.exit('Unexpected option')
    rows=reconcile()
    for zone,row in rows.items():
        if not row['blocked']:
            nft('-c','-f','-',data=rules(zone))
    path=Path(SOCK)
    path.unlink(missing_ok=True)
    with socketserver.UnixStreamServer(SOCK,Handler) as server:
        server.allowed=pwd.getpwnam('ubuntu').pw_uid
        path.chmod(0o660)
        server.timeout=5
        target=os.environ['NOTIFY_SOCKET']
        if target.startswith('@'):
            target='\0'+target[1:]
        with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as notify:
            notify.sendto(b'READY=1',target)
        print('Quarantine ready')
        last=time.monotonic()
        while True:
            server.handle_request()
            if time.monotonic()-last>=5:
                reconcile()
                last=time.monotonic()


if __name__=='__main__':
    main()
