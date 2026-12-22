"""Foreground lab firewall controller. Start as ubuntu in a dedicated terminal."""
import json
import os
import secrets
import socket
import socketserver
import struct
import subprocess
import sys
from pathlib import Path
import fcntl
sys.path.insert(0,str(Path(__file__).resolve().parent/'console'))
from quarantine import ZONES, SOCK

NFT = ['/usr/bin/sudo','-n','/usr/sbin/nft']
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
                    if c['name']!=c['hook'] or c['prio']!=-50 or c['type']!='filter':
                        raise ValueError()
                    chains.add(c['name'])
                if 'rule' in obj:
                    r = obj['rule']
                    m,c,d = r['expr']
                    match = m['match']
                    if match['op']!='==' or match['right']!=link or d!={'drop':None}:
                        raise ValueError()
                    checks.add((r['chain'],match['left']['meta']['key']))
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


def execute(action,zone,version):
    if action=='status':
        return dict(ok=True,rows=state())
    if action not in ('isolate','release') or zone not in ZONES:
        raise ValueError()
    wanted = action=='isolate'
    if versions[zone]!=version or state()[zone]['blocked']==wanted:
        return dict(ok=False,message='State changed. Refresh before confirming again.')
    # One transaction removes any existing NetGuard grant and changes the drop rules.
    nft('-f','-',data=batch(zone,action))
    versions[zone] = secrets.token_hex(16)
    if state()[zone]['blocked']!=wanted:
        raise ValueError()
    print(zone,action,'verified',flush=True)
    return dict(ok=True,message='Quarantine verified.' if wanted else 'Released. Normal access policy applies.')


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(2)
        _,uid,_ = struct.unpack('3i',self.connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid!=os.getuid():
            return
        try:
            values=json.loads(self.rfile.readline(256))
            if type(values)!=list or len(values)!=3 or any(type(v)!=str for v in values):
                raise ValueError()
            result=execute(*values)
        except Exception as exc:
            print('Check failed:',type(exc).__name__,getattr(exc,'stderr','')[:240],flush=True)
            result=dict(ok=False,message='Unverified. Check the worker terminal and refresh.')
        self.wfile.write(json.dumps(result).encode()+b'\n')


def main():
    sys.exit('Managed by netguard-quarantine35.service. No manual worker needed.')
    if os.getuid()==0 or not sys.stdin.isatty():
        sys.exit('Run as ubuntu in a terminal, without sudo.')
    os.umask(0o077)
    path=Path(SOCK)
    with open(SOCK+'.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        subprocess.run(['/usr/bin/sudo','-v'],check=True)
        current=state()
        for zone in ZONES:
            if not current[zone]['blocked']:
                nft('-c','-f','-',data=batch(zone,'isolate'))
        if path.is_socket():
            path.unlink()
        with socketserver.UnixStreamServer(SOCK,Handler) as server:
            print('Quarantine ready. Keep this terminal open. Ctrl+C leaves existing blocks in place.',flush=True)
            try:
                server.serve_forever()
            finally:
                path.unlink(missing_ok=True)


if __name__=='__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('Worker stopped.')
    except subprocess.CalledProcessError as e:
        sys.exit('Check failed. '+(e.stderr or '')[:240])
