"""Operator-controlled, one-shot student access test. No persistent rule changes."""
import argparse
from getpass import getpass
import os
import re
import subprocess
import sys
import time

import psycopg
from session_check import check
from policy import observe, evaluate, read_account
from session_radius import run

USER = 'ngm_student01'
PORTS = (8091,8092,8093)
CLOSED = ('DROP','DROP','DROP')
OPEN = ('DROP','HTTP','HTTP')
TTL = 60
GRANT = 'create element inet netguard student_sessions { 10.77.20.10 timeout 60s comment "ng31-'+os.urandom(12).hex()+'" }'
SUDO = ['/usr/bin/sudo','-n']
NFT = SUDO + ['/usr/sbin/nft']


def command(argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=6,check=True).stdout


def verify_table(text):
    # Compare the exact policy from this VM, ignoring counters and order of the drop interfaces.
    normalized = re.sub(r'counter packets [0-9]+ bytes [0-9]+','counter',text)
    lines=[' '.join(line.split()) for line in normalized.splitlines() if line.strip()]
    if not lines or lines[0]!='table inet netguard {' or lines.count('chain input {')!=1:
        raise ValueError('Missing NetGuard input chain.')
    chain=lines[lines.index('chain input {')+1:]
    expected=[
        'type filter hook input priority filter - 10; policy accept;',
        'iifname "ng-staff-host" ip saddr @staff_sessions tcp dport { 8091, 8092, 8093 } counter accept',
        'iifname "ng-stu-host" ip saddr @student_sessions tcp dport { 8092, 8093 } counter accept',
        'iifname "ng-guest-host" ip saddr @guest_sessions tcp dport 8093 counter accept']
    if len(chain)!=7 or chain[:4]!=expected or chain[5:]!=['}','}'] or normalized.count('@student_sessions')!=1:
        raise ValueError('The input rules differ from the verified lab layout. No grant attempted.')
    drop=re.fullmatch(r'iifname \{ ([^}]+) \} tcp dport \{ 8091, 8092, 8093 \} counter drop',chain[4])
    interfaces={'"ng-unk-host"','"ng-stu-host"','"ng-staff-host"','"ng-guest-host"'}
    if not drop or set(drop[1].split(', '))!=interfaces:
        raise ValueError('Missing expected default drop for lab resources.')
    if 'set student_sessions {' not in lines:
        raise ValueError('Missing student session set.')
    block=lines[lines.index('set student_sessions {')+1:]
    if block[:3]!=['type ipv4_addr','timeout 30m','}']:
        raise ValueError('Student set is in use or differs from the empty 30m set. Leave existing sessions intact.')


def guard():
    command(['/usr/bin/systemctl','is-active','--quiet','netguard-firewall.service'])
    verify_table(command(NFT+['list','table','inet','netguard']))


def probe(port, student):
    prefix=[]
    if student:
        prefix=SUDO+['/usr/sbin/ip','netns','exec','ng-student',
                     '/usr/bin/setpriv','--reuid',str(os.getuid()),'--regid',str(os.getgid()),
                     '--clear-groups','--no-new-privs']
    argv=prefix+['/usr/bin/curl','-q','--noproxy','*','--max-time','2','--connect-timeout','1',
                 '--silent','--output','/dev/null','--write-out','%{http_code} %{time_connect}',
                 f'http://10.77.20.1:{port}/']
    result=subprocess.run(argv,capture_output=True,text=True,timeout=5)
    fields=result.stdout.strip().split()
    if result.returncode==0 and len(fields)==2 and fields[0]=='200':
        return 'HTTP'
    if result.returncode==28 and fields==['000','0.000000']:
        return 'DROP'
    raise ValueError(f'Unexpected HTTP test result on {port} (curl exit {result.returncode}). Check resource_server.py and sudo.')


def counters():
    text=command(NFT+['list','chain','inet','netguard','input'])
    def value(marker):
        matches=[re.search(r'counter packets (\d+)',line) for line in text.splitlines() if marker in line]
        if len(matches)!=1 or not matches[0]:
            raise ValueError("Cannot verify the NetGuard packet counters.")
        return int(matches[0][1])
    return value('@student_sessions'), value(' drop')


def matrix(stage,expected):
    for p in PORTS:
        if probe(p,False)!='HTTP':
            raise ValueError(f'Resource {p} unavailable on host. Start scripts/resource_server.py.')
    start=counters()
    actual=tuple(probe(p,True) for p in PORTS)
    print(stage,' | '.join(f'{p} {v}' for p,v in zip(PORTS,actual)),flush=True)
    stop=counters()
    if stop[1]-start[1]<expected.count('DROP') or stop[0]-start[0]<expected.count('HTTP'):
        raise ValueError('Insufficient firewall counter evidence. The result is inconclusive.')
    if actual!=expected:
        raise ValueError(f'{stage} failed. Verify resource listeners, nftables and UFW. No automatic rule changes.')


def preflight():
    guard()
    command(NFT+['-c',GRANT])
    student=observe('STUDENT')
    guest=observe('GUEST')
    matrix('BEFORE',CLOSED)
    return student,guest


def owned():
    text=command(NFT+['list','set','inet','netguard','student_sessions'])
    tag=GRANT.split('"')[1]
    if '10.77.20.10' not in text:
        return False
    if ('comment "'+tag+'"') not in text:
        raise ValueError('Session ownership could not be verified. No deletion. Wait for kernel expiry.')
    return True


def watch(connect,before,endpoint,control):
    global GRANT
    GRANT=GRANT.split('"')[0]+'"ng33-'+os.urandom(12).hex()+'" }'
    from auth import audit
    # Never accept a user-supplied nft argument. Serialize workers in this database.
    with connect() as lock:
        if not lock.execute("SELECT pg_try_advisory_lock(77002010)").fetchone()[0]:
            raise ValueError('Another student worker is active.')
        lock.execute("SELECT id FROM public.ng_access_sessions LIMIT 0")
        lock.commit()
        guard()
        if before!=read_account(connect,USER):
            raise ValueError('Account changed.')
        sid=None
        reason='Interrupted'
        print('Opening a supervised student session for up to 60 seconds.',flush=True)
        start=time.monotonic()
        command(NFT+[GRANT])
        try:
            if not owned():
                raise ValueError('Grant was not confirmed.')
            with connect() as db:
                sid=db.execute("""INSERT INTO public.ng_access_sessions(username,device,ip,role,expires)
                    SELECT %s,coalesce(nullif(device_name,''),'Student-PC'),host(ip_address),role,
                    clock_timestamp()+interval '60 seconds' FROM public.devices WHERE id=%s RETURNING id""",
                    (USER,before.device_id)).fetchone()[0]
                audit(db,'student-worker','session_started',f'#{sid} {USER}')
            matrix('DURING',OPEN)
            control.ready(start)
            print('Open Management → Sessions. End the session or let it expire.',flush=True)
            while True:
                if control.stop.is_set():
                    reason='User logout'
                    break
                if not owned():
                    reason='Expired' if time.monotonic()-start>=59 else 'Removed externally'
                    break
                if time.monotonic()-start>=TTL+1:
                    reason='Time limit'
                    break
                with connect() as db:
                    row=db.execute("""UPDATE public.ng_access_sessions SET heartbeat=clock_timestamp()
                        WHERE id=%s AND ended IS NULL RETURNING requested_by""",(sid,)).fetchone()
                if not row or row[0]:
                    reason='Ended by admin'
                    break
                current=read_account(connect,USER)
                if not current or not current.enabled:
                    reason='Account disabled'
                    break
                if current!=before or observe('STUDENT')!=endpoint:
                    reason='Policy changed'
                    break
                time.sleep(1)
        finally:
            outcome='Unverified'
            try:
                if owned():
                    command(NFT+['delete element inet netguard student_sessions { 10.77.20.10 }'])
                guard()
                outcome=reason
            finally:
                control.finish(outcome)
                if sid:
                    with connect() as db:
                        db.execute("""UPDATE public.ng_access_sessions SET ended=clock_timestamp(),
                            outcome=%s WHERE id=%s""",(outcome,sid))
                        audit(db,'student-worker','session_closed' if outcome!='Unverified' else 'session_unverified',
                              f'#{sid} {USER} / {outcome}')
        matrix('AFTER ',CLOSED)
        print('PASS |',reason,'| All three student ports blocked.')


