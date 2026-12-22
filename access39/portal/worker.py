"""One independent firewall lease per fixed lab link."""
import os, re, subprocess, time
from policy import observe, read_account, LAB, PORTS as ALLOWED
from auth import audit
PORTS = (8091,8092,8093)
CLOSED = ('DROP','DROP','DROP')
TTL = 60
SUDO = ['/usr/bin/sudo','-n']
NFT = SUDO + ['/usr/sbin/nft']


def command(argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=6,check=True).stdout


class Lease:
    def __init__(self,zone):
        self.expected=tuple('HTTP' if port in ALLOWED[zone] else 'DROP' for port in PORTS)
        self.zone=zone
        self.ns,_,self.ip=LAB[zone]
        self.host=self.ip.rsplit('.',1)[0]+'.1'
        self.group=zone.lower()+'_sessions'
        self.lock_id={'STUDENT':77002010,'STAFF':77001010,'GUEST':77003010}[zone]

    def verify_table(self,text):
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
        if len(chain)!=7 or chain[:4]!=expected or chain[5:]!=['}','}'] or normalized.count('@'+self.group)!=1:
            raise ValueError('The input rules differ from the verified lab layout. No grant attempted.')
        drop=re.fullmatch(r'iifname \{ ([^}]+) \} tcp dport \{ 8091, 8092, 8093 \} counter drop',chain[4])
        interfaces={'"ng-unk-host"','"ng-stu-host"','"ng-staff-host"','"ng-guest-host"'}
        if not drop or set(drop[1].split(', '))!=interfaces:
            raise ValueError('Missing expected default drop for lab resources.')
        if 'set '+self.group+' {' not in lines:
            raise ValueError('Missing network session set.')
        block=lines[lines.index('set '+self.group+' {')+1:]
        if block[:3]!=['type ipv4_addr','timeout 30m','}']:
            raise ValueError('Session set is in use or differs from the empty 30m set. Leave existing sessions intact.')


    def guard(self):
        command(['/usr/bin/systemctl','is-active','--quiet','netguard-firewall.service'])
        self.verify_table(command(NFT+['list','table','inet','netguard']))


    def probe(self,port, remote):
        prefix=[]
        if remote:
            prefix=SUDO+['/usr/sbin/ip','netns','exec',self.ns,
                         '/usr/bin/setpriv','--reuid',str(os.getuid()),'--regid',str(os.getgid()),
                         '--clear-groups','--no-new-privs']
        argv=prefix+['/usr/bin/curl','-q','--noproxy','*','--max-time','2','--connect-timeout','1',
                     '--silent','--output','/dev/null','--write-out','%{http_code} %{time_connect}',
                     f'http://{self.host}:{port}/']
        result=subprocess.run(argv,capture_output=True,text=True,timeout=5)
        fields=result.stdout.strip().split()
        if result.returncode==0 and len(fields)==2 and fields[0]=='200':
            return 'HTTP'
        if result.returncode==28 and fields==['000','0.000000']:
            return 'DROP'
        raise ValueError(f'Unexpected HTTP test result on {port} (curl exit {result.returncode}). Check resource_server.py and sudo.')


    def counters(self):
        text=command(NFT+['list','chain','inet','netguard','input'])
        def value(marker):
            matches=[re.search(r'counter packets (\d+)',line) for line in text.splitlines() if marker in line]
            if len(matches)!=1 or not matches[0]:
                raise ValueError("Cannot verify the NetGuard packet counters.")
            return int(matches[0][1])
        return value('@'+self.group), value(' drop')


    def matrix(self,stage,expected):
        for p in PORTS:
            if self.probe(p,False)!='HTTP':
                raise ValueError(f'Resource {p} unavailable on host. Start scripts/resource_server.py.')
        start=self.counters()
        actual=tuple(self.probe(p,True) for p in PORTS)
        print(stage,' | '.join(f'{p} {v}' for p,v in zip(PORTS,actual)),flush=True)
        stop=self.counters()
        if stop[1]-start[1]<expected.count('DROP') or stop[0]-start[0]<expected.count('HTTP'):
            raise ValueError('Insufficient firewall counter evidence. The result is inconclusive.')
        if actual!=expected:
            raise ValueError(f'{stage} failed. Verify resource listeners, nftables and UFW. No automatic rule changes.')


    def owned(self):
        text=command(NFT+['list','set','inet','netguard',self.group])
        tag=self.grant.split('"')[1]
        if self.ip not in text:
            return False
        if ('comment "'+tag+'"') not in text:
            raise ValueError('Session ownership could not be verified. No deletion. Wait for kernel expiry.')
        return True


    def watch(self,connect,username,before,endpoint,control):
        self.grant='create element inet netguard '+self.group+' { '+self.ip+' timeout 60s comment "ng39-'+os.urandom(12).hex()+'" }'
        # Never accept a user-supplied nft argument. Serialize workers in this database.
        with connect() as lock:
            if not lock.execute("SELECT pg_try_advisory_lock(%s)",(self.lock_id,)).fetchone()[0]:
                raise ValueError('Another endpoint worker is active.')
            lock.execute("SELECT id FROM public.ng_access_sessions LIMIT 0")
            lock.commit()
            self.guard()
            command(NFT+["-c",self.grant])
            self.matrix("BEFORE",CLOSED)
            if before!=read_account(connect,username) or observe(self.zone)!=endpoint or control.stop.is_set():
                raise ValueError('Account changed.')
            sid=None
            reason='Interrupted'
            print('Opening a supervised network session for up to 60 seconds.',flush=True)
            start=time.monotonic()
            command(NFT+[self.grant])
            try:
                if not self.owned():
                    raise ValueError('Grant was not confirmed.')
                with connect() as db:
                    sid=db.execute("""INSERT INTO public.ng_access_sessions(username,device,ip,role,expires)
                        SELECT %s,coalesce(nullif(device_name,''),host(ip_address)),host(ip_address),role,
                        clock_timestamp()+interval '60 seconds' FROM public.devices WHERE id=%s RETURNING id""",
                        (username,before.device_id)).fetchone()[0]
                    audit(db,'portal-'+self.zone.lower(),'session_started',f'#{sid} {username}')
                self.matrix('DURING',self.expected)
                if control.stop.is_set() or before!=read_account(connect,username) or not self.owned():
                    raise ValueError("Policy changed during setup")
                control.ready(start)
                print('Open Management → Sessions. End the session or let it expire.',flush=True)
                while True:
                    if control.stop.is_set():
                        reason='User logout'
                        break
                    if not self.owned():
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
                    current=read_account(connect,username)
                    if not current or not current.enabled:
                        reason='Account disabled'
                        break
                    if current!=before or observe(self.zone)!=endpoint:
                        reason='Policy changed'
                        break
                    time.sleep(1)
            finally:
                outcome='Unverified'
                try:
                    if self.owned():
                        command(NFT+['delete element inet netguard '+self.group+' { '+self.ip+' }'])
                    self.guard()
                    outcome=reason
                finally:
                    control.finish(outcome)
                    if sid:
                        with connect() as db:
                            db.execute("""UPDATE public.ng_access_sessions SET ended=clock_timestamp(),
                                outcome=%s WHERE id=%s""",(outcome,sid))
                            audit(db,'portal-'+self.zone.lower(),'session_closed' if outcome!='Unverified' else 'session_unverified',
                                  f'#{sid} {username} / {outcome}')
            self.matrix('AFTER ',CLOSED)
            print('PASS |',reason,'| All three resource ports blocked.')


