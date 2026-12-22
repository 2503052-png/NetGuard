"""Read EVE locally. Publish selected fields only, never packet contents."""
from pathlib import Path
from collections import deque
import os,json,time,tempfile,ipaddress,hashlib,datetime,stat
SOURCE=Path('/var/log/suricata/eve.json')
DEST=Path('/var/lib/netguard36/events.json')
LIMIT=1024*1024
TEST=1000036

def number(x):
    return x if type(x)==int and 0<=x<2**64 else None

def label(x):
    return ''.join(c if c.isprintable() else ' ' for c in str(x or ''))[:240]

def parse(raw):
    e=json.loads(raw)
    kind=e.get('event_type')
    if kind not in ('alert','stats'):return
    dt=datetime.datetime.strptime(e['timestamp'],'%Y-%m-%dT%H:%M:%S.%f%z') if '.' in e['timestamp'] else datetime.datetime.strptime(e['timestamp'],'%Y-%m-%dT%H:%M:%S%z')
    if kind=='stats':
        s=e['stats']
        c=s.get('capture',{})
        return dict(kind=kind,at=dt.timestamp(),packets=number(c.get('kernel_packets')),
            drops=number(c.get('kernel_drops')),decoded=number(s.get('decoder',{}).get('pkts')),errors=number(c.get('errors')))
    a=e['alert']
    sid=number(a['signature_id'])
    if not sid:raise ValueError()
    return dict(kind=kind,key=hashlib.sha256(raw).hexdigest(),at=dt.isoformat(),
        src=str(ipaddress.ip_address(e['src_ip'])),dst=str(ipaddress.ip_address(e['dest_ip'])),
        sport=number(e.get('src_port')),dport=number(e.get('dest_port')),proto=label(e.get('proto')),
        interface=label(e.get('in_iface')),sid=sid,signature=label(a['signature']),
        severity=number(a.get('severity')),category=label(a.get('category')),action=label(a.get('action')),
        test=sid==TEST and a['signature']=='NetGuard lab verification')

def publish(data):
    with tempfile.NamedTemporaryFile(mode='w',dir=DEST.parent,delete=False) as f:
        json.dump(data,f,allow_nan=False)
        os.fchmod(f.fileno(),0o640)
    os.replace(f.name,DEST)

class Reader:
    def __init__(self):
        self.rows={}
        self.stats=None
        self.bad=0
        self.file=None
        self.offset=0
        self.skip=False
        if DEST.exists():
            self.rows.update({r["key"]:r for r in json.loads(DEST.read_bytes())["rows"]})

    def poll(self):
        s=SOURCE.lstat()
        if not stat.S_ISREG(s.st_mode):raise ValueError('Expected a regular EVE log')
        ident=(s.st_dev,s.st_ino)
        with os.fdopen(os.open(SOURCE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
            if not os.path.samestat(s,os.fstat(f.fileno())):return
            if self.file!=ident or s.st_size<self.offset:
                self.offset=max(0,s.st_size-16*LIMIT) if self.file is None else 0
                self.skip=self.offset>0
                self.file=ident
            f.seek(self.offset)
            end=self.offset+8*LIMIT
            while f.tell()<end:
                raw=f.readline(LIMIT+1)
                if not raw:break
                if len(raw)>LIMIT or self.skip:
                    if not self.skip:self.bad+=1
                    self.skip=not raw.endswith(b'\n')
                    self.offset=f.tell()
                    continue
                if not raw.endswith(b'\n'):break
                self.offset=f.tell()
                try:
                    row=parse(raw)
                    if row and row['kind']=='stats':self.stats=row
                    elif row:
                        self.rows[row["key"]]=row
                        if len(self.rows)>500:del self.rows[next(iter(self.rows))]
                except (ValueError,KeyError,TypeError,AttributeError,OverflowError,RecursionError):
                    self.bad+=1
        publish(dict(updated=time.time(),stats=self.stats,skipped=self.bad,rows=list(self.rows.values())))

if __name__=='__main__':
    reader=Reader()
    while True:
        try:reader.poll()
        except OSError as exc:print('EVE unavailable',exc.errno,flush=True)
        time.sleep(4)
