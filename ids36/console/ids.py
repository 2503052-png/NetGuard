"""NetGuard console ingestion and read-only alert history."""
import json,time,threading
from pathlib import Path
from auth import Console as BaseConsole
FEED=Path('/var/lib/netguard36/events.json')
DDL="""CREATE TABLE IF NOT EXISTS public.ng_ids_events (
 event_key text PRIMARY KEY, observed timestamptz NOT NULL, details jsonb NOT NULL);
 CREATE INDEX IF NOT EXISTS ng_ids_time ON public.ng_ids_events(observed DESC);
 REVOKE ALL ON public.ng_ids_events FROM PUBLIC;"""

def store(connect,rows):
    if not rows:return
    with connect() as db:
        with db.cursor() as cur:
            cur.executemany("""INSERT INTO public.ng_ids_events VALUES (%s,%s,%s::jsonb)
                  ON CONFLICT (event_key) DO NOTHING""",[(r['key'],r['at'],json.dumps(r)) for r in rows])
        db.execute("""DELETE FROM public.ng_ids_events WHERE event_key IN
            (SELECT event_key FROM public.ng_ids_events ORDER BY observed DESC,event_key OFFSET 10000)""")

class Console(BaseConsole):
    def __init__(self,connect,*args,**kwargs):
        super().__init__(connect,*args,**kwargs)
        self.health={}
        threading.Thread(target=self.ingest,daemon=True).start()

    def ingest(self):
        known=set()
        ready=False
        while True:
            try:
                if not ready:
                    with self.connect() as db:db.execute(DDL)
                    ready=True
                data=json.loads(FEED.read_bytes())
                rows=data.pop('rows')
                store(self.connect,[r for r in rows if r['key'] not in known])
                known={r['key'] for r in rows}
                self.health=data
            except Exception as exc:
                self.health={'error':type(exc).__name__}
            time.sleep(4)

def report(console):
    with console.connect() as db:
        records=db.execute("""SELECT a.details,
            (SELECT CASE WHEN count(*)=1 THEN max(device_name) END FROM public.devices d
             WHERE host(d.ip_address)=a.details->>'src'),
            (SELECT CASE WHEN count(*)=1 THEN max(device_name) END FROM public.devices d
             WHERE host(d.ip_address)=a.details->>'dst')
            FROM (SELECT details,observed FROM public.ng_ids_events ORDER BY observed DESC LIMIT 200) a
            ORDER BY a.observed DESC""").fetchall()
    h=console.health
    now=time.time()
    stats=h.get('stats') or {}
    live=0<=now-h.get('updated',0)<25 and 0<=now-stats.get('at',0)<60
    return dict(live=live,health=h,rows=[dict(data,source=name,destination=dest) for data,name,dest in records])
