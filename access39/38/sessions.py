"""Session history and authenticated stop requests. No privileged commands."""
from auth import audit
from pathlib import Path

def setup(db):
    db.execute(Path(__file__).with_name("sessions.sql").read_text())

def session_request(console,ticket,*,write=False,payload=None):
    with console.lock:
        console.prune(console.clock())
        user=console.sessions.get(ticket)
    if not user:
        return 401,{}
    with console.connect() as db:
        db.execute("SET LOCAL lock_timeout='2s'")
        row=db.execute("SELECT role,revision FROM public.ng_console_accounts WHERE username=%s AND enabled FOR SHARE",
                       (user.username,)).fetchone()
        if row!=(user.role,user.revision):
            return 401,{}
        if user.role!='super_admin':
            audit(db,user.username,'denied','access sessions')
            return 403,{}
        if write:
            if (not isinstance(payload,dict) or set(payload)!={'id'} or type(payload['id']) is not int
                or not 0<payload['id']<2**63):
                return 400,{}
            hit=db.execute("""UPDATE public.ng_access_sessions SET requested_by=%s
                WHERE id=%s AND requested_by IS NULL AND ended IS NULL AND expires>clock_timestamp()
                RETURNING username""",(user.username,payload['id'])).fetchone()
            if not hit:
                return 409,{'message':'Session already ended or a stop was requested.'}
            audit(db,user.username,'session_stop_requested',f"#{payload['id']} {hit[0]}")
            return 202,{'message':'Stop requested. Waiting for the session worker.'}
        rows=db.execute("""SELECT id,username,device,ip,role,started,
            greatest(0,ceil(extract(epoch FROM expires-clock_timestamp())))::int,
            CASE WHEN ended IS NOT NULL THEN outcome
                 WHEN expires<=clock_timestamp() OR heartbeat<clock_timestamp()-interval '6 seconds' THEN 'Unverified'
                 WHEN requested_by IS NOT NULL THEN 'Stopping' ELSE 'Active' END,
            requested_by,ended FROM public.ng_access_sessions
            ORDER BY id DESC LIMIT 100""").fetchall()
        return 200,{'rows':[dict(id=i,username=u,device=d,ip=ip,role=r,started=s.isoformat(),
            left=left if not end else 0,status=status,actor=a,ended=end.isoformat() if end else None)
            for i,u,d,ip,r,s,left,status,a,end in rows]}
