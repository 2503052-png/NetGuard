"""Super-admin requests to the local supervised lab worker."""
import json
import os
import socket

SOCK = "/run/netguard35/control.sock"
ZONES = {
    "staff": ("ng-staff-host", "10.77.10.10"),
    "student": ("ng-stu-host", "10.77.20.10"),
    "guest": ("ng-guest-host", "10.77.30.10"),
    "unknown": ("ng-unk-host", "10.77.40.10"),
}


def call(action="status", zone="", version=""):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(8)
        s.connect(SOCK)
        s.sendall(json.dumps([action, zone, version]).encode()+b"\n")
        with s.makefile("rb") as stream:
            return json.loads(stream.readline(8192))


def request(console, ticket, *, write=False, payload=None):
    from auth import audit
    with console.lock:
        console.prune(console.clock())
        user = console.sessions.get(ticket)
    if not user:
        return 401, {}
    with console.connect() as db:
        db.execute("SET LOCAL lock_timeout='2s'")
        current = db.execute("""SELECT role,revision FROM public.ng_console_accounts
            WHERE username=%s AND enabled FOR SHARE""", (user.username,)).fetchone()
        if current != (user.role,user.revision):
            return 401, {}
        if user.role != "super_admin":
            audit(db,user.username,"denied","quarantine")
            return 403, {}
        try:
            if not write:
                result = call()
                if not result.get('ok'):
                    raise ValueError()
                rows = []
                for zone,(link,ip) in ZONES.items():
                    names = db.execute("""SELECT device_name, mac_address::text FROM public.devices
                        WHERE host(ip_address)=%s LIMIT 2""",(ip,)).fetchall()
                    name,mac = names[0] if len(names)==1 else (None,None)
                    rows.append(dict(zone=zone,link=link,ip=ip,name=name,mac=mac,**result['rows'][zone]))
                mapped={r['ip'] for r in rows if r['mac']}
                extra=[dict(id=i,name=n,ip=a,mac=m) for i,n,a,m in db.execute(
                    "SELECT id,device_name,host(ip_address),mac_address::text FROM public.devices ORDER BY id"
                ).fetchall() if a not in mapped]
                return 200,dict(rows=rows,extra=extra)
            if (not isinstance(payload,dict) or set(payload)!={'action','zone','version','reason'}
                or any(type(x)!=str for x in payload.values()) or payload['zone'] not in ZONES
                or payload['action'] not in ('isolate','release')
                or not 5<=len(payload['reason'].strip())<=200 or not payload['reason'].isprintable()
                or len(payload['version'])!=32):
                return 400,{'message':'Choose a lab device and enter a reason of 5–200 printable characters.'}
            zone = payload['zone']
            action = payload['action']
            ip = ZONES[zone][1]
            target = f"{zone} {ip} / {payload['reason'].strip()}"
            audit(db,user.username,action+'_requested',target)
            db.commit()
            current = db.execute("""SELECT role,revision FROM public.ng_console_accounts
                WHERE username=%s AND enabled FOR SHARE""",(user.username,)).fetchone()
            if current != (user.role,user.revision):
                return 401, {}
            result = call(action,zone,payload['version'])
            if not result.get('ok'):
                audit(db,user.username,action+'_unconfirmed',target)
                return 409,{'message':result['message']}
            audit(db,user.username,'quarantined' if action=='isolate' else 'released',target)
            return 200,{'message':result['message']}
        except (OSError,ValueError,KeyError):
            return 503,{'message':'State unverified. Check netguard-quarantine35.service and refresh.'}
