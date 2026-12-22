"""NetGuard v0.31. Local lab only. Leave backend.api running separately."""
from ids import report
from telemetry import Console, report as zeek_report
import quarantine
import argparse
from getpass import getpass
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sys
import psycopg
from inventory import PATH, device_request
from sessions import setup, session_request
from users import user_request, install
from auth import ALL, ROLES, initialize, manage

DIST = Path(__file__).resolve().parent / "dist"
FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript"),
         "/app.css": ("app.css", "text/css")}
READ = {"/api/" + k:k for k in ALL + ("audit",)}
ORIGIN = "http://127.0.0.1:8088"


def upstream(secret, name):
    if name not in ALL:
        return 404, b'{}'
    conn = HTTPConnection("127.0.0.1", 8000, timeout=6)
    try:
        conn.request("GET", "/api/"+name, headers={"Authorization": "Bearer "+secret})
        result = conn.getresponse()
        if result.status in (401,403):
            return 503, b'{}'
        if result.status != 200 or result.headers.get_content_type() != "application/json":
            return 502, b'{}'
        body = result.read(4194305)
        if len(body) <= 4194304:
            json.loads(body)
            return 200, body
    except (OSError, HTTPException, ValueError):
        pass
    finally:
        conn.close()
    return 502, b'{}'


class Gateway(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body=b"{}", mime="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "font-src 'self' data:; frame-ancestors 'none'; "
                         "base-uri 'none'; form-action 'none'; object-src 'none'")
        self.end_headers()
        self.wfile.write(body)

    def dispatch(self):
        self.connection.settimeout(10)
        if (self.headers.get("Host") != ORIGIN[7:] or
                self.headers.get("Origin",ORIGIN) != ORIGIN or
                self.headers.get("Sec-Fetch-Site","same-origin") not in ("same-origin","none")):
            return self.reply(403)
        auth = self.server.auth
        if self.command == 'GET' and self.path in FILES:
            name, mime = FILES[self.path]
            return self.reply(200,(DIST / name).read_bytes(),mime)
        write = self.command == "POST"
        if write and self.headers.get("Origin") != ORIGIN:
            return self.reply(403)
        if self.path in ("/ids","/zeek"):
            if write:return self.reply(405)
            token=re.fullmatch(r"Bearer ([a-zA-Z0-9_-]{43})",self.headers.get("Authorization",""))
            if not token:return self.reply(401)
            status=auth.check(token.group(1),"alerts")
            if status!=200:return self.reply(status)
            return self.reply(200,zeek_report(auth) if self.path=="/zeek" else report(auth))
        if self.path=="/portal-seen":
            if write:return self.reply(405)
            token=re.fullmatch(r"Bearer ([a-zA-Z0-9_-]{43})",self.headers.get("Authorization",""))
            if not token:return self.reply(401)
            status=auth.check(token.group(1),"devices")
            if status!=200:return self.reply(status)
            with auth.connect() as db:
                if not db.execute("SELECT to_regclass('public.ng_portal_seen40')").fetchone()[0]:
                    return self.reply(200,{"rows":[]})
                rows=db.execute("""SELECT zone,host(ip),mac::text,seen,result
                    FROM public.ng_portal_seen40 ORDER BY seen DESC""").fetchall()
            return self.reply(200,{"rows":[dict(zone=z,ip=i,mac=m,seen=t.isoformat(),result=r)
                                           for z,i,m,t,r in rows]})
        device = PATH.fullmatch(self.path)
        if device or self.path in ("/users","/access-sessions","/quarantine"):
            match = re.fullmatch(r"Bearer ([a-zA-Z0-9_-]{43})",self.headers.get("Authorization",""))
            if not match:
                return self.reply(401)
            payload = None
            if write:
                lengths = self.headers.get_all("Content-Length", [])
                if (len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,4}", lengths[0])
                        or not 1 <= int(lengths[0]) <= 4096 or self.headers.get("Transfer-Encoding")
                        or self.headers.get_content_type() != "application/json"):
                    return self.reply(400)
                try:
                    payload = json.loads(self.rfile.read(int(lengths[0])))
                except (ValueError, RecursionError):
                    return self.reply(400)
            if self.path == "/quarantine":
                return self.reply(*quarantine.request(auth,match.group(1),write=write,payload=payload))
            if self.path == "/access-sessions":
                return self.reply(*session_request(auth,match.group(1),write=write,payload=payload))
            if self.path == "/users":
                return self.reply(*user_request(auth, match.group(1), write=write, payload=payload))
            return self.reply(*device_request(auth, match.group(1), device.group(1),
                                              write=write, payload=payload))
        if write:
            if self.path == "/session/login":
                n = self.headers.get("Content-Length","")
                if (not re.fullmatch(r"[0-9]{1,4}",n) or int(n)>2048 or
                        self.headers.get_content_type() != 'application/json' or
                        self.headers.get('Transfer-Encoding')):
                    return self.reply(400)
                try:
                    obj = json.loads(self.rfile.read(int(n)))
                    username, password = obj["username"],obj["password"]
                    if not isinstance(username,str) or not isinstance(password,str) or len(password)>128:
                        return self.reply(400)
                    password.encode()
                except (KeyError, TypeError, ValueError, RecursionError):
                    return self.reply(400)
                return self.reply(*auth.login(username,password))
            route = {"/session/logout":"logout","/session/activity":"activity"}.get(self.path)
        else:
            route = READ.get(self.path)
        if not route:
            return self.reply(404)
        match = re.fullmatch(r"Bearer ([a-zA-Z0-9_-]{43})",self.headers.get("Authorization",""))
        if not match:
            return self.reply(401)
        status = auth.check(match.group(1),route)
        if status != 200 or self.command == 'POST':
            return self.reply(status)
        if route == "audit":
            return self.reply(200,auth.history())
        return self.reply(*self.server.read_api(route))

    def do_GET(self):
        try:
            self.dispatch()
        except psycopg.Error:
            self.reply(503)
        except (ConnectionError,TimeoutError):
            pass

    do_POST = do_GET


def ask_password():
    password = getpass("Choose a console passphrase (15–128 characters): ")
    if password != getpass("Repeat console passphrase: "):
        raise ValueError("The entries did not match.")
    return password


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command")
    for cmd in ("add","disable","enable","reset","role"):
        action = sub.add_parser(cmd)
        action.add_argument("username")
        if cmd in ("add","role"):
            action.add_argument("role",choices=ROLES)
    args = parser.parse_args()
    if not sys.stdin.isatty():
        raise ValueError("Run directly in an interactive terminal.")
    db_password = getpass("PostgreSQL password for netguard_app: ")

    def connect():
        return psycopg.connect(host="127.0.0.1",port=5432,dbname="netguard_db",
                               user="netguard_app",password=db_password,connect_timeout=4,
                               options="-c search_path=pg_catalog -c statement_timeout=6000")

    if args.command:
        with connect() as db:
            if not db.execute("SELECT count(*) FROM public.ng_console_accounts").fetchone()[0]:
                raise ValueError("Run serve.py with no arguments to initialize the first administrator.")
            password = ask_password() if args.command in ("add","reset") else None
            manage(db,args.command,args.username,getattr(args,"role",None),password)
        print("Console account updated. Existing user sessions will be checked on their next request.")
        return

    with ThreadingHTTPServer(("127.0.0.1",8088),Gateway) as server:
        secret = getpass("Current temporary API token from Terminal 1: ").strip()
        if not re.fullmatch(r"[a-zA-Z0-9._~+/=-]{10,2048}",secret):
            raise ValueError("Paste only the API token, without Bearer.")
        server.read_api = lambda route: upstream(secret,route)
        if server.read_api("overview")[0] != 200:
            raise ValueError("Check backend.api on port 8000 and its current token.")
        with connect() as db:
            count = initialize(db)
            install(db)
            setup(db)
        if count == 0:
            print("First run. Create a console administrator separate from RADIUS.")
            name = input("Administrator username [admin]: ").strip() or 'admin'
            password = ask_password()
            with connect() as db:
                db.execute("LOCK TABLE public.ng_console_accounts IN SHARE ROW EXCLUSIVE MODE")
                if db.execute("SELECT count(*) FROM public.ng_console_accounts").fetchone()[0]:
                    raise ValueError("An account already exists. Restart the console.")
                manage(db,'add',name,'super_admin',password)
            del password
        server.auth = Console(connect)
        print("NetGuard v0.31 ready. Open "+ORIGIN+"/ in Ubuntu. Ctrl+C stops the console.")
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt,EOFError):
        print("\nConsole stopped.")
    except psycopg.Error as exc:
        sys.exit(f"Database error ({exc.sqlstate or type(exc).__name__}). Check netguard_app access to netguard_db and permission to create tables in public.")
    except (OSError,ValueError) as exc:
        sys.exit(str(exc))

