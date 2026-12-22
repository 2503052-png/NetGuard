"""Supervised NetGuard student portal. Launch from a trusted Ubuntu lab desktop."""
from collections import deque
from contextlib import contextmanager
from getpass import getpass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json, os, re, secrets, ssl, subprocess, sys, tempfile, threading, time
from pathlib import Path
import psycopg
import worker
import session_radius
from session_check import check
from policy import observe, read_account, evaluate

BASE=Path(__file__).resolve().parent
LOCAL='127.0.0.1:8787'
HOST='10.77.20.1'
PEER='10.77.20.10'
USER=worker.USER
ASSETS={'/':('index.html','text/html; charset=utf-8'),'/ui.js':('ui.js','text/javascript'),'/ui.css':('ui.css','text/css')}
PREFIX=['/usr/bin/sudo','-n','/usr/sbin/ip','netns','exec','ng-student',
        '/usr/bin/setpriv','--reuid',str(os.getuid()),'--regid',str(os.getgid()),
        '--clear-groups','--no-new-privs']


def certificate(folder):
    cert=Path(folder)/'cert.pem'
    key=Path(folder)/'key.pem'
    subprocess.run(['/usr/bin/openssl','req','-x509','-nodes','-newkey','rsa:2048',
        '-days','1','-subj','/CN=NetGuard student lab','-addext','subjectAltName=IP:'+HOST,
        '-keyout',str(key),'-out',str(cert)],check=True,capture_output=True,timeout=15)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert,key)
    key.unlink()
    return ctx,cert


class Control:
    def __init__(self):
        self.signal=threading.Event()
        self.stop=threading.Event()
        self.token=secrets.token_urlsafe(32)
        self.end=0
        self.state='Starting'

    def ready(self,start):
        self.end=start+worker.TTL
        self.state='Active'
        self.signal.set()

    def finish(self,reason):
        self.state=reason
        self.signal.set()

    def info(self):
        left=max(0,int(self.end-time.monotonic()+0.99))
        state=self.state
        if state=='Active' and (not left or self.stop.is_set()):
            state='Closing'
        return {'status':state,'seconds':left if state=='Active' else 0}


class Lab:
    def __init__(self,connect,secret,proc,port,cert):
        self.connect=connect
        self.secret=secret
        self.proc=proc
        self.port=port
        self.cert=cert
        self.pending={}
        self.pending_lock=threading.Lock()
        self.gate=threading.Lock()
        self.active=None
        self.thread=None
        self.attempts=deque()
        self.closing=False

    def relay(self,action,body):
        # Every remote request targets the same HTTPS lab endpoint. No user-supplied URL or command.
        ticket=secrets.token_urlsafe(32)
        with self.pending_lock:
            self.pending[ticket]=(action,body)
        try:
            return self.bridge(action,ticket)
        finally:
            with self.pending_lock:
                self.pending.pop(ticket,None)

    def bridge(self,action,ticket):
        data=json.dumps({'challenge':ticket}).encode()
        r=subprocess.run(PREFIX+['/usr/bin/curl','-q','--noproxy','*','--cacert',str(self.cert),
            '--max-time','28','--silent','--show-error','-H','Content-Type: application/json',
            '--data-binary','@-','-w','\n%{http_code}',f'https://{HOST}:8085/'+action],
            input=data,capture_output=True,timeout=32)
        if r.returncode:
            raise ValueError('Student bridge unavailable')
        raw,code=r.stdout.rsplit(b'\n',1)
        return int(code),json.loads(raw)

    def handle(self,action,payload):
        if action=='ping':
            return 200,{'ready':True}
        if action!='login':
            c=self.active
            key=payload.get('token')
            if not c or not isinstance(key,str) or not key.isascii() or not secrets.compare_digest(key,c.token):
                return 401,{'message':'Session unavailable.'}
            if action=='logout':
                c.stop.set()
            return 200,c.info()
        if not self.gate.acquire(False):
            return 409,{'message':'Another sign-in is in progress.'}
        try:
            if self.closing or (self.thread and self.thread.is_alive()):
                return 409,{'message':'This endpoint already has a session or is finishing its checks.'}
            now=time.monotonic()
            while self.attempts and self.attempts[0]<now-60:
                self.attempts.popleft()
            if len(self.attempts)>=5:
                return 429,{'message':'Too many attempts. Wait one minute.'}
            self.attempts.append(now)
            denied=(403,{'message':'Access denied. Check your student account and device assignment.'})
            password=payload.get('password')
            if set(payload)!={'username','password'} or payload['username']!=USER or not isinstance(password,str) or not 8<=len(password)<=72 or not password.isascii() or not password.isprintable():
                return denied
            before=read_account(self.connect,USER)
            ep=observe('STUDENT')
            if ep.ip!=PEER or self.proc.poll() is not None:
                return denied
            result=check(USER,password,self.secret,port=self.port)
            if result=='NO VERIFIED RESPONSE':
                raise ValueError('RADIUS unavailable')
            if result!='ACCEPT':
                return denied
            after=read_account(self.connect,USER)
            if ep!=observe('STUDENT') or evaluate(result,before,after,ep)[0]!='RESTRICT':
                return denied
            worker.guard()
            if self.closing:
                return denied
            c=Control()
            self.active=c
            def work():
                try:
                    worker.watch(self.connect,after,ep,c)
                except Exception as exc:
                    print('Session check failed:',type(exc).__name__,flush=True)
                    if c.state in ('Starting','Active'):
                        c.finish('Unverified')
            self.thread=threading.Thread(target=work,daemon=False)
            self.thread.start()
            if not c.signal.wait(10) or c.state!='Active':
                c.stop.set()
                return 503,{'message':'Access could not be confirmed. Check the operator terminal.'}
            self.attempts.clear()
            return 200,dict(c.info(),token=c.token)
        finally:
            self.gate.release()


class Server(ThreadingHTTPServer):
    def handle_error(self,*args):
        print('Request interrupted.',flush=True)

    def get_request(self):
        sock,addr=super().get_request()
        sock.settimeout(5)
        if self.context:
            if addr[0]!=PEER:
                sock.close()
                raise OSError('Unexpected client')
            sock=self.context.wrap_socket(sock,server_side=True,do_handshake_on_connect=False)
        return sock,addr


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass

    def send(self,status,obj=None,mime='application/json'):
        data=obj if isinstance(obj,bytes) else json.dumps(obj or {}).encode()
        self.send_response(status)
        self.send_header('Content-Type',mime)
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.server.context or self.path not in ASSETS or self.headers.get('Host')!=LOCAL:
            return self.send(404)
        name,mime=ASSETS[self.path]
        self.send(200,(BASE/name).read_bytes(),mime)

    def do_POST(self):
        remote=self.server.context is not None
        if self.headers.get_all('Host')!=[HOST+':8085' if remote else LOCAL]:
            return self.send(403)
        if not remote and (self.headers.get_all('Origin')!=['http://'+LOCAL] or self.headers.get('Sec-Fetch-Site','same-origin')!='same-origin'):
            return self.send(403)
        if self.path not in ('/status','/logout','/login','/ping'):
            return self.send(404)
        size=self.headers.get_all('Content-Length',[])
        if len(size)!=1 or not re.fullmatch('[1-9][0-9]{0,3}',size[0]) or int(size[0])>2048 or self.headers.get_content_type()!='application/json' or self.headers.get('Transfer-Encoding'):
            return self.send(400)
        lab=self.server.lab
        try:
            payload=json.loads(self.rfile.read(int(size[0])))
            if not isinstance(payload,dict):
                return self.send(400)
            action=self.path[1:]
            if remote:
                ticket=payload.get('challenge')
                if not isinstance(ticket,str):
                    return self.send(403)
                with lab.pending_lock:
                    pending=lab.pending.pop(ticket,None)
                if not pending or pending[0]!=action:
                    return self.send(403)
                reply=lab.handle(action,pending[1])
            elif action in ('status','logout'):
                reply=lab.handle(action,payload)
            else:
                reply=lab.relay(action,payload)
        except Exception as err:
            print('Portal error:',type(err).__name__,flush=True)
            return self.send(503,{'message':'Lab unavailable. Ask the operator to check the terminal.'})
        self.send(*reply)


@contextmanager
def endpoints(lab,ctx):
    with Server((HOST,8085),Handler) as tls,Server(('127.0.0.1',8787),Handler) as local:
        tls.context=ctx
        local.context=None
        tls.lab=local.lab=lab
        for srv in (tls,local):
            threading.Thread(target=srv.serve_forever,daemon=True).start()
        try:
            if lab.relay('ping',{})!=(200,{'ready':True}):
                raise ValueError('Student link failed')
            yield
        finally:
            lab.closing=True
            local.shutdown()
            tls.shutdown()
            with lab.gate:
                if lab.active:
                    lab.active.stop.set()
                if lab.thread:
                    lab.thread.join(20)


def main():
    if os.getuid()==0 or not sys.stdin.isatty():
        raise ValueError('Run as ubuntu, without sudo.')
    os.umask(0o077)
    subprocess.run(['/usr/bin/sudo','-v'],check=True)
    print('Checking the student link and protected resources...')
    worker.preflight()
    try:
        result=subprocess.run(['/usr/bin/secret-tool','lookup','application','netguard-local-32',
            'database','netguard_db','user','netguard_app'],capture_output=True,timeout=10)
        password=result.stdout.decode().rstrip('\n') if result.returncode==0 else ''
    except (OSError,subprocess.TimeoutExpired):
        password=''
    if not password:
        password=getpass('Existing database password for netguard_app: ')
    def connect():
        return psycopg.connect(host='127.0.0.1',dbname='netguard_db',user='netguard_app',
            password=password,connect_timeout=4,options='-c search_path=pg_catalog -c statement_timeout=4000')
    with connect() as db:
        db.execute('SELECT id FROM public.ng_access_sessions LIMIT 0')
    def launch(secret,proc,port):
        with tempfile.TemporaryDirectory(dir='/dev/shm') as folder:
            ctx,cert=certificate(folder)
            lab=Lab(connect,secret,proc,port,cert)
            with endpoints(lab,ctx):
                print('Student portal ready at http://127.0.0.1:8787/  |  Ctrl+C to close',flush=True)
                while proc.poll() is None:
                    time.sleep(.5)
                raise ValueError('RADIUS stopped.')
    return session_radius.run(connect,interaction=launch)


if __name__=='__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('Portal stopped.')
    except Exception as exc:
        print('Startup stopped:',type(exc).__name__)
        if isinstance(exc,(ValueError,OSError)):
            print(str(exc)[:220])
        sys.exit(1)
