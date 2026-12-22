"""FreeRADIUS exec adapter. Only the username and action appear in argv."""
import re
import socket
import sys

if __name__ == "__main__":
    _, path, mode, name = sys.argv
    if not re.fullmatch(r"ngm_[a-z][a-z0-9_]{1,23}", name):
        sys.exit(1)
    with open(path) as f:
        port,key = f.read().split()
    with socket.socket() as s:
        s.settimeout(4)
        s.connect(("127.0.0.1",int(port)))
        s.sendall((key+" "+mode+" "+name+"\n").encode())
        data = s.makefile("rb").readline(128).strip().decode()
    if mode == "lookup":
        if not data:
            sys.exit(0)  # Missing hash is rejected by the authorize policy.
        if not re.fullmatch(r"\$2b\$12\$[./A-Za-z0-9]{53}", data):
            sys.exit(1)
        print('Crypt-Password := "' + data + '"')
    elif data != "ok":
        sys.exit(1)
