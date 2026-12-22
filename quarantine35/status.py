import socket,json
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(10)
    s.connect('/run/netguard35/control.sock')
    s.sendall(b'["status","",""]\n')
    result=json.loads(s.makefile('rb').readline(8192))
    if not result.get('ok') or set(result['rows'])!={'staff','student','guest','unknown'}:
        raise SystemExit('Firewall status unverified. Check the system journal.')
    for zone,r in result['rows'].items():
        print(zone, 'QUARANTINED' if r['blocked'] else 'Normal policy',r['packets'],'drops')
