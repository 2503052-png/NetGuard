"""Offline policy evaluation for known NetGuard lab endpoints. No session operations."""
from dataclasses import dataclass
import json
import re
import subprocess

# Namespace, host interface, virtual client IPv4.
LAB = {
    "STAFF":   ("ng-staff","ng-staff-host","10.77.10.10"),
    "STUDENT": ("ng-student","ng-stu-host","10.77.20.10"),
    "GUEST":   ("ng-guest","ng-guest-host","10.77.30.10"),
    "UNKNOWN": ("ng-unknown","ng-unk-host","10.77.40.10"),
}
PORTS = {"STAFF":(8091,8092,8093),"STUDENT":(8092,8093),"GUEST":(8093,)}


@dataclass(frozen=True)
class Endpoint:
    zone: str
    ip: str
    mac: str


@dataclass(frozen=True)
class Account:
    revision: int
    enabled: bool
    role: str
    linked_id: int
    device_id: int
    device_role: str
    approval: str
    ip: str
    mac: str
    ip_count: int


def read_account(connect, username):
    with connect() as db:
        db.execute("SET TRANSACTION READ ONLY")
        row = db.execute("""
            SELECT u.revision,u.enabled,u.role,u.device_id,d.id,d.role,
                   d.authorization_status,host(d.ip_address),d.mac_address::text,
                   (SELECT count(*) FROM public.devices other
                    WHERE host(other.ip_address)=host(d.ip_address))
            FROM public.ng_network_users u
            LEFT JOIN public.devices d ON d.id=u.device_id WHERE u.username=%s
        """,(username,)).fetchone()
        return Account(*row) if row else None


def valid_mac(mac):
    return (isinstance(mac,str) and re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",mac)
            and mac != "00:00:00:00:00:00" and int(mac[:2],16)%2==0)


def parse_endpoint(zone, hosts, clients):
    namespace,ifname,ip=LAB[zone]
    def find(rows,address):
        matches=[r for r in rows if any(a.get("family")=="inet" and a.get("local")==address
                                      for a in r.get("addr_info",[]))]
        if len(matches)!=1 or "UP" not in matches[0].get("flags",[]):
            raise ValueError(f"{namespace} requires one active interface at {address}.")
        return matches[0]
    host=find(hosts,ip.rsplit(".",1)[0]+".1")
    client=find(clients,ip)
    if (host.get("ifname")!=ifname or not host.get("ifindex") or not client.get("ifindex")
        or client.get("link_index")!=host["ifindex"] or host.get("link_index")!=client["ifindex"]):
        raise ValueError(f"Cannot verify the virtual link for {namespace}. Check netguard-lab.service.")
    mac=client.get("address","").lower()
    if not valid_mac(mac):
        raise ValueError(f"Invalid device address on {namespace}.")
    return Endpoint(zone,ip,mac)


def observe(zone):
    ns,interface,_=LAB[zone]
    def read(command):
        return json.loads(subprocess.check_output(command,text=True,timeout=60))
    host=read(["/usr/sbin/ip","-j","address","show","dev",interface])
    client=read(["/usr/bin/sudo","-n","/usr/sbin/ip","-n",ns,"-j","address","show"])
    return parse_endpoint(zone,host,client)


def evaluate(auth,before,after,endpoint):
    """Return a preview and its reason. No grant is created by this function."""
    if auth!="ACCEPT":
        return "BLOCK","Authentication was not accepted"
    if not before or before!=after:
        return "BLOCK","Account or inventory missing or changed during authentication"
    if not after.enabled or after.role not in PORTS:
        return "BLOCK","Account disabled or role unsupported"
    if not after.linked_id or after.linked_id!=after.device_id:
        return "BLOCK","An assigned device is required"
    if after.approval!="APPROVED" or after.device_role!=after.role:
        return "BLOCK","Device approval or role mismatch"
    if after.ip_count!=1:
        return "BLOCK","Ambiguous inventory address"
    if not endpoint or not valid_mac(endpoint.mac) or (
       endpoint.zone!=after.role or endpoint.ip!=LAB[after.role][2] or
       endpoint.ip!=after.ip or endpoint.mac!=after.mac):
        return "BLOCK","Endpoint does not match this account"
    return ("ALLOW" if after.role=="STAFF" else "RESTRICT",
            "Permitted lab TCP ports "+", ".join(map(str,PORTS[after.role])))
