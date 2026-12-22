import unittest
from dataclasses import replace
from policy import LAB,Account,Endpoint,parse_endpoint,evaluate

MAC="02:12:34:56:78:90"
USER=Account(1,True,"STUDENT",2,2,"STUDENT","APPROVED","10.77.20.10",MAC,1)
EP=Endpoint("STUDENT",USER.ip,MAC)


def links(role):
    ns,host,ip=LAB[role]
    def row(name,idx,peer,address,mac):
        return dict(ifname=name,ifindex=idx,link_index=peer,flags=["UP"],
                    address=mac,addr_info=[{"family":"inet","local":address}])
    return [row(host,9,6,ip.rsplit(".",1)[0]+".1","02:00:00:00:00:01")],[
        row("eth0",6,9,ip, MAC if role=="STUDENT" else "02:00:00:00:00:03")]


class PolicyTests(unittest.TestCase):
    def test_lab_links(self):
        self.assertEqual(parse_endpoint("STUDENT",*links("STUDENT")),EP)
    def test_wrong_peer(self):
        host,client=links("STUDENT")
        client[0]["link_index"]=4
        with self.assertRaises(ValueError):
            parse_endpoint("STUDENT",host,client)
    def test_down_or_ambiguous(self):
        host,client=links("STUDENT")
        with self.assertRaises(ValueError):
            parse_endpoint("STUDENT",host,client*2)
        client[0]["flags"]=[]
        with self.assertRaises(ValueError):
            parse_endpoint("STUDENT",host,client)
    def test_role_ports(self):
        for role,action,ports in [("STAFF","ALLOW","8091, 8092, 8093"),
                                 ("STUDENT","RESTRICT","8092, 8093"),("GUEST","RESTRICT","8093")]:
            ep=parse_endpoint(role,*links(role))
            u=replace(USER,role=role,device_role=role,ip=ep.ip,mac=ep.mac)
            self.assertEqual(evaluate("ACCEPT",u,u,ep),(action,"Permitted lab TCP ports "+ports))
    def test_failed_auth(self):
        for status in ("REJECT","NO VERIFIED RESPONSE",None):
            self.assertEqual(evaluate(status,USER,USER,EP)[0],"BLOCK")
    def test_account_constraints(self):
        for fields in [dict(enabled=False),dict(approval="REJECTED"),dict(approval="PENDING"),
                       dict(linked_id=None),dict(device_id=3),dict(device_role="GUEST"),
                       dict(ip_count=2),dict(role="UNKNOWN")]:
            u=replace(USER,**fields)
            self.assertEqual(evaluate("ACCEPT",u,u,EP)[0],"BLOCK")
    def test_changed_user(self):
        self.assertEqual(evaluate("ACCEPT",USER,replace(USER,revision=2),EP)[0],"BLOCK")
    def test_source_mismatch(self):
        for ep in (replace(EP,zone="GUEST"),replace(EP,mac="02:11:11:11:11:11"),
                   replace(EP,ip="10.77.20.11"),None):
            self.assertEqual(evaluate("ACCEPT",USER,USER,ep)[0],"BLOCK")


if __name__=="__main__":
    unittest.main(verbosity=2)
