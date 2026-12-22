import unittest
import json
from unittest.mock import patch
import worker


def fixture():
    items=[]
    for chain,keys in [('input',['iifname']),('output',['oifname']),('forward',['iifname','oifname'])]:
        items.append(dict(chain=dict(name=chain,hook=chain,prio=-50,type='filter')))
        for key in keys:
            items.append(dict(rule=dict(chain=chain,expr=[
                {'match':{'left':{'meta':{'key':key}},'op':'==','right':'ng-stu-host'}},
                {'counter':{'packets':2}}, {'drop':None}])))
    return json.dumps({'nftables':items})


class QuarantineTests(unittest.TestCase):
    def test_scope(self):
        for zone,(link,ip) in worker.ZONES.items():
            rules=worker.rules(zone)
            self.assertEqual(rules.count('counter drop'),4)
            self.assertEqual(rules.count('"'+link+'"'),4)
            self.assertNotIn('ens33',rules)
            self.assertNotIn('flush',rules)

    def test_untrusted_zone(self):
        for invalid in ['ens33','staff; flush ruleset','student\n','']:
            with self.assertRaises(ValueError):
                worker.batch(invalid,'release')

    def test_atomic_revoke(self):
        for action in ['isolate','release']:
            with patch('worker.nft',return_value='elements = { 10.77.20.10 timeout 30m }'):
                self.assertIn('delete element inet netguard student_sessions { 10.77.20.10 }',worker.batch('student',action))

    def test_unrelated_grant(self):
        with patch('worker.nft',return_value='10.77.20.100'):
            self.assertEqual(worker.batch('student','release'),'delete table inet ng34_student\n')

    def test_read_counters(self):
        with patch('worker.nft',side_effect=['table inet ng34_student',fixture()]):
            rows=worker.state()
            self.assertEqual(rows['student']['packets'],8)
            self.assertFalse(rows['staff']['blocked'])

    def test_drift(self):
        with patch('worker.nft',side_effect=['table inet ng34_student',fixture().replace('ng-stu-host','ens33')]):
            with self.assertRaises(ValueError):
                worker.state()

    def test_stale(self):
        with patch('worker.nft') as cmd:
            self.assertFalse(worker.execute('release','guest','old')['ok'])
            cmd.assert_not_called()

    def test_verify_after_write(self):
        with patch('worker.nft',return_value=''):
            with self.assertRaises(ValueError):
                worker.execute('isolate','staff',worker.versions['staff'])


if __name__=='__main__':
    unittest.main()
