import unittest
from unittest.mock import Mock
from advanced import ufw_args, fail2ban
class AdvancedTests(unittest.TestCase):
    def test_enable(self): self.assertEqual(ufw_args({'op':'enable'}),['--force','enable'])
    def test_reject_unknown(self):
        with self.assertRaises(ValueError): ufw_args({'op':'reset'})
    def test_rule(self):
        c=dict(op='rule',action='deny',direction='in',source='192.0.2.1',port='22',protocol='tcp',delete=False)
        self.assertIn('192.0.2.1/32',ufw_args(c))
        for bad in ['0','65536','22;echo','22:21']:
            with self.assertRaises(ValueError): ufw_args(dict(c,port=bad))
    def test_jail(self):
        with self.assertRaises(ValueError): fail2ban(None,{'op':'status','jail':'--help'})
    def test_ban_requires_address(self):
        with self.assertRaises(ValueError): fail2ban(None,['banip'])
        for request in ({'op':'banip','jail':'sshd'},{'op':'unbanip','jail':'sshd'},{'op':'banip','jail':'sshd','ip':''},
                        {'op':'banip','jail':'sshd','ip':'1.2.3.999'},{'op':'banip','jail':'sshd','ip':3232235777}):
            with self.assertRaises(ValueError): fail2ban(None,request)
    def test_ban_normalises_address(self):
        run=Mock(return_value='ok'); fail2ban(run,{'op':'banip','jail':'sshd','ip':'192.0.2.7'})
        run.assert_called_with('/usr/bin/fail2ban-client','set','sshd','banip','192.0.2.7')
