import unittest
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
