import unittest,sys,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from validation import *
class Rules(unittest.TestCase):
    def config(self,**kw): return dict(DEFAULT,**kw)
    def test_disabled(self): self.assertNotIn('counter drop',render(self.config(),{}))
    def test_allow(self):
        c=self.config(enabled=True,mode='allow',countries=['CN'],trusted=['192.0.2.1'])
        s=render(c,{'countries':['CN'],'4':['1.0.0.0/24'],'6':['2001:db8::/32']})
        self.assertIn('ip6 saddr @geo6 tcp dport { 22, 9090 } counter accept',s); self.assertIn('tcp dport { 22, 9090 } counter drop',s)
    def test_deny(self):
        s=render(self.config(enabled=True,countries=['CN']),{'countries':['CN'],'4':['1.0.0.0/24'],'6':[]}); self.assertIn('ip saddr @geo4 tcp dport { 22, 9090 } counter drop',s)
    def test_invalid(self):
        for p in ['22; flush ruleset','0','65536','90-80']:
            with self.assertRaises(ValueError): ports(p)
    def test_allow_guard(self):
        with self.assertRaises(ValueError): validate(self.config(enabled=True,mode='allow',countries=['CN']))
    def test_scope(self):
        with self.assertRaises(ValueError): render(self.config(scope="input_forward"),{})
    def test_custom(self): self.assertIn('ip saddr 192.0.2.0/24 tcp dport { 443 } counter drop',render(self.config(rules=[{'action':'drop','source':'192.0.2.0/24','proto':'tcp','ports':'443'}]),{}))
    def test_merge(self): self.assertEqual(nets(['192.0.2.0/25','192.0.2.128/25'])[4],['192.0.2.0/24'])
if __name__=='__main__': unittest.main()

class Validation(unittest.TestCase):
    def test_unknown_country(self):
        with self.assertRaises(ValueError): validate(dict(DEFAULT,countries=['ZZ']))
    def test_numeric_address(self):
        with self.assertRaises(ValueError): nets([123])
    def test_global_trusted(self):
        with self.assertRaises(ValueError): validate(dict(DEFAULT,trusted=['0.0.0.0/0']))
    def test_empty_data(self):
        with self.assertRaises(ValueError): render(dict(DEFAULT,enabled=True,countries=['CN']),{'countries':['CN'],'4':[],'6':[]})
    def test_merge_ports(self): self.assertEqual(ports('22, 21-23, 443,443'),'21-23, 443')
    def test_disabled_empty(self): self.assertEqual(render(DEFAULT,{}),'')
