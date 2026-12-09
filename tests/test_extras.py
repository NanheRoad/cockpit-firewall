import unittest,time
from unittest.mock import Mock
from validation import DEFAULT
from extras import extended,offline,bundle,render_extended,ufw_mutate
from geoipctl import fingerprint
class Extras(unittest.TestCase):
    def test_independent(self):
        c=dict(DEFAULT,policies=[dict(countries=['CN'],mode='deny',ports='443',proto='tcp')]); d=bundle(c,offline({'CN':{'4':['192.0.2.0/24'],'6':[]}})); s=render_extended(c,d)
        self.assertIn('ip saddr @policy0_4 tcp dport { 443 } counter drop',s)
        self.assertIn('limit rate 5/minute',s)
    def test_docker(self):
        c=dict(DEFAULT,docker_rules=[dict(interface='eth0',bridge='docker0',source='192.0.2.0/24',proto='tcp',ports='8080',action='drop')]); s=render_extended(c,{})
        self.assertIn('ct direction original ct status dnat',s); self.assertIn('ct original proto-dst { 8080 }',s)
    def test_temp(self):
        c=dict(DEFAULT,temporary=[dict(source='192.0.2.1',expires=int(time.time())+300)]); self.assertIn('flags interval,timeout',render_extended(c,{}))
    def test_expired(self):
        c=dict(DEFAULT,temporary=[dict(source='192.0.2.1',expires=1)]); self.assertNotIn('elements = { 192.0.2.1',render_extended(c,{}))
    def test_offline_bad(self):
        for data in [{'ZZ':{'4':['192.0.2.0/24'],'6':[]}},{'CN':{'4':['0.0.0.0/1','128.0.0.0/1'],'6':[]}}]:
            with self.assertRaises(ValueError): offline(data)
    def test_ufw_stale(self):
        run=Mock(return_value='[ 1] 22 ALLOW Anywhere')
        with self.assertRaises(ValueError): ufw_mutate(run,{'op':'delete-number','number':1,'fingerprint':'stale'})
        self.assertEqual(run.call_count,1)
    def test_ufw_delete(self):
        raw='[ 1] 22 ALLOW Anywhere'; run=Mock(return_value=raw);ufw_mutate(run,{'op':'delete-number','number':1,'fingerprint':fingerprint(raw)});run.assert_called_with('/usr/sbin/ufw','--force','delete','1')
    def test_ufw_port_list_rejected(self):
        run=Mock(return_value='ok')
        for port in ('22,80','22-40-60','22:','abc'):
            r=dict(action='allow',direction='in',source='any',destination='any',port=port,protocol='tcp',interface='')
            with self.assertRaises(ValueError): ufw_mutate(run,{'op':'add-full','rule':r})
        self.assertEqual(run.call_count,0)
    def test_ufw_port_range(self):
        run=Mock(return_value='ok')
        r=dict(action='allow',direction='in',source='any',destination='any',port='8000:8010',protocol='tcp',interface='')
        ufw_mutate(run,{'op':'add-full','rule':r}); self.assertIn('8000:8010',run.call_args.args)
    def test_docker_injection(self):
        c=dict(DEFAULT,docker_rules=[dict(interface='eth0"',bridge='docker0',source='192.0.2.1',proto='tcp',ports='8080',action='drop')]);
        with self.assertRaises(ValueError): extended(c)
    def test_route_args(self):
        run=Mock(return_value='ok')
        r=dict(action='deny',direction='route',source='192.0.2.0/24',destination='any',port='443',protocol='tcp',interface='eth0',out_interface='docker0',logging='log',comment='测试')
        ufw_mutate(run,{'op':'add-full','rule':r})
        self.assertIn('route',run.call_args.args); self.assertIn('docker0',run.call_args.args); self.assertIn('log',run.call_args.args)
    def test_priority(self):
        c=dict(DEFAULT,enabled=True,countries=['CN'],policies=[dict(countries=['CN'],mode='deny',ports='443',proto='tcp')],rules=[dict(action='pass',source='192.0.2.1',proto='tcp',ports='443')]);d=bundle(c,offline({'CN':{'4':['192.0.2.0/24'],'6':[]}}));s=render_extended(c,d)
        self.assertLess(s.index('saddr 192.0.2.1/32'),s.index('saddr @policy0_4')); self.assertLess(s.index('saddr @policy0_4'),s.index('saddr @geo4'))
    def test_trend_country(self):
        import json
        from inspection import trends
        run=Mock(return_value=json.dumps({'MESSAGE':'CFW GEO main IN=eth0 SRC=192.0.2.1','__REALTIME_TIMESTAMP':'1700000000000000'}))
        self.assertEqual(trends(run,{'CN':{'4':['192.0.2.0/24'],'6':[]}})[0]['country'],'CN')
