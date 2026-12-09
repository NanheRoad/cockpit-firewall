import io
import json
import os
import sys
import time
import pathlib
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from validation import DEFAULT
from extras import bundle, offline, render_extended
from explain import parse, parse_all, decide, explain, explain_request

BLOCKS = {'CN': {'4': ['192.0.2.0/24'], '6': ['2001:db8::/32']},
          'RU': {'4': ['198.51.100.0/24'], '6': []}}


def config(**kw):
    return dict(DEFAULT, **kw)


def data_for(settings, blocks=None):
    return bundle(settings, offline(blocks or BLOCKS))


class Parse(unittest.TestCase):
    def test_sets_and_input_chain(self):
        settings = config(enabled=True, countries=['CN'], ports='22,9090')
        sets, chain = parse(render_extended(settings, data_for(settings)))
        self.assertEqual(len(sets['geo4']), 1)
        self.assertEqual(len(sets['geo6']), 1)
        self.assertEqual(chain['policy'], 'accept')
        self.assertEqual(chain['rules'][-1]['action'], 'drop')
        self.assertEqual(chain['rules'][-1]['dport'], ('udp', [(22, 22), (9090, 9090)]))
        self.assertEqual(chain['rules'][-1]['saddr'], '@geo6')

    def test_every_statement_is_understood(self):
        settings = config(enabled=True, countries=['CN'], ports='22',
                          rules=[dict(action='pass', source='198.51.100.7', proto='tcp', ports='443')],
                          policies=[dict(countries=['RU'], mode='deny', ports='8000-8010', proto='tcp')],
                          temporary=[dict(source='203.0.113.9', expires=int(time.time()) + 60)])
        text = render_extended(settings, data_for(settings))
        sets, chain = parse(text)
        self.assertIn('tmp0', sets)
        self.assertEqual([str(item) for item in sets['tmp0']], ['203.0.113.9/32'])
        self.assertEqual(len(chain['rules']), len([line for line in text.splitlines()
                                                   if line.strip() and not line.strip().startswith(('table', 'set', 'chain', '}'))]))
        self.assertTrue(any(rule['dport'] == ('tcp', [(8000, 8010)]) for rule in chain['rules']))

    def test_port_ranges_match_inside(self):
        settings = config(enabled=True, countries=['CN'], ports='8000-8010')
        text = render_extended(settings, data_for(settings))
        self.assertEqual(decide(text, '192.0.2.5', 8005, 'tcp')['action'], 'drop')
        self.assertEqual(decide(text, '192.0.2.5', 8011, 'tcp')['action'], 'accept')

    def test_forward_chain_is_parsed_but_not_decided(self):
        settings = config(enabled=True, countries=['CN'], ports='22',
                          docker_rules=[dict(interface='eth0', bridge='docker0', source='198.51.100.0/24',
                                             proto='tcp', ports='8080', action='drop')])
        text = render_extended(settings, data_for(settings))
        sets, chains = parse_all(text)
        self.assertIn('forward', chains)
        self.assertEqual(chains['forward']['rules'][-1]['ctorigdst'], [(8080, 8080)])
        self.assertEqual(chains['forward']['rules'][-1]['action'], 'drop')
        self.assertEqual(decide(text, '192.0.2.5', 22, 'tcp')['action'], 'drop')
        self.assertEqual(decide(text, '198.51.100.7', 22, 'tcp')['action'], 'accept')

    def test_rejects_foreign_table(self):
        with self.assertRaises(ValueError):
            parse('table inet other { chain input { counter drop } }')

    def test_rejects_empty(self):
        for value in ('', '   ', None):
            with self.assertRaises(ValueError):
                parse(value)

    def test_rejects_unknown_statement(self):
        text = 'table inet cockpit_geoip {\n chain input { type filter hook input priority -10; policy accept;\n meta mark 0x1 counter drop\n }\n}'
        with self.assertRaises(ValueError):
            parse(text)

    def test_rejects_missing_input_chain(self):
        text = 'table inet cockpit_geoip {\n chain forward { type filter hook forward priority -10; policy accept;\n counter drop\n }\n}'
        with self.assertRaises(ValueError):
            parse(text)


class Decide(unittest.TestCase):
    text = ('table inet cockpit_geoip {\n'
            ' chain input { type filter hook input priority -10; policy accept;\n'
            ' ct state established,related accept\n'
            ' iifname "lo" accept\n'
            ' ip saddr 192.0.2.0/24 counter drop\n'
            ' }\n}')

    def test_new_connection_skips_conntrack(self):
        self.assertEqual(decide(self.text, '192.0.2.5', 22, 'tcp')['action'], 'drop')

    def test_loopback_is_accepted(self):
        self.assertEqual(decide(self.text, '127.0.0.1', 22, 'tcp')['line'], 'iifname "lo" accept')

    def test_unmatched_falls_back_to_policy(self):
        result = decide(self.text, '198.51.100.7', 22, 'tcp')
        self.assertEqual(result['action'], 'accept')
        self.assertEqual(result['reason'], 'policy')


class Explain(unittest.TestCase):
    def test_empty_config_accepts(self):
        result = explain(config(), {}, '192.0.2.5', 22, 'tcp')
        self.assertEqual(result['action'], 'accept')
        self.assertEqual(result['reason'], 'empty')
        self.assertIsNone(result['line'])

    def test_trusted_is_accepted_without_log(self):
        settings = config(enabled=True, countries=['CN'], ports='22', trusted=['198.51.100.0/24'])
        result = explain(settings, data_for(settings), '198.51.100.5', 22, 'tcp')
        self.assertEqual(result['action'], 'accept')
        self.assertIn('@trusted4', result['line'])
        self.assertTrue(result['trusted'])
        self.assertFalse(result['logged'])
        self.assertEqual(explain(settings, data_for(settings), '203.0.113.5', 22, 'tcp')['action'], 'accept')
        self.assertEqual(explain(settings, data_for(settings), '192.0.2.5', 22, 'tcp')['action'], 'drop')

    def test_temporary_reports_remaining_seconds(self):
        settings = config(temporary=[dict(source='203.0.113.9/32', expires=int(time.time()) + 120)])
        result = explain(settings, {}, '203.0.113.9', 22, 'tcp')
        self.assertEqual(result['action'], 'drop')
        self.assertIn('@tmp0', result['line'])
        self.assertEqual(result['temporary'][0]['source'], '203.0.113.9/32')
        self.assertTrue(100 <= result['temporary'][0]['remaining'] <= 120)

    def test_custom_pass_skips_region_policy(self):
        settings = config(enabled=True, countries=['CN'], rules=[
            dict(action='pass', source='198.51.100.7', proto='tcp', ports='22')])
        blocks = data_for(settings)
        allowed = explain(settings, blocks, '198.51.100.7', 22, 'tcp')
        self.assertEqual(allowed['action'], 'accept')
        self.assertIn('198.51.100.7/32', allowed['line'])
        blocked = explain(settings, blocks, '198.51.100.8', 22, 'tcp')
        self.assertEqual(blocked['action'], 'accept')

    def test_custom_drop(self):
        settings = config(rules=[dict(action='drop', source='203.0.113.0/24', proto='udp', ports='53')])
        self.assertEqual(explain(settings, {}, '203.0.113.5', 53, 'udp')['action'], 'drop')
        self.assertEqual(explain(settings, {}, '203.0.113.5', 53, 'tcp')['action'], 'accept')

    def test_region_deny_is_scoped_to_ports(self):
        settings = config(enabled=True, countries=['CN'], ports='22,9090')
        blocks = data_for(settings)
        denied = explain(settings, blocks, '192.0.2.5', 22, 'tcp')
        self.assertEqual(denied['action'], 'drop')
        self.assertTrue(denied['logged'])
        self.assertEqual(denied['countries'], ['CN'])
        self.assertEqual(explain(settings, blocks, '192.0.2.5', 80, 'tcp')['action'], 'accept')
        self.assertEqual(explain(settings, blocks, '198.51.100.7', 22, 'tcp')['action'], 'accept')

    def test_independent_policy_deny(self):
        settings = config(enabled=True, countries=['CN'], ports='22',
                          policies=[dict(countries=['RU'], mode='deny', ports='443', proto='tcp')])
        blocks = data_for(settings)
        denied = explain(settings, blocks, '198.51.100.7', 443, 'tcp')
        self.assertEqual(denied['action'], 'drop')
        self.assertIn('@policy0_4', denied['line'])
        self.assertEqual(explain(settings, blocks, '198.51.100.7', 80, 'tcp')['action'], 'accept')

    def test_independent_policy_allow(self):
        settings = config(trusted=['203.0.113.1'], policies=[
            dict(countries=['CN'], mode='allow', ports='8443', proto='tcp')])
        blocks = data_for(settings)
        inside = explain(settings, blocks, '192.0.2.5', 8443, 'tcp')
        self.assertEqual(inside['action'], 'accept')
        self.assertIn('@policy0_4', inside['line'])
        outside = explain(settings, blocks, '198.51.100.7', 8443, 'tcp')
        self.assertEqual(outside['action'], 'drop')
        self.assertNotIn('saddr', outside['line'])

    def test_main_allow_mode(self):
        settings = config(enabled=True, mode='allow', countries=['CN'], trusted=['203.0.113.1'], ports='22')
        blocks = data_for(settings)
        self.assertEqual(explain(settings, blocks, '192.0.2.5', 22, 'tcp')['action'], 'accept')
        self.assertEqual(explain(settings, blocks, '198.51.100.7', 22, 'tcp')['action'], 'drop')
        # Only the configured ports are governed; other ports stay open (README: 端口留空时匹配全部协议).
        self.assertEqual(explain(settings, blocks, '198.51.100.7', 80, 'tcp')['action'], 'accept')

    def test_ipv6(self):
        settings = config(enabled=True, countries=['CN'], ports='22')
        bound = explain(settings, data_for(settings), '2001:db8::1', 22, 'tcp')
        self.assertEqual(bound['action'], 'drop')
        self.assertIn('@geo6', bound['line'])
        self.assertEqual(bound['family'], 'ipv6')

    def test_icmp_uses_the_matching_address_family(self):
        settings = config(enabled=True, countries=['CN'], ports='22')
        blocks = data_for(settings)
        self.assertIn('ip protocol icmp', explain(settings, blocks, '192.0.2.5', None, 'icmp')['line'])
        self.assertIn('ipv6-icmp', explain(settings, blocks, '2001:db8::1', None, 'icmp')['line'])

    def test_country_codes_come_from_the_address_library(self):
        settings = config(enabled=True, countries=['CN', 'RU'], ports='22')
        blocks = data_for(settings)
        self.assertEqual(explain(settings, blocks, '198.51.100.7', 22, 'tcp')['countries'], ['RU'])
        self.assertEqual(explain(settings, blocks, '203.0.113.7', 22, 'tcp')['countries'], [])


class Arguments(unittest.TestCase):
    settings = config(enabled=True, countries=['CN'], ports='22')

    def test_rejects_network_instead_of_address(self):
        with self.assertRaises(ValueError):
            explain(self.settings, data_for(self.settings), '192.0.2.0/24', 22, 'tcp')

    def test_rejects_non_string_source(self):
        with self.assertRaises(ValueError):
            explain(self.settings, data_for(self.settings), 3232235777, 22, 'tcp')

    def test_rejects_bad_protocol(self):
        with self.assertRaises(ValueError):
            explain(self.settings, {}, '192.0.2.5', 22, 'sctp')

    def test_rejects_out_of_range_port(self):
        for value in (0, 65536, '22', True, 22.0):
            with self.assertRaises(ValueError):
                explain(self.settings, data_for(self.settings), '192.0.2.5', value, 'tcp')

    def test_requires_port_for_tcp_and_udp(self):
        with self.assertRaises(ValueError):
            explain(self.settings, data_for(self.settings), '192.0.2.5', None, 'udp')

    def test_rejects_port_for_icmp(self):
        with self.assertRaises(ValueError):
            explain(self.settings, data_for(self.settings), '192.0.2.5', 22, 'icmp')


class Requests(unittest.TestCase):
    def setUp(self):
        active = config(enabled=True, countries=['CN'], ports='22')
        self.active = {'config': active, 'data': data_for(active)}

    def test_uses_active_config(self):
        result = explain_request({'source': '192.0.2.5', 'port': 22, 'proto': 'tcp'}, self.active)
        self.assertEqual(result['action'], 'drop')

    def test_draft_config_overrides_active(self):
        draft = config(enabled=True, countries=['CN'], ports='22', rules=[
            dict(action='pass', source='192.0.2.5', proto='tcp', ports='22')])
        result = explain_request({'source': '192.0.2.5', 'port': 22, 'config': draft}, self.active)
        self.assertEqual(result['action'], 'accept')
        self.assertIn('192.0.2.5/32', result['line'])

    def test_defaults_to_tcp(self):
        self.assertEqual(explain_request({'source': '192.0.2.5', 'port': 22}, self.active)['proto'], 'tcp')

    def test_rejects_unknown_fields(self):
        with self.assertRaises(ValueError):
            explain_request({'source': '192.0.2.5', 'port': 22, 'rule': {}}, self.active)

    def test_rejects_non_object(self):
        with self.assertRaises(ValueError):
            explain_request(['192.0.2.5'], self.active)

    def test_rejects_missing_configuration(self):
        with self.assertRaises(ValueError):
            explain_request({'source': '192.0.2.5', 'port': 22}, {})


class Command(unittest.TestCase):
    """Drive the read-only explain command through main() without root."""

    def setUp(self):
        import geoipctl as ctl
        self.ctl = ctl
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = pathlib.Path(self.tmp.name)
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        settings = config(enabled=True, countries=['CN'], ports='22')
        ctl.atomic(self.base / 'active.json', {'config': settings, 'data': data_for(settings), 'fingerprint': None})

    def run_command(self, argv, payload):
        with patch.object(self.ctl, 'BASE', self.base), patch.object(self.ctl.os, 'geteuid', return_value=0), \
                patch.object(sys, 'argv', ['geoipctl.py'] + argv), patch.object(sys, 'stdin', io.StringIO(payload)):
            buffer = io.StringIO()
            with patch.object(sys, 'stdout', buffer):
                self.ctl.main()
            return json.loads(buffer.getvalue())

    def test_explains_saved_policy(self):
        result = self.run_command(['explain'], json.dumps({'source': '192.0.2.5', 'port': 22}))
        self.assertEqual(result['action'], 'drop')
        self.assertIn('@geo4', result['line'])
        self.assertEqual(sorted(path.name for path in self.base.iterdir()), ['active.json'])

    def test_explains_draft_policy(self):
        draft = config(enabled=True, countries=['CN'], ports='22', rules=[
            dict(action='pass', source='192.0.2.5', proto='tcp', ports='22')])
        result = self.run_command(['explain'], json.dumps({'source': '192.0.2.5', 'port': 22, 'config': draft}))
        self.assertEqual(result['action'], 'accept')

    def test_rejects_a_missing_command(self):
        with self.assertRaises(ValueError):
            self.run_command([], '')


if __name__ == '__main__':
    unittest.main()
