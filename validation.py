"""Strict policy validation and deterministic nftables rendering."""
import ipaddress
import json
import re
from pathlib import Path

COUNTRIES = frozenset(json.loads((Path(__file__).parent / 'countries.json').read_text()))
DEFAULT = dict(enabled=False, mode='deny', countries=[], ports='22,9090', trusted=[], rules=[], scope='input')
TABLE = 'cockpit_geoip'


def network(value):
    if not isinstance(value, str) or len(value) > 80 or '%' in value:
        raise ValueError('IP 地址必须是字符串，不支持区域标识')
    return ipaddress.ip_network(value, strict=False)


def nets(items):
    if not isinstance(items, list) or len(items) > 200000:
        raise ValueError('地址列表无效或过长')
    parsed = [network(x) for x in items]
    return {v: [str(n) for n in ipaddress.collapse_addresses(x for x in parsed if x.version == v)] for v in (4, 6)}


def ports(value):
    if not isinstance(value, str) or len(value) > 2048:
        raise ValueError('端口格式无效')
    if not value.strip():
        return ''
    ranges = []
    for part in value.split(','):
        part = part.strip()
        if not re.fullmatch(r'[0-9]{1,5}(-[0-9]{1,5})?', part):
            raise ValueError('端口格式错误：' + part)
        nums = list(map(int, part.split('-')))
        if not 1 <= nums[0] <= nums[-1] <= 65535:
            raise ValueError('端口超出范围')
        ranges.append((nums[0], nums[-1]))
    merged = []
    for a, b in sorted(ranges):
        if merged and a <= merged[-1][1] + 1:
            merged[-1][1] = max(b, merged[-1][1])
        else:
            merged.append([a, b])
    return ', '.join(str(a) if a == b else f'{a}-{b}' for a, b in merged)


def validate(c):
    if not isinstance(c, dict) or set(c) != set(DEFAULT):
        raise ValueError('配置字段无效')
    if type(c['enabled']) is not bool or c['mode'] not in ('deny', 'allow') or c['scope'] != 'input':
        raise ValueError('仅支持主机入站策略；旧版转发策略必须手动迁移')
    codes = c['countries']
    if not isinstance(codes, list) or len(codes) > 249 or any(not isinstance(x, str) or x not in COUNTRIES for x in codes):
        raise ValueError('国家代码无效')
    if c['enabled'] and not codes:
        raise ValueError('请选择至少一个地区')
    if not isinstance(c['trusted'], list) or len(c['trusted']) > 500:
        raise ValueError('可信地址列表无效')
    for n in nets(c['trusted']).values():
        if any(network(x).prefixlen == 0 for x in n):
            raise ValueError('可信列表不能覆盖整个地址空间')
    if c['enabled'] and c['mode'] == 'allow' and not c['trusted']:
        raise ValueError('仅允许模式必须配置可信管理 IP')
    ports(c['ports'])
    if not isinstance(c['rules'], list) or len(c['rules']) > 500:
        raise ValueError('规则列表无效')
    for i, r in enumerate(c['rules'], 1):
        if not isinstance(r, dict) or set(r) != {'action','source','proto','ports'} or r['action'] not in ('pass','drop') or r['proto'] not in ('tcp','udp','any'):
            raise ValueError(f'规则 {i} 无效')
        network(r['source']); p = ports(r['ports'])
        if r['proto'] == 'any' and p:
            raise ValueError(f'规则 {i}：任意协议不能指定端口')
    return c


def render(c, d):
    validate(c)
    if not c['enabled'] and not c['rules']:
        return ''
    if c['enabled'] and (d.get('countries') != sorted(set(c['countries'])) or not (d.get('4') or d.get('6'))):
        raise ValueError('地址库为空或地区不匹配')
    geo = nets(d.get('4', []) + d.get('6', [])) if c['enabled'] else {4: [], 6: []}
    if any(network(x).prefixlen == 0 for values in geo.values() for x in values):
        raise ValueError('地址库覆盖整个地址空间')
    out = [f'table inet {TABLE} {{']
    for name, values in [('trusted', nets(c['trusted'])), ('geo', geo)]:
        for v in (4, 6):
            elements = ' elements = { ' + ', '.join(values[v]) + ' };' if values[v] else ''
            out.append(f' set {name}{v} {{ type ipv{v}_addr; flags interval; auto-merge;{elements} }}')
    out += [' chain input { type filter hook input priority -10; policy accept;', ' ct state established,related accept', ' iifname "lo" accept', ' meta l4proto ipv6-icmp accept', ' ip protocol icmp accept']
    for v in (4, 6):
        out.append(f' {"ip" if v == 4 else "ip6"} saddr @trusted{v} counter accept')
    for r in c['rules']:
        n = network(r['source']); p = ports(r['ports']); proto = r['proto']
        cond = '' if proto == 'any' else (f' {proto} dport {{ {p} }}' if p else f' meta l4proto {proto}')
        out.append(f' {"ip" if n.version == 4 else "ip6"} saddr {n}{cond} counter {"accept" if r["action"] == "pass" else "drop"}')
    if c['enabled']:
        p = ports(c['ports'])
        for m in ([f' {x} dport {{ {p} }}' for x in ('tcp','udp')] if p else ['']):
            for v in (4, 6):
                if c['mode']=='deny':
                    out.append(f' {"ip" if v == 4 else "ip6"} saddr @geo{v}{m} limit rate 5/minute burst 5 packets log prefix "CFW GEO main "')
                out.append(f' {"ip" if v == 4 else "ip6"} saddr @geo{v}{m} counter {"drop" if c["mode"] == "deny" else "accept"}')
            if c['mode'] == 'allow':
                out.append(f'{m} limit rate 5/minute burst 5 packets log prefix "CFW GEO main "')
                out.append(f'{m} counter drop')
    return '\n'.join(out + [' }', '}']) + '\n'
