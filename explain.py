"""Read-only explanation of the rendered rule set.

One question, one answer: for a new inbound connection, which statement in the
plugin's own input chain decides it, and what happens when no statement does.
Only the nftables table written by this plugin is interpreted; UFW and Docker
keep their own verdicts and are not simulated here.
"""
import ipaddress
import re
import time

from validation import TABLE, network
from extras import extended, render_extended

CONSUMERS = (
    ('saddr', re.compile(r'^(ip6?)\s+saddr\s+(\S+)')),
    ('dport', re.compile(r'^(tcp|udp)\s+dport\s*\{\s*([^}]*?)\s*\}')),
    ('l4', re.compile(r'^meta\s+l4proto\s+([\w.-]+)')),
    ('ipproto', re.compile(r'^ip\s+protocol\s+([\w.-]+)')),
    ('iface', re.compile(r'^iifname\s+"([^"]*)"')),
    ('oiface', re.compile(r'^oifname\s+"([^"]*)"')),
    ('conntrack', re.compile(r'^ct\s+state\s+([\w,]+)')),
    ('ctdirection', re.compile(r'^ct\s+direction\s+(\w+)')),
    ('ctstatus', re.compile(r'^ct\s+status\s+([\w,]+)')),
    ('ctorigdst', re.compile(r'^ct\s+original\s+proto-dst\s*\{\s*([^}]*?)\s*\}')),
    ('limit', re.compile(r'^limit\s+rate\s+\S+\s+burst\s+\d+\s+packets')),
    ('log', re.compile(r'^log(?:\s+prefix\s+"([^"]*)")?')),
    ('action', re.compile(r'^counter\s+(accept|drop)')),
    ('bare', re.compile(r'^(accept|drop)(?=\s|$)')),
)


def _matching(text, index):
    depth = 0
    for position in range(index, len(text)):
        if text[position] == '{':
            depth += 1
        elif text[position] == '}':
            depth -= 1
            if depth == 0:
                return position
    raise ValueError('规则文本括号不匹配')


def _blocks(text, start):
    pattern = re.compile(r'(set|chain)\s+([\w.-]+)\s*\{')
    body, offset, blocks = text[start + 1:_matching(text, start)], 0, []
    while True:
        found = pattern.search(body, offset)
        if not found:
            return blocks
        close = _matching(body, found.end() - 1)
        blocks.append((found.group(2), {'kind': found.group(1), 'body': body[found.end():close]}))
        offset = close


def _elements(body):
    found = re.search(r'elements\s*=\s*\{([^}]*)\}', body)
    if not found:
        return []
    result = []
    for token in found.group(1).split(','):
        token = token.split()
        if token:
            result.append(ipaddress.ip_network(token[0], strict=False))
    return result


def _port_set(values):
    result = []
    for token in values.split(','):
        token = token.strip()
        if not token:
            continue
        found = re.fullmatch(r'([0-9]{1,5})(?:-([0-9]{1,5}))?', token)
        if not found:
            raise ValueError('端口集合无效：' + token)
        low, high = int(found.group(1)), int(found.group(2) or found.group(1))
        if not 1 <= low <= high <= 65535:
            raise ValueError('端口集合超出范围：' + token)
        result.append((low, high))
    if not result:
        raise ValueError('端口集合为空')
    return result


def _clause(statement):
    clause = {'raw': statement, 'family': None, 'saddr': None, 'dport': None, 'l4': None,
              'ipproto': None, 'iface': None, 'oiface': None, 'conntrack': False, 'ctdirection': None,
              'ctstatus': None, 'ctorigdst': None, 'limited': False,
              'log': False, 'prefix': None, 'action': None}
    rest = statement
    while rest:
        for key, pattern in CONSUMERS:
            found = pattern.match(rest)
            if not found:
                continue
            if key == 'saddr':
                clause['family'] = 4 if found.group(1) == 'ip' else 6
                clause['saddr'] = found.group(2)
            elif key == 'dport':
                clause['dport'] = (found.group(1), _port_set(found.group(2)))
            elif key in ('l4', 'ipproto', 'iface', 'oiface', 'ctdirection', 'ctstatus'):
                clause[key] = found.group(1)
            elif key == 'ctorigdst':
                clause['ctorigdst'] = _port_set(found.group(1))
            elif key == 'conntrack':
                clause['conntrack'] = True
            elif key == 'limit':
                clause['limited'] = True
            elif key == 'log':
                clause['log'] = True
                clause['prefix'] = found.group(1)
            else:
                clause['action'] = found.group(1)
            rest = rest[found.end():].strip()
            break
        else:
            raise ValueError('无法解释的规则：' + statement)
    if not any(clause[key] for key in ('saddr', 'dport', 'l4', 'ipproto', 'iface', 'oiface', 'conntrack',
                                       'ctdirection', 'ctstatus', 'ctorigdst', 'action', 'log', 'limited')):
        raise ValueError('规则没有可解释的条件：' + statement)
    return clause


def _chain(body):
    header, rules = '', []
    for line in body.splitlines():
        statement = line.strip().rstrip(';').strip()
        if not statement:
            continue
        if statement.startswith('type '):
            header = statement
            continue
        rules.append(_clause(statement))
    policy = re.search(r'policy\s+(\w+)', header)
    return {'policy': policy.group(1) if policy else 'accept', 'rules': rules}


def parse_all(text):
    """Split a rendered table into its named sets and every chain.

    Anything that is not a statement this plugin emits raises instead of being
    skipped, so a change to the renderer cannot silently invalidate the
    explanation.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError('规则文本为空')
    try:
        start = text.index('{')
    except ValueError:
        raise ValueError('规则文本缺少表定义') from None
    name = re.match(r'table\s+inet\s+([\w.-]+)$', text[:start].strip())
    if not name or name.group(1) != TABLE:
        raise ValueError('规则文本必须是本插件的单个表')
    sets, chains = {}, {}
    for block_name, block in _blocks(text, start):
        if block['kind'] == 'set':
            if block_name in sets:
                raise ValueError('集合名称重复：' + block_name)
            sets[block_name] = _elements(block['body'])
        else:
            if block_name in chains:
                raise ValueError('链名称重复：' + block_name)
            chains[block_name] = _chain(block['body'])
    return sets, chains


def parse(text):
    """Return the named sets and the parsed input chain."""
    sets, chains = parse_all(text)
    if 'input' not in chains:
        raise ValueError('规则文本缺少 input 链')
    return sets, chains['input']


def _protocol(name, proto, version):
    if proto == 'icmp':
        return (name == 'icmp' and version == 4) or (name == 'ipv6-icmp' and version == 6)
    return name == proto


def _matches(rule, sets, address, port, proto):
    if rule['conntrack']:
        return False
    if rule['iface'] is not None and not (rule['iface'] == 'lo' and address.is_loopback):
        return False
    if rule['saddr']:
        if rule['family'] != address.version:
            return False
        source = rule['saddr']
        if source.startswith('@'):
            if source[1:] not in sets:
                raise ValueError('规则引用了未知集合：' + source)
            candidates = sets[source[1:]]
        else:
            candidates = [ipaddress.ip_network(source, strict=False)]
        if not any(address in candidate for candidate in candidates):
            return False
    if rule['l4'] and not _protocol(rule['l4'], proto, address.version):
        return False
    if rule['ipproto'] and not _protocol(rule['ipproto'], proto, address.version):
        return False
    if rule['dport']:
        name, values = rule['dport']
        if name != proto or port is None:
            return False
        if not any(low <= port <= high for low, high in values):
            return False
    return True


def _address(source):
    if isinstance(source, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return source
    if not isinstance(source, str):
        raise ValueError('来源必须是 IPv4 或 IPv6 地址')
    try:
        return ipaddress.ip_address(source.strip())
    except ValueError:
        raise ValueError('来源必须是单个 IPv4 或 IPv6 地址') from None


def decide(text, source, port=None, proto='tcp'):
    """Return the first terminal statement a new inbound connection reaches."""
    address = _address(source)
    sets, chain = parse(text)
    logged = False
    for index, rule in enumerate(chain['rules'], 1):
        if not _matches(rule, sets, address, port, proto):
            continue
        if rule['action']:
            return {'action': rule['action'], 'rule': index, 'line': rule['raw'],
                    'logged': logged or rule['log'], 'reason': 'rule'}
        logged = logged or rule['log']
    return {'action': chain['policy'], 'rule': None, 'line': None, 'logged': False, 'reason': 'policy'}


def _countries(address, data):
    found = []
    for code, blocks in sorted((data.get('per_country') or {}).items()):
        for value in blocks.get(str(address.version)) or []:
            try:
                candidate = ipaddress.ip_network(value)
            except ValueError:
                continue
            if candidate.version == address.version and address in candidate:
                found.append(code)
                break
    return found


def _temporary(address, settings):
    now = int(time.time())
    return [{'source': entry['source'], 'expires': entry['expires'], 'remaining': max(0, entry['expires'] - now)}
            for entry in settings.get('temporary', []) if address in network(entry['source'])]


def explain(config, data, source, port=None, proto='tcp'):
    """Explain the plugin's verdict for one address, port and protocol."""
    address = _address(source)
    if proto not in ('tcp', 'udp', 'icmp'):
        raise ValueError('协议仅支持 tcp、udp 或 icmp')
    if port is not None:
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('端口必须是 1 到 65535 的整数')
        if proto == 'icmp':
            raise ValueError('ICMP 不使用端口')
    elif proto != 'icmp':
        raise ValueError('TCP 或 UDP 需要端口')
    settings = extended(config)
    data = data if isinstance(data, dict) else {}
    text = render_extended(settings, data)
    decision = {'action': 'accept', 'rule': None, 'line': None, 'logged': False, 'reason': 'empty'} if not text \
        else decide(text, address, port, proto)
    decision.update({'source': str(address), 'family': f'ipv{address.version}', 'port': port, 'proto': proto,
                     'table': TABLE, 'chain': 'input', 'countries': _countries(address, data),
                     'trusted': any(address in network(item) for item in settings['trusted']),
                     'temporary': _temporary(address, settings), 'assumed': 'new inbound connection'})
    return decision


def explain_request(request, active=None):
    """Answer a JSON request from the CLI or the page. Draft configs are allowed."""
    if not isinstance(request, dict):
        raise ValueError('请求必须为对象')
    unknown = set(request) - {'source', 'port', 'proto', 'config'}
    if unknown:
        raise ValueError('请求字段无效：' + ', '.join(sorted(unknown)))
    active = active if isinstance(active, dict) else {}
    config = request.get('config', active.get('config'))
    if config is None:
        raise ValueError('没有已保存的配置')
    return explain(config, active.get('data'), request.get('source'), request.get('port'), request.get('proto', 'tcp'))
