"""Read-only system inspection. Never modifies host firewall state."""
import json
import re
from pathlib import Path


def inspect(run, page=None):
    result = {}
    commands = {
        'ufw': ('/usr/sbin/ufw', 'status', 'verbose'),
        'ufw_config': ('/usr/sbin/ufw', 'show', 'added'),
        'nft': ('/usr/sbin/nft', '-j', 'list', 'ruleset'),
        'ports': ('/usr/bin/ss', '-H', '-lntup'),
        'services': ('/usr/bin/systemctl', 'show', 'ufw.service', 'nftables.service', 'firewalld.service', 'cockpit-geoip.service', '-p', 'Id,ActiveState,UnitFileState'),
    }
    pages={'overview':{'ufw','nft','services'},'ufw':{'ufw'},'nft':{'nft'},'ports':{'ports'},'config':{'ufw_config'}}
    if page is not None:
        if page not in pages: raise ValueError('未知查看页面')
        commands={k:v for k,v in commands.items() if k in pages[page]}
        if page=='overview': commands['nft']=('/usr/sbin/nft','-j','-t','list','ruleset')
    for key, cmd in commands.items():
        try:
            raw = run(*cmd)
            result[key] = {'ok': True, 'value': json.loads(raw) if key == 'nft' else raw}
        except Exception as exc:
            result[key] = {'ok': False, 'error': str(exc)}
    return result


def logs(run):
    raw = run('/usr/bin/journalctl', '-k', '-n', '5000', '-o', 'json', '--no-pager')
    records = []
    for line in raw.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        msg = row.get('MESSAGE', '')
        if not isinstance(msg, str) or not re.search(r'\bUFW\b|\b(?:DROP|REJECT|BLOCK)\b|\bIN=.*\bOUT=', msg, re.I):
            continue
        fields = dict(re.findall(r'\b([A-Z]+)=([^\s]+)', msg))
        records.append({'time': row.get('__REALTIME_TIMESTAMP'), 'message': msg,
                        'source': fields.get('SRC'), 'destination': fields.get('DST'),
                        'port': fields.get('DPT'), 'protocol': fields.get('PROTO')})
    return records[-500:][::-1]


def trends(run, per=None):
    """Sampled journal events, not exact packet totals. Bounded to recent 5000 messages."""
    import datetime
    raw=run('/usr/bin/journalctl','-k','--since','24 hours ago','-n','5000','-o','json','--no-pager')
    from bisect import bisect_right
    import ipaddress
    indexes={}
    for cc,data in (per or {}).items():
        for v in (4,6):
            items=sorted((int(n.network_address),int(n.broadcast_address)) for n in (ipaddress.ip_network(x) for x in data.get(str(v),[])))
            indexes[cc,v]=([a for a,b in items],[b for a,b in items])
    classified={}
    def country(source):
        if source in classified: return classified[source]
        try: ip=ipaddress.ip_address(source)
        except ValueError: return '未知'
        matches=[]
        for (cc,v),(starts,ends) in indexes.items():
            if v!=ip.version: continue
            i=bisect_right(starts,int(ip))-1
            if i>=0 and int(ip)<=ends[i]: matches.append(cc)
        result=matches[0] if len(matches)==1 else ('多重匹配' if matches else '未知')
        classified[source]=result; return result
    counts={}
    for line in raw.splitlines():
        try:
            row=json.loads(line); m=re.search(r'CFW GEO (\d+|main) ',row.get('MESSAGE',''))
            if not m: continue
            hour=datetime.datetime.fromtimestamp(int(row['__REALTIME_TIMESTAMP'])/1e6,datetime.timezone.utc).strftime('%Y-%m-%d %H:00')
            source=re.search(r'\bSRC=([^\s]+)',row['MESSAGE']); cc=country(source[1]) if source else '未知'
            key=(hour,m[1],cc); counts[key]=counts.get(key,0)+1
        except (ValueError,KeyError,TypeError): continue
    return [{'hour':h,'policy':p,'country':cc,'samples':n} for (h,p,cc),n in sorted(counts.items())]
