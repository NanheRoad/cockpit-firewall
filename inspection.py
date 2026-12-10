"""Read-only system inspection. Never modifies host firewall state."""
import datetime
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


def logs(run, request=None):
    if request is None: request={}
    if not isinstance(request,dict) or set(request)-{'cursor','limit','query','since','until'}: raise ValueError('日志分页参数无效')
    limit=request.get('limit',50)
    if type(limit) is not int or not 1<=limit<=100: raise ValueError('每页日志数量无效')
    cursor=request.get('cursor')
    if cursor is not None and (not isinstance(cursor,str) or not cursor or len(cursor)>4096 or any(ord(ch)<32 for ch in cursor)):
        raise ValueError('日志游标无效，请刷新后重试')
    query=request.get('query','')
    if not isinstance(query,str) or len(query)>200: raise ValueError('日志筛选内容过长')
    since=request.get('since'); until=request.get('until')
    if (since is None)!=(until is None): raise ValueError('导出日志需要同时指定开始和结束时间')
    def parse_time(value):
        if not isinstance(value,str) or len(value)>64: raise ValueError('日志时间格式无效')
        try: result=datetime.datetime.fromisoformat(value.replace('Z','+00:00'))
        except ValueError as exc: raise ValueError('日志时间格式无效') from exc
        if result.tzinfo is None: raise ValueError('日志时间必须包含时区')
        return result.astimezone(datetime.timezone.utc)
    since_time=parse_time(since) if since is not None else None
    until_time=parse_time(until) if until is not None else None
    if since_time and until_time and since_time>=until_time: raise ValueError('结束时间必须晚于开始时间')

    # Scan at most five bounded batches of kernel records per request.
    batch_size=max(limit+1,min(200,limit*2))
    search=query.casefold()
    found=[]; scan_cursor=cursor; may_have_more=False

    def convert(row):
        msg=row.get('MESSAGE','')
        if not isinstance(msg,str) or not re.search(r'\bUFW\b|\b(?:DROP|REJECT|BLOCK)\b|\bIN=.*\bOUT=',msg,re.I): return None
        fields=dict(re.findall(r'\b([A-Z]+)=([^\s]+)',msg))
        record={'time':row.get('__REALTIME_TIMESTAMP'),'message':msg,'source':fields.get('SRC'),
                'destination':fields.get('DST'),'port':fields.get('DPT'),'protocol':fields.get('PROTO')}
        return record if not search or search in json.dumps(record,ensure_ascii=False).casefold() else None

    for _ in range(5):
        args=['/usr/bin/journalctl','-k','--reverse','-n',str(batch_size),'-o','json','--no-pager']
        if since_time and until_time:
            args.extend(['--since='+since_time.strftime('%Y-%m-%d %H:%M:%S.%f UTC'),
                         '--until='+until_time.strftime('%Y-%m-%d %H:%M:%S.%f UTC')])
        if scan_cursor: args.append('--cursor='+scan_cursor)
        raw=run(*args)
        rows=[]
        for line in raw.splitlines():
            try: rows.append(json.loads(line))
            except ValueError: continue
        new_rows=[row for row in rows if row.get('__CURSOR')!=scan_cursor]
        if not new_rows:
            may_have_more=False
            break
        for row in new_rows:
            scan_cursor=row.get('__CURSOR') or scan_cursor
            record=convert(row)
            if record is not None: found.append((record,scan_cursor))
            if len(found)>limit:
                return {'rows':[item[0] for item in found[:limit]],'nextCursor':found[limit-1][1],'hasMore':True}
        may_have_more=len(rows)>=batch_size
        if not may_have_more: break

    return {'rows':[item[0] for item in found[:limit]],
            'nextCursor':scan_cursor if may_have_more else None,'hasMore':may_have_more}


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
