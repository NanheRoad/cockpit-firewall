"""Advanced policies and bounded local persistence; standard library only."""
import base64
import hashlib
import ipaddress
import json
import re
import time
from pathlib import Path
from validation import COUNTRIES, DEFAULT, network, nets, ports

UFW_FILES = ('/etc/default/ufw', '/etc/ufw/ufw.conf', '/etc/ufw/user.rules', '/etc/ufw/user6.rules')


def extended(c):
    from validation import validate
    if not isinstance(c, dict): raise ValueError('配置必须为对象')
    extra = {'policies', 'docker_rules', 'temporary'}
    validate({k:v for k,v in c.items() if k not in extra})
    policies = c.get('policies', [])
    if not isinstance(policies,list) or len(policies)>50: raise ValueError('地区策略最多50条')
    for p in policies:
        if not isinstance(p,dict) or set(p)!={'countries','mode','ports','proto'}: raise ValueError('地区策略字段错误')
        validate(dict(DEFAULT,enabled=True, countries=p['countries'],mode=p['mode'],ports=p['ports'],trusted=c['trusted']))
        if p['proto'] not in ('tcp','udp','any'): raise ValueError('协议或端口无效')
    rules=c.get('docker_rules',[])
    if not isinstance(rules,list) or len(rules)>100: raise ValueError('容器规则最多100条')
    for r in rules:
        if not isinstance(r,dict) or set(r)!={'interface','bridge','source','proto','ports','action'}: raise ValueError('容器规则字段错误')
        if not isinstance(r['interface'],str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',r['interface']): raise ValueError('必须指定外部入口网卡')
        if not isinstance(r['bridge'],str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',r['bridge']) or r['bridge']==r['interface']: raise ValueError('必须指定不同于入口的 Docker 桥接网卡')
        if r['proto'] not in ('tcp','udp') or not ports(r['ports']) or r['action'] not in ('drop','pass'): raise ValueError('容器规则参数无效')
        network(r['source'])
    temporary=c.get('temporary',[])
    if not isinstance(temporary,list) or len(temporary)>200: raise ValueError('临时封禁最多200条')
    for r in temporary:
        if not isinstance(r,dict) or set(r)!={'source','expires'} or type(r['expires']) is not int or not 0<r['expires']<=time.time()+30*86400: raise ValueError('临时封禁期限无效（最长30天）')
        if network(r['source']).prefixlen==0: raise ValueError('禁止临时封禁整个地址空间')
    return c


def codes(c):
    return sorted(set((c['countries'] if c['enabled'] else [])+[cc for p in c.get('policies',[]) for cc in p['countries']]))


def offline(raw):
    if not isinstance(raw,dict) or not raw or len(raw)>249: raise ValueError('需要以地区代码为键的地址库对象')
    result={}; total=0
    for cc, data in raw.items():
        if cc not in COUNTRIES or not isinstance(data,dict) or set(data)!={'4','6'}: raise ValueError('地址库地区或字段无效')
        for v in (4,6):
            values=data[str(v)]
            if not isinstance(values,list): raise ValueError('地址库必须为数组')
            total+=len(values)
            if total>200000: raise ValueError('地址库超过20万网段')
            if any(network(x).version!=v or network(x).prefixlen==0 for x in values): raise ValueError('地址库地址族或网段无效')
        merged=nets(data['4']+data['6'])
        if not any(merged.values()) or any(network(x).prefixlen==0 for a in merged.values() for x in a): raise ValueError('空地址库或全网段')
        result[cc]={str(v):merged[v] for v in (4,6)}
    return result


def bundle(c, per):
    selected=codes(c)
    if any(cc not in per for cc in selected): raise ValueError('地址库缺少所选地区')
    primary=c['countries'] if c['enabled'] else []
    merged=nets([n for cc in primary for v in ('4','6') for n in per[cc][v]])
    return {'countries':sorted(set(primary)), '4':merged[4], '6':merged[6], 'per_country':{cc:per[cc] for cc in selected}, 'updated':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'sources':[{'country':cc,'sha256':hashlib.sha256(json.dumps(per[cc],sort_keys=True).encode()).hexdigest()} for cc in selected]}


def render_extended(c,d):
    from validation import render
    extended(c)
    base={k:c[k] for k in DEFAULT}
    text=render(base,d)
    if not any(c.get(k) for k in ('policies','docker_rules','temporary')): return text
    if not text:
        # Build a normal chain even without primary policy.
        base['rules']=[{'action':'pass','source':'127.0.0.1','proto':'any','ports':''}]
        text=render(base,d)
    sets=[]; lines=[]; forward=[]; temporary_lines=[]; groups={}; element_budget=len(d.get('4',[]))+len(d.get('6',[]))
    # Temporary rules follow trusted management exceptions and existing connection bypass.
    for i,r in enumerate(c.get('temporary',[])):
        remaining=r['expires']-int(time.time())
        n=network(r['source']); v=n.version; name=f'tmp{i}'
        sets.append(f' set {name} {{ type ipv{v}_addr; flags interval,timeout;'+(f' elements = {{ {n} timeout {remaining}s }};' if remaining>0 else '')+' }')
        temporary_lines.append(f' {"ip" if v==4 else "ip6"} saddr @{name} counter drop')
    # Place independent policies before the legacy policy; first terminal match wins.
    for i,p in enumerate(c.get('policies',[])):
        per=d.get('per_country',{})
        if any(cc not in per for cc in p['countries']): raise ValueError('独立策略缺少地区地址库')
        group=tuple(sorted(set(p['countries'])))
        if group not in groups:
            merged=nets([n for cc in group for v in ('4','6') for n in per[cc][v]])
            if not any(merged.values()) or any(network(n).prefixlen==0 for a in merged.values() for n in a): raise ValueError('独立策略地址库为空或覆盖全网段')
            element_budget+=sum(len(a) for a in merged.values())
            if element_budget>250000: raise ValueError('规则集合合计超过25万网段，减少地区策略以控制内核内存')
            groups[group]=i
            for v in (4,6):
                name=f'policy{i}_{v}'; elems=', '.join(merged[v]); sets.append(f' set {name} {{ type ipv{v}_addr; flags interval; auto-merge;'+(f' elements = {{ {elems} }};' if elems else '')+' }')
        group_id=groups[group]
        pp=ports(p['ports']); protos=('tcp','udp') if p['proto']=='any' else (p['proto'],)
        for proto in protos:
            cond=f' {proto} dport {{ {pp} }}' if pp else f' meta l4proto {proto}'
            for v in (4,6):
                # Rate-limited log is separate from unconditional drop.
                match=f' {"ip" if v==4 else "ip6"} saddr @policy{group_id}_{v}{cond}'
                if p['mode']=='deny': lines.append(match+f' limit rate 5/minute burst 5 packets log prefix "CFW GEO {i} "')
                lines.append(match+(' counter drop' if p['mode']=='deny' else ' counter accept'))
            if p['mode']=='allow': lines.append(cond+f' limit rate 5/minute burst 5 packets log prefix "CFW GEO {i} "'); lines.append(cond+' counter drop')
    # Explicit external interface + original direction + DNAT; not generic FORWARD filtering.
    for r in c.get('docker_rules',[]):
        n=network(r['source']); v=n.version
        forward.append(f' iifname "{r["interface"]}" oifname "{r["bridge"]}" ct direction original ct status dnat meta l4proto {r["proto"]} {"ip" if v==4 else "ip6"} saddr {n} ct original proto-dst {{ {ports(r["ports"])} }} counter {"drop" if r["action"]=="drop" else "accept"}')
    text=text.replace(' chain input', '\n'.join(sets)+'\n chain input',1)
    marker=' ip6 saddr @trusted6 counter accept\n'
    text=text.replace(marker,marker+'\n'.join(temporary_lines)+'\n',1)
    if lines:
        first=re.search(r'(?m)^.*saddr @geo[46]\b.*$',text)
        at=first.start() if first else text.rfind(' }\n}')
        text=text[:at]+'\n'.join(lines)+'\n'+text[at:]
    if forward: text=text.rsplit('}',1)[0]+' chain forward { type filter hook forward priority -10; policy accept;\n ct state established,related accept\n'+'\n'.join(forward)+'\n }\n}\n'
    return text


def ufw_snapshot(run):
    files={}
    for name in UFW_FILES:
        p=Path(name)
        if p.is_symlink(): raise ValueError('不支持符号链接 UFW 配置')
        if p.exists() and (not p.is_file() or p.stat().st_size>2_000_000): raise ValueError('UFW 配置不是普通文件或过大')
        files[name]={'data':base64.b64encode(p.read_bytes()).decode(),'mode':p.stat().st_mode & 0o777,'uid':p.stat().st_uid,'gid':p.stat().st_gid} if p.exists() else None
    status=run('/usr/sbin/ufw','status')
    if not re.match(r'^Status: (active|inactive)\b',status): raise ValueError('无法确认 UFW 当前状态')
    return {'enabled':status.startswith('Status: active'), 'files':files}


def ufw_restore(run, snapshot):
    import os, tempfile
    if set(snapshot['files'])!=set(UFW_FILES): raise ValueError('UFW 备份无效')
    for name,data in snapshot['files'].items():
        p=Path(name)
        if p.is_symlink(): raise ValueError('不支持恢复到符号链接')
        if data is None: p.unlink(missing_ok=True); continue
        fd,tmp=tempfile.mkstemp(dir=p.parent)
        try:
            with os.fdopen(fd,'wb') as f:
                os.fchmod(f.fileno(),data['mode']); os.fchown(f.fileno(),data['uid'],data['gid']); f.write(base64.b64decode(data['data'],validate=True)); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,p)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
    run('/usr/sbin/ufw','--force','enable' if snapshot['enabled'] else 'disable')
    if snapshot['enabled']: run('/usr/sbin/ufw','reload')


def validate_ufw_snapshot(snapshot):
    if not isinstance(snapshot,dict) or set(snapshot)!={'enabled','files'} or type(snapshot['enabled']) is not bool:
        raise ValueError('UFW 备份格式无效')
    files=snapshot['files']
    if not isinstance(files,dict) or set(files)!=set(UFW_FILES): raise ValueError('UFW 备份文件列表无效')
    for data in files.values():
        if data is None: continue
        if not isinstance(data,dict) or set(data)!={'data','mode','uid','gid'}: raise ValueError('UFW 备份文件字段无效')
        if type(data['mode']) is not int or data['mode'] not in (0o400,0o440,0o444,0o600,0o640,0o644):
            raise ValueError('UFW 备份权限无效')
        if type(data['uid']) is not int or type(data['gid']) is not int or data['uid']!=0 or data['gid']!=0:
            raise ValueError('UFW 配置文件必须由 root 拥有')
        if not isinstance(data['data'],str): raise ValueError('UFW 备份内容无效')
        try: content=base64.b64decode(data['data'],validate=True)
        except Exception as exc: raise ValueError('UFW 备份不是有效的 Base64') from exc
        if len(content)>2_000_000: raise ValueError('UFW 配置文件超过大小限制')
    return snapshot


def ufw_mutate(run, request):
    from advanced import ufw_args
    if not isinstance(request,dict): raise ValueError('UFW 请求必须为对象')
    if request.get('op')=='restore-import':
        if set(request)!={'op','snapshot'}: raise ValueError('UFW 导入请求字段无效')
        return ufw_restore(run,validate_ufw_snapshot(request['snapshot']))
    if request.get('op') not in ('delete-number','edit-number','add-full'):
        return run('/usr/sbin/ufw',*ufw_args(request))
    op=request['op']; exe='/usr/sbin/ufw'
    if op!='add-full':
        raw=run(exe,'status','numbered')
        if hashlib.sha256(raw.encode()).hexdigest()!=request.get('fingerprint'): raise ValueError('UFW 规则已改变，请刷新')
        number=request.get('number')
        if type(number) is not int or not re.search(r'^\[\s*'+str(number)+r'\]',raw,re.M): raise ValueError('规则编号无效')
        if op=='delete-number': return run(exe,'--force','delete',str(number))
    r=request.get('rule',{})
    required={'action','direction','source','destination','port','protocol','interface'}
    optional={'source_port','source_app','destination_app','out_interface','logging','comment'}
    if not isinstance(r,dict) or not required<=set(r) or set(r)-required-optional: raise ValueError('规则字段无效')
    if r['action'] not in ('allow','deny','reject','limit') or r['direction'] not in ('in','out','route') or r['protocol'] not in ('tcp','udp','any'): raise ValueError('规则操作无效')
    def iface(value):
        if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',value): raise ValueError('网卡无效')
        return value
    args=[r['action']]; routed=r['direction']=='route'
    if routed:
        if r['interface']: args+=['in','on',iface(r['interface'])]
        if r.get('out_interface'): args+=['out','on',iface(r['out_interface'])]
    else:
        args+=[r['direction']]
        if r['interface']: args+=['on',iface(r['interface'])]
        if r.get('out_interface'): raise ValueError('出口网卡仅用于转发规则')
    logging=r.get('logging','off')
    if logging not in ('off','log','log-all'): raise ValueError('日志类型无效')
    if logging!='off': args+=[logging]
    if r['protocol']!='any': args+=['proto',r['protocol']]
    def endpoint(address,port,app):
        result=['any' if address=='any' else str(network(address))]
        if port and app: raise ValueError('端口和应用配置不能同时指定')
        if app:
            if not isinstance(app,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _./+-]{0,79}',app): raise ValueError('应用名称无效')
            result+=['app',app]
        if port:
            if r['protocol']=='any': raise ValueError('端口规则需指定协议')
            result+=['port',ports(port.replace(':','-')).replace('-',':').replace(' ','')]
        return result
    args+=['from',*endpoint(r['source'],r.get('source_port',''),r.get('source_app','')),'to',*endpoint(r['destination'],r['port'],r.get('destination_app',''))]
    comment=r.get('comment','')
    if comment:
        if not isinstance(comment,str) or len(comment)>200 or any(ord(ch)<32 for ch in comment): raise ValueError('备注无效')
        args+=['comment',comment]
    prefix=['route'] if routed else []
    # UFW validates the syntax and named profiles before touching live rules.
    run(exe,'--dry-run',*prefix,*args)
    if op=='edit-number':
        run(exe,'--force','delete',str(number))
        return run(exe,*prefix,'insert',str(number),*args)
    return run(exe,*prefix,*args)
