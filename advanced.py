"""Bounded, explicit system management commands; no shell interpolation."""
import json
import ipaddress
import re
from pathlib import Path


def ufw_args(c):
    if not isinstance(c, dict): raise ValueError('无效请求')
    op = c.get('op')
    if op in ('enable', 'disable', 'reload') and set(c)=={'op'}:
        return ['--force',op]
    if op=='logging' and c.get('level') in ('off','low','medium','high','full') and set(c)=={'op','level'}:
        return ['logging',c['level']]
    if op=='default' and c.get('policy') in ('allow','deny','reject') and c.get('direction') in ('incoming','outgoing','routed') and set(c)=={'op','policy','direction'}:
        return ['default',c['policy'],c['direction']]
    if op=='rule' and set(c)=={'op','action','direction','source','port','protocol','delete'}:
        if c['action'] not in ('allow','deny','reject','limit') or c['direction'] not in ('in','out') or c['protocol'] not in ('tcp','udp') or type(c['delete']) is not bool: raise ValueError('规则参数无效')
        source=c['source']; port=c['port']
        if not isinstance(source,str) or not isinstance(port,str): raise ValueError('参数类型错误')
        if source!='any': source=str(ipaddress.ip_network(source,strict=False))
        if not re.fullmatch(r'[0-9]{1,5}(:[0-9]{1,5})?',port): raise ValueError('端口格式无效')
        p=list(map(int,port.split(':')))
        if not 1<=p[0]<=p[-1]<=65535: raise ValueError('端口超出范围')
        return (['--force','delete'] if c['delete'] else [])+[c['action'],c['direction'],'from',source,'to','any','port',port,'proto',c['protocol']]
    raise ValueError('不支持的 UFW 操作')


def fail2ban(run, request):
    if not isinstance(request, dict): raise ValueError('请求必须为对象')
    jail=request.get('jail',''); op=request.get('op')
    exe='/usr/bin/fail2ban-client'
    if op=='list': return run(exe,'status')
    if not isinstance(jail,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',jail) or jail.startswith('-'): raise ValueError('Jail 名称无效')
    if op=='status': return run(exe,'status',jail)
    if op in ('banip','unbanip'):
        value=request.get('ip')
        if not isinstance(value,str) or not value: raise ValueError('IP 地址无效')
        try: address=str(ipaddress.ip_address(value))
        except ValueError: raise ValueError('IP 地址无效') from None
        return run(exe,'set',jail,op,address)
    raise ValueError('不支持的 Fail2Ban 操作')


def docker_info(run):
    ids=run('/usr/bin/docker','ps','-q').splitlines()[:200]
    if not ids:return []
    result=[]
    for ident in ids:
        if not re.fullmatch(r'[0-9a-f]{12,64}',ident): continue
        result.append(json.loads(run('/usr/bin/docker','inspect','--format','{"name":{{json .Name}},"ports":{{json .NetworkSettings.Ports}}}',ident)))
    return result
