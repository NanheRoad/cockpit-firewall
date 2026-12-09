#!/usr/bin/python3
"""Privileged CLI. No daemon. All changes use an exclusive lock and durable journal."""
import datetime
import fcntl
import hashlib
import ipaddress
import pwd
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from inspection import inspect, logs
from advanced import ufw_args, fail2ban, docker_info
from validation import DEFAULT, TABLE, nets
from extras import extended as validate, render_extended as render, codes, offline, bundle, ufw_snapshot, ufw_restore

BASE = Path('/var/lib/cockpit-geoip')
NFT = '/usr/sbin/nft'
SYSTEMCTL = '/usr/bin/systemctl'
TIMER = 'cockpit-geoip-rollback.timer'
WINDOW = 120

def expired(tx):
    if 'monotonic_deadline' in tx: return time.monotonic() >= tx['monotonic_deadline']
    return time.time() >= tx.get('deadline',0)
EMPTY = {'config': DEFAULT, 'data': {}, 'fingerprint': None}


def run(*args, data=None, timeout=20):
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=timeout, env={**os.environ, 'LC_ALL':'C'})
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or f'命令失败：{args[0]}')
    return result.stdout


def atomic(path, value):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, ensure_ascii=False); stream.flush(); os.fsync(stream.fileno())
        os.replace(tmp, path)
        sync_dir(path.parent)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def read(name, default=None):
    path = BASE / name
    return json.loads(path.read_text()) if path.exists() else default


def remove(name):
    (BASE / name).unlink(missing_ok=True); sync_dir(BASE)


def actor():
    try:
        uid=int(Path('/proc/self/loginuid').read_text())
        if 0<=uid<4294967295: return pwd.getpwuid(uid).pw_name
    except (OSError,ValueError,KeyError): pass
    return os.environ.get('SUDO_USER') or os.environ.get('PKEXEC_UID') or 'root/unknown'


def audit(event, **details):
    # Root-owned bounded local operational log; not tamper-proof.
    path = BASE / 'audit.jsonl'
    if path.exists() and path.stat().st_size > 2_000_000:
        os.replace(path, BASE / 'audit.previous.jsonl')
    with path.open('a') as f:
        f.write(json.dumps({'time': time.time(), 'event': event, 'actor': actor(), 'result': 'failed' if event=='error' else 'ok', **details}, ensure_ascii=False) + '\n')


def exists():
    return f'table inet {TABLE}' in run(NFT, 'list', 'tables').splitlines()


def live():
    return run(NFT, '-s', 'list', 'table', 'inet', TABLE) if exists() else ''


def fingerprint(text):
    # Ignore expiring set elements, while retaining the set declarations and matching rules.
    text=re.sub(r'(set tmp\d+\s*\{[^}]*?)elements\s*=\s*\{[^}]*\}',r'\1',text,flags=re.S)
    text=re.sub(r'(?m)^\s*$\n','',text)
    return hashlib.sha256(text.encode()).hexdigest() if text else None


def apply(text):
    batch = (f'delete table inet {TABLE}\n' if exists() else '') + text
    if batch.strip():
        run(NFT, '-c', '-f', '-', data=batch)
        run(NFT, '-f', '-', data=batch)


def download(c):
    result = {4: [], 6: []}; sources = []; per = {}
    start = time.monotonic()
    for cc in codes(c):
        per[cc] = {'4': [], '6': []}
        count = 0
        for v in (4, 6):
            if time.monotonic() - start > 180: raise RuntimeError('下载总时限已到，请减少地区数量')
            url = f'https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/{cc.lower()}/ipv{v}-aggregated.txt'
            with urllib.request.urlopen(url, timeout=12) as response:
                raw = response.read(12_000_001)
            if len(raw) > 12_000_000: raise ValueError('地址库过大')
            lines = [x.strip() for x in raw.decode().splitlines() if x.strip() and not x.lstrip().startswith('#')]
            for x in lines:
                n = ipaddress.ip_network(x, strict=True)
                if n.version != v or n.prefixlen == 0: raise ValueError('地址库异常')
            count += len(lines); result[v].extend(lines); per[cc][str(v)] = lines
            if len(result[4]) + len(result[6]) > 200000: raise ValueError('地址库总网段过多')
            sources.append({'country':cc,'family':v,'sha256':hashlib.sha256(raw).hexdigest(),'count':len(lines)})
        if not count: raise ValueError(f'{cc} 地址库为空')
    return bundle(c, offline(per)) if per else {}


def restore():
    pending = read('pending.json')
    if pending is None: return
    if pending.get('ufw') is not None: ufw_restore(run,pending['ufw'])
    else:
        old=pending['active']
        if old['config'].get('temporary'):
            apply(render(old['config'],old['data']))
            old['fingerprint']=fingerprint(live())
        else: apply(pending['text'])
    atomic(BASE / 'active.json', pending['active'])
    remove('pending.json')
    audit('rollback', transaction=pending.get('id'))


def stage(c, d, old, text):
    oldtext = live()
    tx = {'id':uuid.uuid4().hex,'text':oldtext,'active':old,'deadline':time.time()+WINDOW,'monotonic_deadline':time.monotonic()+WINDOW}
    atomic(BASE / 'pending.json', tx)
    try:
        run(SYSTEMCTL, 'restart', TIMER)
        run(SYSTEMCTL, 'is-active', TIMER)
        apply(text)
        atomic(BASE / 'active.json', {'config':c,'data':d,'fingerprint':fingerprint(live())})
    except Exception:
        restore()
        raise
    audit('stage', transaction=tx['id'], before=old['config'], after=c)
    return tx['id']


def save_history(ident, item):
    """Retain recent confirmed versions under count and byte budgets."""
    atomic(BASE/('history-'+ident+'.json'),item)
    paths=sorted(BASE.glob('history-*.json'),key=lambda p:p.stat().st_mtime,reverse=True)
    total=0
    for i,path in enumerate(paths):
        total+=path.stat().st_size
        if i>=30 or (i>0 and total>64*1024*1024): path.unlink()


def stage_ufw(active, operation, request):
    snapshot=ufw_snapshot(run)
    tx={'id':uuid.uuid4().hex,'active':active,'ufw':snapshot,'deadline':time.time()+WINDOW,'monotonic_deadline':time.monotonic()+WINDOW}
    atomic(BASE/'pending.json',tx)
    try:
        run(SYSTEMCTL,'restart',TIMER); run(SYSTEMCTL,'is-active',TIMER)
        output=operation()
        tx['ufw_after']=ufw_snapshot(run); atomic(BASE/'pending.json',tx)
    except Exception:
        restore(); raise
    audit('ufw-change',transaction=tx['id'],request=request, before_enabled=snapshot['enabled'], after_enabled=tx['ufw_after']['enabled'])
    return output


def status(active, pending):
    actual = live(); expected = active.get('fingerprint')
    state = 'pending' if pending else ('unknown' if 'fingerprint' not in active else ('consistent' if fingerprint(actual)==expected else 'drift'))
    ufw = '未安装'
    if Path('/usr/sbin/ufw').exists():
        try: ufw = run('/usr/sbin/ufw','status','verbose')
        except Exception as e: ufw = '读取失败：'+str(e)
    cached = read('cache.json', {})
    return {'active':active['config'],'updated':active['data'].get('updated'),'cacheUpdated':cached.get('updated'),'counts':{v:len(active['data'].get(v,[])) for v in ('4','6')},'pending':bool(pending),'transaction':pending.get('id') if pending else None,'deadline':pending.get('deadline') if pending else None,'pendingType':('ufw' if pending.get('ufw') is not None else 'plugin') if pending else None,'state':state,'present':bool(actual),'ufw':ufw}


def main():
    if os.geteuid() != 0: raise PermissionError('需要管理员权限')
    os.umask(0o077); BASE.mkdir(mode=0o700,parents=True,exist_ok=True)
    cmd = sys.argv[1]
    if cmd == 'docker':
        print(json.dumps(docker_info(run),ensure_ascii=False)); return
    if cmd == 'inspect':
        print(json.dumps(inspect(run,sys.argv[2] if len(sys.argv)>2 else None), ensure_ascii=False)); return
    if cmd == 'logs':
        raw=sys.stdin.read(8193)
        if len(raw)>8192: raise ValueError('日志分页参数过大')
        request=json.loads(raw) if raw else {}
        print(json.dumps(logs(run,request), ensure_ascii=False)); return
    # Download outside the transaction lock; recheck active state before mutation.
    with (BASE/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        active = read('active.json', EMPTY); pending = read('pending.json')
        if cmd in ('ufw-change','fail2ban','offline-import','history-stage'):
            raw=sys.stdin.read(12000001)
            if len(raw)>12000000: raise ValueError('请求过大')
            request=json.loads(raw)
            if pending: raise ValueError('请先处理待确认事务')
            if cmd=='offline-import':
                per=offline(request); atomic(BASE/'offline.json',per); audit(cmd,countries=list(per)); print('地址库已缓存，尚未应用'); return
            if cmd=='history-stage':
                if not isinstance(request,str) or not re.fullmatch(r'[0-9a-f]{32}',request): raise ValueError('版本编号无效')
                saved=read('history-'+request+'.json')
                if not saved: raise ValueError('版本不存在')
                if saved.get('kind')=='ufw':
                    stage_ufw(active,lambda:ufw_restore(run,saved['snapshot']),{'op':'history-restore','version':request}); print('UFW 历史版本试运行'); return
                print(stage(validate(saved['config']),saved['data'],active,render(saved['config'],saved['data']))); return
            if cmd=='ufw-change':
                from extras import ufw_mutate
                print(stage_ufw(active,lambda:ufw_mutate(run,request),request)); return
            output=fail2ban(run,request)
            audit(cmd,request=request); print(output); return
        if cmd=='history':
            records=[]
            for path in sorted(BASE.glob('history-*.json'),key=lambda p:p.stat().st_mtime,reverse=True)[:30]:
                item=json.loads(path.read_text()); records.append({'id':path.stem[8:],'time':path.stat().st_mtime,'kind':item.get('kind','plugin'),'config':item.get('config',{'enabled':item.get('snapshot',{}).get('enabled'),'files':list(item.get('snapshot',{}).get('files',{}))})})
            print(json.dumps(records,ensure_ascii=False)); return
        if cmd=='ufw-numbered':
            text=run('/usr/sbin/ufw','status','numbered'); print(json.dumps({'text':text,'fingerprint':hashlib.sha256(text.encode()).hexdigest()})); return
        if cmd=='trends':
            from inspection import trends
            per=dict(read('offline.json',{})); per.update(active['data'].get('per_country',{}))
            fcntl.flock(lock,fcntl.LOCK_UN)
            print(json.dumps(trends(run,per),ensure_ascii=False)); return
        if cmd == 'export':
            print(json.dumps(active['config'],ensure_ascii=False)); return
        if cmd == 'ufw-export':
            print(json.dumps(ufw_snapshot(run),ensure_ascii=False)); return
        if cmd == 'previous':
            print(json.dumps(read('previous.json',EMPTY)['config'],ensure_ascii=False)); return
        if cmd == 'status': print(json.dumps(status(active,pending),ensure_ascii=False)); return
        if cmd == 'cache-update':
            raw=sys.stdin.read(1_000_001)
            if len(raw)>1_000_000: raise ValueError('配置过大')
            c=validate(json.loads(raw))
            if pending: raise ValueError('请先确认或回滚当前变更')
            selected=codes(c)
            if not selected:
                print('当前策略没有选择地区，无需更新地址库'); return
            fcntl.flock(lock,fcntl.LOCK_UN)
            local=read('offline.json',{})
            d=bundle(c,local) if all(cc in local for cc in selected) else download(c)
            fcntl.flock(lock,fcntl.LOCK_EX)
            if read('pending.json'): raise ValueError('已有待确认变更，请先处理后再更新地址库')
            atomic(BASE/'cache.json',d)
            audit('cache-refresh',countries=selected)
            print('地址库缓存已更新；尚未修改或试运行防火墙规则。')
            return
        if cmd == 'live': print(run(NFT,'list','table','inet',TABLE) if exists() else '无插件规则'); return
        if cmd == 'audit':
            lines=[]
            for name in ('audit.previous.jsonl','audit.jsonl'):
                p=BASE/name
                if p.exists(): lines.extend(p.read_text().splitlines()[-500:])
            print('\n'.join(lines[-500:])); return
        if cmd == 'rollback': restore(); return
        if cmd == 'auto-refresh':
            if pending or not codes(active['config']): return
            c=validate(active['config'])
            fcntl.flock(lock,fcntl.LOCK_UN)
            d=download(c); text=render(c,d)
            fcntl.flock(lock,fcntl.LOCK_EX)
            if read('pending.json') or read('active.json',EMPTY)!=active: return
            atomic(BASE/'cache.json',d)
            audit('cache-refresh',countries=c['countries'])
            return
        if cmd == 'timeout':
            if pending and expired(pending): restore()
            if not read('pending.json'):
                run(SYSTEMCTL,'stop',TIMER)
            return
        if cmd == 'boot':
            if pending:
                restore(); active=read('active.json',EMPTY)
            if (BASE/'active.json').exists():
                apply(render(active['config'],active['data'])); active['fingerprint']=fingerprint(live()); atomic(BASE/'active.json',active)
            return
        if cmd == 'disable':
            # Persist disabled intent before clearing kernel rules; boot cannot revive old rules.
            if pending and pending.get('ufw') is not None: restore()
            atomic(BASE/'active.json', EMPTY); remove('pending.json'); apply(''); audit('disable'); return
        if cmd == 'confirm':
            if not pending or len(sys.argv)!=3 or pending.get('id')!=sys.argv[2]: raise ValueError('事务已变化，请刷新状态')
            if expired(pending): restore(); raise ValueError('确认已超时，已回滚')
            if pending.get('ufw') is not None:
                if ufw_snapshot(run)!=pending.get('ufw_after'): raise ValueError('UFW 配置已变化，不能确认')
                save_history(uuid.uuid4().hex,{'kind':'ufw','snapshot':pending['ufw']})
                save_history(pending['id'],{'kind':'ufw','snapshot':pending['ufw_after']})
            else:
                if fingerprint(live()) != active.get('fingerprint'): raise ValueError('内核规则已变化，不能确认')
                atomic(BASE/'previous.json',pending['active'])
                save_history(uuid.uuid4().hex,pending['active'])
                save_history(pending['id'],active)
            remove('pending.json'); audit('confirm',transaction=pending['id']); return
        if cmd not in ('preview','stage'): raise ValueError('未知命令')
        if pending: raise ValueError('请先确认或回滚当前变更')
        raw=sys.stdin.read(1_000_001)
        if len(raw)>1_000_000: raise ValueError('配置过大')
        c=validate(json.loads(raw))
        d=active['data']
        cached=read('cache.json',{})
        if set(cached.get('per_country',{}))==set(codes(c)): d=cached
        fcntl.flock(lock,fcntl.LOCK_UN)
        if codes(c):
            local=read('offline.json',{})
            if all(cc in local for cc in codes(c)): d=bundle(c,local)
            elif set(d.get('per_country',{}))!=set(codes(c)):
                if cmd=='stage': raise ValueError('所选地区的地址库尚未缓存，请先点击“更新地址库”')
                d=download(c)
            else:
                updated=d.get('updated'); d=bundle(c,d['per_country']); d['updated']=updated
        else: d={}
        text=render(c,d)
        if cmd=='preview': print(text); return
        fcntl.flock(lock,fcntl.LOCK_EX)
        if read('pending.json') or read('active.json',EMPTY)!=active: raise ValueError('配置已被其他会话修改，请刷新')
        print(stage(c,d,active,text))


if __name__ == '__main__':
    try: main()
    except Exception as e:
        try: audit('error', command=sys.argv[1] if len(sys.argv)>1 else '', error=str(e)[:2000])
        except Exception: pass
        print(str(e),file=sys.stderr); sys.exit(1)
