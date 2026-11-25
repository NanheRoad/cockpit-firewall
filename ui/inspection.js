'use strict';
(() => {
    const panel = document.getElementById('systempanel');
    const policy = document.getElementById('policyPanel');
    const nav = document.getElementById('tabs');
    let current = 'overview', snapshot = null, entries = null, error = '', busy = false;
    const tabs = [['overview','安全概览'],['ufw','系统防火墙'],['policy','高级访问控制'],['nft','内核规则'],['ports','监听端口'],['docker','容器端口'],['fail2ban','Fail2Ban'],['logs','防火墙日志'],['trends','拦截趋势'],['audit','操作记录'],['config','配置详情']];
    function el(tag, value, parent) { const node = document.createElement(tag); if(value !== undefined) node.textContent = value; if(parent) parent.append(node); return node; }
    function raw(parent, value) { el('pre', typeof value === 'string' ? value : JSON.stringify(value,null,2), parent); }
    function table(parent, headers, rows) {
        const wrap = el('div',undefined,parent); wrap.className='tablewrap';
        const t=el('table',undefined,wrap), h=el('thead',undefined,t), hr=el('tr',undefined,h);
        headers.forEach(x=>el('th',x,hr)); const body=el('tbody',undefined,t);
        rows.forEach(row=>{const tr=el('tr',undefined,body);row.forEach(x=>el('td',typeof x==='object'&&x!==null?JSON.stringify(x):String(x??'—'),tr));});
        if(!rows.length) el('p','暂无记录',parent);
    }
    function get(key) { const r=snapshot?.[key]; if(!r?.ok){el('p',r?.error||'尚未读取',panel);return null;} return r.value; }
    function nftRows() { return get('nft')?.nftables||[]; }
    function render() {
        policy.hidden=current!=='policy'; panel.hidden=current==='policy';
        for(const b of nav.children) b.setAttribute('aria-pressed',String(b.dataset.tab===current));
        if(current==='policy')return;
        panel.replaceChildren(); const sec=el('section',undefined,panel);
        el('h2',tabs.find(x=>x[0]===current)[1],sec);
        const refresh=el('button',busy?'读取中…':'刷新数据',sec); refresh.disabled=busy;refresh.onclick=load;
        if(error)el('p',error,sec);
        if(current==='overview') {
            const u=get('ufw'); const n=nftRows();
            const cards=el('div',undefined,sec);cards.className='overview';
            for(const [label,value] of [['UFW',u?.match(/^Status:\s*(.*)/m)?.[1]||'未知'],['内核表',n.filter(x=>x.table).length],['内核链',n.filter(x=>x.chain).length],['内核规则',n.filter(x=>x.rule).length],['插件一致性',state?.state||'未知']]) {const d=el('div',undefined,cards);el('small',label,d);el('strong',value,d);}
            const services=get('services'); if(services) table(sec,['服务','运行状态','启动配置'],services.trim().split(/\n\s*\n/).map(block=>{const m=Object.fromEntries(block.split('\n').map(x=>x.split('=')));return [m.Id,m.ActiveState,m.UnitFileState];}));
        } else if(current==='ufw') {
            el('p','UFW 变更进入120秒试运行。请保留云控制台或 SSH 连接，并使用新连接验证。',sec);
            const controls=el('div',undefined,sec);
            const change=async data=>{if(busy||state?.pending){alert('请先完成当前事务');return;}if(!confirm('修改系统 UFW 并启动自动回滚？'))return;busy=true;try{await call('ufw-change',data);await window.loadFirewallPolicy(false);}catch(e){alert(e.message||String(e));}finally{busy=false;await load();}};
            for(const [op,label] of [['enable','开启 UFW'],['disable','关闭 UFW'],['reload','重载']]){const b=el('button',label,controls);b.onclick=()=>change({op});}
            const select=(values,parent)=>{const x=el('select',undefined,parent);for(const v of values){const o=el('option',v,x);o.value=v;}return x;};
            const policy=select(['deny','allow','reject'],controls), direction=select(['incoming','outgoing','routed'],controls);
            el('button','修改默认策略',controls).onclick=()=>change({op:'default',policy:policy.value,direction:direction.value});
            const level=select(['off','low','medium','high','full'],controls);el('button','设置日志级别',controls).onclick=()=>change({op:'logging',level:level.value});
            const form=el('div',undefined,sec);form.className='grid';
            const action=select(['allow','deny','reject','limit'],form), dir=select(['in','out'],form), proto=select(['tcp','udp'],form);
            const src=el('input',undefined,form);src.placeholder='来源 IP/CIDR 或 any';src.value='any';
            const port=el('input',undefined,form);port.placeholder='端口或范围 8000:8010';
            for(const del of [false,true]) el('button',del?'删除匹配规则':'添加规则',form).onclick=()=>change({op:'rule',action:action.value,direction:dir.value,protocol:proto.value,source:src.value,port:port.value,delete:del});
            const editor=el('section',undefined,sec);el('h3','完整端口规则编辑',editor);
            const fields={};for(const [key,label,opts,initial] of [['action','操作',['allow','deny','reject','limit'],'allow'],['direction','方向',['in','out','route'],'in'],['source','来源',null,'any'],['destination','目标',null,'any'],['port','目标端口',null,''],['protocol','协议',['tcp','udp','any'],'tcp'],['interface','入口或本地方向网卡（可空）',null,''],['out_interface','转发出口网卡',null,''],['source_port','来源端口',null,''],['source_app','来源应用配置',null,''],['destination_app','目标应用配置',null,''],['logging','单规则日志',['off','log','log-all'],'off'],['comment','备注',null,'']]){const l=el('label',label,editor);const f=opts?select(opts,l):el('input',undefined,l);f.value=initial;fields[key]=f;}
            const rule=()=>Object.fromEntries(Object.entries(fields).map(([k,v])=>[k,v.value]));
            el('button','新增规则',editor).onclick=()=>change({op:'add-full',rule:rule()});
            el('p','IPv4 与 IPv6 编号项分别编辑；双栈新增可能产生两条规则。转发规则必须正确填写方向。',editor);const numbered=el('div',undefined,editor);
            el('button','读取编号规则',editor).onclick=async()=>{try{const n=JSON.parse(await call('ufw-numbered'));numbered.replaceChildren();for(const line of n.text.split('\n')){const m=line.match(/^\[\s*(\d+)\]\s*(.*)/);if(!m)continue;const d=el('div',undefined,numbered);el('span',m[2],d);el('button','删除',d).onclick=()=>change({op:'delete-number',number:Number(m[1]),fingerprint:n.fingerprint});el('button','以表单替换此规则（编号项）',d).onclick=()=>change({op:'edit-number',number:Number(m[1]),fingerprint:n.fingerprint,rule:rule()});}}catch(e){alert(e.message||String(e));}};
            const tx=el('div',undefined,sec);if(state?.pending){el('p','待确认事务：'+state.transaction,tx);el('button','确认（已用新连接验证）',tx).onclick=async()=>{try{await call('confirm',undefined,state.transaction);await window.loadFirewallPolicy();await load();}catch(e){alert(e.message||String(e));}};el('button','回滚',tx).onclick=async()=>{try{await call('rollback');await window.loadFirewallPolicy();await load();}catch(e){alert(e.message||String(e));}};}
            const u=get('ufw');if(u){const lines=u.split('\n'); table(sec,['配置项','值'],lines.filter(x=>/^(Status|Logging|Default|New profiles):/.test(x)).map(x=>[x.slice(0,x.indexOf(':')),x.slice(x.indexOf(':')+1).trim()]));table(sec,['目标','操作及方向','来源'],lines.filter(x=>/\s{2,}(ALLOW|DENY|REJECT|LIMIT)\b/.test(x)).map(x=>x.trim().split(/\s{2,}/,3)));raw(sec,u);}
        } else if(current==='nft') {
            const n=nftRows();table(sec,['地址族','表','链','挂钩','默认策略'],n.filter(x=>x.chain).map(x=>{const c=x.chain;return [c.family,c.table,c.name,c.hook,c.policy];}));
            table(sec,['地址族','表','链','表达式'],n.filter(x=>x.rule).map(x=>{const r=x.rule;return [r.family,r.table,r.chain,r.expr];}));
            table(sec,['地址族','表','集合','类型','元素数量'],n.filter(x=>x.set).map(x=>{const s=x.set;return [s.family,s.table,s.name,s.type,s.elem?.length||0];}));
            const d=el('details',undefined,sec);el('summary','完整内核 JSON（含集合内容）',d);d.addEventListener('toggle',()=>{if(d.open&&!d.querySelector('pre'))raw(d,n);});
        } else if(current==='ports') {
            const p=get('ports');if(p!==null)table(sec,['协议','状态','接收队列','发送队列','本地地址','对端地址','进程'],p.trim().split('\n').filter(Boolean).map(x=>{const m=x.trim().match(/^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/);return m?m.slice(1):[x];}));
         } else if(current==='docker') {
            el('p','容器端口映射。主动防护请在高级访问控制中设置指定入口网卡及发布端口。',sec);
            table(sec,['容器','容器端口','主机绑定'],(entries||[]).flatMap(x=>Object.entries(x.ports||{}).map(([p,v])=>[x.name,p,v])));
        } else if(current==='fail2ban') {
            el('p','使用已安装的 Fail2Ban；插件不会自行安装或启用服务。',sec);
            const jail=el('input',undefined,sec);jail.placeholder='Jail 名称，例如 sshd';
            const ip=el('input',undefined,sec);ip.placeholder='IP 地址';
            const output=el('pre',entries||'',sec);
            for(const [op,label] of [['status','查看 Jail'],['banip','封禁 IP'],['unbanip','解除封禁']])el('button',label,sec).onclick=async()=>{if(op!=='status'&&!confirm('确认修改 Fail2Ban 封禁状态？'))return;try{output.textContent=await call('fail2ban',{op,jail:jail.value,ip:ip.value});}catch(e){output.textContent=e.message||String(e);}};
        } else if(current==='trends'){el('p','近24小时内核日志采样，按UTC小时、策略及当前地址库匹配的地区统计。仅为限速日志采样，不是精确拦截包数；未收录来源显示未知，历史归属可能变化。',sec);table(sec,['小时 UTC','策略编号','来源地区','采样条数'],(entries||[]).map(x=>[x.hour,x.policy,x.country,x.samples]));for(const x of entries||[]){const d=el('div',undefined,sec);el('span',x.hour+' / '+x.policy+' / '+x.country+'：'+x.samples,d);const bar=el('progress',undefined,d);bar.max=Math.max(1,...entries.map(e=>e.samples));bar.value=x.samples;} } else if(current==='logs'||current==='audit') {
            el('p',current==='logs'?'最近 5000 条内核日志中的最多 500 条匹配记录；无日志不代表没有拦截。':'插件本地操作记录（非防篡改审计）',sec);
            const search=el('input',undefined,sec);search.placeholder='搜索 IP、端口、协议或事件';search.setAttribute('aria-label','筛选日志');const out=el('div',undefined,sec);
            const draw=()=>{out.replaceChildren();const rows=(entries||[]).filter(x=>JSON.stringify(x).toLowerCase().includes(search.value.toLowerCase()));table(out,current==='logs'?['时间','来源','目标','端口','协议','原始消息']:['时间','事件','事务','操作者（尽力识别）','详情'],rows.map(x=>current==='logs'?[x.time?new Date(Number(x.time)/1000).toLocaleString():'—',x.source,x.destination,x.port,x.protocol,x.message]:[x.time?new Date(x.time*1000).toLocaleString():'—',x.event,x.transaction,x.actor,x]));};search.oninput=draw;draw();
        } else if(current==='config') {
            const u=get('ufw_config'); if(u!==null)raw(sec,u);el('h3','插件持久化策略',sec);if(state) {table(sec,['配置项','值'],Object.entries(state.active));raw(sec,state.active);
            el('button','导出策略 JSON',sec).onclick=async()=>{try{const blob=new Blob([await call('export')],{type:'application/json'});const a=el('a',undefined,sec);a.href=URL.createObjectURL(blob);a.download='cockpit-firewall-policy.json';a.click();URL.revokeObjectURL(a.href);a.remove();}catch(e){alert(e.message||String(e));}};
            const history=el('div',undefined,sec);el('button','查看历史版本（最近30版）',sec).onclick=async()=>{try{history.replaceChildren();for(const h of JSON.parse(await call('history'))){const d=el('details',undefined,history);el('summary',new Date(h.time*1000).toLocaleString()+' '+(h.kind==='ufw'?'UFW':'插件策略')+' '+h.id,d);raw(d,h.config);el('button','恢复并试运行',d).onclick=async()=>{if(!confirm('恢复该版本并放弃未保存的插件策略草稿？'))return;try{await call('history-stage',h.id);await window.loadFirewallPolicy();current='policy';render();}catch(e){alert(e.message||String(e));}};}}catch(e){alert(e.message||String(e));}};
            const file=el('input',undefined,sec);file.type='file';file.accept='.json,application/json';el('button','导入离线地址库（JSON）',sec).onclick=async()=>{try{if(!file.files[0]||file.files[0].size>12000000)throw Error('请选择不超过12MB的JSON文件');await call('offline-import',JSON.parse(await file.files[0].text()));alert('已缓存；应用策略时生效');}catch(e){alert(e.message||String(e));}};
            const input=el('textarea',undefined,sec);input.placeholder='粘贴策略 JSON，或读取上次确认前的配置';
            el('button','读取上一版本',sec).onclick=async()=>{try{input.value=await call('previous');}catch(e){alert(e.message||String(e));}};
            el('button','导入并试运行',sec).onclick=async()=>{if(!confirm('导入策略并启动120秒试运行？'))return;try{await call('stage',JSON.parse(input.value));await window.loadFirewallPolicy();current='policy';render();}catch(e){alert(e.message||String(e));}};
            }else el('p','尚未读取插件配置',sec);
        }
    }
    async function load(){if(busy)return;busy=true;error='';render();try{if(current==='trends')entries=JSON.parse(await call('trends'));else if(current==='logs')entries=JSON.parse(await call('logs'));else if(current==='audit'){entries=(await call('audit')).split('\n').flatMap(x=>{try{return [JSON.parse(x)];}catch{return [];}}).reverse();}else if(current==='docker')entries=JSON.parse(await call('docker'));else if(current==='fail2ban')entries=await call('fail2ban',{op:'list'});else snapshot=JSON.parse(await call('inspect',undefined,current));}catch(e){error=e.message||String(e);}finally{busy=false;render();}}
    for(const [id,label] of tabs){const b=el('button',label,nav);b.dataset.tab=id;b.onclick=()=>{if(busy)return;current=id;entries=null;render();if(id!=='policy')load();};}
    render();load();
})();
