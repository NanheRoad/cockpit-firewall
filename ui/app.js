'use strict';
const $ = id => document.getElementById(id);
const ctl = '/usr/local/libexec/cockpit-geoip/geoipctl.py';
let countries = {}, chosen = new Set(), busy = false, dirty = false, state = null;
async function call(cmd, data, arg) {
    const p = cockpit.spawn([ctl, cmd, ...(arg ? [arg] : [])], {superuser:'require', err:'message'});
    if (data !== undefined) p.input(JSON.stringify(data), false);
    return await p;
}
function msg(text, kind='info') { $('message').textContent=text; $('message').dataset.kind=kind; }
function mark() { dirty=true; $('draft').textContent='有未保存的修改'; }
function countryEntries() {
    return Object.entries(countries).sort(([first],[second]) =>
        first==='CN'?-1:second==='CN'?1:0
    );
}
function updateSelected() {
    const summary=$('selected');
    summary.replaceChildren();
    const count=document.createElement('strong');
    count.textContent='已选择 '+chosen.size+' 个地区';
    summary.append(count);
    if(!chosen.size)return;
    const list=document.createElement('div');list.className='selected-countries';
    const selected=[...chosen].sort((first,second)=>
        first==='CN'?-1:second==='CN'?1:(countries[first]||first).localeCompare(countries[second]||second,'zh-CN')
    );
    for(const cc of selected){
        const chip=document.createElement('span');chip.className='selected-country';
        chip.textContent=(countries[cc]||cc)+' ('+cc+')';list.append(chip);
    }
    summary.append(list);
}
function draw() {
    const q=$('search').value.trim().toLowerCase();
    const entries=countryEntries().filter(([cc,name])=>(cc+' '+name).toLowerCase().includes(q));
    $('countries').replaceChildren();
    updateSelected();
    for (const [cc,name] of entries) {
        const label=document.createElement('label'), input=document.createElement('input');
        input.type='checkbox'; input.checked=chosen.has(cc);label.title=name+' ('+cc+')';
        const text=document.createElement('span');text.textContent=name+' ('+cc+')';
        input.onchange=()=>{input.checked?chosen.add(cc):chosen.delete(cc);mark();updateSelected();$('selectAllCountries').disabled=entries.every(([code])=>chosen.has(code));};
        label.append(input,text); $('countries').append(label);
    }
    $('selectAllCountries').disabled=entries.every(([cc])=>chosen.has(cc));
}
function field(tag, values, value, label) {
    const e=document.createElement(tag); e.setAttribute('aria-label',label);
    if(values) for(const [v,t] of values){const o=document.createElement('option');o.value=v;o.textContent=t;e.append(o);}
    e.value=value; e.onchange=mark; return e;
}
function add(r={action:'drop',source:'',proto:'tcp',ports:''}) {
    const row=document.createElement('div'); row.className='rule';
    const a=field('select',[['drop','拒绝'],['pass','例外放行']],r.action,'操作');
    const s=field('input',null,r.source,'来源 IP / CIDR'); s.placeholder='IP / CIDR';
    const p=field('select',[['tcp','TCP'],['udp','UDP'],['any','任意协议']],r.proto,'协议');
    const t=field('input',null,r.ports,'目标端口'); t.placeholder='端口或范围';
    t.disabled=p.value==='any'; p.onchange=()=>{t.disabled=p.value==='any';if(t.disabled)t.value='';mark();};
    const tools=document.createElement('div'); tools.className='row-tools';
    for(const [label,fn] of [['↑',()=>{if(row.previousElementSibling)row.parentNode.insertBefore(row,row.previousElementSibling);}],['↓',()=>{if(row.nextElementSibling)row.parentNode.insertBefore(row.nextElementSibling,row);}],['删除',()=>row.remove()]]){
        const b=document.createElement('button');b.textContent=label;b.onclick=()=>{fn();mark();};tools.append(b);
    }
    row.append(a,s,p,t,tools);$('rules').append(row);
}
function config(){return {policies:extraValues('extraPolicies'),docker_rules:extraValues('extraDocker'),temporary:extraValues('extraTemp'),enabled:$('enabled').checked,mode:$('mode').value,countries:[...chosen].sort(),ports:$('ports').value,trusted:$('trusted').value.split(/\n/).map(x=>x.trim()).filter(Boolean),scope:'input',rules:[...$('rules').children].map(r=>{const [a,s,p,t]=r.children;return {action:a.value,source:s.value.trim(),proto:p.value,ports:t.value};})};}
function controls(){
    const pending=!!state?.pending;
    for(const id of ['apply','refresh','preview']) $(id).disabled=busy||pending||!state;
    for(const id of ['confirm','rollback']) $(id).disabled=busy||!pending;
    for(const id of ['disable','reload','livebtn','auditbtn']) $(id).disabled=busy;
    $('editor').disabled=busy||pending;
    $('globalTransaction').hidden=!pending; $('globalConfirm').disabled=busy||!pending; $('globalRollback').disabled=busy||!pending;
}
function countdown(){if(!state?.pending){$('countdown').textContent='';$('globalCountdown').textContent='';return;}const n=Math.max(0,Math.ceil(state.deadline-Date.now()/1000));const message=n?`试运行剩余约 ${n} 秒。验证通过后点击“保存”，超时自动回滚。`:'试运行已超时，等待服务器回滚，请刷新状态';$('countdown').textContent=message;$('globalCountdown').textContent=(state.pendingType==='ufw'?'UFW 变更':'地区访问规则')+' · '+message;}
async function load(fill=false){
    const s=JSON.parse(await call('status'));state=s;
    $('status').textContent=({pending:'试运行中，待保存',consistent:s.present?'规则正常':'当前无插件规则',drift:'警告：内核规则与配置不一致',unknown:'旧版配置，尚未核验'})[s.state]||'未知';
    $('status').dataset.kind=s.state; $('v4').textContent=s.counts['4'];$('v6').textContent=s.counts['6'];$('updated').textContent=s.updated||'未下载';$('ufw').textContent=s.ufw;
    if(fill){const c=s.active;for(const k of ['mode','ports'])$(k).value=c[k];$('enabled').checked=c.enabled;$('trusted').value=c.trusted.join('\n');chosen=new Set(c.countries);$('rules').replaceChildren();c.rules.forEach(add);fillExtras(c);draw();dirty=false;$('draft').textContent=s.pending?'有待保存的试运行变更':'与已保存配置一致';if(c.scope!=='input') {dirty=true; $('draft').textContent='旧版转发配置：应用将迁移为仅主机入站';}}
    controls();countdown();
}
window.loadFirewallPolicy=(fill=true)=>load(fill);
function task(fn){return async()=>{if(busy)return;busy=true;controls();msg('正在处理，请勿关闭页面…');try{const result=await fn();msg(result===false?'已取消':'操作完成',result===false?'info':'ok');}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}finally{busy=false;controls();}};}
$('search').oninput=draw;
$('selectAllCountries').onclick=()=>{let changed=false;const q=$('search').value.trim().toLowerCase();for(const [cc,name] of countryEntries())if((cc+' '+name).toLowerCase().includes(q)&&!chosen.has(cc)){chosen.add(cc);changed=true;}if(changed)mark();draw();};
$('add').onclick=()=>{add();mark();};
for(const id of ['enabled','mode','ports','trusted']) $(id).oninput=mark;
$('clear').onclick=()=>{if(chosen.size){chosen.clear();mark();}draw();};
$('reload').onclick=task(async()=>{if(dirty&&!confirm('放弃当前草稿并重新读取？'))return false;await load(true);});
$('preview').onclick=task(async()=>{$('output').textContent=await call('preview',config())||'无插件规则';$('previewbox').open=true;});
$('explainProto').onchange=()=>{const icmp=$('explainProto').value==='icmp';$('explainPort').disabled=icmp;if(icmp)$('explainPort').value='';};
$('explainBtn').onclick=task(async()=>{
    const source=$('explainSource').value.trim();
    if(!source)throw Error('请输入来源地址');
    const text=$('explainPort').value.trim(), port=text?Number(text):null;
    if(text&&(!Number.isInteger(port)||port<1||port>65535))throw Error('端口必须是 1 到 65535 的整数');
    const result=JSON.parse(await call('explain',{source,port,proto:$('explainProto').value,config:config()}));
    const reason=result.reason==='policy'?'没有规则命中，链默认策略为 '+result.action:result.reason==='empty'?'尚未生成规则':'命中第 '+result.rule+' 条规则';
    $('explainOut').textContent=(result.action==='drop'?'拦截':'放行')+' · '+reason+(result.logged?' · 会记录日志':'')+'\n'+JSON.stringify(result,null,2);
    $('explainbox').open=true;
});
$('apply').onclick=task(async()=>{if(!confirm('开始 120 秒试运行？请保留当前 SSH 会话或云控制台，并用新的连接验证规则。'))return false;await call('stage',config());await load(true);});
$('confirm').onclick=task(async()=>{if(!confirm('已用新的 SSH 或 Cockpit 连接验证通过？保存后会保留本次规则并停止自动回滚。'))return false;await call('confirm',undefined,state.transaction);await load(true);});
$('rollback').onclick=task(async()=>{await call('rollback');await load(true);});
$('disable').onclick=task(async()=>{if(!confirm('紧急清除插件全部规则（不修改 UFW）？'))return false;await call('disable');await load(true);});
$('globalConfirm').onclick=$('confirm').onclick; $('globalRollback').onclick=$('rollback').onclick;
$('refresh').onclick=task(async()=>{if(dirty){msg('请先保存或放弃草稿');return false;}await call('refresh');await load(true);});
$('livebtn').onclick=task(async()=>{$('live').textContent=await call('live');});
$('auditbtn').onclick=task(async()=>{$('audit').textContent=await call('audit');});
const extraSchemas = {
    extraPolicies: [['countries','地区代码（逗号分隔）',null],['mode','策略',[['deny','拒绝'],['allow','仅允许']]],['proto','协议',[['tcp','TCP'],['udp','UDP'],['any','TCP/UDP']]],['ports','目标端口',null]],
    extraDocker: [['interface','外部入口网卡',null],['bridge','Docker 桥接网卡',null],['source','来源 IP/CIDR',null],['proto','协议',[['tcp','TCP'],['udp','UDP']]],['ports','主机发布端口',null],['action','操作',[['drop','拒绝'],['pass','例外放行']]]],
    extraTemp: [['source','来源 IP/CIDR',null],['expires','到期时间',null]]
};
function extraRow(id,data){
    const row=document.createElement('div');row.className='extra-row';
    for(const [key,label,options] of extraSchemas[id]){
        const wrapper=document.createElement('label');wrapper.textContent=label;
        const v=key==='countries'?(data[key]||[]).join(','):key==='expires'?new Date(data[key]*1000-new Date().getTimezoneOffset()*60000).toISOString().slice(0,16):data[key];
        const input=field(options?'select':'input',options,v??'',label);input.dataset.key=key;
        if(key==='expires'){input.type='datetime-local';input.value=v;}input.oninput=mark;wrapper.append(input);row.append(wrapper);
    }
    for(const [label,fn] of [['上移',()=>{if(row.previousElementSibling)row.parentNode.insertBefore(row,row.previousElementSibling);}],['下移',()=>{if(row.nextElementSibling)row.parentNode.insertBefore(row.nextElementSibling,row);}],['删除',()=>row.remove()]]){const b=document.createElement('button');b.textContent=label;b.onclick=()=>{fn();mark();};row.append(b);}
    $(id).append(row);
}
function extraValues(id){return [...$(id).children].map(row=>Object.fromEntries([...row.querySelectorAll('[data-key]')].map(e=>[e.dataset.key,e.dataset.key==='countries'?e.value.split(',').map(x=>x.trim().toUpperCase()).filter(Boolean):e.dataset.key==='expires'?Math.floor(new Date(e.value).getTime()/1000):e.value])));}
function fillExtras(c){for(const [id,key] of [['extraPolicies','policies'],['extraDocker','docker_rules'],['extraTemp','temporary']]){$(id).replaceChildren();(c[key]||[]).forEach(x=>extraRow(id,x));}}
$('addPolicy').onclick=()=>{extraRow('extraPolicies',{countries:[],mode:'deny',proto:'tcp',ports:'22'});mark();};
$('addDocker').onclick=()=>{extraRow('extraDocker',{interface:'',bridge:'docker0',source:'',proto:'tcp',ports:'',action:'drop'});mark();};
$('addTemp').onclick=()=>{extraRow('extraTemp',{source:'',expires:Math.floor(Date.now()/1000)+3600});mark();};
(async()=>{try{const response=await fetch('countries.json');if(!response.ok)throw Error('地区列表加载失败');countries=await response.json();await load(true);msg('已连接服务器','ok');}catch(e){msg('初始化失败：'+(e.message||String(e)),'error');controls();}})();
setInterval(countdown,1000);
setInterval(async()=>{if(busy||document.hidden)return;try{await load(false); }catch(e){state=null;controls();msg('状态读取失败：'+(e.message||String(e)),'error');}},60000);
window.addEventListener('beforeunload',e=>{if(dirty){e.preventDefault();e.returnValue='';}});
