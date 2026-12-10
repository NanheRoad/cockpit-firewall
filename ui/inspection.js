'use strict';
(() => {
    const panel = document.getElementById('systempanel');
    const policy = document.getElementById('policyPanel');
    const nav = document.getElementById('tabs');
    let current = 'overview', snapshot = null, entries = null, error = '', busy = false;
    let logFilter = '', logCursors = [null], logPageIndex = 0, logSearchTimer = null;
    let logExportStart = '', logExportEnd = '', logExportBusy = false;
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
    function indicator(parent, label, kind) {
        const badge = el('span', label, parent);
        badge.className = 'status-indicator';
        badge.dataset.kind = kind;
    }
    function showError(parent, label, detail) {
        const notice = el('div', undefined, parent);
        notice.className = 'inspection-error';
        notice.setAttribute('role', 'alert');
        indicator(notice, label, 'error');
        el('p', detail, notice);
    }
    function get(key, parent=panel) {
        const result = snapshot?.[key];
        if (result?.ok) return result.value;
        if (result) showError(parent, '读取失败', result.error);
        else if (!busy && !error) el('p', '尚未读取', parent);
        return null;
    }
    function ufwState(output) {
        return output?.match(/^Status:[ \t]*(active|inactive)[ \t]*$/mi)?.[1].toLowerCase();
    }
    function nftRows() { return get('nft')?.nftables||[]; }
    function render() {
        policy.hidden=current!=='policy'; panel.hidden=current==='policy';
        for(const b of nav.children) b.setAttribute('aria-pressed',String(b.dataset.tab===current));
        if(current==='policy')return;
        panel.replaceChildren(); const sec=el('section',undefined,panel);
        el('h2',tabs.find(x=>x[0]===current)[1],sec);
        const refresh=el('button',busy?'读取中…':'刷新数据',sec); refresh.disabled=busy||(current==='logs'&&logExportBusy);refresh.onclick=()=>{if(current==='logs'){logCursors=[null];logPageIndex=0;}load();};
        if (error) {
            const missingDocker = current === 'docker' && /\[Errno 2\].*['"]\/usr\/bin\/docker['"]/.test(error);
            showError(sec, missingDocker ? 'Docker 未安装' : '读取失败', error);
        }
        if(current==='overview') {
            const u=get('ufw'); const n=nftRows();
            const cards=el('div',undefined,sec);cards.className='overview';
            const activeLabels={active:'运行中',inactive:'未运行',failed:'失败',activating:'启动中',deactivating:'停止中',reloading:'重载中',maintenance:'维护中'};
            const startupLabels={enabled:'开机启动',disabled:'未设开机启动','enabled-runtime':'临时启用','disabled-runtime':'临时禁用',static:'静态服务',masked:'已屏蔽','masked-runtime':'临时屏蔽',alias:'别名',generated:'自动生成',transient:'临时服务',linked:'已链接','linked-runtime':'临时链接',indirect:'间接启动',bad:'配置异常','not-found':'未安装'};
            const rawUfw=ufwState(u);
            const ufwLabel=({active:'已启用',inactive:'未启用'})[rawUfw]||'未知';
            const consistencyLabel=state?.state==='consistent'?(state.present?'规则正常':'当前无插件规则'):({pending:'试运行中，待保存',drift:'规则不一致',unknown:'尚未核验'})[state?.state]||'未知';
            for(const [label,value] of [['UFW',ufwLabel],['内核表',n.filter(x=>x.table).length],['内核链',n.filter(x=>x.chain).length],['内核规则',n.filter(x=>x.rule).length],['插件规则状态',consistencyLabel]]) {const d=el('div',undefined,cards);el('small',label,d);el('strong',value,d);}
            const services=get('services'); if(services) table(sec,['服务','运行状态','启动配置'],services.trim().split(/\n\s*\n/).map(block=>{const m=Object.fromEntries(block.split('\n').map(x=>x.split('=')));return [m.Id,activeLabels[m.ActiveState]||'未知',startupLabels[m.UnitFileState]||'未知'];}));
        } else if(current==='ufw') {
            el('p','UFW 变更会进入 120 秒试运行。请保留 SSH 会话或云控制台，并用新连接验证。',sec).className='ufw-safety-note';
            const change=async data=>{if(busy||state?.pending){alert('请先完成当前事务');return;}if(!confirm('修改系统 UFW 并启动自动回滚？'))return;busy=true;try{await call('ufw-change',data);await window.loadFirewallPolicy(false);}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}finally{busy=false;await load();}};
            const select=(options,parent)=>{const x=el('select',undefined,parent);for(const item of options){const [value,label]=Array.isArray(item)?item:[item,item];const o=el('option',label,x);o.value=value;}return x;};
            const field=(parent,label,control,hint)=>{const l=el('label',label,parent);l.className='ufw-form-field';l.append(control);if(hint)el('small',hint,l);return control;};

            const settings=el('div',undefined,sec);settings.className='ufw-settings';
            const serviceCard=el('div',undefined,settings);serviceCard.className='ufw-editor-card';
            el('h3','防火墙开关',serviceCard);
            const ufw = get('ufw', serviceCard);
            const firewallState = ufwState(ufw);
            const statusLine = el('p', 'UFW ', serviceCard);
            statusLine.setAttribute('role', 'status');
            if (busy) indicator(statusLine, '读取中', 'neutral');
            else if (error || snapshot?.ufw?.ok === false) indicator(statusLine, '读取失败', 'error');
            else if (firewallState === 'active') indicator(statusLine, '运行', 'running');
            else if (firewallState === 'inactive') indicator(statusLine, '未启用', 'neutral');
            else indicator(statusLine, '状态未知', 'neutral');
            const serviceActions=el('div',undefined,serviceCard);serviceActions.className='ufw-button-row';
            for(const [op,label] of [['enable','开启 UFW'],['disable','关闭 UFW'],['reload','重载规则']]){const b=el('button',label,serviceActions);b.onclick=()=>change({op});}

            const defaults=el('div',undefined,settings);defaults.className='ufw-editor-card';
            el('h3','默认策略与日志',defaults);
            const defaultGrid=el('div',undefined,defaults);defaultGrid.className='ufw-default-grid';
            const policy=select([['deny','拒绝'],['allow','允许'],['reject','拒绝并通知']],document.createDocumentFragment());
            const direction=select([['incoming','入站'],['outgoing','出站'],['routed','转发']],document.createDocumentFragment());
            const defaultFields=el('div',undefined,defaultGrid);defaultFields.className='ufw-default-fields';
            field(defaultFields,'默认动作',policy);field(defaultFields,'流量方向',direction);
            const defaultButton=el('button','应用默认策略',defaultGrid);defaultButton.className='primary';defaultButton.onclick=()=>change({op:'default',policy:policy.value,direction:direction.value});
            const logGrid=el('div',undefined,defaultGrid);logGrid.className='ufw-log-fields';
            const level=select([['off','关闭'],['low','低'],['medium','中'],['high','高'],['full','全部']],document.createDocumentFragment());
            field(logGrid,'日志级别',level);
            const logButton=el('button','保存日志级别',logGrid);logButton.onclick=()=>change({op:'logging',level:level.value});

            const common=el('div',undefined,sec);common.className='ufw-editor-card ufw-common-editor';
            el('h3','常用端口规则',common);
            el('p','快速添加或删除主机入站、出站端口规则。端口范围使用 UFW 格式，例如 8000:8010。',common).className='hint';
            const commonFields=el('div',undefined,common);commonFields.className='ufw-field-grid';
            const action=select([['allow','允许'],['deny','拒绝'],['reject','拒绝并通知'],['limit','限制频率']],commonFields);
            field(commonFields,'操作',action);
            const dir=select([['in','入站'],['out','出站']],commonFields);
            field(commonFields,'方向',dir);
            const proto=select([['tcp','TCP'],['udp','UDP']],commonFields);
            field(commonFields,'协议',proto);
            const src=el('input',undefined,commonFields);src.value='any';src.placeholder='any 或 IP / CIDR';src.autocomplete='off';
            field(commonFields,'来源地址',src);
            const port=el('input',undefined,commonFields);port.placeholder='例如 22 或 8000:8010';port.inputMode='text';port.autocomplete='off';
            field(commonFields,'目标端口',port,'多个端口请分别添加规则。');
            const commonActions=el('div',undefined,common);commonActions.className='ufw-button-row';
            const addRule=el('button','添加规则',commonActions);addRule.className='primary';
            addRule.onclick=()=>change({op:'rule',action:action.value,direction:dir.value,protocol:proto.value,source:src.value,port:port.value,delete:false});
            const deleteRule=el('button','删除匹配规则',commonActions);deleteRule.className='danger';
            deleteRule.onclick=()=>change({op:'rule',action:action.value,direction:dir.value,protocol:proto.value,source:src.value,port:port.value,delete:true});
            el('small','删除时需填写与原规则相同的操作、方向、协议、来源和端口。',common).className='ufw-field-help';

            const editor=el('details',undefined,sec);editor.className='ufw-advanced';
            el('summary','高级规则 · 地址、端口、网卡、应用配置与日志',editor);
            el('p','用于需要指定来源端口、目标地址、网卡或 UFW 应用配置的规则。端口字段仅适用于 TCP 或 UDP。',editor).className='hint';
            el('p','IPv4 与 IPv6 编号项分别显示；新增双栈规则可能产生两项。添加转发规则时请填写正确方向和网卡。',editor).className='hint';
            const ruleGrid=el('div',undefined,editor);ruleGrid.className='ufw-field-grid';
            const fields={};
            const specs=[
                ['action','操作',[['allow','允许'],['deny','拒绝'],['reject','拒绝并通知'],['limit','限制频率']],'allow'],
                ['direction','方向',[['in','入站'],['out','出站'],['route','转发']],'in'],
                ['protocol','协议',[['tcp','TCP'],['udp','UDP'],['any','任意协议']],'tcp'],
                ['source','来源地址',null,'any'],
                ['source_port','来源端口',null,''],
                ['source_app','来源应用配置',null,''],
                ['destination','目标地址',null,'any'],
                ['port','目标端口',null,''],
                ['destination_app','目标应用配置',null,''],
                ['interface','入口或本地方向网卡',null,''],
                ['out_interface','转发出口网卡',null,''],
                ['logging','单规则日志',[['off','关闭'],['log','记录匹配项'],['log-all','记录全部']],'off'],
                ['comment','备注',null,'']
            ];
            for(const [key,label,options,initial] of specs){
                const f=options?select(options,ruleGrid):el('input',undefined,ruleGrid);
                f.value=initial;fields[key]=f;
                const hint=key==='source_port'||key==='port'?'单端口或范围，例如 8000:8010':key==='source_app'||key==='destination_app'?'与同一地址侧的端口二选一':key==='interface'?'可留空；填写接口名，例如 eth0':key==='out_interface'?'仅用于转发规则，可留空':null;
                field(ruleGrid,label,f,hint);
            }
            const rule=()=>Object.fromEntries(Object.entries(fields).map(([k,v])=>[k,v.value]));
            const addFull=el('button','新增高级规则',editor);addFull.className='primary';addFull.onclick=()=>change({op:'add-full',rule:rule()});
            const numberedDetails=el('details',undefined,editor);numberedDetails.className='ufw-numbered';
            el('summary','查看并编辑编号规则',numberedDetails);
            el('p','先读取当前编号列表，再选择删除，或用上方高级表单替换指定规则。替换时使用当前表单中的值。',numberedDetails).className='hint';
            const read=el('button','读取编号规则',numberedDetails);
            const numbered=el('div',undefined,numberedDetails);
            read.onclick=async()=>{try{const n=JSON.parse(await call('ufw-numbered'));numbered.replaceChildren();for(const line of n.text.split('\n')){const m=line.match(/^\[\s*(\d+)\]\s*(.*)/);if(!m)continue;const row=el('div',undefined,numbered);row.className='ufw-number-row';el('span',m[2],row);const actions=el('div',undefined,row);actions.className='ufw-button-row';el('button','删除',actions).onclick=()=>change({op:'delete-number',number:Number(m[1]),fingerprint:n.fingerprint});el('button','用当前表单替换',actions).onclick=()=>change({op:'edit-number',number:Number(m[1]),fingerprint:n.fingerprint,rule:rule()});}}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}};

            if(state?.pendingType==='ufw'){
                const tx=el('div',undefined,sec);tx.className='ufw-transaction';
                el('p','UFW 规则正在试运行：'+state.transaction,tx);
                const save=el('button','保存 UFW 变更',tx);save.className='primary';
                save.onclick=async()=>{if(!confirm('已用新的 SSH 或 Cockpit 连接验证通过？保存后会停止自动回滚。'))return;try{await call('confirm',undefined,state.transaction);await window.loadFirewallPolicy();await load();}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}};
                el('button','回滚试运行',tx).onclick=async()=>{try{await call('rollback');await window.loadFirewallPolicy();await load();}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}};
            }
            const u=ufw;if(u){
                const lines=u.split('\n');
                const labelStatus=value=>({active:'已启用',inactive:'未启用'}[value.toLowerCase()]||value);
                const translate=value=>value.replace(/\b(active|inactive|enabled|disabled|allow|deny|reject|limit|incoming|outgoing|routed|off|low|medium|high|full|skip)\b/gi,word=>({active:'已启用',inactive:'未启用',enabled:'已启用',disabled:'未启用',allow:'允许',deny:'拒绝',reject:'拒绝并通知',limit:'限制频率',incoming:'入站',outgoing:'出站',routed:'转发',off:'关闭',low:'低',medium:'中',high:'高',full:'全部',skip:'跳过'}[word.toLowerCase()]||word));
                const configLabels={Status:'防火墙状态',Logging:'日志级别',Default:'默认策略', 'New profiles':'新应用配置'};
                table(sec,['配置项','值'],lines.filter(x=>/^(Status|Logging|Default|New profiles):/.test(x)).map(x=>{const key=x.slice(0,x.indexOf(':'));const value=x.slice(x.indexOf(':')+1).trim();return [configLabels[key]||key,key==='Status'?labelStatus(value):translate(value)];}));
                const rules=lines.filter(x=>/\s{2,}(ALLOW|DENY|REJECT|LIMIT)\b/.test(x)).map(x=>x.trim().split(/\s{2,}/,3));
                for(const row of rules)row[1]=row[1].replace(/\b(ALLOW|DENY|REJECT|LIMIT)\b/g,word=>({ALLOW:'允许',DENY:'拒绝',REJECT:'拒绝并通知',LIMIT:'限制频率'}[word]||word)).replace(/\b(IN|OUT|FWD)\b/g,word=>({IN:'入站',OUT:'出站',FWD:'转发'}[word]));
                table(sec,['目标','操作及方向','来源'],rules);
                const rawDetails=el('details',undefined,sec);el('summary','UFW 详细状态',rawDetails);
                const detailText=u.replace(/^Status:/gm,'防火墙状态：').replace(/^Logging:/gm,'日志级别：').replace(/^Default:/gm,'默认策略：').replace(/^New profiles:/gm,'新应用配置：').replace(/^To\s+Action\s+From\s*$/gm,'目标\t操作及方向\t来源');
                raw(rawDetails,translate(detailText));
            }
        } else if(current==='nft') {
            const n=nftRows();table(sec,['地址族','表','链','挂钩','默认策略'],n.filter(x=>x.chain).map(x=>{const c=x.chain;return [c.family,c.table,c.name,c.hook,c.policy];}));
            table(sec,['地址族','表','链','表达式'],n.filter(x=>x.rule).map(x=>{const r=x.rule;return [r.family,r.table,r.chain,r.expr];}));
            table(sec,['地址族','表','集合','类型','元素数量'],n.filter(x=>x.set).map(x=>{const s=x.set;return [s.family,s.table,s.name,s.type,s.elem?.length||0];}));
            const d=el('details',undefined,sec);el('summary','完整内核 JSON（含集合内容）',d);d.addEventListener('toggle',()=>{if(d.open&&!d.querySelector('pre'))raw(d,n);});
        } else if(current==='ports') {
            const p=get('ports');if(p!==null)table(sec,['协议','状态','接收队列','发送队列','本地地址','对端地址','进程'],p.trim().split('\n').filter(Boolean).map(x=>{const m=x.trim().match(/^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/);return m?m.slice(1):[x];}));
         } else if(current==='docker') {
            el('p','容器端口映射。主动防护请在高级访问控制中设置指定入口网卡及发布端口。',sec);
            if (!busy && !error && entries) {
                indicator(sec, '读取成功', 'running');
                table(sec,['容器','容器端口','主机绑定'],entries.flatMap(x=>Object.entries(x.ports||{}).map(([p,v])=>[x.name,p,v])));
            }
        } else if(current==='fail2ban') {
            el('p','使用已安装的 Fail2Ban；插件不会自行安装或启用服务。',sec);
            const jail=el('input',undefined,sec);jail.placeholder='Jail 名称，例如 sshd';
            const ip=el('input',undefined,sec);ip.placeholder='IP 地址';
            const output=el('pre',entries||'',sec);
            for(const [op,label] of [['status','查看 Jail'],['banip','封禁 IP'],['unbanip','解除封禁']])el('button',label,sec).onclick=async()=>{if(op!=='status'&&!confirm('确认修改 Fail2Ban 封禁状态？'))return;try{output.textContent=await call('fail2ban',{op,jail:jail.value,ip:ip.value});}catch(e){output.textContent='';msg('操作失败：'+(e.message||String(e)),'error');}};
        } else if(current==='trends'){el('p','近24小时内核日志采样，按UTC小时、策略及当前地址库匹配的地区统计。仅为限速日志采样，不是精确拦截包数；未收录来源显示未知，历史归属可能变化。',sec);table(sec,['小时 UTC','策略编号','来源地区','采样条数'],(entries||[]).map(x=>[x.hour,x.policy,x.country,x.samples]));for(const x of entries||[]){const d=el('div',undefined,sec);el('span',x.hour+' / '+x.policy+' / '+x.country+'：'+x.samples,d);const bar=el('progress',undefined,d);bar.max=Math.max(1,...entries.map(e=>e.samples));bar.value=x.samples;} } else if(current==='logs') {
            el('p','每页最多 50 条，按时间从新到旧读取。点击下一页时才会从系统日志加载更早记录；搜索由服务器分页筛选。',sec);
            if(!logExportStart||!logExportEnd){const now=new Date(),start=new Date(now.getTime()-24*60*60*1000);const localValue=d=>new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16);logExportStart=localValue(start);logExportEnd=localValue(now);}
            const exportBox=el('div',undefined,sec);exportBox.className='log-export';
            el('h3','按时间段导出日志',exportBox);
            el('p','导出当前搜索条件下的防火墙日志 CSV。默认选择最近 24 小时；单次导出上限为 20,000 条或 20 MB，超出时请缩短时间段。',exportBox).className='hint';
            const range=el('div',undefined,exportBox);range.className='log-export-range';
            const startLabel=el('label','开始时间（本地时区）',range);const startInput=el('input',undefined,startLabel);startInput.type='datetime-local';startInput.step='60';startInput.value=logExportStart;startInput.disabled=logExportBusy;startInput.onchange=()=>{logExportStart=startInput.value;};
            const endLabel=el('label','结束时间（本地时区）',range);const endInput=el('input',undefined,endLabel);endInput.type='datetime-local';endInput.step='60';endInput.value=logExportEnd;endInput.disabled=logExportBusy;endInput.onchange=()=>{logExportEnd=endInput.value;};
            const exportButton=el('button',logExportBusy?'正在导出…':'导出 CSV',exportBox);exportButton.className='primary';exportButton.disabled=logExportBusy;
            const search=el('input',undefined,sec);search.placeholder='搜索 IP、端口、协议或日志内容';search.setAttribute('aria-label','筛选防火墙日志');search.value=logFilter;search.disabled=busy||logExportBusy;
            search.oninput=()=>{clearTimeout(logSearchTimer);logSearchTimer=setTimeout(()=>{logFilter=search.value.trim();logCursors=[null];logPageIndex=0;entries=null;load();},300);};
            exportButton.onclick=async()=>{
                if(logExportBusy)return;
                try{
                    const startValue=new Date(startInput.value),endValue=new Date(endInput.value);
                    if(!startInput.value||!endInput.value||!Number.isFinite(startValue.getTime())||!Number.isFinite(endValue.getTime()))throw Error('请选择有效的开始和结束时间');
                    if(startValue>=endValue)throw Error('结束时间必须晚于开始时间');
                    endValue.setSeconds(59,999);
                    const query=search.value.trim();logFilter=query;clearTimeout(logSearchTimer);
                    const params={since:startValue.toISOString(),until:endValue.toISOString(),query,limit:100};
                    const csvField=value=>{let text=String(value??'');if(/^\s*[=+\-@]/.test(text))text="'"+text;return '"'+text.replace(/"/g,'""')+'"';};
                    const lines=[['时间 UTC','来源','目标','端口','协议','原始消息'].map(csvField).join(',')];
                    let cursor=null,total=0,size=lines[0].length;
                    logExportBusy=true;exportButton.disabled=true;startInput.disabled=true;endInput.disabled=true;search.disabled=true;refresh.disabled=true;msg('正在按所选时间段导出日志…','info');
                    while(true){
                        const page=JSON.parse(await call('logs',{...params,cursor}));
                        for(const row of page.rows||[]){
                            const micros=Number(row.time),timestamp=Number.isFinite(micros)?new Date(micros/1000).toISOString():'';
                            const line=[timestamp,row.source,row.destination,row.port,row.protocol,row.message].map(csvField).join(',');
                            size+=new TextEncoder().encode(line+'\r\n').length;total++;
                            if(total>20000||size>20*1024*1024)throw Error('导出超过 20,000 条或 20 MB，请缩短时间段后重试');
                            lines.push(line);
                        }
                        msg(`正在导出日志：已读取 ${total} 条…`,'info');
                        if(!page.hasMore)break;
                        if(!page.nextCursor||page.nextCursor===cursor)throw Error('日志分页游标未前进，请缩短时间段后重试');
                        cursor=page.nextCursor;
                    }
                    const blob=new Blob(['\ufeff',lines.join('\r\n')],{type:'text/csv;charset=utf-8'}),a=el('a',undefined,document.body);
                    a.href=URL.createObjectURL(blob);a.download='firewall-logs-'+startValue.toISOString().slice(0,10)+'-'+endValue.toISOString().slice(0,10)+'.csv';a.click();URL.revokeObjectURL(a.href);a.remove();
                    msg(`日志导出完成，共 ${total} 条。`,'ok');
                }catch(e){msg('导出失败：'+(e.message||String(e)),'error');}
                finally{logExportBusy=false;exportButton.disabled=false;startInput.disabled=false;endInput.disabled=false;search.disabled=busy;refresh.disabled=busy;}
            };
            const result=entries||{rows:[],hasMore:false}, rows=result.rows||[];
            const out=el('div',undefined,sec);
            if(rows.length)table(out,['时间','来源','目标','端口','协议','原始消息'],rows.map(x=>[x.time?new Date(Number(x.time)/1000).toLocaleString():'—',x.source,x.destination,x.port,x.protocol,x.message]));
            else if(!busy)el('p',logFilter?'当前页没有匹配的日志':'暂无防火墙日志',out);
            const pager=el('div',undefined,sec);pager.className='log-pagination';
            const previousPage=el('button','上一页',pager);previousPage.disabled=busy||logExportBusy||logPageIndex===0;previousPage.onclick=()=>{if(logPageIndex>0&&!logExportBusy){logPageIndex--;entries=null;load();}};
            el('span',busy?'正在读取…':`第 ${logPageIndex+1} 页 · ${rows.length} 条`,pager);
            const nextPage=el('button','下一页（读取更早日志）',pager);nextPage.disabled=busy||logExportBusy||!result.hasMore||!result.nextCursor;nextPage.onclick=()=>{if(!logExportBusy&&result.hasMore&&result.nextCursor){logCursors[logPageIndex+1]=result.nextCursor;logPageIndex++;entries=null;load();}};
        } else if(current==='audit') {
            el('p','插件本地操作记录（非防篡改审计）',sec);
            const search=el('input',undefined,sec);search.placeholder='搜索 IP、端口、协议或事件';search.setAttribute('aria-label','筛选操作记录');const out=el('div',undefined,sec);
            const draw=()=>{out.replaceChildren();const rows=(entries||[]).filter(x=>JSON.stringify(x).toLowerCase().includes(search.value.toLowerCase()));table(out,['时间','事件','事务','操作者（尽力识别）','详情'],rows.map(x=>[x.time?new Date(x.time*1000).toLocaleString():'—',x.event,x.transaction,x.actor,x]));};search.oninput=draw;draw();
        } else if(current==='config') {
            el('p','高级防火墙（nftables）和系统防火墙（UFW）分别备份、导入。导入会先启动 120 秒试运行；验证连接正常后，再到对应页面保存。',sec).className='config-intro';
            const cards=el('div',undefined,sec);cards.className='config-grid';
            const advanced=el('section',undefined,cards);advanced.className='config-card';
            el('h3','高级防火墙策略 · nftables',advanced);
            el('p','包含地区访问、自定义 IP、Docker 端口和临时封禁策略。地址库网段不包含在配置文件中；试运行前需确保所选地区已有缓存，未缓存时先点“更新地址库”。',advanced).className='hint';
            const advancedExport=el('button','导出高级策略 JSON',advanced);advancedExport.className='primary';
            advancedExport.onclick=async()=>{try{const data=JSON.stringify(JSON.parse(await call('export')),null,2);const blob=new Blob([data],{type:'application/json'});const a=el('a',undefined,document.body);a.href=URL.createObjectURL(blob);a.download='cockpit-firewall-advanced.json';a.click();URL.revokeObjectURL(a.href);a.remove();}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}};
            const advancedDetails=el('details',undefined,advanced);advancedDetails.className='config-import';
            el('summary','导入高级策略',advancedDetails);
            el('p','选择导出的策略文件，或粘贴 JSON。导入会在 nftables 中试运行 120 秒，不会立即永久保存。',advancedDetails).className='hint';
            const advancedFile=el('input',undefined,advancedDetails);advancedFile.type='file';advancedFile.accept='.json,application/json';
            const advancedText=el('textarea',undefined,advancedDetails);advancedText.rows=6;advancedText.placeholder='也可以在这里粘贴高级策略 JSON';
            const advancedActions=el('div',undefined,advancedDetails);advancedActions.className='config-actions';
            const previous=el('button','读取上次确认的策略',advancedActions);previous.onclick=async()=>{try{advancedText.value=await call('previous');}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}};
            const advancedImport=el('button','导入并试运行',advancedActions);advancedImport.className='primary';
            advancedImport.onclick=async()=>{try{if(state?.pending)throw Error('请先处理当前试运行变更');let source=advancedText.value;if(advancedFile.files[0]){if(advancedFile.files[0].size>1_000_000)throw Error('高级策略文件不能超过1MB');source=await advancedFile.files[0].text();}if(!source.trim())throw Error('请选择文件或粘贴策略 JSON');const config=JSON.parse(source);if(!confirm('将导入高级防火墙策略并启动 120 秒试运行。请保留现有连接，并用新连接验证。继续吗？'))return;await call('stage',config);await window.loadFirewallPolicy();current='policy';render();}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}};
            if(state?.active){const details=el('details',undefined,advanced);el('summary','查看当前已保存的策略 JSON',details);raw(details,state.active);}

            const ufwCard=el('section',undefined,cards);ufwCard.className='config-card';
            el('h3','系统防火墙 · UFW',ufwCard);
            el('p','备份包含 UFW 配置文件和启用状态。导入会通过 UFW 启动 120 秒试运行，并自动回滚未保存的改动。',ufwCard).className='hint';
            const ufwExport=el('button','导出 UFW 规则备份',ufwCard);ufwExport.className='primary';
            ufwExport.onclick=async()=>{try{const data=JSON.stringify(JSON.parse(await call('ufw-export')),null,2);const blob=new Blob([data],{type:'application/json'});const a=el('a',undefined,document.body);a.href=URL.createObjectURL(blob);a.download='cockpit-firewall-ufw.json';a.click();URL.revokeObjectURL(a.href);a.remove();}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}};
            const ufwFile=el('input',undefined,ufwCard);ufwFile.type='file';ufwFile.accept='.json,application/json';
            const ufwImport=el('button','导入 UFW 备份并试运行',ufwCard);ufwImport.onclick=async()=>{try{if(state?.pending)throw Error('请先处理当前试运行变更');if(!ufwFile.files[0]||ufwFile.files[0].size>12_000_000)throw Error('请选择不超过12MB的 UFW JSON 备份');const snapshot=JSON.parse(await ufwFile.files[0].text());if(!confirm('导入将替换 UFW 配置，并恢复备份中的启用或关闭状态，随后启动 120 秒试运行。请保留现有连接，并用新连接验证。继续吗？'))return;await call('ufw-change',{op:'restore-import',snapshot});await window.loadFirewallPolicy(false);await load();msg('UFW 规则已进入 120 秒试运行；请验证后到“系统防火墙”页保存。','ok');}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}};
            const u=get('ufw_config',ufwCard);if(u!==null){const details=el('details',undefined,ufwCard);el('summary','查看当前 UFW 附加规则',details);raw(details,u);}

            const historyCard=el('section',undefined,cards);historyCard.className='config-card';
            el('h3','历史版本',historyCard);
            el('p','查看最近保存的高级策略和 UFW 配置，并将选中的版本恢复为一次试运行。',historyCard).className='hint';
            const history=el('div',undefined,historyCard);
            el('button','读取最近 30 个版本',historyCard).onclick=async()=>{try{history.replaceChildren();for(const h of JSON.parse(await call('history'))){const d=el('details',undefined,history);el('summary',new Date(h.time*1000).toLocaleString()+' · '+(h.kind==='ufw'?'UFW':'高级策略')+' · '+h.id,d);const view=el('details',undefined,d);el('summary','查看版本摘要',view);raw(view,h.config);el('button','恢复并试运行',d).onclick=async()=>{if(state?.pending){msg('请先处理当前试运行变更','error');return;}if(!confirm('恢复此版本并启动 120 秒试运行？'))return;try{await call('history-stage',h.id);await window.loadFirewallPolicy();current='policy';render();}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}};}}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}};

            const offlineCard=el('section',undefined,cards);offlineCard.className='config-card';
            el('h3','离线地址库',offlineCard);
            el('p','导入按地区代码组织的 JSON IP 网段。该地址库只缓存数据；试运行时会在规则中使用。',offlineCard).className='hint';
            const offlineFile=el('input',undefined,offlineCard);offlineFile.type='file';offlineFile.accept='.json,application/json';
            const offlineImport=el('button','导入离线地址库',offlineCard);offlineImport.onclick=async()=>{try{if(!offlineFile.files[0]||offlineFile.files[0].size>12_000_000)throw Error('请选择不超过12MB的 JSON 文件');await call('offline-import',JSON.parse(await offlineFile.files[0].text()));msg('离线地址库已缓存；尚未更改防火墙规则。','ok');}catch(e){msg('操作失败：'+(e.message||String(e)),'error');}};
        }
    }
    async function load(){if(busy||logExportBusy)return;busy=true;error='';if(current==='logs')entries=null;render();try{if(current==='trends')entries=JSON.parse(await call('trends'));else if(current==='logs')entries=JSON.parse(await call('logs',{cursor:logCursors[logPageIndex]||null,limit:50,query:logFilter}));else if(current==='audit'){entries=(await call('audit')).split('\n').flatMap(x=>{try{return [JSON.parse(x)];}catch{return [];}}).reverse();}else if(current==='docker')entries=JSON.parse(await call('docker'));else if(current==='fail2ban')entries=await call('fail2ban',{op:'list'});else snapshot=JSON.parse(await call('inspect',undefined,current));}catch(e){error=e.message||String(e);}finally{busy=false;render();}}
    for(const [id,label] of tabs){const b=el('button',label,nav);b.dataset.tab=id;b.onclick=()=>{if(busy||logExportBusy)return;current=id;entries=null;render();if(id!=='policy')load();};}
    render();load();
})();
