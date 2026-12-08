# Cockpit Firewall 0.5.0 — 高级防火墙管理

MIT 开源，中文 Cockpit 扩展。目标 Ubuntu 24.04 LTS / Cockpit 362。技术预览：未在真实内核、UFW、Docker 或 Cockpit 浏览器环境执行集成测试，不建议用于生产服务器。

## 安装与升级

仅在有独立 SSH / 云控制台的测试主机操作。安装依赖：`sudo apt install --no-install-recommends nftables unzip`。不要为本插件启用默认 nftables.service，避免其配置清空其他防火墙规则。解压后 `sudo bash install.sh`，重新登录 Cockpit，进入高级防火墙管理。安装不自动启用防护。旧版升级前在旧版确认或撤销所有事务、关闭插件防护，备份 `/var/lib/cockpit-geoip`；保留旧版内部路径及服务名。未验证无缝升级。Docker、UFW、Fail2Ban 为可选已有组件。

## 功能

- 安全概览、UFW 状态及默认策略、原生规则管理、内核表链集合和计数器、监听端口、内核日志、Fail2Ban、Docker 发布端口查看。
- 地区封禁/仅允许、多条独立地区策略（每条地区、端口、协议、模式，顺序匹配），自定义 IP 规则、可信管理地址、IPv4/IPv6；允许模式需可信管理地址。
- 新连接按回环/已建立连接/ICMP、可信地址、临时封禁、自定义规则、独立地区策略、主地区策略的顺序处理。例外放行仅跳过本插件，不覆盖 UFW 或 Docker 拒绝。地区来源匹配的是内核 IP，非代理 HTTP 头。
- 临时 IP/CIDR 封禁使用 nftables 超时集合，不需要清理进程；绝对到期时间重启后重新计算，最大30天。到期配置仍可查看及手动删除。现有连接、可信地址和 ICMP 不被阻断。动态集合元素不纳入静态指纹；手工清空临时集合可能不会被指纹发现。
- Docker 主动防护（实验性）：指定外部入口和 Docker 桥接出口网卡，匹配原始方向、DNAT 状态及原始发布端口，而非容器内部端口。按顺序设置来源地址例外/拒绝；如需白名单，先设置允许来源，再设置对应地址族全网拒绝。IPv4 和 IPv6 分别配置。其他 DNAT 如果同样使用所指定网卡和端口，也可能匹配。仅适用经过该转发路径的新连接，不覆盖 host 网络、userland-proxy、rootless、Swarm ingress、直接路由、macvlan 或其他非 DNAT 模式。未经真实网络验证。
- UFW 编辑：支持常见入站/出站/转发、来源及目标 IP/CIDR、来源和目标端口、TCP/UDP/任意协议、网卡、应用配置、日志、备注。读取编号列表后选择规则删除或用表单替换，防止过期编号操作；不自动反向解析所有 UFW 规则语法填充表单。IPv4/IPv6 编号项独立，替换为双栈规则可能产生两项。UFW 停用时编号编辑不可用；自定义 before/after.rules、任意 iptables/nft 命令不提供写入。参考 https://manpages.ubuntu.com/manpages/noble/man8/ufw.8.html 。
- 插件与 UFW 变更共享排他锁、事务编号、120秒试运行和持久化回滚记录。UFW 修改前备份 `/etc/default/ufw`、`/etc/ufw/ufw.conf`、`/etc/ufw/user.rules`、`/etc/ufw/user6.rules` 的文件内容/权限及启停状态，恢复后重新加载；规则替换不是原子操作。只覆盖插件自身修改的标准 UFW 配置，不是全系统网络快照；外部工具并发修改 UFW 可能被回滚覆盖。事务期间不要使用其他防火墙管理工具。计时包括应用时间，需用新 SSH/Cockpit 连接验证后确认。
- 历史版本：确认前后保存插件配置和地址库，或 UFW 配置快照；最近30个快照且历史文件总量约64 MiB（保留最新单个快照），支持按类型试运行恢复。插件和 UFW 分别恢复；不是所有系统配置全量备份。日志记录事件、时间、事务、尽力识别操作者、结果及请求/配置摘要；仅 root 本地审计，非防篡改合规审计。身份依赖 loginuid 或 sudo/pkexec 环境，可能未知。滚动保留两份日志文件、UI显示最近500条。
- 拦截趋势：内核按规则限速记录地区策略拦截日志，按需查询最近24小时最多5000条内核消息，按小时、策略及当前可用地址库匹配的地区聚合；未知/多重匹配明确显示。并非精确拦截总量，历史归属及策略序号可能随配置变化。内核规则计数器可查看，但重载会重置。没有持续采集数据库。

## 地址库

在线来源为 ipverse/country-ip-blocks 当前分支。SHA-256 为记录值，不是上游签名验证。可选每日缓存更新：`sudo systemctl enable --now cockpit-geoip-update.timer`；仅下载缓存，不自动改变生效规则。离线地址库可在配置管理中导入 JSON（最多12MB、20万网段），例如以下**仅用于测试**的文档保留地址（不是实际地区地址）：

```json
{"CN":{"4":["192.0.2.0/24"],"6":["2001:db8::/32"]}}
```

离线库覆盖全部选定地区时优先使用离线数据。需要恢复在线模式时，通过 SSH 删除 `/var/lib/cockpit-geoip/offline.json`（不影响正在生效的规则），再更新缓存及试运行。下载失败不替换现有配置。地址归属不保证准确或完整。

## 资源约束

复用 Cockpit、Python 标准库、系统命令、systemd、journald；无新增常驻应用服务、数据库、Node.js 运行时或外部 CDN。可见页面每60秒刷新状态，其他查询按页面执行。nft 概览使用 terse 模式，内核详情按需读取。日志最多5000条输入/500条展示，地区规则日志限速；相同地区集合复用，限制总集合网段数25万。历史、审计轮换限制磁盘。内核集合仍占内存，加载时有短时 CPU/内存开销，实际峰值未测试。

## 紧急恢复

从独立 SSH 或云控制台执行 `sudo /usr/local/libexec/cockpit-geoip/geoipctl.py rollback` 恢复待确认事务；`sudo /usr/local/libexec/cockpit-geoip/geoipctl.py disable` 关闭插件规则（若存在 UFW 待确认事务，会先恢复）。如果插件规则造成故障，可用 `sudo nft delete table inet cockpit_geoip` 清除插件表；需再核对持久化状态，避免重启重新加载。不要执行 flush ruleset。UFW 回滚失败时保留 `/var/lib/cockpit-geoip/pending.json`，不要删除文件；应从独立控制台检查服务和原始备份。卸载运行 `sudo bash uninstall.sh`。脚本会先确认卸载，再询问是否清除插件创建的 nftables 规则；回答“是”会清除规则，回答“否”会让当前内核规则保留到下次重启。卸载不修改 UFW 规则，并保留 `/var/lib/cockpit-geoip` 本地数据。

## 测试及发布限制

`python3 -m unittest discover -s tests -v`；`node --check ui/app.js`、`node --check ui/inspection.js`；`bash -n install.sh`、`bash -n uninstall.sh`。开发环境缺少 nft/ufw 命令和 CAP_NET_ADMIN，因此单元/模拟测试、语法检查不等于内核规则、真实连通性或浏览器集成验证。发布前必须测试 UFW 开启/关闭/删除/替换及超时恢复、Docker 两向流量和映射端口、临时集合过期、重启恢复、系统防火墙共存和并发操作。不得承诺生产级安全性。
