<p align="center">
  <img src="assets/cockpit-firewall-logo.svg" alt="Cockpit Firewall 标志" width="128">
</p>

<h1 align="center">Cockpit Firewall</h1>

<p align="center">面向 Cockpit 的中文主机防火墙管理扩展</p>

<p align="center"><strong>版本 0.5.0</strong> · MIT 许可 · 目标环境 Ubuntu 24.04 LTS / Cockpit 362</p>

> **技术预览** 目前没有在真实内核、UFW、Docker 和 Cockpit 浏览器环境完成集成测试。请先在有独立 SSH 或云控制台的测试服务器上验证，再考虑用于关键系统。

## 目录

- [项目简介](#项目简介)
- [功能](#功能)
- [规则如何生效](#规则如何生效)
- [安装](#安装)
- [使用](#使用)
- [地址库](#地址库)
- [卸载](#卸载)
- [紧急恢复](#紧急恢复)
- [限制与验证](#限制与验证)
- [许可](#许可)

## 项目简介

Cockpit Firewall 在 Cockpit 中提供主机防火墙状态、访问策略、端口和日志查看界面。地区封禁、可信地址和自定义访问策略由插件直接通过 nftables 写入内核，不通过 UFW 实现。UFW 管理是独立功能，已启用的 UFW 规则仍会影响最终流量。

插件复用 Cockpit、Python 标准库、nftables、systemd 和 journald，不增加常驻 Web 服务、数据库、Node.js 运行时或外部 CDN。UFW、Docker 和 Fail2Ban 是可选的系统组件。

## 功能

### 主机访问控制

- 按国家或地区封禁，也可设置仅允许选定地区。支持 IPv4 与 IPv6。
- 设置多条独立地区策略。每条策略可以单独指定地区、端口、协议、允许或拒绝模式，并按列表顺序匹配。
- 添加来源 IP/CIDR 规则和可信管理地址。仅允许模式要求配置可信管理地址。
- 添加临时 IP/CIDR 封禁。规则由 nftables 超时集合到期清理，无需后台清理进程，最长支持 30 天。

### Docker 转发控制

可按外部入口网卡、Docker 桥接网卡、来源地址、协议和主机发布端口设置转发规则。规则按列表顺序匹配。配置白名单时，先添加允许来源，再添加对应地址族的全网拒绝规则；IPv4 和 IPv6 分开设置。此功能属于实验性功能，仅匹配指定网络路径上的新 DNAT 连接。

### UFW 管理

查看 UFW 状态、默认策略和规则，并管理常见入站、出站及转发规则。规则支持来源和目标地址、端口、TCP/UDP、网卡、应用配置、日志级别和备注。可读取编号规则后删除或用表单替换。

UFW 的 IPv4 和 IPv6 编号项分别处理。UFW 停用时不能编辑编号规则。插件不会自动把所有 UFW 语法解析回编辑表单。规则替换不是原子操作。自定义 `before.rules`、`after.rules` 和任意 iptables/nft 命令不提供写入界面。UFW 语法可参考 [Ubuntu UFW 手册](https://manpages.ubuntu.com/manpages/noble/man8/ufw.8.html)。

插件策略和 UFW 修改共用排他锁、事务编号、120 秒试运行和持久化回滚记录。试运行计时包含应用配置所需时间。

### 查看、历史与审计

- 查看安全概览、内核表和链、监听端口、容器发布端口、Fail2Ban、内核日志及本地操作记录。
- 查看地区策略拦截趋势。统计来自限速内核日志采样，不是精确的拦截包总量。
- 在配置变更前后保存策略快照，支持插件策略和 UFW 配置分别试运行恢复。最多保留 30 个快照，历史文件总量约 64 MiB，最新的单个快照会保留。
- 解释某个来源地址为什么会被拦截或放行：显示命中的规则、来源所属地区、可信与临时封禁状态，可直接使用未保存的草稿规则。
- 插件操作记录保存在本地，仅供管理员查看，不是防篡改审计记录。身份信息可能无法识别。

## 规则如何生效

插件按以下顺序检查新连接：

1. 回环、已建立连接和 ICMP
2. 可信管理地址
3. 临时 IP/CIDR 封禁
4. 自定义 IP 规则
5. 独立地区策略
6. 主地区策略

插件中的例外放行只跳过插件自己的限制，仍受 UFW 和 Docker 的规则约束。地区匹配使用内核看到的来源 IP，不会读取反向代理的 HTTP 头。

仅允许模式按端口列表管辖流量：列表为空时匹配全部协议，只有列表中的 TCP/UDP 端口会限制来源地区，其他端口仍按链的默认策略放行。要限制全部端口，请把端口留空并确认可信管理地址已经填写。

插件通过 nftables 命令管理自己的规则表。不要为本插件启用默认 `nftables.service`，其系统配置可能清空其他防火墙规则。插件不会自动开启防护，安装完成后需要在界面中配置并应用策略。

## 安装

### 环境要求

- Ubuntu 24.04 LTS，目标 Cockpit 版本为 362。
- 已安装 Cockpit，并且系统提供 `cockpit-bridge`、Python 3 和 `nft` 命令。
- 使用 Git 安装时需要 `git`。安装脚本不会替你安装系统依赖。
- 需要独立 SSH 或云控制台，防止防火墙配置错误时失去远程访问。

### 从 GitHub 安装

```bash
sudo apt update
sudo apt install --no-install-recommends git nftables python3

git clone --branch main https://github.com/NanheRoad/cockpit-firewall.git
cd cockpit-firewall
sudo bash install.sh
```

如果 Cockpit 尚未设为启动，可启用其 Socket：

```bash
sudo systemctl enable --now cockpit.socket
```

安装脚本将 Cockpit 页面放在 `/usr/local/share/cockpit/geoip/`，后端程序放在 `/usr/local/libexec/cockpit-geoip/`，并安装插件的 systemd 单元。安装结束后重新登录 Cockpit，在工具菜单中打开“高级防火墙管理”。

安装不会自动启用插件防护。服务器上的配置、地址库、历史快照和操作记录保存在 `/var/lib/cockpit-geoip/`。在线地址库更新计时器默认不启用。

### 更新

在服务器现有的仓库目录中拉取代码并重新安装页面和 systemd 单元：

```bash
cd ~/cockpit-firewall
git pull --ff-only origin main
sudo bash install.sh
```

如果仓库目录不在 `~/cockpit-firewall`，请先切换到实际目录。升级旧版本前，先确认或回滚所有待处理事务，关闭插件防护并备份 `/var/lib/cockpit-geoip/`。旧版本升级的无缝迁移尚未验证。

## 使用

### 配置插件策略

1. 登录 Cockpit，打开“高级防火墙管理”。
2. 在“高级访问控制”中设置主地区策略、可信管理地址，以及需要的自定义或独立策略。
3. 按需预览规则，再点击“试运行（120 秒）”。此时规则会临时应用，保存按钮随试运行开放。
4. 保持当前 SSH 会话或云控制台打开，并用**新的连接**验证 SSH 和 Cockpit 可访问。
5. 验证成功后点击“保存规则”，变更才会正式保留。120 秒内未保存会自动回滚。

仅允许模式需要可信管理地址。启用前检查地址和接口配置，避免把自己锁在服务器之外。

### 解释访问判定

“解释访问判定”打开后输入来源地址、端口和协议，就能看到按当前草稿规则某条新连接会命中哪一句，以及命中的来源属于哪些地区、是否在可信地址或临时封禁中。它只读取渲染后的规则文本，不修改内核，也不占用事务锁。命令行等价用法：

```bash
echo '{"source":"198.51.100.7","port":22,"proto":"tcp"}' \
  | sudo /usr/local/libexec/cockpit-geoip/geoipctl.py explain
```

请求字段为 `source`、`port`、`proto`，可选 `config` 传入一份草稿；不传 `config` 时使用已保存的策略。输出中的 `action` 是插件自己的结论，`reason` 为 `rule` 时 `line` 就是决定该连接的那条语句，为 `policy` 时表示没有语句命中、由链的默认策略放行。解释假定这是一条新连接，因此不评估已建立连接，也不模拟 UFW、Docker 转发链或 ICMP 之外的协议。

### 修改 UFW

在“系统防火墙”页管理 UFW 开关、默认策略、日志和规则。UFW 变更同样进入 120 秒试运行。用新连接验证后，点击“保存 UFW 变更”才会正式保留，否则会自动回滚。插件会备份以下标准 UFW 文件的内容和权限，并记录启停状态：

- `/etc/default/ufw`
- `/etc/ufw/ufw.conf`
- `/etc/ufw/user.rules`
- `/etc/ufw/user6.rules`

这不是整台主机的防火墙快照。事务期间避免使用其他防火墙管理工具并发修改 UFW，因为外部修改可能被回滚覆盖。

### 地址库更新与离线导入

在线地址库来自 ipverse 的 `country-ip-blocks` 当前分支。插件记录下载内容的 SHA-256，但上游没有提供可验证签名。可选每日缓存更新只下载并缓存地址，不会自动更改正在生效的规则：

```bash
sudo systemctl enable --now cockpit-geoip-update.timer
```

也可以在配置管理中导入 JSON。文件上限为 12 MB，最多 20 万个网段。下面的地址是文档保留地址，只适合测试：

```json
{
  "CN": {
    "4": ["192.0.2.0/24"],
    "6": ["2001:db8::/32"]
  }
}
```

离线地址库覆盖全部选定地区时优先使用离线数据。删除 `/var/lib/cockpit-geoip/offline.json` 可恢复在线模式，之后需更新缓存并试运行策略。下载失败不会替换现有配置。地址归属不保证准确或完整。

## 卸载

在 Git 仓库目录中运行：

```bash
sudo bash uninstall.sh
```

脚本会先确认是否卸载，再询问是否清除插件创建的 nftables 规则：

- 回答“是”会清除插件规则。
- 回答“否”会让当前内核规则保留到下次重启。卸载会移除开机恢复服务，因此这些规则不会在重启后重新加载。

两种选择都会保留 `/var/lib/cockpit-geoip/` 中的本地数据。卸载不会删除 UFW 规则；如果有尚未确认的 UFW 变更，脚本会先回滚该事务。需要删除本地数据时，先确认不再需要配置、地址库、历史记录和操作日志，再手动删除该目录。

## 紧急恢复

通过独立 SSH 或云控制台恢复尚未确认的事务：

```bash
sudo /usr/local/libexec/cockpit-geoip/geoipctl.py rollback
```

关闭插件创建的规则：

```bash
sudo /usr/local/libexec/cockpit-geoip/geoipctl.py disable
```

如果插件规则造成连接故障，可删除插件自己的 nftables 表：

```bash
sudo nft delete table inet cockpit_geoip
```

清除表后还要检查持久化配置，避免服务之后再次加载规则。**不要运行 `nft flush ruleset`**，该命令会删除系统中的其他 nftables 规则。若 UFW 回滚失败，保留 `/var/lib/cockpit-geoip/pending.json`，从独立控制台检查服务和备份。

## 限制与验证

- Docker 规则只覆盖指定入口和桥接网卡上的新 DNAT 转发连接。它不覆盖 host 网络、userland-proxy、rootless、Swarm ingress、直接路由、macvlan 或其他非 DNAT 模式。其他 DNAT 若使用相同网卡和主机端口，也可能匹配。真实网络环境尚未验证。
- 临时封禁到期时间在重启后重新计算，最多 30 天。手工清空临时集合可能无法被静态规则指纹检测到。
- 现有连接、可信地址和 ICMP 按策略规则保留。重载规则会重置内核规则计数器。
- 页面每 60 秒刷新状态。地址集合最多约 25 万个网段，加载规则时会有短时 CPU 和内存开销，实际峰值尚未测试。
- 日志查询最多读取 5000 条内核消息并显示最多 500 条匹配项。拦截趋势使用限速日志采样，且历史地区归属可能随地址库变化。

开发环境可运行以下检查：

```bash
python3 -m unittest discover -s tests -v
node --check ui/app.js
node --check ui/inspection.js
bash -n install.sh
bash -n uninstall.sh
```

缺少真实内核规则、UFW、Docker 和 Cockpit 浏览器的集成测试时，这些检查不能证明生产环境中的网络行为正确。发布前应在隔离的测试服务器验证 UFW 启停、规则删除和替换、超时回滚、Docker 双向流量、临时集合到期、重启恢复、系统防火墙共存和并发操作。

## 许可

本项目采用 MIT 许可，详见 [LICENSE](LICENSE)。
