#!/bin/bash
set -euo pipefail

if [[ $EUID != 0 ]]; then
    echo '请使用 sudo bash uninstall.sh' >&2
    exit 1
fi

if [[ ! -t 0 ]]; then
    echo '卸载需要交互式终端，以确认是否清除插件规则。' >&2
    exit 1
fi

ctl=/usr/local/libexec/cockpit-geoip/geoipctl.py
if [[ ! -x $ctl ]]; then
    echo "找不到插件控制程序：$ctl" >&2
    echo '未执行卸载。请先检查安装状态。' >&2
    exit 1
fi

ask_yes_no() {
    local answer
    read -r -p "$1 [y/N] " answer || return 1
    answer=${answer,,}
    [[ $answer == y || $answer == yes || $answer == 是 ]]
}

if ! ask_yes_no '确定卸载 Cockpit Firewall 吗？'; then
    echo '已取消卸载。'
    exit 0
fi

echo '选择“是”会清除插件创建的 nftables 规则。UFW 规则不受影响。'
echo '选择“否”会保留当前内核规则直到下次重启，卸载后不会再自动加载这些规则。'
remove_rules=0
if ask_yes_no '是否清除插件设置的 nftables 规则？'; then
    remove_rules=1
fi

# Restore an unconfirmed UFW or plugin transaction before uninstalling.
"$ctl" rollback

systemctl stop cockpit-geoip-rollback.timer
systemctl disable --now cockpit-geoip-update.timer || true
systemctl stop cockpit-geoip-update.service || true
rm -f /etc/systemd/system/cockpit-geoip-update.service /etc/systemd/system/cockpit-geoip-update.timer

if (( remove_rules )); then
    "$ctl" disable
fi

systemctl disable --now cockpit-geoip.service
rm -f /etc/systemd/system/cockpit-geoip.service
rm -f /etc/systemd/system/cockpit-geoip-rollback.service /etc/systemd/system/cockpit-geoip-rollback.timer
rm -rf /usr/local/share/cockpit/geoip /usr/local/libexec/cockpit-geoip
systemctl daemon-reload

if (( remove_rules )); then
    echo '已卸载，并清除了插件规则。保留 /var/lib/cockpit-geoip 中的数据。'
else
    echo '已卸载并保留当前插件规则。规则将在下次重启时消失。保留 /var/lib/cockpit-geoip 中的数据。'
fi
