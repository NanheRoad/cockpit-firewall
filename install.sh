#!/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
[[ $EUID == 0 ]] || { echo '请使用 sudo bash install.sh'; exit 1; }
command -v python3 >/dev/null
command -v nft >/dev/null || { echo '请先安装 nftables：apt install --no-install-recommends nftables（不要启用默认 nftables.service）'; exit 1; }
command -v cockpit-bridge >/dev/null || { echo '请先安装 Cockpit'; exit 1; }
install -d -m 755 /usr/local/share/cockpit/geoip /usr/local/libexec/cockpit-geoip
install -m 644 ui/* /usr/local/share/cockpit/geoip/
install -m 755 geoipctl.py /usr/local/libexec/cockpit-geoip/
install -m 644 validation.py inspection.py advanced.py extras.py explain.py countries.json /usr/local/libexec/cockpit-geoip/
install -m 644 systemd/* /etc/systemd/system/
systemctl daemon-reload
systemctl enable cockpit-geoip.service
printf '安装完成。重新登录 Cockpit，在工具菜单中打开“高级防火墙管理”。\n'
