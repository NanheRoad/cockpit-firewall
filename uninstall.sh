#!/bin/bash
set -euo pipefail
[[ $EUID == 0 ]] || exit 1
/usr/local/libexec/cockpit-geoip/geoipctl.py rollback
systemctl stop cockpit-geoip-rollback.timer
systemctl disable --now cockpit-geoip-update.timer || true
systemctl stop cockpit-geoip-update.service || true
rm -f /etc/systemd/system/cockpit-geoip-update.{service,timer}
/usr/local/libexec/cockpit-geoip/geoipctl.py disable
systemctl disable --now cockpit-geoip.service
rm -f /etc/systemd/system/cockpit-geoip.service /etc/systemd/system/cockpit-geoip-rollback.{service,timer}
rm -rf /usr/local/share/cockpit/geoip /usr/local/libexec/cockpit-geoip
systemctl daemon-reload
echo '已卸载；保留 /var/lib/cockpit-geoip 目录。'
