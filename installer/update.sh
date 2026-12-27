#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ $EUID -eq 0 ]] || { echo "Run as root with sudo" >&2; exit 1; }
# Original Orange Pi installations use the same panel with different system paths.
if [[ ! -e /etc/vpn-route-control/panel.conf && -f /etc/orange-pi-ui.conf ]]; then
  for file in /usr/local/sbin/{orange-pi-ui.py,orange-pi-ap-rules.sh,route_guard.py,split_routing.py} \
      /var/lib/orange-pi-vpn/tunnel-mode /usr/local/bin/vrc-xray /etc/systemd/system/orange-pi-ui.service; do
    [[ -f $file ]] || { echo "Incomplete Orange Pi installation ($file missing)" >&2; exit 1; }
  done
  grep -qx 'static_dir=/usr/local/share/orange-pi-ui' /etc/orange-pi-ui.conf
  exec 9>/run/orange-pi-vpn.lock
  flock -w 60 9
  install -m 644 "$HERE"/files/xray_*.py /usr/local/sbin/
  install -m 755 "$HERE/files/panel.py" /usr/local/sbin/orange-pi-ui.py
  install -m 644 "$HERE"/files/{index.html,app.css,app.js} /usr/local/share/orange-pi-ui/
  systemctl restart orange-pi-ui.service
  echo "Orange Pi panel updated. Existing core and network services preserved."
  exit 0
fi
for file in /etc/vpn-route-control/{network,panel}.conf /var/lib/vpn-route-control/tunnel-mode /etc/systemd/system/vpn-route-control-gateway.service; do
  [[ -f $file ]] || { echo "Existing VPN Route Control installation required ($file missing)" >&2; exit 1; }
done
apt-get install -y --no-install-recommends curl ca-certificates unzip
exec 9>/run/vpn-route-control.lock
flock -w 60 9
bash "$HERE/deploy.sh"
systemctl restart vpn-route-control-panel.service
echo "Panel updated. Existing network mode and profiles preserved."
