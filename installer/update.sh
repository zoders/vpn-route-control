#!/usr/bin/env bash
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ $EUID -eq 0 ]] || { echo "Run as root with sudo" >&2; exit 1; }
for file in /etc/vpn-route-control/{network,panel}.conf /var/lib/vpn-route-control/tunnel-mode /etc/systemd/system/vpn-route-control-gateway.service; do
  [[ -f $file ]] || { echo "Existing VPN Route Control installation required ($file missing)" >&2; exit 1; }
done
apt-get install -y --no-install-recommends curl ca-certificates unzip
exec 9>/run/vpn-route-control.lock
flock -w 60 9
bash "$HERE/deploy.sh"
systemctl restart vpn-route-control-panel.service
echo "Panel updated. Existing network mode and profiles preserved."
