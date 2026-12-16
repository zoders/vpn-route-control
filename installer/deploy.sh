#!/usr/bin/env bash
# Shared code and unit installation. Leave network configuration and user data intact.
set -euo pipefail
umask 077
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
(
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  case "$(dpkg --print-architecture)" in
    arm64) arch=arm64-v8a; sha=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
    amd64) arch=64; sha=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
    *) echo "Unsupported CPU" >&2; exit 1 ;;
  esac
  cd "$work"
  curl -fsSL --retry 3 "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-$arch.zip" -o core.zip
  echo "$sha  core.zip" | sha256sum -c -
  unzip -q core.zip xray geoip.dat geosite.dat LICENSE
  install -m 755 xray /usr/local/bin/vrc-xray
  install -d -m 755 /usr/local/share/vpn-route-control/xray
  install -m 644 geoip.dat geosite.dat LICENSE /usr/local/share/vpn-route-control/xray/
)
install -m 644 "$HERE/files/route_guard.py" /usr/local/sbin/route_guard.py
install -m 644 "$HERE/files/xray_client.py" /usr/local/sbin/xray_client.py
install -m 755 "$HERE/files/panel.py" /usr/local/sbin/vpn-route-control-panel.py
install -m 644 "$HERE/files/split_routing.py" /usr/local/sbin/split_routing.py
for name in endpoint rules start health address; do
  install -m 755 "$HERE/files/vpn-route-control-${name}.sh" "/usr/local/sbin/vpn-route-control-${name}.sh"
done
for name in index.html app.css app.js; do
  install -m 644 "$HERE/files/$name" "/usr/local/share/vpn-route-control/$name"
done

for unit in vpn-route-control-xray.service vpn-route-control-gateway.service vpn-route-control-panel.service vpn-route-control-health.service vpn-route-control-health.timer; do
  install -m 644 "$HERE/files/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
