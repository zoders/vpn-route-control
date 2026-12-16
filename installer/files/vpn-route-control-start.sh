#!/bin/sh
set -eu
. /etc/vpn-route-control/network.conf
exec 9>/run/vpn-route-control.lock
flock -w 60 9

MODE=$(cat /var/lib/vpn-route-control/tunnel-mode 2>/dev/null || true)
if [ "$MODE" = xray ]; then
  systemctl stop "awg-quick@${VPN_IF}.service"
  /usr/local/sbin/vpn-route-control-rules.sh
  systemctl restart vpn-route-control-xray.service
  systemctl start hostapd.service dnsmasq.service
  exit 0
elif [ "$MODE" = direct ]; then
  systemctl stop "awg-quick@${VPN_IF}.service"
  /usr/local/sbin/vpn-route-control-rules.sh
  systemctl start hostapd.service dnsmasq.service
  exit 0
fi

/usr/local/sbin/vpn-route-control-rules.sh
systemctl restart "awg-quick@${VPN_IF}.service"
/usr/local/sbin/vpn-route-control-rules.sh
systemctl start hostapd.service dnsmasq.service
for _ in $(seq 1 25); do
  latest=$(awg show "$VPN_IF" latest-handshakes 2>/dev/null | awk 'NR == 1 { print $2 }')
  if [ -n "$latest" ] && [ "$latest" -gt 0 ] && ping -I "$VPN_IF" -c 1 -W 3 1.1.1.1 >/dev/null 2>&1; then
    exit 0
  fi
  sleep 1
done
echo "AmneziaWG connectivity check failed" >&2
exit 1
