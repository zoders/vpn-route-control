#!/bin/sh
set -eu
. /etc/vpn-route-control/network.conf
STATE=/run/vpn-route-control.endpoint
MODE=$(cat /var/lib/vpn-route-control/tunnel-mode 2>/dev/null || true)
if [ -f /usr/local/sbin/vpn-route-control-wan.sh ]; then
  . /usr/local/sbin/vpn-route-control-wan.sh
  select_wan || true
fi
sysctl -w net.ipv4.ip_forward=1 >/dev/null

if [ "$MODE" != xray ]; then
  systemctl stop vpn-route-control-xray.service
fi
if [ "$MODE" = direct ] || [ "$MODE" = xray ]; then
  if [ -f "$STATE" ]; then
    old=$(cat "$STATE")
    if [ -n "$old" ]; then
      ip route del "$old/32" 2>/dev/null || true
      ip rule del pref 100 to "$old" lookup main 2>/dev/null || true
    fi
    rm -f "$STATE"
  fi
  python3 /usr/local/sbin/split_routing.py --table vrc-ap --mode "$MODE" \
    --state /var/lib/vpn-route-control/split.json --ap-if "$AP_IF" \
    --wan-if "$WAN_IF" --vpn-if "$VPN_IF" --ap-net "$AP_NET"
  exit 0
else
  endpoint=$(/usr/local/sbin/vpn-route-control-endpoint.sh)
  gateway=$(ip -4 route show default dev "$WAN_IF" | awk 'NR == 1 { for (i=1;i<=NF;i++) if ($i=="via") { print $(i+1); exit } }')
  [ -n "$gateway" ] || { echo "No IPv4 default gateway on $WAN_IF" >&2; exit 1; }
  if [ -f "$STATE" ]; then
    old=$(cat "$STATE")
    if [ -n "$old" ] && [ "$old" != "$endpoint" ]; then
      ip route del "$old/32" 2>/dev/null || true
      ip rule del pref 100 to "$old" lookup main 2>/dev/null || true
    fi
  fi
  ip route replace "$endpoint/32" via "$gateway" dev "$WAN_IF"
  ip rule del pref 100 to "$endpoint" lookup main 2>/dev/null || true
  ip rule add pref 100 to "$endpoint" lookup main
  printf '%s\n' "$endpoint" > "$STATE"
fi

python3 /usr/local/sbin/split_routing.py --table vrc-ap --mode vpn \
  --state /var/lib/vpn-route-control/split.json --ap-if "$AP_IF" \
  --wan-if "$WAN_IF" --vpn-if "$VPN_IF" --ap-net "$AP_NET"
