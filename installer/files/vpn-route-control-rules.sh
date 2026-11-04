#!/bin/sh
set -eu
. /etc/vpn-route-control/network.conf
STATE=/run/vpn-route-control.endpoint
MODE=$(cat /var/lib/vpn-route-control/tunnel-mode 2>/dev/null || true)
sysctl -w net.ipv4.ip_forward=1 >/dev/null

if [ "$MODE" = direct ]; then
  if [ -f "$STATE" ]; then
    old=$(cat "$STATE")
    if [ -n "$old" ]; then
      ip route del "$old/32" 2>/dev/null || true
      ip rule del pref 100 to "$old" lookup main 2>/dev/null || true
    fi
    rm -f "$STATE"
  fi
  OUT_IF=$WAN_IF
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
  OUT_IF=$VPN_IF
fi

nft delete table ip vrc-ap 2>/dev/null || true
nft add table ip vrc-ap
nft 'add chain ip vrc-ap forward { type filter hook forward priority 0; policy accept; }'
nft add rule ip vrc-ap forward iifname "$AP_IF" oifname "$OUT_IF" accept
nft add rule ip vrc-ap forward iifname "$OUT_IF" oifname "$AP_IF" ct state related,established accept
nft add rule ip vrc-ap forward iifname "$AP_IF" oifname "$AP_IF" accept
nft add rule ip vrc-ap forward iifname "$AP_IF" oifname != "$OUT_IF" drop
nft 'add chain ip vrc-ap postrouting { type nat hook postrouting priority 100; policy accept; }'
nft add rule ip vrc-ap postrouting ip saddr "$AP_NET" oifname "$OUT_IF" masquerade
