#!/bin/sh
# Use only the configured primary and the Android tether, never AP or tunnel.
select_wan() {
  for dev in "$WAN_IF" usb0; do
    [ "$(cat "/sys/class/net/$dev/carrier" 2>/dev/null)" = 1 ] || continue
    ip -4 -o addr show dev "$dev" scope global | grep -q ' inet ' || continue
    gw=$(ip -4 route show default dev "$dev" | awk '$1=="default" && $2=="via" && !/linkdown/ {print $3; exit}')
    [ -n "$gw" ] || continue
    WAN_IF=$dev
    WAN_GW=$gw
    return 0
  done
  return 1
}

if [ "${1:-}" = monitor ]; then
  set -eu
  WAN_IF=eth0
  health=orange-pi-vpn-health.service
  if [ -f /etc/vpn-route-control/network.conf ]; then
    . /etc/vpn-route-control/network.conf
    health=vpn-route-control-health.service
  fi
  primary=$WAN_IF
  previous=
  while :; do
    WAN_IF=$primary
    current=
    if select_wan; then
      current="$WAN_IF $WAN_GW"
      if [ "$current" != "$previous" ]; then
        systemctl start "$health" || { sleep 5; continue; }
      fi
    fi
    previous=$current
    sleep 3
  done
fi
