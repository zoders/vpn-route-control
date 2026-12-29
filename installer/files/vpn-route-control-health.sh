#!/bin/sh
set -eu
. /etc/vpn-route-control/network.conf
exec 9>/run/vpn-route-control.lock
flock -n 9 || exit 0

if [ -f /usr/local/sbin/vpn-route-control-wan.sh ]; then
  . /usr/local/sbin/vpn-route-control-wan.sh
  select_wan || exit 0
fi
if [ "$(cat /sys/class/net/${WAN_IF}/carrier 2>/dev/null || true)" != 1 ]; then
  exit 0
fi
ip -4 addr show dev "$AP_IF" | grep -q "inet ${AP_CIDR}" || /usr/local/sbin/vpn-route-control-address.sh
MODE=$(cat /var/lib/vpn-route-control/tunnel-mode 2>/dev/null || true)
if [ "$MODE" != xray ] && systemctl is-active --quiet vpn-route-control-xray.service; then
  systemctl stop vpn-route-control-xray.service
fi
if [ "$MODE" = xray ]; then
  systemctl stop "awg-quick@${VPN_IF}.service"
  if ! nft list chain ip vrc-ap prerouting 2>/dev/null | grep -q tproxy ||
     ! ip -4 rule show | grep -q "iif ${AP_IF}.*lookup 20500" ||
     ! ip -4 route show table 20500 | grep -q "local default"; then
    /usr/local/sbin/vpn-route-control-rules.sh
  fi
  systemctl is-active --quiet vpn-route-control-xray.service || systemctl restart vpn-route-control-xray.service
elif [ "$MODE" = direct ]; then
  if systemctl is-active --quiet "awg-quick@${VPN_IF}.service"; then
    systemctl stop "awg-quick@${VPN_IF}.service"
  fi
  nft list chain ip vrc-ap postrouting 2>/dev/null | grep -q "oifname \"${WAN_IF}\" masquerade" || /usr/local/sbin/vpn-route-control-rules.sh
else
  endpoint=$(/usr/local/sbin/vpn-route-control-endpoint.sh)
  route=$(ip route get "$endpoint" 2>/dev/null || true)
  case "$route" in
    *"dev ${WAN_IF}"*)
      if [ -n "${WAN_GW:-}" ]; then
        case "$route" in
          *"via $WAN_GW "*) ;;
          *) /usr/local/sbin/vpn-route-control-rules.sh ;;
        esac
      fi ;;
    *) /usr/local/sbin/vpn-route-control-rules.sh ;;
  esac
  restart=0
  if ! systemctl is-active --quiet "awg-quick@${VPN_IF}.service"; then
    restart=1
  else
    latest=$(awg show "$VPN_IF" latest-handshakes 2>/dev/null | awk 'NR == 1 { print $2 }')
    now=$(date +%s)
    if [ -z "$latest" ] || [ "$latest" -eq 0 ] || [ $((now - latest)) -gt 180 ]; then restart=1; fi
  fi
  if [ "$restart" -eq 0 ] && ! ping -I "$VPN_IF" -c 1 -W 3 1.1.1.1 >/dev/null 2>&1; then restart=1; fi
  if [ "$restart" -eq 1 ]; then
    /usr/local/sbin/vpn-route-control-rules.sh
    systemctl restart "awg-quick@${VPN_IF}.service"
    /usr/local/sbin/vpn-route-control-rules.sh
  fi
fi

systemctl is-active --quiet hostapd.service || systemctl restart hostapd.service
systemctl is-active --quiet dnsmasq.service || systemctl restart dnsmasq.service
