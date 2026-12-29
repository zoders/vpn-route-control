#!/bin/bash
# Optional Debian ifupdown integration, including the original DietPi gateway.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
cd "$(dirname "$0")"
primary=eth0
if [[ -f /etc/vpn-route-control/network.conf ]]; then
  source /etc/vpn-route-control/network.conf
  primary=$WAN_IF
  health=vpn-route-control-health
  rules=vpn-route-control-rules
else
  health=orange-pi-vpn-health
  rules=orange-pi-ap-rules
fi
[[ $primary != usb0 && -d /sys/class/net/$primary ]]
for name in "$health" "$rules"; do
  [[ -f /usr/local/sbin/$name.sh ]] || { echo "Missing gateway script: $name" >&2; exit 1; }
done
command -v dhclient >/dev/null
command -v ifquery >/dev/null
conf=/etc/network/interfaces.d/vrc-usb
if [[ ! -e $conf ]] && ifquery usb0 &>/dev/null; then
  echo 'usb0 is already managed by ifupdown' >&2
  exit 1
fi
if [[ ! -e $conf ]]; then
  cat > "$conf" <<'NET'
allow-hotplug usb0
iface usb0 inet dhcp
    metric 900
NET
fi
ifquery --allow hotplug -l usb0 | grep -qx usb0 || { echo 'Check interfaces.d inclusion' >&2; exit 1; }
install -m755 files/vpn-route-control-wan.sh /usr/local/sbin/
install -m644 files/vpn-route-control-wan.service /etc/systemd/system/
# Ignore a stale DHCP default on a disconnected Ethernet port.
key="net.ipv4.conf.$primary.ignore_routes_with_linkdown"
echo "$key = 1" > /etc/sysctl.d/98-vrc-wan.conf
sysctl -w "$key=1"
for script in "$rules" "$health"; do
  path=/usr/local/sbin/$script.sh
  if ! grep -q '^ *\. /usr/local/sbin/vpn-route-control-wan.sh' "$path"; then
    grep -q '^sysctl -w net.ipv4.ip_forward\|^flock -n 9' "$path"
    cp -an "$path" "$path.pre-usb"
    if [[ $script == "$rules" ]]; then
      sed -i '/^sysctl -w net.ipv4.ip_forward/i . /usr/local/sbin/vpn-route-control-wan.sh\nselect_wan || true' "$path"
    else
      sed -i '/^flock -n 9/a . /usr/local/sbin/vpn-route-control-wan.sh\nselect_wan || exit 0' "$path"
    fi
    grep -q '^ *\. /usr/local/sbin/vpn-route-control-wan.sh' "$path"
  fi
  if [[ $script == orange-pi-vpn-health ]]; then
    sed -i 's/\*"dev ${WAN_IF}"\*)/\*"via ${WAN_GW} dev ${WAN_IF}"*)/' "$path"
  fi
  sh -n "$path"
done
systemctl daemon-reload
systemctl enable vpn-route-control-wan.service
systemctl restart vpn-route-control-wan.service
if [[ -e /sys/class/net/usb0 ]]; then systemctl start ifup@usb0; fi
