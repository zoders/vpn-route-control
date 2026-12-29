#!/bin/sh
# Run as root. No interfaces or routes outside the temporary namespace change.
set -eu
cd "$(dirname "$0")"
exec unshare -nm sh -eu <<'TEST'
mount -t sysfs sysfs /sys
. ../files/vpn-route-control-wan.sh
check() {
  WAN_IF=eth0
  select_wan
  echo "selected $WAN_IF via $WAN_GW"
  test "$WAN_IF" = "$1"
  ip -4 route get 203.0.113.1 | grep -F "via $WAN_GW dev $1"
}
ip link add eth0 type veth peer name link0
ip link add usb0 type dummy
ip link set eth0 up
ip link set link0 up
ip addr add 192.0.2.2/24 dev eth0
ip route add default via 192.0.2.1 dev eth0
sysctl -qw net.ipv4.conf.eth0.ignore_routes_with_linkdown=1
check eth0
ip link set usb0 up
ip addr add 198.51.100.2/24 dev usb0
ip route add default via 198.51.100.1 dev usb0 metric 900
check eth0
ip link set link0 down
check usb0
ip link set link0 up
check eth0
ip route del default dev eth0
check usb0
ip link del usb0
WAN_IF=eth0
if select_wan; then exit 1; fi
TEST
