#!/bin/sh
set -eu
. /etc/vpn-route-control/network.conf
ip link set "$AP_IF" up
ip addr replace "$AP_CIDR" dev "$AP_IF"
