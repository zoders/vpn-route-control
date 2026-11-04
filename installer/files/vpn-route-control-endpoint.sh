#!/bin/sh
set -eu
. /etc/vpn-route-control/network.conf

raw=""
if ip link show "$VPN_IF" >/dev/null 2>&1; then
  raw=$(awg show "$VPN_IF" endpoints 2>/dev/null | awk 'NR == 1 && $2 != "" && $2 != "(none)" { print $2; exit }') || true
fi
if [ -z "$raw" ] && [ -r "$AWG_CONF" ]; then
  raw=$(awk -F= '$1 ~ /^[[:space:]]*Endpoint[[:space:]]*$/ { v=$2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); print v; exit }' "$AWG_CONF")
fi
[ -n "$raw" ] || exit 1
case "$raw" in
  \[*) host=${raw#\[}; host=${host%%\]*} ;;
  *) host=${raw%%:*} ;;
esac
[ -n "$host" ] || exit 1
resolved=$(getent ahostsv4 "$host" | awk 'NR == 1 { print $1; exit }')
[ -n "$resolved" ] || { echo "Cannot resolve VPN endpoint: $host" >&2; exit 1; }
printf '%s\n' "$resolved"
