#!/usr/bin/env bash
set -euo pipefail
umask 077

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
WAN_IF=""
AP_IF=""
AP_CIDR="10.66.66.1/24"
SSID="VPN-Route-Control"
COUNTRY=""
CHANNEL=6
PORT=8080

usage() {
  cat <<'EOF'
Usage: sudo ./install.sh --wan eth0 --ap wlan0 --country RU [options]

Options:
  --ssid NAME          Wi-Fi name (default: VPN-Route-Control)
  --ap-cidr CIDR       AP address, /24 only (default: 10.66.66.1/24)
  --channel NUMBER     2.4 GHz: 1-11; 5 GHz: 36,40,44,48 (default: 6)
  --port NUMBER        Panel port (default: 8080)
  --help               Show this help

The installer prompts for Wi-Fi and panel passwords. It does not need a VPN
config: the gateway starts in direct mode. Add a config in the panel later.
EOF
}

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
info() { printf '%s\n' "$*"; }

while (($#)); do
  case "$1" in
    --wan|--ap|--country|--ssid|--ap-cidr|--channel|--port)
      (($# >= 2)) || die "Missing value for $1"
      case "$1" in
        --wan) WAN_IF=$2 ;; --ap) AP_IF=$2 ;; --country) COUNTRY=$2 ;;
        --ssid) SSID=$2 ;; --ap-cidr) AP_CIDR=$2 ;;
        --channel) CHANNEL=$2 ;; --port) PORT=$2 ;;
      esac
      shift 2 ;;
    --help) usage; exit 0 ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "Run as root with sudo"
[[ -d /run/systemd/system ]] || die "systemd is required"
[[ -r /etc/os-release ]] || die "Linux distribution not detected"
. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in
  *debian*|*ubuntu*|*dietpi*) ;;
  *) die "Only Debian/Ubuntu family systems are supported" ;;
esac
[[ $(dpkg --print-architecture) == arm64 || $(dpkg --print-architecture) == amd64 ]] || die "Only arm64 and amd64 are supported"
for cmd in apt-get dpkg-query ip python3 systemctl; do
  command -v "$cmd" >/dev/null || die "Missing command: $cmd"
done
[[ $WAN_IF =~ ^[a-zA-Z0-9_.-]{1,15}$ && $AP_IF =~ ^[a-zA-Z0-9_.-]{1,15}$ ]] || die "Use valid --wan and --ap interface names"
[[ $WAN_IF != "$AP_IF" ]] || die "WAN and AP must be different interfaces"
ip link show "$WAN_IF" >/dev/null 2>&1 || die "WAN interface $WAN_IF does not exist"
ip link show "$AP_IF" >/dev/null 2>&1 || die "AP interface $AP_IF does not exist"
[[ -d /sys/class/net/$AP_IF/phy80211 || -d /sys/class/net/$AP_IF/wireless ]] || die "$AP_IF is not a wireless interface"
ip -4 route show default dev "$WAN_IF" | grep -q '^default via ' || die "WAN needs a DHCP/static IPv4 default gateway"
[[ -z $(ip -4 route show default dev "$AP_IF") ]] || die "AP interface is currently an internet uplink"
[[ -z $(ip -4 -o addr show dev "$AP_IF" scope global) ]] || die "AP interface already has an IPv4 address"
! systemctl is-active --quiet NetworkManager.service || die "NetworkManager is active; configure the AP interface outside NetworkManager first"
! systemctl is-active --quiet "wpa_supplicant@${AP_IF}.service" || die "Wi-Fi client service is active on the AP interface"
[[ $COUNTRY =~ ^[A-Z]{2}$ ]] || die "Pass a two-letter country code, e.g. --country RU"
[[ $PORT =~ ^[0-9]+$ ]] && ((PORT >= 1024 && PORT <= 65535)) || die "Invalid port"
[[ $CHANNEL =~ ^(1|2|3|4|5|6|7|8|9|10|11|36|40|44|48)$ ]] || die "Unsupported channel"
[[ ${#SSID} -ge 1 && $SSID != *$'\n'* && $SSID != *$'\r'* ]] || die "SSID must be on one line"
[[ $(printf '%s' "$SSID" | wc -c) -le 32 ]] || die "SSID must be 32 bytes or less"
[[ ! -e /etc/vpn-route-control/panel.conf ]] || die "Panel already installed; refusing to overwrite its data"
[[ ! -s /etc/hostapd/hostapd.conf ]] || die "Existing hostapd configuration found; refusing to overwrite it"
[[ ! -e /etc/dnsmasq.d/vpn-route-control.conf ]] || die "Existing dnsmasq configuration found"
[[ ! -e /etc/amnezia/amneziawg/awg0.conf ]] || die "Existing awg0 config found; refusing to overwrite it"
[[ ! -e /etc/systemd/system/vpn-route-control-gateway.service ]] || die "Gateway service already installed"
! systemctl is-active --quiet hostapd.service || die "Existing hostapd service is active"
! systemctl is-active --quiet dnsmasq.service || die "Existing dnsmasq service is active"
if command -v ss >/dev/null && ss -ltn "( sport = :$PORT )" | grep -q LISTEN; then die "Panel port $PORT is already in use"; fi

installed_version() {
  dpkg-query -W -f='${db:Status-Abbrev}\t${Version}\n' "$1" 2>/dev/null | awk '$1=="ii" {print $2; exit}' || true
}
AWG_INSTALLED=0
for package in amneziawg amneziawg-tools amneziawg-dkms; do
  if [[ -n $(installed_version "$package") ]]; then AWG_INSTALLED=1; fi
done
if ((AWG_INSTALLED == 0)) && command -v awg >/dev/null; then
  die "AmneziaWG tools exist outside APT; remove or package them before installing"
fi

AP_VARS=$(python3 - "$AP_CIDR" <<'PY'
import ipaddress, sys
try:
    iface=ipaddress.ip_interface(sys.argv[1]); net=iface.network
    if iface.version != 4 or net.prefixlen != 24 or int(iface.ip) != int(net.network_address)+1:
        raise ValueError('AP CIDR must be the .1 address of a /24 network')
    for key, value in [('AP_IP', iface.ip), ('AP_NET', net),
                       ('DHCP_START', net.network_address+20),
                       ('DHCP_END', net.network_address+200)]:
        print(f'{key}={value}')
except ValueError as exc:
    sys.exit(str(exc))
PY
) || die "Invalid AP CIDR"
eval "$AP_VARS"
ip -4 route show dev "$WAN_IF" | python3 -c 'import ipaddress,sys; ap=ipaddress.ip_network(sys.argv[1]); lines=sys.stdin.read().splitlines(); routes=[]
for line in lines:
 try: routes.append(ipaddress.ip_network(line.split()[0], strict=False))
 except (ValueError,IndexError): pass
if any(ap.overlaps(route) and route.prefixlen != 0 for route in routes): sys.exit("AP subnet overlaps a WAN route")' "$AP_NET" || die "AP subnet overlaps the WAN network"

read_secret() {
  local label=$1 target=$2 value
  [[ -r /dev/tty ]] || die "An interactive terminal is required for passwords"
  read -r -s -p "$label: " value </dev/tty
  printf '\n' >/dev/tty
  printf -v "$target" '%s' "$value"
}
read_secret 'Wi-Fi password (8-63 characters)' WIFI_PASSWORD
[[ ${#WIFI_PASSWORD} -ge 8 && ${#WIFI_PASSWORD} -le 63 && $WIFI_PASSWORD != *$'\n'* && $WIFI_PASSWORD != *$'\r'* && $WIFI_PASSWORD != *'#'* ]] || die "Invalid Wi-Fi password"
read_secret 'Panel password (12+ characters)' PANEL_PASSWORD
[[ ${#PANEL_PASSWORD} -ge 12 ]] || die "Panel password is too short"

info "Installing gateway dependencies. This can take several minutes..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y hostapd dnsmasq nftables iproute2 iw curl gnupg dirmngr
iw dev "$AP_IF" info >/dev/null 2>&1 || die "$AP_IF is not a wireless interface"
AP_PHY=$(iw dev "$AP_IF" info | awk '$1=="wiphy" {print "phy"$2; exit}')
[[ -n $AP_PHY ]] || die "Could not identify the Wi-Fi radio for $AP_IF"
IW_MODES=$(iw phy "$AP_PHY" info)
grep -Eq '^[[:space:]]+\* AP$' <<<"$IW_MODES" || die "No Wi-Fi AP mode reported by the driver"
AMNEZIA_SOURCE=""
for source in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
  if [[ -f $source ]] && grep -q 'ppa.launchpadcontent.net/amnezia/ppa/ubuntu' "$source"; then
    AMNEZIA_SOURCE=$source
    break
  fi
done
if [[ -z $AMNEZIA_SOURCE ]]; then
  KEY_TMP=$(mktemp -d)
  trap 'rm -rf "$KEY_TMP"' EXIT
  GNUPGHOME=$KEY_TMP gpg --batch --keyserver hkps://keyserver.ubuntu.com --recv-keys 4166F2C257290828
  KEY_FPR=$(GNUPGHOME=$KEY_TMP gpg --with-colons --list-keys | awk -F: '$1=="fpr" {print $10; exit}')
  [[ $KEY_FPR == 75C9DD72C799870E310542E24166F2C257290828 ]] || die "Amnezia PPA key fingerprint mismatch"
  GNUPGHOME=$KEY_TMP gpg --batch --export "$KEY_FPR" > /usr/share/keyrings/vpn-route-control-amnezia.gpg
  chmod 644 /usr/share/keyrings/vpn-route-control-amnezia.gpg
  AMNEZIA_SOURCE=/etc/apt/sources.list.d/vpn-route-control-amnezia.list
  printf '%s\n' 'deb [signed-by=/usr/share/keyrings/vpn-route-control-amnezia.gpg] https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu focal main' 'deb-src [signed-by=/usr/share/keyrings/vpn-route-control-amnezia.gpg] https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu focal main' > "$AMNEZIA_SOURCE"
fi
apt-get update
if ((AWG_INSTALLED == 0)); then
  info "AmneziaWG is not installed; installing it now."
  apt-get install -y dkms build-essential "linux-headers-$(uname -r)" amneziawg
else
  info "AmneziaWG is already installed:"
  AWG_UPDATES=()
  for package in amneziawg amneziawg-tools amneziawg-dkms; do
    current=$(installed_version "$package")
    [[ -n $current ]] || continue
    candidate=$(apt-cache policy "$package" | awk '$1=="Candidate:" {print $2; exit}')
    printf '  %s: %s (available: %s)\n' "$package" "$current" "${candidate:-(none)}"
    if [[ -n $candidate && $candidate != '(none)' ]] && dpkg --compare-versions "$candidate" gt "$current"; then
      AWG_UPDATES+=("$package")
    fi
  done
  if ((${#AWG_UPDATES[@]})); then
    [[ -r /dev/tty ]] || die "An interactive terminal is required to choose whether to update AmneziaWG"
    read -r -p 'Update the existing AmneziaWG packages now? [y/N] ' answer </dev/tty
    case "$answer" in
      y|Y|yes|YES)
        apt-get install -y dkms build-essential "linux-headers-$(uname -r)"
        apt-get install -y --only-upgrade "${AWG_UPDATES[@]}"
        ;;
      *) info "Keeping the installed AmneziaWG versions." ;;
    esac
  else
    info "Installed AmneziaWG packages are up to date."
  fi
fi
modprobe amneziawg || die "AmneziaWG kernel module did not load; check DKMS and kernel headers"
command -v awg >/dev/null && command -v awg-quick >/dev/null || die "AmneziaWG tools are missing"

install -d -m 700 /etc/vpn-route-control /var/lib/vpn-route-control /var/lib/vpn-route-control/configs
install -d -m 755 /usr/local/share/vpn-route-control /etc/amnezia/amneziawg
install -m 755 "$HERE/files/panel.py" /usr/local/sbin/vpn-route-control-panel.py
install -m 644 "$HERE/files/split_routing.py" /usr/local/sbin/split_routing.py
for name in endpoint rules start health address; do
  install -m 755 "$HERE/files/vpn-route-control-${name}.sh" "/usr/local/sbin/vpn-route-control-${name}.sh"
done
for name in index.html app.css app.js; do
  install -m 644 "$HERE/files/$name" "/usr/local/share/vpn-route-control/$name"
done

cat > /etc/vpn-route-control/network.conf <<EOF
WAN_IF=$WAN_IF
AP_IF=$AP_IF
AP_CIDR=$AP_CIDR
AP_NET=$AP_NET
VPN_IF=awg0
AWG_CONF=/etc/amnezia/amneziawg/awg0.conf
EOF
chmod 600 /etc/vpn-route-control/network.conf
printf 'direct\n' > /var/lib/vpn-route-control/tunnel-mode
chmod 600 /var/lib/vpn-route-control/tunnel-mode

PANEL_SALT=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
PANEL_HASH=$(printf '%s' "$PANEL_PASSWORD" | python3 -c 'import hashlib,sys; s=bytes.fromhex(sys.argv[1]); print(hashlib.pbkdf2_hmac("sha256",sys.stdin.buffer.read(),s,200000).hex())' "$PANEL_SALT")
SESSION_SECRET=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
unset PANEL_PASSWORD
cat > /etc/vpn-route-control/panel.conf <<EOF
bind_if=$WAN_IF,$AP_IF
port=$PORT
session_ttl=43200
session_secret=$SESSION_SECRET
password_iters=200000
password_salt=$PANEL_SALT
password_hash=$PANEL_HASH
awg_conf=/etc/amnezia/amneziawg/awg0.conf
history_dir=/var/lib/vpn-route-control/configs
static_dir=/usr/local/share/vpn-route-control
vpn_if=awg0
wan_if=$WAN_IF
ap_if=$AP_IF
amnezia_source=$AMNEZIA_SOURCE
EOF
chmod 600 /etc/vpn-route-control/panel.conf

if ((CHANNEL <= 11)); then HW_MODE=g; else HW_MODE=a; fi
cat > /etc/hostapd/hostapd.conf <<EOF
country_code=$COUNTRY
interface=$AP_IF
driver=nl80211
ctrl_interface=/run/hostapd
ssid=$SSID
hw_mode=$HW_MODE
channel=$CHANNEL
ieee80211d=1
ieee80211n=1
wmm_enabled=1
auth_algs=1
wpa=2
wpa_passphrase=$WIFI_PASSWORD
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
ap_isolate=0
EOF
chmod 600 /etc/hostapd/hostapd.conf
unset WIFI_PASSWORD
if [[ -f /etc/default/hostapd ]]; then
  if grep -Eq '^#?DAEMON_CONF=' /etc/default/hostapd; then
    sed -i -E 's@^#?DAEMON_CONF=.*@DAEMON_CONF="/etc/hostapd/hostapd.conf"@' /etc/default/hostapd
  else
    printf 'DAEMON_CONF="/etc/hostapd/hostapd.conf"\n' >> /etc/default/hostapd
  fi
fi

cat > /etc/dnsmasq.d/vpn-route-control.conf <<EOF
interface=$AP_IF
interface=lo
bind-dynamic
dhcp-authoritative
domain-needed
bogus-priv
no-resolv
filter-AAAA
listen-address=127.0.0.1,$AP_IP
dhcp-range=$DHCP_START,$DHCP_END,255.255.255.0,12h
dhcp-option=option:router,$AP_IP
dhcp-option=option:dns-server,$AP_IP
server=1.1.1.1
server=1.0.0.1
EOF
printf 'net.ipv4.ip_forward=1\n' > /etc/sysctl.d/90-vpn-route-control.conf
sysctl -p /etc/sysctl.d/90-vpn-route-control.conf >/dev/null

for unit in vpn-route-control-gateway.service vpn-route-control-panel.service vpn-route-control-health.service vpn-route-control-health.timer; do
  install -m 644 "$HERE/files/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl unmask hostapd.service || true
systemctl disable hostapd.service dnsmasq.service >/dev/null 2>&1 || true
systemctl stop hostapd.service dnsmasq.service >/dev/null 2>&1 || true
if ! systemctl enable --now vpn-route-control-gateway.service vpn-route-control-panel.service vpn-route-control-health.timer; then
  systemctl status vpn-route-control-gateway.service vpn-route-control-panel.service --no-pager >&2 || true
  die "Services did not start; inspect the status above and journalctl -b"
fi
systemctl is-active --quiet vpn-route-control-gateway.service || die "Gateway did not start"
systemctl is-active --quiet vpn-route-control-panel.service || die "Panel did not start"
systemctl is-active --quiet hostapd.service || die "Wi-Fi AP did not start; check channel/driver support"
systemctl is-active --quiet dnsmasq.service || die "DHCP/DNS did not start"
[[ $(cat /var/lib/vpn-route-control/tunnel-mode) == direct ]] || die "Unexpected tunnel mode"
[[ ! -e /etc/amnezia/amneziawg/awg0.conf ]] || die "Unexpected VPN config present"
WAN_ADDR=$(ip -4 -o addr show dev "$WAN_IF" scope global | awk 'NR == 1 {split($4,a,"/");print a[1]}')
info "Installed. Wi-Fi: $SSID. Panel: http://$AP_IP:$PORT and http://$WAN_ADDR:$PORT"
info "Direct internet is active. Add an AmneziaWG config in the panel to enable VPN."
