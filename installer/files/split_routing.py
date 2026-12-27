"""IPv4 split-tunnel lists and gateway routing rules for VPN Route Control."""

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen


SOURCE_URL = "https://iplist.opencck.org/?format=amnezia&data=cidr4"
MAX_SOURCE_BYTES = 2_000_000
MAX_PREFIXES = 10_000
MARK = "0x40000000"
VPN_TABLE = "20500"
MARK_RULE_PRIORITY = "90"
DIRECT_RULE_PRIORITY = "91"


def empty_state():
    return {
        "enabled": False,
        "route_mode": "vpn_only",
        "source": "",
        "updated_at": "",
        "entries": 0,
        "prefixes": [],
    }


def load_state(path):
    try:
        state = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return empty_state()
    if not isinstance(state, dict):
        raise ValueError("Повреждены настройки раздельного туннелирования")
    result = empty_state()
    result.update(state)
    if result["route_mode"] not in ("vpn_only", "bypass"):
        raise ValueError("Неизвестный режим раздельного туннелирования")
    if not isinstance(result["enabled"], bool) or not isinstance(result["prefixes"], list):
        raise ValueError("Повреждены настройки раздельного туннелирования")
    if len(result["prefixes"]) > MAX_PREFIXES:
        raise ValueError("Список адресов слишком велик")
    for prefix in result["prefixes"]:
        if not isinstance(prefix, str) or str(ipaddress.IPv4Network(prefix, strict=True)) != prefix:
            raise ValueError("Некорректный адрес в сохранённом списке")
    return result


def save_state(path, state):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".split-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            json.dump(state, handle, ensure_ascii=False, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def summarize(state, tunnel_mode="vpn"):
    return {
        "enabled": state["enabled"],
        "route_mode": state["route_mode"],
        "active": state["enabled"] and tunnel_mode == "vpn" and bool(state["prefixes"]),
        "source": state["source"],
        "updated_at": state["updated_at"],
        "entries": state["entries"],
        "prefix_count": len(state["prefixes"]),
        "sample": state["prefixes"][:12],
    }


def parse_list(raw, source="file"):
    if isinstance(raw, bytes):
        if len(raw) > MAX_SOURCE_BYTES:
            raise ValueError("JSON-файл слишком большой")
        raw = raw.decode("utf-8-sig")
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError("JSON-файл слишком большой")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Некорректный JSON") from exc
    candidates = []
    entries = 0
    if isinstance(payload, list):
        for item in payload:
            if not isinstance(item, dict):
                continue
            entries += 1
            values = item.get("ips") or []
            if not isinstance(values, list):
                values = []
            values = [item.get("hostname"), item.get("ip"), *values]
            candidates.extend(value for value in values if isinstance(value, str))
    elif isinstance(payload, dict):
        # Older iplist exports map a domain name to an array of addresses.
        for hostname, addresses in payload.items():
            entries += 1
            candidates.append(hostname)
            if isinstance(addresses, list):
                candidates.extend(value for value in addresses if isinstance(value, str))
            elif isinstance(addresses, str):
                candidates.append(addresses)
    else:
        raise ValueError("Ожидался список адресов Amnezia в JSON")
    if entries > 20_000:
        raise ValueError("Слишком много записей в JSON")
    networks = set()
    for value in candidates:
        try:
            network = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError:
            continue
        if network.version == 4 and network.prefixlen > 0:
            networks.add(network)
    if not networks:
        raise ValueError("В JSON нет IPv4-адресов или подсетей")
    collapsed = [str(item) for item in ipaddress.collapse_addresses(networks)]
    if len(collapsed) > MAX_PREFIXES:
        raise ValueError("Слишком много IPv4-подсетей")
    return {
        "source": source,
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "entries": entries,
        "prefixes": collapsed,
    }


def fetch_source():
    request = Request(SOURCE_URL, headers={"User-Agent": "VPN-Route-Control/1.0"})
    with urlopen(request, timeout=25) as response:
        raw = response.read(MAX_SOURCE_BYTES + 1)
    return parse_list(raw, "iplist.opencck.org")


def _nft_quote(value):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", value):
        raise ValueError("Некорректное имя сетевого интерфейса")
    return json.dumps(value)


def nft_script(table, mode, state, ap_if, wan_if, vpn_if, ap_net, existing=False):
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,20}", table):
        raise ValueError("Некорректное имя таблицы nftables")
    ap, wan, vpn = map(_nft_quote, (ap_if, wan_if, vpn_if))
    subnet = str(ipaddress.IPv4Network(ap_net, strict=True))
    split = mode == "vpn" and state["enabled"] and bool(state["prefixes"])
    lines = []
    if existing:
        lines.append(f"delete table ip {table}")
    lines.append(f"add table ip {table}")
    if mode == "xray":
        pre = f"add rule ip {table} prerouting iifname {ap}"
        lines += [
            f"add chain ip {table} prerouting {{ type filter hook prerouting priority mangle; policy accept; }}",
            f"{pre} udp dport 67 return",
            f"{pre} ip daddr 224.0.0.0/4 return",
            f"{pre} ip daddr 255.255.255.255 return",
            # Reverse NAT restores the gateway's source port 53 on DNS replies.
            f"add chain ip {table} dns {{ type nat hook prerouting priority dstnat; policy accept; }}",
            f"add rule ip {table} dns iifname {ap} ip saddr {subnet} meta l4proto {{ tcp, udp }} "
            f"th dport 53 fib daddr type local counter redirect to :12346",
            f"add chain ip {table} input {{ type filter hook input priority filter; policy accept; }}",
            f"add rule ip {table} input ip daddr {subnet} iifname != {ap} meta l4proto {{ tcp, udp }} th dport 12346 drop",
            f"{pre} fib daddr type local return",
            f"{pre} ip saddr {subnet} meta l4proto {{ tcp, udp }} "
            f"tproxy to 127.0.0.1:12345 meta mark set {MARK} accept",
            f"add chain ip {table} forward {{ type filter hook forward priority 0; policy accept; }}",
            f"add rule ip {table} forward iifname {ap} drop",
        ]
        return "\n".join(lines) + "\n"
    if split:
        lines.append(f"add set ip {table} targets {{ type ipv4_addr; flags interval; auto-merge; }}")
        for offset in range(0, len(state["prefixes"]), 200):
            values = ", ".join(state["prefixes"][offset:offset + 200])
            lines.append(f"add element ip {table} targets {{ {values} }}")
        lines.append(f"add chain ip {table} prerouting {{ type filter hook prerouting priority mangle; policy accept; }}")
        lines.append(f"add rule ip {table} prerouting iifname {ap} ip daddr @targets meta mark set {MARK}")
    lines.append(f"add chain ip {table} forward {{ type filter hook forward priority 0; policy accept; }}")
    if mode == "direct":
        lines += [
            f"add rule ip {table} forward iifname {ap} oifname {wan} accept",
            f"add rule ip {table} forward iifname {wan} oifname {ap} ct state related,established accept",
            f"add rule ip {table} forward iifname {ap} oifname {ap} accept",
            f"add rule ip {table} forward iifname {ap} oifname != {wan} drop",
        ]
        out_interfaces = (wan,)
    elif split:
        selected_if, other_if = (vpn, wan) if state["route_mode"] == "vpn_only" else (wan, vpn)
        lines += [
            f"add rule ip {table} forward iifname {ap} ip daddr @targets oifname {selected_if} accept",
            f"add rule ip {table} forward iifname {ap} ip daddr @targets drop",
            f"add rule ip {table} forward iifname {ap} oifname {other_if} accept",
            f"add rule ip {table} forward iifname {ap} oifname {ap} accept",
            f"add rule ip {table} forward iifname {ap} drop",
            f"add rule ip {table} forward iifname {wan} oifname {ap} ct state related,established accept",
            f"add rule ip {table} forward iifname {vpn} oifname {ap} ct state related,established accept",
        ]
        out_interfaces = (wan, vpn)
    else:
        # Keep the existing full-VPN forwarding behaviour when split mode is off.
        lines += [
            f"add rule ip {table} forward iifname {ap} oifname {vpn} accept",
            f"add rule ip {table} forward iifname {vpn} oifname {ap} ct state related,established accept",
            f"add rule ip {table} forward iifname {ap} oifname {ap} accept",
        ]
        out_interfaces = (vpn,)
    lines.append(f"add chain ip {table} postrouting {{ type nat hook postrouting priority 100; policy accept; }}")
    for out_if in out_interfaces:
        lines.append(f"add rule ip {table} postrouting ip saddr {subnet} oifname {out_if} masquerade")
    return "\n".join(lines) + "\n"


def _run(*args, input_text=None, check=True):
    return subprocess.run(args, input=input_text, text=True, capture_output=True, check=check, timeout=45)


def _owned_rules(ap_if):
    output = _run("ip", "-4", "rule", "show").stdout
    found = {}
    for line in output.splitlines():
        match = re.match(r"\s*(90|91):\s*(.*)", line)
        if match:
            found[match.group(1)] = match.group(2)
    for priority, description in found.items():
        if priority == MARK_RULE_PRIORITY:
            if f"iif {ap_if}" not in description or "fwmark 0x40000000/0x40000000" not in description:
                raise RuntimeError("Приоритет 90 уже занят другим правилом маршрутизации")
        elif f"iif {ap_if}" not in description or "lookup main" not in description:
            raise RuntimeError("Приоритет 91 уже занят другим правилом маршрутизации")
    return found


def apply_rules(table, mode, state_path, ap_if, wan_if, vpn_if, ap_net):
    if mode not in ("vpn", "direct", "xray"):
        raise ValueError("Некорректный режим туннеля")
    state = load_state(state_path)
    split = mode == "vpn" and state["enabled"] and bool(state["prefixes"])
    owned = _owned_rules(ap_if)
    if split and state["route_mode"] == "vpn_only":
        if _run("ip", "link", "show", "dev", vpn_if, check=False).returncode == 0:
            _run("ip", "-4", "route", "replace", "default", "dev", vpn_if, "table", VPN_TABLE)
        else:
            _run("ip", "-4", "route", "flush", "table", VPN_TABLE, check=False)
    exists = _run("nft", "list", "table", "ip", table, check=False).returncode == 0
    script = nft_script(table, mode, state, ap_if, wan_if, vpn_if, ap_net, exists)
    if not split:
        for priority in (MARK_RULE_PRIORITY, DIRECT_RULE_PRIORITY):
            if priority in owned:
                _run("ip", "-4", "rule", "del", "pref", priority)
    _run("nft", "-f", "-", input_text=script)
    if mode == "xray":
        _run("ip", "-4", "route", "replace", "local", "default", "dev", "lo", "table", VPN_TABLE)
        _run("ip", "-4", "rule", "add", "pref", MARK_RULE_PRIORITY, "iif", ap_if,
             "fwmark", f"{MARK}/{MARK}", "lookup", VPN_TABLE)
    elif split:
        for priority in (MARK_RULE_PRIORITY, DIRECT_RULE_PRIORITY):
            if priority in owned:
                _run("ip", "-4", "rule", "del", "pref", priority)
        target = VPN_TABLE if state["route_mode"] == "vpn_only" else "main"
        _run("ip", "-4", "rule", "add", "pref", MARK_RULE_PRIORITY, "iif", ap_if, "fwmark", f"{MARK}/{MARK}", "lookup", target)
        if state["route_mode"] == "vpn_only":
            _run("ip", "-4", "rule", "add", "pref", DIRECT_RULE_PRIORITY, "iif", ap_if, "lookup", "main")
    else:
        _run("ip", "-4", "route", "flush", "table", VPN_TABLE, check=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--table", required=True)
    parser.add_argument("--mode", choices=("vpn", "direct", "xray"), required=True)
    parser.add_argument("--state", required=True)
    parser.add_argument("--ap-if", required=True)
    parser.add_argument("--wan-if", required=True)
    parser.add_argument("--vpn-if", required=True)
    parser.add_argument("--ap-net", required=True)
    args = parser.parse_args()
    try:
        apply_rules(args.table, args.mode, args.state, args.ap_if, args.wan_if, args.vpn_if, args.ap_net)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"split routing: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
