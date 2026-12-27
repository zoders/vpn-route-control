"""Parse untrusted subscription responses without exposing raw profiles."""
import base64
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit

if __package__:
    from . import xray_client as client, xray_fetch as fetch
else:
    import xray_client as client, xray_fetch as fetch


def retrieve(url, agent, hwid="", doh=False):
    try:
        result = subprocess.run([sys.executable, fetch.__file__], input=json.dumps([url, agent, hwid, doh]).encode(),
                                capture_output=True, timeout=22, check=True)
        reply = json.loads(result.stdout)
    except (subprocess.SubprocessError, ValueError, OSError):
        raise ValueError("Провайдер не ответил вовремя") from None
    if isinstance(reply, str):
        raise ValueError(reply)
    return parse(base64.b64decode(reply[1]), reply[0])


def decode(text):
    data = "".join(text.split())
    return base64.b64decode(data + "=" * (-len(data) % 4), altchars=b"-_", validate=True).decode("utf-8-sig")


def display(value):
    value = re.sub(r"(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b|\S+://\S+|[A-Za-z0-9_-]{40,}", "…", str(value))
    return "".join(c for c in value if c.isprintable() or c in "\n\u200d")[:1024]


def metadata(fields):
    result = {}
    for key, value in fields.items():
        key = key.lower()
        if key not in fetch.FIELDS or value is None:
            continue
        value = str(value).strip()
        try:
            if value.lower().startswith("base64:"):
                value = decode(value[7:])
            if key.endswith("-url"):
                parsed = urlsplit(value)
                if parsed.scheme == "https" and parsed.hostname and parsed.username is None and all(32 < ord(c) < 127 for c in value) and "\\" not in value:
                    result[key] = value
            elif key == "subscription-userinfo":
                result["traffic"] = {k: int(n) for k, n in re.findall(r"\b(upload|download|total|expire)\s*=\s*(\d{1,16})\b", value.lower())}
            elif key == "profile-update-interval":
                result["interval"] = min(720, max(1, int(value)))
            elif key == "subscriptions-collapse":
                result["collapsed"] = value.lower() in ("1", "true", "yes")
            elif value:
                result[key] = display(value)
        except (ValueError, UnicodeError):
            continue
    return result


def validate_remote(config):
    # Xray accepts file references and privileged socket options deep inside transports.
    def inspect(obj):
        if isinstance(obj, list):
            for child in obj:
                inspect(child)
        if isinstance(obj, dict):
            for key, value in obj.items():
                if key.lower() in {"certificatefile", "keyfile", "masterkeylog", "interface", "mark",
                                   "tproxy", "customsockopt", "dialerproxyfile", "sockoptfile", "tun",
                                   "privatekeyfile", "proxyprotocol", "sendthrough", "localaddr", "finalmaskfile"}:
                    raise ValueError()
                inspect(value)
    if set(config) - {"remarks", "name", "group", "country", "meta", "log", "dns", "routing", "inbounds", "outbounds",
                      "policy", "stats", "observatory", "burstObservatory", "fakedns", "version", *fetch.FIELDS}:
        raise ValueError()
    for out in config["outbounds"]:
        if out["protocol"] not in ("vless", "freedom", "blackhole", "dns", "socks", "http", "trojan",
                                   "vmess", "shadowsocks", "loopback"):
            raise ValueError()
    inspect(config)
    client.gateway(config)
    nodes = client.describe(config)["nodes"]
    for node in nodes:
        host = node["endpoint"].rsplit(":", 1)[0]
        if not re.fullmatch(r"[\w.:-]{1,253}", host) or host.lower().rstrip(".").endswith((".local", "localhost")):
            raise ValueError()
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            if re.fullmatch(r"[0-9.]+", host):
                raise ValueError()
        else:
            if not ip.is_global or ip.is_multicast:
                raise ValueError()
        if not all(re.fullmatch("[A-Za-z0-9_-]{1,32}", node[k]) for k in ("network", "security")):
            raise ValueError()
    return nodes[0]


def digest(config):
    return hashlib.sha256(json.dumps({k: v for k, v in config.items()
        if k not in ("remarks", "name", "group", "country", *fetch.FIELDS)}, sort_keys=True, allow_nan=False).encode()).hexdigest()


def parse(data, headers=None):
    fields = {}
    try:
        text = data.decode("utf-8-sig").strip()
        for attempt in range(2):
            while text.startswith("#"):
                line, _, text = text.partition("\n")
                key, _, value = line[1:].partition(":")
                fields[key.strip().lower()] = value.strip()
                text = text.lstrip()
            if text.startswith("<"):
                raise ValueError("Получена HTML-страница. Проверьте ссылку и User-Agent")
            if not text:
                raise ValueError("Пустая подписка")
            if text.startswith(("[", "{")) or "://" in text:
                break
            if attempt:
                raise ValueError("Неизвестный формат подписки")
            text = decode(text).strip()
        if text.startswith(("[", "{")):
            rows = json.loads(text)
            if isinstance(rows, dict):
                rows = [rows]
        else:
            rows = [s.strip() for s in text.splitlines() if s.strip() and not s.startswith("#")]
    except (ValueError, RecursionError) as exc:
        if str(exc).startswith(("Получена", "Пустая", "Неизвестный")):
            raise
        raise ValueError("Повреждённый ответ подписки") from None
    if len(rows) > 1000:
        raise ValueError("В подписке больше 1000 записей")
    seen, servers, skipped = set(), [], 0
    section = ""
    for row in rows:
        try:
            config = client.from_link(row) if isinstance(row, str) and row.startswith("vless://") else row
            if not isinstance(config, dict):
                raise ValueError()
            fields.update({k: config[k] for k in fetch.FIELDS if k in config})
            title = str(config.get("remarks", "")).split("?serverDescription=", 1)[0].strip()
            if isinstance(row, str):
                config["remarks"] = title
            if title.startswith(("━", "─", "══")) and (not any(o.get("protocol") == "vless" for o in config["outbounds"]) or (isinstance(row, str) and urlsplit(row).hostname in ("127.0.0.1", "0.0.0.0"))):
                section = display(title.strip("━─═ "))
                continue
            node = validate_remote(config)
            signature = digest(config)
            if signature in seen:
                continue
            name = config.get("remarks") or config.get("name") or node["endpoint"]
            name = display(unquote(str(name)) if isinstance(row, dict) else name)[:160]
            group = config.get("group") or config.get("country") or section
            seen.add(signature)
            servers.append(dict(config=config, name=name, group=display(group)[:80], signature=signature,
                                endpoint=node["endpoint"], network=node["network"], security=node["security"]))
        except (ValueError, TypeError, KeyError, AttributeError, IndexError, RecursionError):
            skipped += 1
    if not servers:
        raise ValueError("Нет поддерживаемых серверов VLESS. Пропущено: " + str(skipped))
    for k, v in (headers or {}).items():
        try:
            v = v.encode("latin1").decode()
        except UnicodeError:
            pass
        fields[k.lower()] = v
    return servers, metadata(fields), skipped
