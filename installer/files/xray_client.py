"""Private Xray profile library shared by the device and local emulator."""

import copy
import hashlib
import json
import re
from urllib.parse import parse_qs, unquote, urlsplit


def from_link(text):
    url = urlsplit(text)
    query = parse_qs(url.query)

    def param(key, default=""):
        return query.get(key, [default])[0]

    network = param("type", "tcp")
    security = param("security", "none")
    stream = {"network": network, "security": security}
    if security in ("tls", "reality"):
        opts = {"serverName": param("sni", url.hostname), "fingerprint": param("fp", "chrome")}
        if security == "reality":
            opts.update(publicKey=param("pbk"), shortId=param("sid"), spiderX=param("spx", "/"))
            if not opts["publicKey"]:
                raise ValueError("Для REALITY нужен pbk")
        elif param("alpn"):
            opts["alpn"] = param("alpn").split(",")
        stream[security + "Settings"] = opts
    elif security != "none":
        raise ValueError("Неизвестный тип защиты VLESS")
    if network in ("xhttp", "ws", "httpupgrade"):
        opts = {"path": param("path", "/"), "host": param("host")}
        if network == "xhttp":
            opts["mode"] = param("mode", "auto")
            if param("extra"):
                opts["extra"] = json.loads(param("extra"))
        stream[network + "Settings"] = opts
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": param("serviceName"), "multiMode": param("mode") == "multi"}
    elif network not in ("tcp", "raw") or param("headerType", "none") != "none":
        raise ValueError("Для этого транспорта загрузите полный JSON Xray")
    user = {"id": url.username, "encryption": param("encryption", "none"), "flow": param("flow")}
    server = {"address": url.hostname, "port": url.port, "users": [user]}
    return {"remarks": unquote(url.fragment), "outbounds": [
        {"protocol": "vless", "tag": "proxy", "settings": {"vnext": [server]}, "streamSettings": stream}
    ]}


def rule_summary(rule):
    conditions = []
    for field in ("network", "protocol", "domain", "ip", "port", "source", "inboundTag"):
        if field not in rule:
            continue
        values = rule[field] if isinstance(rule[field], list) else [rule[field]]
        sample = ", ".join(str(value)[:100] for value in values[:3])
        if len(values) > 3:
            sample += f" (+{len(values) - 3})"
        conditions.append({"field": field, "value": sample})
    return {"target": rule.get("outboundTag") or rule.get("balancerTag", ""), "conditions": conditions}


def describe(config):
    outputs = config["outbounds"]
    if not isinstance(outputs, list):
        raise ValueError("Нужен массив outbounds")
    nodes = []
    for out in outputs:
        if out["protocol"] != "vless":
            continue
        stream = out.get("streamSettings", {})
        settings = out["settings"]
        for server in settings.get("vnext", [settings]):
            host, port = server["address"], server["port"]
            users = server.get("users", [server])
            if not isinstance(host, str) or not host or not isinstance(port, int) or not 0 < port < 65536:
                raise ValueError("Проверьте адрес и порт VLESS")
            if not users or any(not isinstance(u["id"], str) or not u["id"] for u in users):
                raise ValueError("Не указан ID VLESS")
            if not all(isinstance(stream.get(k, ""), str) for k in ("network", "security")):
                raise ValueError("Проверьте транспорт и защиту VLESS")
            nodes.append({"endpoint": f"{host}:{port}", "tag": out.get("tag", ""),
                          "network": stream.get("network", "tcp"), "security": stream.get("security", "none")})
    if not nodes:
        raise ValueError("В конфиге нет выхода VLESS")
    routing = config.get("routing", {})
    rules = routing.get("rules", [])
    dns = config.get("dns", {}).get("servers", [])
    inputs = config.get("inbounds", [])
    if not all(isinstance(v, list) for v in (rules, inputs, dns)):
        raise ValueError("Проверьте inbounds, DNS и правила")
    # Only expose an allowlist of display fields. Arbitrary settings may contain credentials.
    return {"nodes": nodes, "inputs": [i["protocol"] for i in inputs],
            "outputs": [dict(tag=o.get("tag", ""), protocol=o["protocol"]) for o in outputs],
            "rules": [rule_summary(rule) for rule in rules], "dns": len(dns), "strategy": routing.get("domainStrategy", "AsIs")}


def gateway(config):
    result = copy.deepcopy(config)
    result["log"] = {"loglevel": "warning", "access": "none"}
    for key in ("api", "metrics", "reverse"):
        if key in config:
            raise ValueError("Профили с API, metrics или reverse не поддерживаются на шлюзе")
    inputs = config.get("inbounds", [])
    source = next((i for i in inputs if i["protocol"] == "socks"), inputs[0] if inputs else {})
    sniff = source.get("sniffing", {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True})
    tag = source.get("tag") or "wifi"

    def transparent(port, settings, name):
        return {"listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door", "tag": name,
                "settings": dict(settings, network="tcp,udp"),
                "streamSettings": {"sockopt": {"tproxy": "tproxy"}}}

    traffic = transparent(12345, {"followRedirect": True}, tag)
    traffic["sniffing"] = sniff
    result["inbounds"] = [
        traffic, transparent(12346, {"address": "1.1.1.1", "port": 53}, "wifi-dns"),
        {"listen": "127.0.0.1", "port": 12347, "protocol": "socks", "tag": "wifi-check",
         "settings": {"auth": "noauth"}, "sniffing": sniff},
    ]
    for rule in result.get("routing", {}).get("rules", []):
        tags = rule.get("inboundTag", [])
        if not isinstance(tags, list):
            raise ValueError("inboundTag должен быть массивом")
        if tag in tags:
            rule["inboundTag"] = list(dict.fromkeys([*tags, "wifi-check", "wifi-dns"]))
    return result


class Library:
    def __init__(self, root, write):
        self.root = root / "xray"
        self.root.mkdir(mode=0o700, exist_ok=True)
        self.write = write
        self.selected = self.root / "selected"
        self.live = self.root / "gateway.json"

    def current(self):
        return self.selected.read_text().strip() if self.selected.exists() else ""

    def path(self, key):
        if not re.fullmatch("[0-9a-f]{16}", key):
            raise ValueError("Неверный ID профиля")
        return self.root / (key + ".json")

    def read(self, key):
        path = self.path(key)
        if not path.is_file():
            raise ValueError("Профиль Xray не найден")
        return json.loads(path.read_text())

    def item(self, key, active=False, details=False):
        profile = self.read(key)
        info = describe(profile["config"])
        node = info["nodes"][0]
        item = {"id": key, "name": profile["name"], "active": active, "endpoint": node["endpoint"],
                "address": f'VLESS · {node["network"].upper()} · {node["security"].upper()}',
                "counts": [len(info[k]) for k in ("nodes", "outputs", "rules")] + [info["dns"]]}
        if details:
            item["details"] = info
        return item

    def save(self, body):
        raw = body.get("text")
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("Вставьте JSON или ссылку VLESS")
        raw = raw.strip().lstrip("\ufeff")
        try:
            config = from_link(raw) if raw.startswith("vless://") else json.loads(raw)
            info = describe(config)
            gateway(config)
            key = hashlib.sha256(json.dumps(config, sort_keys=True, allow_nan=False).encode()).hexdigest()[:16]
            name = (body.get("name") or "").strip() or str(config.get("remarks") or info["nodes"][0]["endpoint"])[:80]
            if self.path(key).exists():
                raise ValueError("Этот профиль уже добавлен")
            self.write(self.path(key), json.dumps({"name": name, "config": config}, ensure_ascii=False))
            return self.item(key)
        except (KeyError, AttributeError, IndexError, TypeError, json.JSONDecodeError, RecursionError, UnicodeError) as exc:
            raise ValueError("Проверьте формат JSON Xray или ссылки VLESS") from exc

    def request(self, method, path, body, enabled, activate, disable):
        match = re.fullmatch(r"/api/xray(?:/([a-f0-9]{16})(/activate)?)?", path)
        if not match:
            raise ValueError("Неизвестная операция Xray")
        key, action = match.groups()
        selected = self.current()
        if not key and method == "GET":
            items = [self.item(p.stem, enabled and selected == p.stem)
                     for p in sorted(self.root.glob("????????????????.json"))]
            return {"items": sorted(items, key=lambda i: not i["active"]), "selected_id": selected}
        if not key and method == "POST":
            return {"item": self.save(body)}
        if key and action and method == "POST":
            activate(key, gateway(self.read(key)["config"]))
            return {"ok": True}
        if key and not action:
            if method == "GET":
                return self.item(key, enabled and key == selected, True)
            if method == "PATCH":
                profile = self.read(key)
                name = body.get("name")
                if not isinstance(name, str) or not name.strip() or len(name) > 80:
                    raise ValueError("Введите имя до 80 символов")
                profile["name"] = name.strip()
                self.write(self.path(key), json.dumps(profile))
                return {"ok": True}
            if method == "DELETE":
                if key == selected:
                    if enabled:
                        disable()
                    self.selected.unlink()
                    self.live.unlink(missing_ok=True)
                self.path(key).unlink(missing_ok=True)
                return {"ok": True}
        raise ValueError("Неизвестная операция Xray")
