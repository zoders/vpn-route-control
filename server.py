#!/usr/bin/env python3
"""Локальный эмулятор панели VPN Route Control.

Запуск из этой папки: python3 server.py
Адрес: http://127.0.0.1:8787
Пароль при первом запуске: demo; затем меняется на вкладке «Доступ».

Состояние лежит в каталоге data рядом с этим файлом.
Скрипт не ходит на плату и не меняет настоящий туннель.

Слово fail в адресе сервера: включение откатывается, прежний конфиг остаётся.
Слово fail в имени Wi-Fi: точка не поднимается, имя и пароль возвращаются.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

from installer.files import route_guard, split_routing, xray_client

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DATA = ROOT / "data"
HISTORY = DATA / "configs"
LIVE = DATA / "awg0.conf"
ACTIVE = DATA / "active"
WIFI = DATA / "wifi.json"
RUNTIME_PATH = DATA / "runtime.json"
AUTH_PATH = DATA / "panel-auth.json"
SPLIT_PATH = DATA / "split.json"

HOST = "127.0.0.1"
PORT = int(os.environ.get("VPN_ROUTE_CONTROL_PORT", "8787"))
DEMO_PASSWORD = "demo"
DEMO_WIFI_PASSWORD = "demo-wifi"
WAN_VIA = "192.168.1.1"
LAN_IP = "192.168.1.20"
ID_RE = re.compile(r"^[a-f0-9]{8}$")
SECRET_KEYS = {"privatekey", "presharedkey", "password"}

LOCK = threading.RLock()
SESSION_LOCK = threading.Lock()
AUTH_LOCK = threading.Lock()
SESSIONS = {}
FAILS = {}
RUNTIME = {}
AUTH = {}


class ClientError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def log(message):
    print(time.strftime("%H:%M:%S"), message, flush=True)


def normalize(text):
    return text.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"


def parse_blocks(text):
    sections = []
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = {"name": line[1:-1].strip(), "pairs": []}
            sections.append(current)
            continue
        if current is None or "=" not in line:
            continue
        key, value = line.split("=", 1)
        current["pairs"].append((key.strip(), value.strip()))
    return sections


def field(sections, section, key):
    for item in sections:
        if item["name"].lower() != section.lower():
            continue
        for name, value in item["pairs"]:
            if name.lower() == key.lower():
                return value
    return ""


def describe(text):
    sections = parse_blocks(text)
    names = {item["name"].lower() for item in sections}
    if "interface" not in names:
        raise ClientError(400, "В конфиге нет секции [Interface]")
    if "peer" not in names:
        raise ClientError(400, "В конфиге нет секции [Peer]")
    private = field(sections, "Interface", "PrivateKey")
    public = field(sections, "Peer", "PublicKey")
    endpoint = field(sections, "Peer", "Endpoint")
    if len(private) < 40:
        raise ClientError(400, "В конфиге нет ключа интерфейса")
    if len(public) < 40:
        raise ClientError(400, "В конфиге нет ключа сервера")
    if ":" not in endpoint:
        raise ClientError(400, "В конфиге нет адреса сервера")
    return {"endpoint": endpoint, "address": field(sections, "Interface", "Address")}


def redact(text):
    output = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith(("#", ";")) and "=" in raw:
            key, _value = raw.split("=", 1)
            if key.strip().lower() in SECRET_KEYS:
                output.append(f"{key}= ••••••••")
                continue
        output.append(raw)
    return "\n".join(output)


def fingerprint(text):
    return hashlib.sha256(normalize(text).encode()).hexdigest()[:16]


def endpoint_host(endpoint):
    endpoint = (endpoint or "").strip()
    if endpoint.startswith("["):
        return endpoint.split("]", 1)[0][1:]
    if ":" in endpoint:
        return endpoint.rsplit(":", 1)[0]
    return endpoint


def comes_up(endpoint):
    host = endpoint_host(endpoint).lower()
    return "fail" not in host and "bad" not in host


def atomic_write(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def sample_conf(private_mark, public_mark, address, endpoint):
    private = (private_mark * 43)[:43] + "="
    public = (public_mark * 43)[:43] + "="
    psk = ("E" * 43) + "="
    return normalize(
        f"""# Учебный конфиг эмулятора. Это не настоящий ключ.
[Interface]
PrivateKey = {private}
Address = {address}
DNS = 1.1.1.1
Jc = 3
Jmin = 40
Jmax = 70
S1 = 0
S2 = 0
S3 = 0
S4 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4

[Peer]
PublicKey = {public}
PresharedKey = {psk}
Endpoint = {endpoint}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""
    )


def ensure_layout():
    HISTORY.mkdir(parents=True, exist_ok=True)
    os.chmod(DATA, 0o700)
    os.chmod(HISTORY, 0o700)


def read_active():
    if not ACTIVE.is_file():
        return ""
    value = ACTIVE.read_text(encoding="utf-8").strip()
    return value if ID_RE.fullmatch(value) else ""


def write_active(config_id):
    atomic_write(ACTIVE, config_id + "\n")


def config_dir(config_id):
    if not ID_RE.fullmatch(config_id or ""):
        raise ClientError(404, "Нет такого конфига")
    path = HISTORY / config_id
    if not path.is_dir():
        raise ClientError(404, "Нет такого конфига")
    return path


def read_meta(config_id):
    return json.loads((config_dir(config_id) / "meta.json").read_text(encoding="utf-8"))


def write_meta(config_id, meta):
    path = config_dir(config_id) / "meta.json"
    path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def read_stored(config_id):
    return (config_dir(config_id) / "config.conf").read_text(encoding="utf-8")


def read_live():
    if not LIVE.is_file():
        return ""
    return LIVE.read_text(encoding="utf-8")


def write_live(text):
    atomic_write(LIVE, normalize(text))


def clean_name(name, endpoint):
    name = re.sub(r"\s+", " ", (name or "").strip())
    name = "".join(ch for ch in name if ch.isprintable())
    if not name:
        name = endpoint_host(endpoint) or "Конфиг"
    if len(name) > 40:
        raise ClientError(400, "Имя длиннее 40 символов")
    return name


def public_item(config_id, meta, active):
    text = read_stored(config_id)
    try:
        info = describe(text)
        endpoint = info["endpoint"]
        address = info["address"]
        broken = False
    except ClientError:
        endpoint = meta.get("endpoint") or ""
        address = meta.get("address") or ""
        broken = True
    return {
        "id": config_id,
        "name": meta.get("name") or "Без имени",
        "endpoint": endpoint,
        "address": address,
        "created_at": meta.get("created_at"),
        "last_applied_at": meta.get("last_applied_at"),
        "last_result": meta.get("last_result"),
        "active": config_id == active,
        "broken": broken,
    }


def list_configs():
    selected = read_active()
    active = selected if RUNTIME.get("mode", "vpn") == "vpn" else ""
    items = []
    if HISTORY.is_dir():
        for path in HISTORY.iterdir():
            if not path.is_dir() or not ID_RE.fullmatch(path.name):
                continue
            try:
                meta = json.loads((path / "meta.json").read_text(encoding="utf-8"))
                items.append(public_item(path.name, meta, active))
            except (OSError, json.JSONDecodeError, ClientError):
                continue
    items.sort(key=lambda item: item.get("created_at") or "", reverse=True)
    items.sort(key=lambda item: not item["active"])
    live = fingerprint(read_live()) if LIVE.is_file() else ""
    drift = RUNTIME.get("mode", "vpn") == "vpn"
    if active:
        try:
            drift = fingerprint(read_stored(active)) != live
        except (OSError, ClientError):
            drift = True
    return {"active_id": active, "selected_id": selected, "drift": drift, "items": items}


def save_config(name, text, make_active=False):
    if len(text.encode("utf-8")) > 65536:
        raise ClientError(400, "Файл слишком большой")
    text = normalize(text)
    info = describe(text)
    name = clean_name(name, info["endpoint"])
    digest = fingerprint(text)
    with LOCK:
        if HISTORY.is_dir():
            for path in HISTORY.iterdir():
                if not path.is_dir() or not ID_RE.fullmatch(path.name):
                    continue
                try:
                    current = (path / "config.conf").read_text(encoding="utf-8")
                except OSError:
                    continue
                if fingerprint(current) == digest:
                    raise ClientError(409, "Такой конфиг уже сохранён")
        config_id = secrets.token_hex(4)
        folder = HISTORY / config_id
        folder.mkdir(mode=0o700)
        os.chmod(folder, 0o700)
        atomic_write(folder / "config.conf", text)
        meta = {
            "id": config_id,
            "name": name,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "endpoint": info["endpoint"],
            "address": info["address"],
            "last_applied_at": None,
            "last_result": None,
        }
        write_meta(config_id, meta)
        if make_active:
            write_active(config_id)
        log(f"сохранён {config_id} {info['endpoint']}")
        return public_item(config_id, meta, read_active())


def import_live():
    text = read_live()
    if not text.strip():
        raise ClientError(400, "Файла туннеля нет")
    digest = fingerprint(text)
    active = read_active()
    with LOCK:
        return _import_live_locked(text, digest, active)


def _import_live_locked(text, digest, active):
    for path in HISTORY.iterdir():
        if not path.is_dir() or not ID_RE.fullmatch(path.name):
            continue
        try:
            current = (path / "config.conf").read_text(encoding="utf-8")
        except OSError:
            continue
        if fingerprint(current) == digest:
            if path.name != active:
                write_active(path.name)
            return {"ok": True, "existed": True, "id": path.name}
    item = save_config("Текущий", text, make_active=True)
    return {"ok": True, "existed": False, "item": item}


def mark_result(config_id, result):
    meta = read_meta(config_id)
    meta["last_applied_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    meta["last_result"] = result
    info = describe(read_stored(config_id))
    meta["endpoint"] = info["endpoint"]
    meta["address"] = info["address"]
    write_meta(config_id, meta)


def mark_online():
    RUNTIME["online"] = True
    RUNTIME["up_since"] = time.time()
    RUNTIME["rx"] = 180_000
    RUNTIME["tx"] = 42_000
    RUNTIME["bytes_since"] = time.time()
    save_runtime()


def activate(config_id):
    text = normalize(read_stored(config_id))
    info = describe(text)
    with LOCK:
        live = read_live()
        if RUNTIME.get("mode", "vpn") == "vpn" and live and fingerprint(live) == fingerprint(text):
            write_active(config_id)
            mark_result(config_id, "уже был включён")
            return {"ok": True, "unchanged": True}
        backup = live
        write_live(text)
        time.sleep(1.1)
        if not comes_up(info["endpoint"]):
            if backup:
                write_live(backup)
            mark_result(config_id, "нет связи, оставлен прежний")
            log(f"включение {config_id} откатилось")
            raise ClientError(502, "Связи нет, снова включён прежний конфиг")
        write_active(config_id)
        RUNTIME["mode"] = "vpn"
        mark_online()
        mark_result(config_id, "связь есть")
        log(f"включён {config_id} {info['endpoint']}")
        return {"ok": True, "unchanged": False}


def delete_config(config_id):
    with LOCK:
        folder = config_dir(config_id)
        if config_id == read_active():
            if RUNTIME.get("mode") != "xray":
                disable_tunnel()
            ACTIVE.unlink(missing_ok=True)
            LIVE.unlink(missing_ok=True)
        for child in folder.iterdir():
            child.unlink()
        folder.rmdir()
        log(f"удалён {config_id}")


def rename_config(config_id, name):
    with LOCK:
        meta = read_meta(config_id)
        meta["name"] = clean_name(name, meta.get("endpoint") or "")
        write_meta(config_id, meta)
        return public_item(config_id, meta, read_active())


def read_wifi():
    if not WIFI.is_file():
        return {"ssid": "Tunnel-WiFi", "password": DEMO_WIFI_PASSWORD}
    data = json.loads(WIFI.read_text(encoding="utf-8"))
    return {"ssid": data.get("ssid") or "", "password": data.get("password") or ""}


def write_wifi(ssid, password):
    atomic_write(WIFI, json.dumps({"ssid": ssid, "password": password}, ensure_ascii=False, indent=2) + "\n")


def validate_wifi(ssid, password):
    ssid = (ssid or "").strip()
    password = password or ""
    if not ssid:
        raise ClientError(400, "Введите имя сети")
    if any(ord(ch) < 32 for ch in ssid):
        raise ClientError(400, "В имени сети есть недопустимый символ")
    if len(ssid.encode("utf-8")) > 32:
        raise ClientError(400, "Имя сети длиннее 32 байт")
    if len(password) < 8 or len(password) > 63:
        raise ClientError(400, "Пароль Wi-Fi должен быть от 8 до 63 символов")
    if any(ord(ch) < 32 or ch == "#" for ch in password):
        raise ClientError(400, "В пароле нельзя использовать # и переносы строк")
    return ssid, password


def update_wifi(ssid, password):
    ssid, password = validate_wifi(ssid, password)
    with LOCK:
        current = read_wifi()
        if ssid == current["ssid"] and password == current["password"]:
            return {"ok": True, "unchanged": True, "ssid": ssid}
        previous = dict(current)
        write_wifi(ssid, password)
        RUNTIME["wifi_state"] = "RESTARTING"
        time.sleep(1.1)
        if "fail" in ssid.lower():
            write_wifi(previous["ssid"], previous["password"])
            RUNTIME["wifi_state"] = "ENABLED"
            log("wifi откат")
            raise ClientError(502, "Сеть не поднялась, вернул прежнее имя и пароль")
        RUNTIME["wifi_state"] = "ENABLED"
        log(f"wifi ssid={ssid}")
        return {"ok": True, "unchanged": False, "ssid": ssid}


def counters():
    elapsed = max(0, time.time() - float(RUNTIME.get("bytes_since") or time.time()))
    rx = int(RUNTIME.get("rx") or 0) + int(elapsed * 2400)
    tx = int(RUNTIME.get("tx") or 0) + int(elapsed * 900)
    return rx, tx


def collect_status():
    mode = RUNTIME.get("mode", "vpn")
    live = read_live()
    try:
        info = describe(live) if live.strip() else {}
    except ClientError:
        info = {}
    endpoint = (info.get("endpoint") or "") if mode == "vpn" else ""
    age = None
    if mode == "vpn" and RUNTIME.get("online") and RUNTIME.get("up_since"):
        # Рукопожатие в эмуляторе повторяется само, чтобы статус не «протухал» через три минуты.
        age = int((time.time() - float(RUNTIME["up_since"])) % 48)
    rx, tx = counters() if mode == "vpn" else (0, 0)
    wifi = read_wifi()
    state = RUNTIME.get("wifi_state") or "ENABLED"
    if state == "ENABLED":
        started = float(RUNTIME.get("up_since") or time.time())
        connected = max(90, int(time.time() - started))
        stations = [
            {
                "name": "Учебный телефон",
                "ip": "10.66.66.42",
                "connected_s": connected,
                "rx": 18_000_000 + connected * 1200,
                "tx": 4_000_000 + connected * 400,
            },
            {
                "name": "Ноутбук",
                "ip": "10.66.66.43",
                "connected_s": max(60, connected // 3),
                "rx": 2_200_000 + connected * 300,
                "tx": 900_000 + connected * 150,
            },
        ]
        wifi_info = {"up": True, "label": "Работает", "ssid": wifi["ssid"], "clients": len(stations), "stations": stations}
    elif state == "RESTARTING":
        wifi_info = {"up": False, "label": "Перезапускается", "ssid": wifi["ssid"], "clients": 0, "stations": []}
    else:
        wifi_info = {"up": False, "label": "Не работает", "ssid": wifi["ssid"], "clients": 0, "stations": []}
    active = read_active()
    name = ""
    if active:
        try:
            name = read_meta(active).get("name") or ""
        except (OSError, json.JSONDecodeError, ClientError):
            name = ""
    if endpoint:
        route_ok = True
        route_label = f"Через роутер · {WAN_VIA}"
        route_hint = "Подключение к VPN-серверу идёт через кабель. Трафик устройств идёт через VPN."
        via = WAN_VIA
    else:
        route_ok = False
        route_label = "Маршрут не задан"
        route_hint = "В активном конфиге нет адреса VPN-сервера."
        via = ""
    online = mode == "vpn" and age is not None and age < 180
    if mode == "xray":
        library = xray_library()
        active = library.current()
        item = library.item(active) if active else {}
        endpoint = item.get("endpoint", "")
        name = "Xray · " + item.get("name", "")
        online = True
        route_ok, route_label, route_hint = online, "Xray", "Правила профиля Xray"
    return {
        "online": online,
        "mode": mode,
        "selected_id": active,
        "handshake_age": age,
        "rx": rx,
        "tx": tx,
        "endpoint": endpoint,
        "lan_ip": LAN_IP,
        "route_label": route_label,
        "route_hint": route_hint,
        "route_via": via,
        "route_ok": route_ok,
        "wifi": wifi_info,
        "temp_c": 52 + int(time.time() / 30) % 4,
        "active_id": active if mode != "direct" else "",
        "active_name": name,
    }


AMNEZIA_PATH = DATA / "amnezia.json"
AWG_PACKAGES = ("amneziawg", "amneziawg-tools", "amneziawg-dkms")


def default_amnezia():
    return {
        "tools": "v3.1.20260812",
        "module": "3.1.20260812",
        "checked": False,
        "headers": True,
        "packages": [
            {
                "name": "amneziawg",
                "installed": "1.0.20210914-0~202606190632+61e7417",
                "candidate": "1.0.20210914-0~202608051617+9f70177",
            },
            {
                "name": "amneziawg-tools",
                "installed": "1.0.20210914-0~202606190632+61e7417",
                "candidate": "1.0.20210914-0~202608130141+ee0f0a9",
            },
            {
                "name": "amneziawg-dkms",
                "installed": "1.0.0-0~202606120503+2a6e1a0",
                "candidate": "1.0.0-0~202608140352+4680320",
            },
        ],
    }


def read_amnezia():
    if not AMNEZIA_PATH.is_file():
        data = default_amnezia()
        atomic_write(AMNEZIA_PATH, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        return data
    return json.loads(AMNEZIA_PATH.read_text(encoding="utf-8"))


def amnezia_status(checked=None):
    data = read_amnezia()
    if checked is not None:
        data["checked"] = checked
        atomic_write(AMNEZIA_PATH, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    packages = []
    for item in data.get("packages") or []:
        installed = item.get("installed") or ""
        candidate = item.get("candidate") or ""
        packages.append({
            "name": item.get("name") or "",
            "installed": installed,
            "candidate": candidate,
            "update": bool(installed and candidate and installed != candidate),
        })
    return {
        "tools": data.get("tools") or "",
        "module": data.get("module") or "",
        "packages": packages,
        "update": any(item["update"] for item in packages),
        "module_update": any(item["name"] == "amneziawg-dkms" and item["update"] for item in packages),
        "headers": bool(data.get("headers", True)),
        "checked": bool(data.get("checked")),
        "report": data.get("report"),
    }


def remember_report(summary, lines, kind):
    data = read_amnezia()
    data["report"] = {
        "at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "kind": kind,
        "ok": True,
        "summary": summary,
        "lines": lines,
    }
    atomic_write(AMNEZIA_PATH, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def upgrade_amnezia():
    current = amnezia_status()
    if not current["update"]:
        current["ok"] = True
        current["unchanged"] = True
        return current
    time.sleep(1.2)
    data = read_amnezia()
    for item in data.get("packages") or []:
        if item.get("candidate"):
            item["installed"] = item["candidate"]
    data["checked"] = True
    data["report"] = {
        "at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "kind": "upgrade",
        "ok": True,
        "summary": "AmneziaWG обновлён",
        "lines": ["Эмулятор записал новые версии пакетов.", "Туннель не перезапускался."],
    }
    atomic_write(AMNEZIA_PATH, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    fresh = amnezia_status()
    fresh["ok"] = True
    fresh["unchanged"] = False
    fresh["restarted"] = False
    log("эмулятор обновил пакеты amnezia")
    return fresh


def ping_tunnel():
    if RUNTIME.get("mode", "vpn") == "direct":
        raise ClientError(409, "VPN выключен")
    if not RUNTIME.get("online"):
        return {"ok": False, "ms": 3000}
    ms = 41 + int(time.time() * 10) % 27
    time.sleep(ms / 1000)
    return {"ok": True, "ms": ms}


def xray_library():
    return xray_client.Library(DATA, atomic_write)


def activate_xray(key, config):
    atomic_write(xray_library().selected, key)
    RUNTIME.update(mode="xray", online=True, up_since=time.time())
    save_runtime()


def xray_request(method, path, body):
    with LOCK:
        return xray_library().request(method, path, body, RUNTIME.get("mode") == "xray",
                                      activate_xray, disable_tunnel)


def disable_tunnel():
    with LOCK:
        unchanged = RUNTIME.get("mode", "vpn") == "direct"
        RUNTIME["mode"] = "direct"
        RUNTIME["online"] = False
        save_runtime()
        return {"ok": True, "unchanged": unchanged}


def resume_tunnel():
    selected = read_active()
    if not selected:
        raise ClientError(409, "Сначала включите конфиг из библиотеки")
    return activate(selected)


def split_summary():
    return split_routing.summarize(split_routing.load_state(SPLIT_PATH), RUNTIME.get("mode", "vpn"))


def update_split(changes):
    with LOCK:
        state = split_routing.load_state(SPLIT_PATH)
        updated = dict(state)
        updated.update(changes)
        if updated["route_mode"] not in ("vpn_only", "bypass"):
            raise ClientError(400, "Неизвестный режим маршрутизации")
        if not isinstance(updated["enabled"], bool):
            raise ClientError(400, "Некорректное состояние переключателя")
        if updated["enabled"] and not updated["prefixes"]:
            raise ClientError(409, "Сначала загрузите список адресов")
        split_routing.save_state(SPLIT_PATH, updated)
        return split_summary()


def import_split(content, source="file"):
    try:
        parsed = split_routing.parse_list(content, source)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ClientError(400, str(exc)) from exc
    return update_split(parsed)


def refresh_split():
    try:
        parsed = split_routing.fetch_source()
    except Exception as exc:
        raise ClientError(502, "Не удалось скачать список с iplist.opencck.org") from exc
    return update_split(parsed)


def save_runtime():
    atomic_write(RUNTIME_PATH, json.dumps(RUNTIME, indent=2) + "\n")


def load_runtime():
    global RUNTIME
    now = time.time()
    stored = {}
    if RUNTIME_PATH.is_file():
        try:
            stored = json.loads(RUNTIME_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            stored = {}
    if not stored:
        stored = {"rx": 18_400_000, "tx": 7_300_000, "bytes_since": now}
    elapsed = now - float(stored.get("bytes_since") or now)
    if elapsed < 0 or elapsed > 3600:
        stored["bytes_since"] = now
    stored["online"] = stored.get("mode", "vpn") != "direct"
    stored["up_since"] = now
    stored["wifi_state"] = "ENABLED"
    RUNTIME = stored
    save_runtime()


def seed():
    ensure_layout()
    if WIFI.is_file() is False:
        write_wifi("Tunnel-WiFi", DEMO_WIFI_PASSWORD)
    if any(path.is_dir() and ID_RE.fullmatch(path.name) for path in HISTORY.iterdir()):
        if not LIVE.is_file() and read_active():
            write_live(read_stored(read_active()))
        return
    main = sample_conf("A", "B", "10.8.1.6/32", "203.0.113.10:51820")
    spare = sample_conf("C", "D", "10.8.1.7/32", "203.0.113.50:51820")
    save_config("Основной", main, make_active=True)
    write_live(main)
    save_config("Запасной", spare, make_active=False)
    log("учебные конфиги: Основной и Запасной")


def rate_limited(ip):
    count, until = FAILS.get(ip, (0, 0))
    return time.time() < until


def note_failure(ip):
    count, _until = FAILS.get(ip, (0, 0))
    count += 1
    delay = min(60, 2 ** min(count, 5)) if count >= 5 else 0
    FAILS[ip] = (count, time.time() + delay)


def note_success(ip):
    FAILS.pop(ip, None)


def new_session():
    token = secrets.token_urlsafe(32)
    now = time.time()
    with SESSION_LOCK:
        expired = [key for key, exp in SESSIONS.items() if exp < now]
        for key in expired:
            del SESSIONS[key]
        SESSIONS[token] = now + 12 * 3600
    return token


def session_ok(token):
    if not token:
        return False
    with SESSION_LOCK:
        exp = SESSIONS.get(token)
        if not exp or exp < time.time():
            SESSIONS.pop(token, None)
            return False
        return True


def drop_session(token):
    if token:
        with SESSION_LOCK:
            SESSIONS.pop(token, None)


def password_record(password):
    salt = secrets.token_bytes(16)
    return {
        "password_iters": 100000,
        "password_salt": salt.hex(),
        "password_hash": hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100000).hex(),
    }


def load_auth():
    if AUTH_PATH.is_file():
        AUTH.update(json.loads(AUTH_PATH.read_text(encoding="utf-8")))
    else:
        AUTH.update(password_record(DEMO_PASSWORD))
        atomic_write(AUTH_PATH, json.dumps(AUTH) + "\n")


def check_password(password):
    if not isinstance(password, str):
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(AUTH["password_salt"]), AUTH["password_iters"]
    ).hex()
    return hmac.compare_digest(digest, AUTH["password_hash"])


def change_panel_password(current, new, confirmation, ip):
    if rate_limited(ip):
        raise ClientError(429, "Слишком много попыток, подождите")
    if not isinstance(current, str) or not isinstance(new, str) or not isinstance(confirmation, str):
        raise ClientError(400, "Заполните все поля")
    if new != confirmation:
        raise ClientError(400, "Новые пароли не совпадают")
    if len(new) < 12 or len(new) > 128:
        raise ClientError(400, "Новый пароль должен содержать от 12 до 128 символов")
    with AUTH_LOCK:
        if not check_password(current):
            note_failure(ip)
            raise ClientError(401, "Неверный текущий пароль")
        if current == new:
            raise ClientError(400, "Новый пароль совпадает с текущим")
        updated = password_record(new)
        atomic_write(AUTH_PATH, json.dumps(updated) + "\n")
        AUTH.update(updated)
        with SESSION_LOCK:
            SESSIONS.clear()
    note_success(ip)


ROUTES = route_guard.RouteGuard(ClientError)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        log("http " + (fmt % args))

    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def do_PATCH(self):
        self.dispatch("PATCH")

    def do_DELETE(self):
        self.dispatch("DELETE")

    def dispatch(self, method):
        try:
            self.route(method)
        except ClientError as exc:
            self.send_json(exc.code, {"error": str(exc)})
        except Exception as exc:
            log("сбой запроса: " + type(exc).__name__)
            self.send_json(500, {"error": "Внутренняя ошибка"})

    def route(self, method):
        path = unquote(urlparse(self.path).path)
        if method == "GET" and path in ("/", "/index.html"):
            self.serve_static("index.html", "text/html; charset=utf-8")
            return
        if method == "GET" and path == "/app.css":
            self.serve_static("app.css", "text/css; charset=utf-8")
            return
        if method == "GET" and path == "/app.js":
            self.serve_static("app.js", "text/javascript; charset=utf-8")
            return
        if method == "GET" and path == "/vpn-route-control-icon.png":
            self.serve_static("vpn-route-control-icon.png", "image/png")
            return
        if method == "GET" and path == "/favicon.ico":
            self.send_bytes(204, b"", "image/x-icon")
            return
        if path == "/api/login" and method == "POST":
            self.login()
            return
        if path == "/api/logout" and method == "POST":
            self.logout()
            return
        if path == "/api/session" and method == "GET":
            self.need_auth()
            self.send_json(200, {"ok": True})
            return
        self.need_auth()
        if path == "/api/password" and method == "POST":
            body = self.read_json(8192)
            change_panel_password(
                body.get("current_password"),
                body.get("new_password"),
                body.get("confirm_password"),
                self.client_address[0],
            )
            self.send_json(
                200,
                {"ok": True},
                [("Set-Cookie", "opi_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")],
            )
            return
        revision = self.headers.get("X-Route-Revision")
        link = re.fullmatch(r"/api/xray/links/([a-f0-9]{16})/(support-url|announce-url|profile-web-page-url)", path)
        if link and method == "GET":
            sub = xray_library().subs.load()["subs"].get(link[1], {})
            url = sub.get("meta", {}).get(link[2])
            if not url:
                raise ClientError(404, "Ссылка недоступна")
            self.send_bytes(303, b"", "text/plain", [("Location", url), ("Referrer-Policy", "no-referrer")])
            return
        if path.startswith("/api/xray/subscriptions/") and method == "POST":
            body = self.read_json(16384)
            try:
                result = xray_library().subs.request(path.rsplit("/", 1)[1], body)
            except ValueError as exc:
                raise ClientError(400, str(exc)) from exc
            self.send_json(200, result)
            return
        if path.startswith("/api/xray"):
            body = self.read_json(4_000_000) if method in ("POST", "PATCH") else {}
            try:
                if method == "DELETE" or (method == "POST" and path.endswith("/activate")):
                    result = ROUTES.change(revision, xray_request, method, path, body)
                else:
                    result = xray_request(method, path, body)
            except ValueError as exc:
                raise ClientError(400, str(exc)) from exc
            self.send_json(200, result)
            return
        if path == "/api/status" and method == "GET":
            self.send_json(200, ROUTES.status(collect_status))
            return
        if path == "/api/ping" and method == "POST":
            self.send_json(200, ping_tunnel())
            return
        if path == "/api/tunnel/disable" and method == "POST":
            self.send_json(200, ROUTES.change(revision, disable_tunnel))
            return
        if path == "/api/tunnel/enable" and method == "POST":
            self.send_json(200, ROUTES.change(revision, resume_tunnel))
            return
        if path == "/api/split" and method == "GET":
            self.send_json(200, split_summary())
            return
        if path == "/api/split/settings" and method == "POST":
            body = self.read_json(8192)
            self.send_json(200, update_split({key: body[key] for key in ("enabled", "route_mode") if key in body}))
            return
        if path == "/api/split/import" and method == "POST":
            body = self.read_json(2_500_000)
            self.send_json(200, import_split(body.get("content"), "file"))
            return
        if path == "/api/split/refresh" and method == "POST":
            self.send_json(200, refresh_split())
            return
        if path == "/api/amnezia" and method == "GET":
            self.send_json(200, amnezia_status())
            return
        if path == "/api/amnezia/check" and method == "POST":
            status = amnezia_status(checked=True)
            remember_report(
                "Есть сборка новее" if status["update"] else "Сборка актуальна",
                [f"{item['name']}: {item['installed']} -> {item['candidate']}" for item in status["packages"]],
                "check",
            )
            self.send_json(200, amnezia_status())
            return
        if path == "/api/amnezia/upgrade" and method == "POST":
            self.send_json(200, upgrade_amnezia())
            return
        if path == "/api/wifi" and method == "GET":
            wifi = read_wifi()
            self.send_json(200, wifi)
            return
        if path == "/api/wifi" and method == "POST":
            body = self.read_json(8192)
            self.send_json(200, update_wifi(body.get("ssid") or "", body.get("password") or ""))
            return
        if path == "/api/configs" and method == "GET":
            self.send_json(200, list_configs())
            return
        if path == "/api/configs" and method == "POST":
            body = self.read_json(131072)
            item = save_config(body.get("name") or "", body.get("text") or "")
            self.send_json(201, {"ok": True, "item": item})
            return
        if path == "/api/configs/import" and method == "POST":
            self.send_json(200, ROUTES.change(revision, import_live))
            return
        match = re.fullmatch(r"/api/configs/([a-f0-9]{8})", path)
        if match and method == "GET":
            config_id = match.group(1)
            meta = read_meta(config_id)
            item = public_item(config_id, meta, read_active())
            item["preview"] = redact(read_stored(config_id))
            self.send_json(200, item)
            return
        if match and method == "PATCH":
            body = self.read_json()
            item = rename_config(match.group(1), body.get("name") or "")
            self.send_json(200, {"ok": True, "item": item})
            return
        if match and method == "DELETE":
            ROUTES.change(revision, delete_config, match.group(1))
            self.send_json(200, {"ok": True})
            return
        action = re.fullmatch(r"/api/configs/([a-f0-9]{8})/activate", path)
        if action and method == "POST":
            self.send_json(200, ROUTES.change(revision, activate, action.group(1)))
            return
        raise ClientError(404, "Нет такого адреса")

    def login(self):
        ip = self.client_address[0]
        if rate_limited(ip):
            raise ClientError(429, "Слишком много попыток, подождите")
        body = self.read_json(8192)
        with AUTH_LOCK:
            if not check_password(body.get("password")):
                note_failure(ip)
                raise ClientError(401, "Неверный пароль")
            token = new_session()
        note_success(ip)
        cookie = f"opi_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200"
        self.send_json(200, {"ok": True}, [("Set-Cookie", cookie)])

    def logout(self):
        drop_session(self.cookie_token())
        self.send_json(
            200,
            {"ok": True},
            [("Set-Cookie", "opi_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")],
        )

    def need_auth(self):
        if not session_ok(self.cookie_token()):
            raise ClientError(401, "Нужен вход")

    def cookie_token(self):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            name, sep, value = part.strip().partition("=")
            if sep and name == "opi_session":
                return value
        return ""

    def read_json(self, limit=65536):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError as exc:
            raise ClientError(400, "Плохой запрос") from exc
        if length < 0 or length > limit:
            raise ClientError(413, "Слишком большой запрос")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ClientError(400, "Ожидался JSON") from exc
        if not isinstance(data, dict):
            raise ClientError(400, "Ожидался объект")
        return data

    def serve_static(self, name, content_type):
        path = STATIC / name
        if not path.is_file():
            raise ClientError(404, "Файл панели не найден")
        self.send_bytes(200, path.read_bytes(), content_type)

    def send_json(self, code, payload, extra=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_bytes(code, body, "application/json; charset=utf-8", extra)

    def send_bytes(self, code, body, content_type, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        for key, value in extra or []:
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    os.umask(0o077)
    seed()
    load_auth()
    load_runtime()
    xray_library().subs.seed()
    xray_library().subs.schedule()
    httpd = Server((HOST, PORT), Handler)
    log(f"эмулятор http://{HOST}:{PORT}")
    log("пароль панели хранится в data/panel-auth.json")
    log("плата не используется")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log("остановлен")
        httpd.shutdown()


if __name__ == "__main__":
    main()
