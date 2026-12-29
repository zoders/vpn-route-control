#!/usr/bin/env python3
"""Local panel for storing AmneziaWG configs and switching the live tunnel."""

import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

sys.path.insert(0, str(Path(__file__).parent))
import route_guard, split_routing, xray_client

CONF_PATH = os.environ.get("VRC_PANEL_CONF", "/etc/vpn-route-control/panel.conf")
LOCK_PATH = "/run/vpn-route-control.lock"
MODE_PATH = Path("/var/lib/vpn-route-control/tunnel-mode")
SPLIT_PATH = Path("/var/lib/vpn-route-control/split.json")
RULES_PATH = "/usr/local/sbin/vpn-route-control-rules.sh"
LEGACY = Path(__file__).name == "orange-pi-ui.py"
if LEGACY:
    CONF_PATH = os.environ.get("ORANGE_PI_UI_CONF", "/etc/orange-pi-ui.conf")
    LOCK_PATH = "/run/orange-pi-vpn.lock"
    MODE_PATH = Path("/var/lib/orange-pi-vpn/tunnel-mode")
    SPLIT_PATH = MODE_PATH.with_name("split.json")
    RULES_PATH = "/usr/local/sbin/orange-pi-ap-rules.sh"
ID_RE = re.compile(r"^[a-f0-9]{8}$")
SECRET_KEYS = {"privatekey", "presharedkey", "password"}
SESSIONS = {}
SESSION_LOCK = threading.Lock()
SETTINGS_LOCK = threading.Lock()
FAILS = {}
FAIL_LOCK = threading.Lock()
BIND_LOCK = threading.Lock()
SERVERS = []
STOP = False
SETTINGS = {}


class ClientError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def log(message):
    print(time.strftime("%Y-%m-%dT%H:%M:%S"), message, flush=True)


def scrub(text):
    kept = []
    for line in (text or "").splitlines():
        if re.search(r"(?i)(private\s*key|preshared|password|passphrase|wpa_psk)\s*[=:]", line):
            continue
        kept.append(line.strip())
    return " ".join(kept)[-240:].strip() or "ошибка без подробностей"


def load_settings():
    path = Path(CONF_PATH)
    if not path.is_file():
        raise SystemExit(f"missing {CONF_PATH}")
    data = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        data[key.strip()] = value.strip()
    changed = False
    if data.get("password"):
        salt = secrets.token_bytes(16)
        iters = int(data.get("password_iters") or 100000)
        digest = hashlib.pbkdf2_hmac("sha256", data["password"].encode(), salt, iters)
        data["password_salt"] = salt.hex()
        data["password_hash"] = digest.hex()
        data["password_iters"] = str(iters)
        del data["password"]
        changed = True
    if not data.get("session_secret"):
        data["session_secret"] = secrets.token_hex(32)
        changed = True
    for key in ("password_hash", "password_salt", "history_dir", "awg_conf", "static_dir"):
        if not data.get(key):
            raise SystemExit(f"{CONF_PATH} has no {key}")
    data["port"] = int(data.get("port") or 8080)
    data["session_ttl"] = int(data.get("session_ttl") or 43200)
    data["password_iters"] = int(data["password_iters"])
    data["bind_if"] = [item.strip() for item in data.get("bind_if", "eth0,wlan0").split(",") if item.strip()]
    data["vpn_if"] = data.get("vpn_if") or "awg0"
    data["wan_if"] = data.get("wan_if") or "eth0"
    data["ap_if"] = data.get("ap_if") or "wlan0"
    data["amnezia_source"] = data.get("amnezia_source") or ("/etc/apt/sources.list.d/amnezia.list" if LEGACY else "/etc/apt/sources.list.d/vpn-route-control-amnezia.list")
    if changed:
        write_settings(data)
    return data


def write_settings(data):
    lines = [
        "# Панель VPN Route Control. Права файла должны оставаться 0600.",
        "# Чтобы сменить пароль, остановите сервис и замените password_hash и password_salt",
        "# одной строкой password=новый-пароль. После запуска она будет захэширована.",
        f"bind_if={','.join(data['bind_if'])}",
        f"port={data['port']}",
        f"session_ttl={data['session_ttl']}",
        f"session_secret={data['session_secret']}",
        f"password_iters={data['password_iters']}",
        f"password_salt={data['password_salt']}",
        f"password_hash={data['password_hash']}",
        f"awg_conf={data['awg_conf']}",
        f"history_dir={data['history_dir']}",
        f"static_dir={data['static_dir']}",
        f"vpn_if={data['vpn_if']}",
        f"wan_if={data['wan_if']}",
        f"ap_if={data['ap_if']}",
        f"amnezia_source={data['amnezia_source']}",
        "",
    ]
    path = Path(CONF_PATH)
    temp_path = None
    try:
        fd, temp_path = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write("\n".join(lines))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    finally:
        if temp_path and os.path.exists(temp_path):
            os.unlink(temp_path)


def check_password(password):
    if not isinstance(password, str):
        return False
    salt = bytes.fromhex(SETTINGS["password_salt"])
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, SETTINGS["password_iters"]
    ).hex()
    return hmac.compare_digest(digest, SETTINGS["password_hash"])


def change_panel_password(current, new, confirmation, ip):
    if rate_limited(ip):
        raise ClientError(429, "Слишком много попыток, подождите")
    if not isinstance(current, str) or not isinstance(new, str) or not isinstance(confirmation, str):
        raise ClientError(400, "Заполните все поля")
    if new != confirmation:
        raise ClientError(400, "Новые пароли не совпадают")
    if len(new) < 12 or len(new) > 128:
        raise ClientError(400, "Новый пароль должен содержать от 12 до 128 символов")
    with SETTINGS_LOCK:
        if not check_password(current):
            note_failure(ip)
            raise ClientError(401, "Неверный текущий пароль")
        if current == new:
            raise ClientError(400, "Новый пароль совпадает с текущим")
        updated = dict(SETTINGS)
        salt = secrets.token_bytes(16)
        updated["password_salt"] = salt.hex()
        updated["password_hash"] = hashlib.pbkdf2_hmac(
            "sha256", new.encode(), salt, updated["password_iters"]
        ).hex()
        write_settings(updated)
        SETTINGS.update(updated)
        with SESSION_LOCK:
            SESSIONS.clear()
    note_success(ip)


def rate_limited(ip):
    with FAIL_LOCK:
        count, until = FAILS.get(ip, (0, 0))
        return time.time() < until


def note_failure(ip):
    with FAIL_LOCK:
        count, _until = FAILS.get(ip, (0, 0))
        count += 1
        delay = min(60, 2 ** min(count, 5)) if count >= 5 else 0
        FAILS[ip] = (count, time.time() + delay)


def note_success(ip):
    with FAIL_LOCK:
        FAILS.pop(ip, None)


def new_session():
    token = secrets.token_urlsafe(32)
    with SESSION_LOCK:
        now = time.time()
        expired = [key for key, exp in SESSIONS.items() if exp < now]
        for key in expired:
            del SESSIONS[key]
        SESSIONS[token] = now + SETTINGS["session_ttl"]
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
    if not token:
        return
    with SESSION_LOCK:
        SESSIONS.pop(token, None)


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
    return {
        "endpoint": endpoint,
        "address": field(sections, "Interface", "Address"),
    }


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


def atomic_write(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(text.encode("utf-8"))
        os.fchmod(fd, mode)
    except Exception:
        os.close(fd)
        os.unlink(tmp)
        raise
    os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, mode)


def history_root():
    root = Path(SETTINGS["history_dir"])
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    return root


def active_path():
    return history_root().parent / "active"


def tunnel_mode():
    try:
        mode = MODE_PATH.read_text(encoding="utf-8").strip()
        return mode if mode in ("direct", "xray") else "vpn"
    except OSError:
        return "vpn"


def write_tunnel_mode(mode):
    atomic_write(MODE_PATH, mode + "\n")


def tunnel_service_active():
    try:
        return subprocess.run(
            ["systemctl", "is-active", "--quiet", f"awg-quick@{SETTINGS['vpn_if']}.service"],
            capture_output=True,
            timeout=6,
        ).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def read_active():
    path = active_path()
    if not path.is_file():
        return ""
    value = path.read_text(encoding="utf-8").strip()
    return value if ID_RE.fullmatch(value) else ""


def write_active(config_id):
    path = active_path()
    path.write_text(config_id + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def config_dir(config_id):
    if not ID_RE.fullmatch(config_id or ""):
        raise ClientError(404, "Нет такого конфига")
    path = history_root() / config_id
    if not path.is_dir():
        raise ClientError(404, "Нет такого конфига")
    return path


def read_meta(config_id):
    path = config_dir(config_id) / "meta.json"
    return json.loads(path.read_text(encoding="utf-8"))


def write_meta(config_id, meta):
    path = config_dir(config_id) / "meta.json"
    path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def read_stored(config_id):
    return (config_dir(config_id) / "config.conf").read_text(encoding="utf-8")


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
    active = selected if tunnel_mode() == "vpn" else ""
    items = []
    for path in history_root().iterdir():
        if not path.is_dir() or not ID_RE.fullmatch(path.name):
            continue
        try:
            meta = json.loads((path / "meta.json").read_text(encoding="utf-8"))
            items.append(public_item(path.name, meta, active))
        except (OSError, json.JSONDecodeError, ClientError):
            continue
    items.sort(key=lambda item: item.get("created_at") or "", reverse=True)
    items.sort(key=lambda item: not item["active"])
    live = ""
    awg = Path(SETTINGS["awg_conf"])
    if awg.is_file():
        live = fingerprint(awg.read_text(encoding="utf-8"))
    drift = tunnel_mode() == "vpn"
    if active:
        try:
            drift = fingerprint(read_stored(active)) != live
        except (OSError, ClientError):
            drift = True
    return {"active_id": active, "selected_id": selected, "drift": drift, "items": items}


def clean_name(name, endpoint):
    name = re.sub(r"\s+", " ", (name or "").strip())
    name = "".join(ch for ch in name if ch.isprintable())
    if not name:
        name = endpoint.split(":")[0] or "Конфиг"
    if len(name) > 40:
        raise ClientError(400, "Имя длиннее 40 символов")
    return name


def save_config(name, text, make_active=False):
    if len(text.encode("utf-8")) > 65536:
        raise ClientError(400, "Файл слишком большой")
    text = normalize(text)
    info = describe(text)
    name = clean_name(name, info["endpoint"])
    digest = fingerprint(text)
    for path in history_root().iterdir():
        if not path.is_dir() or not ID_RE.fullmatch(path.name):
            continue
        try:
            current = (path / "config.conf").read_text(encoding="utf-8")
        except OSError:
            continue
        if fingerprint(current) == digest:
            raise ClientError(409, "Такой конфиг уже сохранён")
    config_id = secrets.token_hex(4)
    folder = history_root() / config_id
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
    log(f"saved config {config_id} endpoint={info['endpoint']}")
    return public_item(config_id, meta, read_active())


def import_live():
    awg = Path(SETTINGS["awg_conf"])
    if not awg.is_file():
        raise ClientError(400, "Файла туннеля нет")
    text = awg.read_text(encoding="utf-8")
    digest = fingerprint(text)
    active = read_active()
    for path in history_root().iterdir():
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
    info = describe(text)
    item = save_config("Текущий", text, make_active=True)
    item["existed"] = False
    item["endpoint"] = info["endpoint"]
    return {"ok": True, "existed": False, "item": item}


def ensure_seed():
    root = history_root()
    if any(path.is_dir() and ID_RE.fullmatch(path.name) for path in root.iterdir()):
        return
    awg = Path(SETTINGS["awg_conf"])
    if not awg.is_file():
        return
    text = awg.read_text(encoding="utf-8")
    try:
        describe(text)
    except ClientError as exc:
        log(f"live config was not imported: {exc}")
        return
    save_config("Основной", text, make_active=True)
    log("imported live config as Основной")


def run_cmd(args, timeout):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise ClientError(504, scrub(f"таймаут: {' '.join(args)}")) from exc
    if result.returncode != 0:
        detail = result.stderr or result.stdout or "команда не выполнилась"
        raise ClientError(500, scrub(detail))


def handshake_age():
    try:
        output = subprocess.check_output(
            ["awg", "show", SETTINGS["vpn_if"], "latest-handshakes"],
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    parts = output.split()
    if len(parts) < 2 or not parts[1].isdigit() or int(parts[1]) <= 0:
        return None
    return max(0, int(time.time() - int(parts[1])))


def wait_online():
    deadline = time.time() + 25
    last = "нет свежего рукопожатия"
    while time.time() < deadline:
        age = handshake_age()
        if age is not None and age < 90:
            ping = subprocess.run(
                ["ping", "-I", SETTINGS["vpn_if"], "-c", "1", "-W", "3", "1.1.1.1"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if ping.returncode == 0:
                return
            last = "ping через туннель не прошёл"
        time.sleep(1)
    raise ClientError(502, last)


XRAY_UNIT = "vpn-route-control-xray.service"


def xray_library():
    library = xray_client.Library(MODE_PATH.parent, atomic_write)
    library.device = True
    return library


def xray_ping():
    start = time.monotonic()
    result = subprocess.run(
        ["curl", "-q", "--silent", "--max-time", "10", "--noproxy", "",
         "--proxy", "socks5h://127.0.0.1:12347", "-o", "/dev/null", "-w", "%{http_code}",
         "https://www.gstatic.com/generate_204"], capture_output=True, timeout=12)
    return {"ok": result.returncode == 0 and result.stdout == b"204",
            "ms": round((time.monotonic() - start) * 1000)}


def apply_xray():
    run_cmd([RULES_PATH], 45)
    run_cmd(["systemctl", "stop", f"awg-quick@{SETTINGS['vpn_if']}.service"], 45)
    run_cmd(["systemctl", "restart", XRAY_UNIT], 35)


def restore_network(mode):
    write_tunnel_mode(mode)
    {"direct": apply_direct_network, "vpn": apply_network, "xray": apply_xray}[mode]()


def activate_xray(key, config):
    ap_ip = iface_ipv4(SETTINGS["ap_if"])
    if not ap_ip:
        raise ClientError(503, "У точки доступа нет IPv4-адреса")
    for inbound in config["inbounds"]:
        if inbound["port"] == 12346:
            inbound["listen"] = ap_ip
    library = xray_library()
    previous = tunnel_mode()
    backup = library.live.read_text() if library.live.exists() else None
    atomic_write(library.live, json.dumps(config))
    try:
        write_tunnel_mode("xray")
        apply_xray()
        for _ in range(3):
            time.sleep(0.5)
            if xray_ping()["ok"]:
                atomic_write(library.selected, key)
                return
        raise ClientError(502, "Нет ответа через Xray")
    except Exception as exc:
        try:
            if backup is None:
                library.live.unlink(missing_ok=True)
            else:
                atomic_write(library.live, backup)
            restore_network(previous)
        except Exception as rollback:
            raise ClientError(500, "Ошибка Xray. Не удалось восстановить маршрут") from rollback
        raise ClientError(502, "Проверка Xray не прошла. Прежний режим восстановлен") from exc


def xray_request(method, path, body):
    fd = hold_lock()
    try:
        return xray_library().request(method, path, body, tunnel_mode() == "xray",
                                      activate_xray, disable_tunnel_locked)
    finally:
        release_lock(fd)


def apply_network():
    run_cmd([RULES_PATH], 30)
    run_cmd(["systemctl", "restart", f"awg-quick@{SETTINGS['vpn_if']}.service"], 45)
    run_cmd([RULES_PATH], 30)
    try:
        subprocess.run(
            ["systemctl", "start", "hostapd.service", "dnsmasq.service"],
            capture_output=True,
            text=True,
            timeout=20,
        )
    except subprocess.SubprocessError:
        log("wifi services were not started")


def apply_direct_network():
    run_cmd(["systemctl", "stop", f"awg-quick@{SETTINGS['vpn_if']}.service"], 45)
    run_cmd([RULES_PATH], 30)
    run_cmd(["systemctl", "start", "hostapd.service", "dnsmasq.service"], 30)


def disable_tunnel_locked():
    previous_mode = tunnel_mode()
    if previous_mode == "direct" and not tunnel_service_active():
        return {"ok": True, "unchanged": True}
    write_tunnel_mode("direct")
    try:
        apply_direct_network()
    except Exception as exc:
        write_tunnel_mode(previous_mode)
        if previous_mode in ("vpn", "xray"):
            try:
                restore_network(previous_mode)
            except Exception as rollback_exc:
                log("direct-mode rollback failed: " + scrub(str(rollback_exc)))
                raise ClientError(500, "Не удалось переключить сеть и вернуть VPN") from rollback_exc
        raise ClientError(502, "Не удалось выключить VPN, прежний режим восстановлен") from exc
    log("tunnel disabled; Wi-Fi uses the active WAN")
    return {"ok": True, "unchanged": False}


def disable_tunnel():
    fd = hold_lock()
    try:
        return disable_tunnel_locked()
    finally:
        release_lock(fd)


def resume_tunnel():
    selected = read_active()
    if not selected:
        raise ClientError(409, "Сначала включите конфиг из библиотеки")
    return activate(selected)


def split_summary():
    try:
        return split_routing.summarize(split_routing.load_state(SPLIT_PATH), tunnel_mode())
    except ValueError as exc:
        raise ClientError(500, str(exc)) from exc


def update_split(changes):
    fd = hold_lock()
    try:
        previous = split_routing.load_state(SPLIT_PATH)
        updated = dict(previous)
        updated.update(changes)
        if updated["route_mode"] not in ("vpn_only", "bypass"):
            raise ClientError(400, "Неизвестный режим маршрутизации")
        if not isinstance(updated["enabled"], bool):
            raise ClientError(400, "Некорректное состояние переключателя")
        if updated["enabled"] and not updated["prefixes"]:
            raise ClientError(409, "Сначала загрузите список адресов")
        if updated == previous:
            return split_routing.summarize(updated, tunnel_mode())
        split_routing.save_state(SPLIT_PATH, updated)
        if tunnel_mode() == "vpn":
            try:
                run_cmd([RULES_PATH], 45)
            except Exception as exc:
                split_routing.save_state(SPLIT_PATH, previous)
                try:
                    run_cmd([RULES_PATH], 45)
                except Exception as rollback_exc:
                    log("split routing rollback failed: " + scrub(str(rollback_exc)))
                    raise ClientError(500, "Не удалось вернуть прежние правила маршрутизации") from rollback_exc
                raise ClientError(502, "Не удалось применить список, прежний режим восстановлен") from exc
        return split_routing.summarize(updated, tunnel_mode())
    except ValueError as exc:
        raise ClientError(400, str(exc)) from exc
    finally:
        release_lock(fd)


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
        log("split list download failed: " + scrub(str(exc)))
        raise ClientError(502, "Не удалось скачать список с iplist.opencck.org") from exc
    return update_split(parsed)


def hold_lock():
    fd = os.open(LOCK_PATH, os.O_CREAT | os.O_RDWR, 0o644)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def release_lock(fd):
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)


def mark_result(config_id, result):
    meta = read_meta(config_id)
    meta["last_applied_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    meta["last_result"] = result
    info = describe(read_stored(config_id))
    meta["endpoint"] = info["endpoint"]
    meta["address"] = info["address"]
    write_meta(config_id, meta)


def activate(config_id):
    fd = hold_lock()
    try:
        return activate_locked(config_id)
    finally:
        release_lock(fd)


def activate_locked(config_id):
    text = normalize(read_stored(config_id))
    describe(text)
    awg = Path(SETTINGS["awg_conf"])
    live = awg.read_text(encoding="utf-8") if awg.is_file() else ""
    previous_mode = tunnel_mode()
    if previous_mode == "vpn" and fingerprint(live) == fingerprint(text):
        write_active(config_id)
        mark_result(config_id, "уже был включён")
        return {"ok": True, "unchanged": True}
    backup = live
    try:
        atomic_write(awg, text)
        write_tunnel_mode("vpn")
        apply_network()
        wait_online()
    except Exception as exc:
        log(f"activate {config_id} failed: {scrub(str(exc))}")
        try:
            if backup:
                atomic_write(awg, backup)
            else:
                awg.unlink(missing_ok=True)
            restore_network(previous_mode)
        except Exception as rollback_exc:
            log(f"rollback failed: {scrub(str(rollback_exc))}")
            raise ClientError(
                500, "Переключение сорвалось, и вернуть старый конфиг тоже не удалось"
            ) from rollback_exc
        mark_result(config_id, "нет связи, оставлен прежний")
        if previous_mode == "vpn":
            try:
                wait_online()
            except ClientError:
                raise ClientError(502, "Связи нет. Прежний файл возвращён, туннель ещё поднимается") from exc
        if previous_mode == "direct":
            raise ClientError(502, "Связи нет, оставлено прямое подключение") from exc
        raise ClientError(502, "Связи нет, снова включён прежний конфиг") from exc
    write_active(config_id)
    mark_result(config_id, "связь есть")
    log(f"activated {config_id}")
    return {"ok": True, "unchanged": False}


def delete_config(config_id):
    fd = hold_lock()
    try:
        folder = config_dir(config_id)
        if config_id == read_active():
            if tunnel_mode() != "xray":
                disable_tunnel_locked()
            active_path().unlink(missing_ok=True)
            Path(SETTINGS["awg_conf"]).unlink(missing_ok=True)
        for child in folder.iterdir():
            child.unlink()
        folder.rmdir()
        log(f"deleted {config_id}")
    finally:
        release_lock(fd)


def rename_config(config_id, name):
    meta = read_meta(config_id)
    meta["name"] = clean_name(name, meta.get("endpoint") or "")
    write_meta(config_id, meta)
    return public_item(config_id, meta, read_active())


def endpoint_host(endpoint):
    endpoint = (endpoint or "").strip()
    if endpoint.startswith("["):
        return endpoint.split("]", 1)[0][1:]
    if ":" in endpoint:
        return endpoint.rsplit(":", 1)[0]
    return endpoint


def command_text(args):
    try:
        return subprocess.check_output(args, text=True, timeout=5).strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def transfer_bytes():
    output = command_text(["awg", "show", SETTINGS["vpn_if"], "transfer"])
    parts = output.split()
    if len(parts) >= 3 and parts[1].isdigit() and parts[2].isdigit():
        return int(parts[1]), int(parts[2])
    return None, None


def current_endpoint():
    output = command_text(["awg", "show", SETTINGS["vpn_if"], "endpoints"])
    parts = output.split()
    if len(parts) >= 2 and parts[1] != "(none)":
        return parts[1]
    return ""


def route_for(endpoint):
    host = endpoint_host(endpoint)
    if not host:
        return ""
    try:
        result = subprocess.run(
            ["ip", "route", "get", host],
            capture_output=True,
            text=True,
            timeout=4,
        )
    except subprocess.SubprocessError:
        return ""
    line = (result.stdout or "").splitlines()
    return line[0] if line else ""


def dhcp_clients():
    found = {}
    path = Path("/var/lib/misc/dnsmasq.leases")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return found
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        name = parts[3]
        found[parts[1].lower()] = {"ip": parts[2], "name": "" if name == "*" else name}
    return found


def wifi_stations():
    leases = dhcp_clients()
    output = command_text(["hostapd_cli", "-p", "/run/hostapd", "-i", SETTINGS["ap_if"], "all_sta"])
    stations = []
    current = None
    for line in output.splitlines():
        line = line.strip()
        if re.fullmatch(r"[0-9a-fA-F:]{17}", line):
            current = {"mac": line.lower()}
            stations.append(current)
            continue
        if current is None or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key in {"connected_time", "rx_bytes", "tx_bytes"} and value.isdigit():
            current[key] = int(value)
    public = []
    for item in stations:
        lease = leases.get(item["mac"], {})
        public.append({
            "name": lease.get("name") or "",
            "ip": lease.get("ip") or "",
            "connected_s": item.get("connected_time"),
            "rx": item.get("rx_bytes"),
            "tx": item.get("tx_bytes"),
        })
    public.sort(key=lambda item: item.get("ip") or "999")
    return public


def wifi_status():
    output = command_text(["hostapd_cli", "-p", "/run/hostapd", "-i", SETTINGS["ap_if"], "status"])
    info = {}
    for line in output.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            info[key] = value
    state = info.get("state") or ""
    try:
        reported = int(info.get("num_sta[0]") or info.get("num_sta") or 0)
    except ValueError:
        reported = 0
    stations = wifi_stations() if state == "ENABLED" else []
    clients = len(stations) if stations else reported
    if state == "ENABLED":
        label = "Включена"
    elif state:
        label = "Поднимается"
    else:
        label = "Не поднята"
    return {
        "up": state == "ENABLED",
        "label": label,
        "ssid": info.get("ssid[0]") or info.get("ssid") or "",
        "clients": clients if state == "ENABLED" else 0,
        "stations": stations,
    }


def temperature():
    zones = sorted(Path("/sys/class/thermal").glob("thermal_zone*/temp"))
    chosen = None
    for zone in zones:
        try:
            value = int(zone.read_text().strip())
        except (OSError, ValueError):
            continue
        if 1000 <= value <= 130000:
            chosen = value if chosen is None else max(chosen, value)
    if chosen is None:
        return None
    return round(chosen / 1000)


def active_wan():
    primary = SETTINGS["wan_if"]
    if Path("/usr/local/sbin/vpn-route-control-wan.sh").exists():
        routes = command_text(["ip", "-4", "route", "show", "default"])
        for line in routes.splitlines():
            match = re.search(r"\bdev (\S+)", line)
            if match and "linkdown" not in line and match[1] in (primary, "usb0"):
                return match[1]
    return primary


def collect_status():
    wan = active_wan()
    mode = tunnel_mode()
    endpoint = current_endpoint() if mode == "vpn" else ""
    route = route_for(endpoint) if endpoint else ""
    rx, tx = transfer_bytes() if mode == "vpn" else (0, 0)
    age = handshake_age() if mode == "vpn" else None
    wifi = wifi_status()
    active = read_active()
    name = ""
    if active:
        try:
            name = read_meta(active).get("name") or ""
        except (OSError, json.JSONDecodeError, ClientError):
            name = ""
    via = ""
    via_match = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", route)
    if via_match:
        via = via_match.group(1)
    if f"dev {wan}" in route:
        route_ok = True
        label = "USB-модем" if wan == "usb0" else "По кабелю"
        route_label = f"{label} → {via}" if via else label
        route_hint = "Маршрут до VPN-сервера через " + wan
    elif route:
        route_ok = False
        route_label = "Через сам туннель"
        route_hint = "Так быть не должно: путь до VPN-сервера идёт через сам туннель."
    else:
        route_ok = False
        route_label = "Нет пути"
        route_hint = "Нет пути до VPN-сервера."
    online = mode == "vpn" and age is not None and age < 180
    if mode == "xray":
        library = xray_library()
        active = library.current()
        item = library.item(active) if active else {}
        endpoint = item.get("endpoint", "")
        name = "Xray · " + item.get("name", "")
        online = subprocess.run(["systemctl", "is-active", "--quiet", XRAY_UNIT], timeout=5).returncode == 0
        route_ok, route_label, route_hint = online, "Xray", "Правила профиля Xray"
    return {
        "online": online,
        "mode": mode,
        "selected_id": active,
        "handshake_age": age,
        "rx": rx,
        "tx": tx,
        "endpoint": endpoint,
        "lan_ip": iface_ipv4(wan),
        "wan_if": wan,
        "route_label": route_label,
        "route_hint": route_hint,
        "route_via": via,
        "route_ok": route_ok,
        "wifi": wifi,
        "temp_c": temperature(),
        "active_id": active if mode != "direct" else "",
        "active_name": name,
    }


AWG_PACKAGES = ("amneziawg", "amneziawg-tools", "amneziawg-dkms")


def version_is_newer(candidate, installed):
    if not candidate or not installed or candidate == "(none)" or installed == "(none)":
        return False
    result = subprocess.run(
        ["dpkg", "--compare-versions", candidate, "gt", installed],
        capture_output=True,
        text=True,
    )
    return result.returncode == 0


POLICY_CACHE = Path("/run/orange-pi-amnezia-policy.json" if LEGACY else "/run/vpn-route-control-amnezia-policy.json")


def read_package_policy():
    # На этой плате apt-cache открывает списки долго, короткого таймаута панели не хватает.
    try:
        output = subprocess.check_output(
            ["apt-cache", "policy", *AWG_PACKAGES],
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        output = ""
    found = {}
    current = None
    for line in output.splitlines():
        if line and not line.startswith((" ", "\t")):
            current = line.rstrip(":").strip()
            found[current] = {"name": current, "installed": "", "candidate": ""}
            continue
        if current is None:
            continue
        stripped = line.strip()
        if stripped.startswith("Installed:"):
            found[current]["installed"] = stripped.split(":", 1)[1].strip()
        elif stripped.startswith("Candidate:"):
            found[current]["candidate"] = stripped.split(":", 1)[1].strip()
    items = []
    for name in AWG_PACKAGES:
        item = found.get(name) or {"name": name, "installed": "", "candidate": ""}
        item["update"] = version_is_newer(item["candidate"], item["installed"])
        items.append(item)
    return items


def cached_policy():
    if not POLICY_CACHE.is_file():
        return [], False
    try:
        data = json.loads(POLICY_CACHE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [], False
    return data.get("packages") or [], bool(data.get("checked"))


def store_policy(packages):
    POLICY_CACHE.write_text(
        json.dumps({"checked": True, "packages": packages}, ensure_ascii=False),
        encoding="utf-8",
    )


def report_path():
    return Path(SETTINGS["history_dir"]).parent / "amnezia-report.json"


def notable_lines(text, limit=30):
    kept = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or re.search(r"(?i)(private\s*key|preshared|password|passphrase)", line):
            continue
        interesting = line.startswith((
            "Hit:", "Get:", "Ign:", "Err:", "E:", "W:",
            "Unpacking ", "Setting up ", "Processing triggers ",
            "Building ", "Module ", "Removing ", "Commandline:",
            "Upgrade:", "Install:", "Start-Date:", "End-Date:",
        ))
        if interesting or "amneziawg" in line.lower() or "dkms" in line.lower():
            kept.append(line[:220])
    return kept[-limit:]


def write_report(report):
    path = report_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def report_from_apt_history():
    path = Path("/var/log/apt/history.log")
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    blocks = [part.strip() for part in re.split(r"(?=^Start-Date:)", text, flags=re.M) if "amnezia" in part.lower()]
    if not blocks:
        return None
    block = blocks[-1]
    started = ""
    for line in block.splitlines():
        if line.startswith("Start-Date:"):
            started = line.split(":", 1)[1].strip()
            break
    upgraded = "Upgrade:" in block or "Install:" in block
    return {
        "at": started,
        "kind": "upgrade" if upgraded else "note",
        "ok": True,
        "summary": "AmneziaWG обновлён" if upgraded else "Была операция с пакетами AmneziaWG",
        "lines": notable_lines(block, 24),
    }


def read_report():
    path = report_path()
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    seeded = report_from_apt_history()
    if seeded:
        write_report(seeded)
    return seeded


def save_check_report(packages):
    lines = []
    newer = False
    for item in packages:
        mark = "новее в репозитории" if item["update"] else "совпадает"
        if item["update"]:
            newer = True
        lines.append(
            f"{item['name']}: {mark}. Стоит {item['installed'] or '—'}, доступно {item['candidate'] or '—'}."
        )
    write_report({
        "at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "kind": "check",
        "ok": True,
        "summary": "Есть сборка новее" if newer else "Сборка актуальна",
        "lines": lines,
    })


def save_upgrade_report(ok, summary, output, extra=None):
    lines = notable_lines(output)
    for line in extra or []:
        if line not in lines:
            lines.append(line)
    write_report({
        "at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "kind": "upgrade",
        "ok": ok,
        "summary": summary,
        "lines": lines[-30:],
    })


def awg_tool_version():
    output = command_text(["awg", "--version"])
    match = re.search(r"v\d[\w.+-]*", output)
    return match.group(0) if match else ""


def headers_ready():
    return (Path("/lib/modules") / os.uname().release / "build").exists()


def amnezia_view(packages, checked):
    return {
        "tools": awg_tool_version(),
        "module": command_text(["modinfo", "-F", "version", "amneziawg"]),
        "packages": packages,
        "update": any(item["update"] for item in packages),
        "module_update": any(item["name"] == "amneziawg-dkms" and item["update"] for item in packages),
        "headers": headers_ready(),
        "checked": checked,
        "report": read_report(),
    }


def amnezia_status():
    packages, checked = cached_policy()
    return amnezia_view(packages, checked)


def refresh_amnezia_lists():
    # Документация AmneziaWG обновляет тот же репозиторий, из которого ставился пакет.
    run_cmd(
        [
            "apt-get",
            "update",
            "-o",
            "Dir::Etc::sourcelist=" + SETTINGS["amnezia_source"],
            "-o",
            "Dir::Etc::sourceparts=-",
            "-o",
            "APT::Get::List-Cleanup=0",
        ],
        120,
    )
    packages = read_package_policy()
    store_policy(packages)
    save_check_report(packages)
    return amnezia_view(packages, True)


def reload_tunnel_module():
    subprocess.run(
        ["systemctl", "stop", f"awg-quick@{SETTINGS['vpn_if']}.service"],
        capture_output=True,
        text=True,
        timeout=40,
    )
    time.sleep(1)
    subprocess.run(["modprobe", "-r", "amneziawg"], capture_output=True, text=True, timeout=20)
    run_cmd(["modprobe", "amneziawg"], 20)
    apply_network()
    wait_online()


def upgrade_amnezia():
    current = refresh_amnezia_lists()
    if not current["update"]:
        current["ok"] = True
        current["unchanged"] = True
        return current
    module_update = current["module_update"] and current["headers"]
    if current["module_update"] and not current["headers"]:
        names = ["amneziawg-tools"] if any(
            item["name"] == "amneziawg-tools" and item["update"] for item in current["packages"]
        ) else []
        if not names:
            raise ClientError(
                409,
                "Новый модуль ядра есть, но для этого ядра нет заголовков. Обновление остановлено, туннель не трогал.",
            )
    else:
        names = [item["name"] for item in current["packages"] if item["update"]]
    fd = hold_lock()
    try:
        env = os.environ.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        result = subprocess.run(
            [
                "apt-get",
                "install",
                "-y",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
                *names,
            ],
            capture_output=True,
            text=True,
            timeout=900,
            env=env,
        )
        output = (result.stdout or "") + "\n" + (result.stderr or "")
        if result.returncode != 0:
            save_upgrade_report(False, "Обновление не выполнилось", output)
            raise ClientError(500, "Пакеты не обновились. " + scrub(output))
        if module_update and tunnel_mode() == "vpn":
            try:
                reload_tunnel_module()
            except Exception as exc:
                log("amnezia module reload failed: " + scrub(str(exc)))
                save_upgrade_report(
                    False,
                    "Пакеты записаны, туннель не поднялся",
                    output,
                    ["Туннель после нового модуля не поднялся."],
                )
                raise ClientError(
                    502,
                    "Пакеты записаны, но туннель после нового модуля не поднялся.",
                ) from exc
    finally:
        release_lock(fd)
    packages = read_package_policy()
    store_policy(packages)
    restarted = module_update and tunnel_mode() == "vpn"
    extra = ["Туннель перезапущен."] if restarted else ["Туннель не запускался."] if module_update else ["Модуль ядра не перезапускался."]
    save_upgrade_report(True, "AmneziaWG обновлён", output, extra)
    fresh = amnezia_view(packages, True)
    fresh["ok"] = True
    fresh["unchanged"] = False
    fresh["restarted"] = restarted
    log("amnezia packages upgraded: " + ",".join(names))
    return fresh


def ping_tunnel():
    if tunnel_mode() == "xray":
        return xray_ping()
    if tunnel_mode() == "direct":
        raise ClientError(409, "VPN выключен")
    started = time.perf_counter()
    result = subprocess.run(
        ["ping", "-I", SETTINGS["vpn_if"], "-c", "1", "-W", "3", "1.1.1.1"],
        capture_output=True,
        text=True,
        timeout=8,
    )
    return {
        "ok": result.returncode == 0,
        "ms": round((time.perf_counter() - started) * 1000),
    }


HOSTAPD_CONF = Path("/etc/hostapd/hostapd.conf")


def read_hostapd():
    text = HOSTAPD_CONF.read_text(encoding="utf-8")
    ssid = ""
    password = ""
    for line in text.splitlines():
        if line.startswith("ssid="):
            ssid = line.split("=", 1)[1]
        elif line.startswith("wpa_passphrase="):
            password = line.split("=", 1)[1]
    return text, ssid, password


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


def render_hostapd(text, ssid, password):
    lines = []
    saw_ssid = False
    saw_pass = False
    for line in text.splitlines():
        if line.startswith("ssid="):
            lines.append("ssid=" + ssid)
            saw_ssid = True
        elif line.startswith("wpa_passphrase=") or line.startswith("wpa_psk="):
            if not saw_pass:
                lines.append("wpa_passphrase=" + password)
                saw_pass = True
        else:
            lines.append(line)
    if not saw_ssid or not saw_pass:
        raise ClientError(500, "В настройках точки доступа нет имени или пароля")
    body = "\n".join(lines)
    if text.endswith("\n"):
        body += "\n"
    return body


def wait_ap(timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if wifi_status()["up"]:
            return
        time.sleep(0.4)
    raise ClientError(502, "Точка доступа не поднялась")


def update_wifi(ssid, password):
    ssid, password = validate_wifi(ssid, password)
    original, current_ssid, current_password = read_hostapd()
    if ssid == current_ssid and password == current_password:
        return {"ok": True, "unchanged": True, "ssid": ssid}
    updated = render_hostapd(original, ssid, password)
    fd = hold_lock()
    try:
        atomic_write(HOSTAPD_CONF, updated, 0o600)
        try:
            run_cmd(["systemctl", "restart", "hostapd.service"], 30)
            wait_ap()
        except Exception as exc:
            log("wifi update failed: " + scrub(str(exc)))
            atomic_write(HOSTAPD_CONF, original, 0o600)
            try:
                run_cmd(["systemctl", "restart", "hostapd.service"], 30)
                wait_ap()
            except Exception as rollback_exc:
                log("wifi rollback failed: " + scrub(str(rollback_exc)))
                raise ClientError(500, "Не удалось вернуть прежнюю сеть") from rollback_exc
            raise ClientError(502, "Сеть не поднялась, вернул прежнее имя и пароль") from exc
        log(f"wifi updated ssid={ssid}")
        return {"ok": True, "unchanged": False, "ssid": ssid}
    finally:
        release_lock(fd)


def iface_ipv4(iface):
    output = command_text(["ip", "-4", "-br", "addr", "show", "dev", iface])
    match = re.search(r"(\d+\.\d+\.\d+\.\d+)/\d+", output)
    return match.group(1) if match else ""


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

    def do_OPTIONS(self):
        self.send_bytes(204, b"", "text/plain; charset=utf-8")

    def dispatch(self, method):
        try:
            self.route(method)
        except ClientError as exc:
            self.send_json(exc.code, {"error": str(exc)})
        except Exception as exc:
            log("request failed: " + scrub(str(exc)))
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
            changes = {}
            for key in ("enabled", "route_mode"):
                if key in body:
                    changes[key] = body[key]
            self.send_json(200, update_split(changes))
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
            self.send_json(200, refresh_amnezia_lists())
            return
        if path == "/api/amnezia/upgrade" and method == "POST":
            self.send_json(200, upgrade_amnezia())
            return
        if path == "/api/wifi" and method == "GET":
            _text, ssid, password = read_hostapd()
            self.send_json(200, {"ssid": ssid, "password": password})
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
        with SETTINGS_LOCK:
            if not check_password(body.get("password")):
                note_failure(ip)
                raise ClientError(401, "Неверный пароль")
            token = new_session()
        note_success(ip)
        cookie = (
            f"opi_session={token}; HttpOnly; SameSite=Strict; Path=/; "
            f"Max-Age={SETTINGS['session_ttl']}"
        )
        self.send_json(200, {"ok": True}, [("Set-Cookie", cookie)])

    def logout(self):
        drop_session(self.cookie_token())
        self.send_json(200, {"ok": True}, [("Set-Cookie", "opi_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")])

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
        path = Path(SETTINGS["static_dir"]) / name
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
        self.wfile.write(body)


class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    timeout = 30


def ensure_binds():
    wanted = {"127.0.0.1"}
    for iface in SETTINGS["bind_if"]:
        ip = iface_ipv4(iface)
        if ip:
            wanted.add(ip)
    with BIND_LOCK:
        have = {server.server_address[0] for server in SERVERS}
        for ip in sorted(wanted - have):
            try:
                server = Server((ip, SETTINGS["port"]), Handler)
                SERVERS.append(server)
                threading.Thread(target=server.serve_forever, name=f"http-{ip}", daemon=True).start()
                log(f"listen http://{ip}:{SETTINGS['port']}")
            except OSError as exc:
                log(f"bind {ip} failed: {exc}")
    return bool(SERVERS)


def bind_loop():
    while not STOP:
        ensure_binds()
        time.sleep(15)


def stop_handler(signum, _frame):
    global STOP
    STOP = True
    log(f"signal {signum}")


def main():
    global SETTINGS
    os.umask(0o077)
    SETTINGS = load_settings()
    ensure_seed()
    xray_library().subs.schedule()
    if not ensure_binds():
        raise SystemExit("nowhere to listen")
    threading.Thread(target=bind_loop, name="rebind", daemon=True).start()
    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    while not STOP:
        time.sleep(0.4)
    for server in list(SERVERS):
        threading.Thread(target=server.shutdown, daemon=True).start()
    log("stopped")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
