"""Private, atomic subscription snapshots. Network I/O runs outside the route lock."""
import json
import re
import threading
import time
import uuid
from urllib.parse import urlsplit

if __package__:
    from . import xray_formats as formats, xray_probes as probes
else:
    import xray_formats as formats, xray_probes as probes

LOCK = threading.RLock()
UPDATING = set()
DEFAULT_AGENT = "Happ/3.0.0"


def merge(old, new):
    # Match the whole batch in passes so a rename cannot steal a stronger match.
    remaining = {s["id"]: s for s in old}
    for fields in (("signature",), ("endpoint", "name"), ("endpoint",), ("group", "name"), ("name",)):
        def index(rows):
            result = {}
            for row in rows:
                key = tuple(row[k] for k in fields)
                result[key] = None if key in result else row
            return result
        before = index(remaining.values())
        for key, item in index(s for s in new if "id" not in s).items():
            prev = before.get(key)
            if prev and item:
                item["id"] = prev["id"]
                if item["signature"] == prev["signature"]:
                    item["checks"] = prev.get("checks", {})
                del remaining[prev["id"]]
    for item in new:
        item.setdefault("id", uuid.uuid4().hex[:16])


class Store:
    def __init__(self, lib):
        self.lib = lib
        self.path = lib.root / "subscriptions.json"

    def load(self):
        return json.loads(self.path.read_text()) if self.path.exists() else {"subs": {}, "stars": []}

    def save(self, db):
        self.lib.write(self.path, json.dumps(db, ensure_ascii=False, allow_nan=False))

    def find(self, key, db=None):
        db = db or self.load()
        for sub in db["subs"].values():
            for row in sub["rows"]:
                if row["id"] == key:
                    return row
        if db.get("held", {}).get("id") == key and self.lib.current() == key:
            return db["held"]
        raise ValueError("Сервер больше не доступен")

    def public(self, enabled):
        with LOCK:
            db = self.load()
            active = self.lib.current() if enabled else ""
            groups = []
            for sid, sub in db["subs"].items():
                group = {k: sub[k] for k in ("alias", "agent", "auto", "interval", "updated", "error", "skipped", "doh")}
                meta = sub["meta"].copy()
                for key in list(meta):
                    if key.endswith("-url"):
                        meta[key] = f"/api/xray/links/{sid}/{key}"
                group.update(id=sid, title=sub["alias"] or meta.get("profile-title") or urlsplit(sub["url"]).hostname,
                             meta=meta, busy=sid in UPDATING, rows=[])
                for row in sub["rows"]:
                    public = {k: row[k] for k in ("name", "id", "group", "network", "security")}
                    public.update(active=active == row["id"], checks=row.get("checks", {}))
                    group["rows"].append(public)
                groups.append(group)
            held = db.get("held", {})
            return dict(subscriptions=groups, stars=db["stars"], probe=probes.status(),
                        held=held.get("name") if active and held.get("id") == active else None)

    def refresh(self, sid, changes=None, new=False):
        with LOCK:
            db = self.load()
            if len(UPDATING) >= 3:
                raise ValueError("Дождитесь обновления подписок")
            if sid in UPDATING:
                raise ValueError("Уже обновляется")
            previous = db["subs"].get(sid)
            if not previous and not new:
                raise ValueError("Подписка не найдена")
            sub = dict(previous or dict(rows=[], alias="", agent=DEFAULT_AGENT, auto=True,
                                        interval=0, doh=False, hwid=str(uuid.uuid4())))
            for k, value in (changes or {}).items():
                if k == "url" and isinstance(value, str) and value:
                    sub[k] = formats.fetch.normalize(value)
                elif k == "interval" and type(value) is int and 0 <= value <= 720:
                    sub[k] = value
                elif k in ("auto", "doh") and type(value) is bool:
                    sub[k] = value
                elif k == "alias" and isinstance(value, str) and len(value) <= 80:
                    sub[k] = value.strip()
                elif k == "agent" and isinstance(value, str) and re.fullmatch("[ -~]{0,180}", value):
                    sub[k] = value.strip() or DEFAULT_AGENT
                elif k != "url":
                    raise ValueError("Проверьте настройки подписки")
            if not sub.get("url"):
                raise ValueError("Введите адрес подписки")
            if any(k != sid and s["url"] == sub["url"] for k, s in db["subs"].items()):
                raise ValueError("Подписка уже добавлена")
            if previous and sub["url"] != previous["url"]:
                sub.pop("demo", None)
                sub["hwid"] = str(uuid.uuid4())
            if previous and changes and all(sub[k] == previous[k] for k in ("url", "agent", "doh")):
                db["subs"][sid] = sub
                self.save(db)
                return
            UPDATING.add(sid)
        try:
            try:
                if sub.get("demo"):
                    rows, meta, skipped = demo(sub["demo"])
                else:
                    rows, meta, skipped = formats.retrieve(sub["url"], sub["agent"], sub["hwid"], sub["doh"])
                merge(sub["rows"], rows)
                for k in ("profile-title", "announce"):
                    if k in meta:
                        meta[k] = meta[k].replace(sub["url"], "…")
            except ValueError as exc:
                if previous:
                    with LOCK:
                        db = self.load()
                        db["subs"][sid].update(error=str(exc), retry=time.time()+900)
                        self.save(db)
                raise
            with LOCK:
                db = self.load()
                if any(k != sid and s["url"] == sub["url"] for k, s in db["subs"].items()):
                    raise ValueError("Подписка уже добавлена")
                if previous:
                    merge_checks = {r["signature"]: r.get("checks", {}) for r in db["subs"][sid]["rows"]}
                    for row in rows:
                        row["checks"] = merge_checks.get(row["signature"], {})
                self.retain(db, sub, rows)
                sub.update(rows=rows, meta=meta, skipped=skipped, updated=int(time.time()), error="", retry=0)
                db["subs"][sid] = sub
                self.save(db)
        finally:
            with LOCK:
                UPDATING.discard(sid)

    def retain(self, db, sub, rows):
        selected = self.lib.current()
        for row in sub["rows"]:
            if row["id"] == selected and not any(r["id"] == selected for r in rows):
                db["held"] = row
        if db.get("held", {}).get("id") != selected:
            db.pop("held", None)

    def check(self, body):
        mode = body.get("mode")
        if mode not in ("tcp", "tunnel"):
            raise ValueError("Выберите тип проверки")
        with LOCK:
            db = self.load()
            rows = [dict(r, doh=s["doh"]) for k, s in db["subs"].items() if not body.get("sid") or k == body["sid"]
                    for r in s["rows"] if not body.get("id") or r["id"] == body["id"]]
            if not rows:
                raise ValueError("Нет серверов для проверки")
            def save(results):
                with LOCK:
                    snapshot = self.load()
                    for sub in snapshot["subs"].values():
                        for r in sub["rows"]:
                            result = results.get((r["id"], r["signature"]))
                            if result:
                                r.setdefault("checks", {})[mode] = result
                    self.save(snapshot)
            probes.start(rows, mode, save)

    def request(self, path, body):
        sid = body.get("sid")
        if not isinstance(sid, str) and sid is not None:
            raise ValueError("Неверная подписка")
        if path == "save":
            sid = sid or uuid.uuid4().hex[:16]
            self.refresh(sid, {k: v for k, v in body.items() if k != "sid"}, not body.get("sid"))
        elif path == "refresh":
            if sid:
                self.refresh(sid)
            else:
                threading.Thread(target=self.update_all, daemon=True).start()
        elif path == "check":
            self.check(body)
        elif path == "cancel":
            probes.cancel()
        else:
            with LOCK:
                db = self.load()
                if path == "star":
                    key = self.find(body.get("id"), db)["id"]
                    stars = db["stars"]
                    if key in stars:
                        stars.remove(key)
                    else:
                        stars.append(key)
                elif path == "remove" and sid in db["subs"] and sid not in UPDATING:
                    self.retain(db, db["subs"].pop(sid), [])
                else:
                    raise ValueError("Операция недоступна")
                self.save(db)
        return {"ok": True}

    def update_all(self, scheduled=False):
        for sid, sub in self.load()["subs"].items():
            hours = sub["interval"] or sub["meta"].get("interval", 12)
            if scheduled and (not sub["auto"] or time.time() < (sub["retry"] or sub["updated"] + hours*3600)):
                continue
            try:
                self.refresh(sid)
            except (ValueError, OSError):
                continue

    def schedule(self):
        def loop():
            while True:
                time.sleep(60)
                try:
                    self.update_all(True)
                except (OSError, ValueError):
                    continue
        threading.Thread(target=loop, daemon=True).start()

    def seed(self):
        if self.path.exists():
            return
        db = self.load()
        for size in (4, 80):
            rows, meta, skipped = demo(size)
            merge([], rows)
            db["subs"][uuid.uuid4().hex[:16]] = dict(rows=rows, meta=meta, skipped=skipped, updated=int(time.time()),
                demo=size, error="", retry=0, alias="", agent=DEFAULT_AGENT, auto=False, interval=0, doh=False,
                url=f"https://demo.invalid/{size}", hwid=str(uuid.uuid4()))
        self.save(db)


def demo(size):
    names = ["🇫🇷 Париж", "🇯🇵 Токио", "🇩🇪 Берлин", "🇳🇱 Амстердам"]
    links = [f"vless://demo@node{i}.invalid:443?security=tls&type=ws#{names[i%4]} · {i+1}" for i in range(size)]
    rows, meta, skipped = formats.parse("\n".join(links).encode(), {"profile-title": f"Демо · {size}",
        "subscriptions-collapse": str(int(size > 10)), "announce": "Учебные серверы эмулятора",
        "subscription-userinfo": f"download=32000000000; total=100000000000; expire={int(time.time()+864000)}"})
    for row in rows:
        row["demo"] = True
    return rows, meta, skipped
