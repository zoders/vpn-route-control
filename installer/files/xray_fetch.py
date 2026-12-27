"""Bounded HTTPS downloader. Run separately so DNS and slow reads share a hard deadline."""
import base64
import http.client
import ipaddress
import json
import socket
import ssl
import sys
from urllib.parse import urljoin, urlsplit, unquote

LIMIT = 4_000_000
FIELDS = ("profile-title", "subscription-userinfo", "profile-update-interval",
          "profile-web-page-url", "support-url", "announce", "announce-url", "subscriptions-collapse")


def normalize(url):
    url = url.strip()
    if url.lower().startswith("happ://add/"):
        url = url[11:]
        if not url.lower().startswith("https://"):
            url = unquote(url)
    if url.lower().startswith("happ:"):
        raise ValueError("Для зашифрованной ссылки Happ запросите стандартную HTTPS-ссылку подписки")
    try:
        u = urlsplit(url)
        if (u.scheme == "https" and u.hostname and u.username is None and u.port != 0
                and len(url) <= 4096 and "\\" not in url and all(32 < ord(c) < 127 for c in url)):
            return url.split("#")[0]
    except ValueError:
        pass
    raise ValueError("Нужна HTTPS-ссылка подписки")


def public_addresses(host, port, doh=False):
    try:
        ipaddress.ip_address(host)
        doh = False
    except ValueError:
        pass
    if doh:
        from urllib.parse import quote
        conn = http.client.HTTPSConnection("1.1.1.1", timeout=6)
        try:
            conn.request("GET", "/dns-query?type=A&name=" + quote(host, safe=""),
                         headers={"Accept": "application/dns-json"})
            records = json.loads(conn.getresponse().read(65536))
            addresses = [r["data"] for r in records.get("Answer", []) if r["type"] == 1]
        finally:
            conn.close()
    else:
        addresses = list(dict.fromkeys(row[4][0] for row in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    if not addresses:
        raise OSError()
    for addr in addresses:
        ip = ipaddress.ip_address(addr)
        if (not ip.is_global or ip.is_multicast or ip.is_reserved or "%" in addr
                or (ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo))):
            raise ValueError("Локальные и служебные адреса запрещены")
    return sorted(addresses, key=lambda a: ":" in a)


def download(url, agent, hwid="", doh=False):
    for _ in range(5):
        u = urlsplit(normalize(url))
        port = u.port or 443
        ips = public_addresses(u.hostname, port, doh)
        conn = http.client.HTTPSConnection(u.hostname, port, timeout=7, context=ssl.create_default_context())
        # Pin the validated address while retaining the original Host, SNI and certificate check.
        conn._create_connection = lambda _, *args: socket.create_connection((ips[0], port), timeout=7)
        try:
            conn.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""),
                         headers={**({"X-HWID": hwid, "X-Device-OS": "Linux", "X-Device-Model": "Orange Pi"} if hwid else {}), "User-Agent": agent, "Accept": "text/plain, application/json, */*"})
            response = conn.getresponse()
            if response.status in (301, 302, 303, 307, 308):
                url = urljoin(url, response.getheader("Location", ""))
                continue
            if response.status != 200:
                raise ValueError(f"Провайдер вернул HTTP {response.status}")
            if response.getheader("x-hwid-limit") == "true" or response.getheader("x-hwid-not-supported") == "true":
                raise ValueError("Провайдер отклонил HWID. Проверьте лимит устройств")
            data = response.read(LIMIT + 1)
            if len(data) > LIMIT:
                raise ValueError("Подписка больше 4 МБ")
            if response.length:
                raise ValueError("Неполный ответ провайдера")
            return {k: response.getheader(k) for k in FIELDS if response.getheader(k)}, base64.b64encode(data).decode()
        finally:
            conn.close()
    raise ValueError("Слишком много перенаправлений")


if __name__ == "__main__":
    try:
        print(json.dumps(download(*json.load(sys.stdin))))
    except Exception as exc:
        print(json.dumps(str(exc) if type(exc) is ValueError and exc.args and
                         str(exc).startswith(("Локальные", "Провайдер", "Подписка", "Слишком", "Нужна", "Неполный"))
                         else "Ошибка соединения или сертификата TLS"))
