import base64
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))
import panel
import xray_client as client
import xray_fetch as fetch
import xray_formats as formats
import xray_probes as probes
import xray_subscriptions as subscriptions

LINK = "vless://private-id@edge.example.org:443?type=ws&security=tls#%F0%9F%87%AB%F0%9F%87%B7%20Париж"
OTHER = LINK.replace("edge", "other").replace("Париж", "Лион")
URL = "https://example.org/private-token"


class Formats(unittest.TestCase):
    def test_links_and_metadata(self):
        title = base64.b64encode("Мой VPN 🚀".encode()).decode()
        data = (f"#profile-title: base64:{title}\n#subscriptions-collapse: 1\n"
                "#subscription-userinfo: upload=2; download=4; total=99; expire=1234\n"
                "#profile-update-interval: 4\n" + LINK + "\n" + LINK + "\nss://unsupported").encode()
        for body in (data, base64.b64encode(data), base64.urlsafe_b64encode(data).rstrip(b"=")):
            rows, meta, skipped = formats.parse(body, {"Announce": "base64:" + title, "support-url":"javascript:1"})
            self.assertEqual((len(rows), skipped), (1, 1))
            self.assertEqual(rows[0]["name"], "🇫🇷 Париж")
            self.assertEqual(meta["profile-title"], "Мой VPN 🚀")
            self.assertEqual(meta["announce"], meta["profile-title"])
            self.assertTrue(meta["collapsed"])
            self.assertEqual(meta["interval"], 4)
            self.assertEqual(meta["traffic"], dict(upload=2, download=4, total=99, expire=1234))
            self.assertNotIn("support-url", meta)

    def test_json(self):
        config = client.from_link(LINK)
        config["outbounds"].append(client.from_link(OTHER)["outbounds"][0])
        config["dns"] = {"servers": ["1.1.1.1"]}
        config["routing"] = {"rules": [], "balancers": [{"selector":["proxy"], "tag":"test"}]}
        group = dict(remarks="━━ Европа ━━", outbounds=[dict(protocol="freedom")])
        for source in (config, [group, config, config]):
            rows, _, n = formats.parse(json.dumps(source).encode())
            self.assertEqual((len(rows), n), (1, 0))
            self.assertEqual(rows[0]["config"], config)
            if isinstance(source, list):
                self.assertEqual(rows[0]["group"], "Европа")
        config["api"] = {}
        with self.assertRaises(ValueError):
            formats.parse(json.dumps(config).encode())

    def test_invalid(self):
        for body in (b"", b" ", b"[]", b"{}", b"!!!", b"{", b"vless://no", b"vmess://abc", b"\xff"):
            with self.assertRaises(ValueError):
                formats.parse(body)
        with self.assertRaisesRegex(ValueError, "HTML"):
            formats.parse(b"<!DOCTYPE html>")
        with self.assertRaisesRegex(ValueError, "Happ"):
            fetch.normalize("happ://crypt3/example")
        self.assertEqual(fetch.normalize("happ://add/" + URL), URL)
        self.assertEqual(fetch.normalize("happ://add/https%3A%2F%2Fexample.org"), "https://example.org")

    def test_ssrf(self):
        for address in ("127.1", "::1", "192.168.1.1", "169.254.169.254", "0.0.0.0", "::ffff:127.0.0.1"):
            with self.assertRaises(ValueError):
                fetch.public_addresses(address, 443)
        with patch("http.client.HTTPSConnection") as connection, patch.object(socket,"getaddrinfo",
                side_effect=[[(None, None, None, None, ("1.1.1.1",443))],[(None,None,None,None,("127.0.0.1",443))]]):
            response = connection.return_value.getresponse.return_value
            response.status = 302
            response.getheader.return_value = "https://localhost/"
            with self.assertRaises(ValueError):
                fetch.download(URL, "app")
            self.assertEqual(connection.call_count, 1)


class Snapshots(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.lib = client.Library(Path(folder.name), panel.atomic_write)
        self.store = self.lib.subs
        self.sid = "a"*16
        self.refresh(LINK, OTHER)

    def refresh(self, *links):
        with patch.object(formats, "retrieve", return_value=formats.parse("\n".join(links).encode(),
                {"profile-web-page-url":URL,"support-url":"https://example.org/help"})):
            self.store.refresh(self.sid, {"url":URL} if not self.store.path.exists() else {}, True)

    def rows(self):
        return self.store.public(True)["subscriptions"][0]["rows"]

    def test_preserve(self):
        a,b = self.rows()
        self.store.request("star", {"id":a["id"]})
        self.lib.selected.write_text(a["id"])
        self.lib.live.write_text("untouched")
        self.refresh(OTHER, LINK.replace("Париж","Paris").replace("ws","tcp"), LINK.replace("edge","new"))
        rows = self.rows()
        self.assertEqual([r["id"] for r in rows[:2]], [b["id"],a["id"]])
        self.assertTrue(rows[1]["active"])
        self.assertIn(a["id"], self.store.public(True)["stars"])
        self.refresh(OTHER)
        self.assertTrue(self.store.public(True)["held"])
        self.assertTrue(self.lib.read(a["id"])["config"])
        self.assertEqual(self.lib.live.read_text(), "untouched")
        self.lib.selected.write_text(b["id"])
        self.assertFalse(self.store.public(True)["held"])
        with self.assertRaises(ValueError):
            self.lib.read(a["id"])

    def test_failure_and_private_api(self):
        old = self.rows()
        with patch.object(formats, "retrieve", side_effect=ValueError("Сеть недоступна")):
            with self.assertRaises(ValueError):
                self.store.refresh(self.sid)
        self.assertEqual(old,self.rows())
        payload = self.store.public(False)
        self.assertTrue(payload["subscriptions"][0]["error"])
        detail = self.lib.request("GET", "/api/xray/"+old[0]["id"], {}, False, None,None)
        self.assertNotIn("private-",json.dumps([payload,detail]))
        self.assertEqual(self.store.path.stat().st_mode & 0o777,0o600)
        with patch.object(self.lib, "write", side_effect=OSError):
            with self.assertRaises(OSError):
                self.refresh(OTHER)
        self.assertEqual(old,self.rows())

    def test_delete_and_legacy(self):
        own = self.lib.save({"text":LINK})
        self.lib.selected.write_text(self.rows()[0]["id"])
        self.store.request("remove", {"sid":self.sid})
        self.assertTrue(self.store.public(True)["held"])
        self.assertEqual(self.lib.item(own["id"]),own)

    def test_independent_subscriptions_and_schedule(self):
        self.store.request("save", {"sid":self.sid, "alias":"Офис", "auto":False})
        with patch.object(formats, "retrieve", return_value=formats.parse(LINK.encode())):
            self.store.request("save", {"url":"happ://add/https://second.example.org/path", "interval":1})
        first,second = self.store.public(False)["subscriptions"]
        self.assertEqual(first["title"], "Офис")
        self.assertNotEqual(first["rows"][0]["id"],second["rows"][0]["id"])
        with patch.object(self.store, "refresh") as refresh, patch.object(subscriptions.time, "time", return_value=second["updated"]+3601):
            self.store.update_all(True)
            refresh.assert_called_once_with(second["id"])
        with self.assertRaises(ValueError):
            self.store.request("save", {"url":URL})

    def test_download_failure_and_timeout(self):
        with patch.object(formats.subprocess,"run",side_effect=formats.subprocess.TimeoutExpired("download",22)):
            with self.assertRaisesRegex(ValueError, "вовремя"):
                self.store.refresh(self.sid)
        self.assertEqual(len(self.rows()),2)

    def test_reordered_config_and_rotated_credentials(self):
        a,b = self.rows()
        self.refresh(OTHER, LINK.replace("private-id", "new-id").replace("edge","newhost"))
        self.assertEqual([row["id"] for row in self.rows()], [b["id"],a["id"]])

    def test_isolation(self):
        config = client.from_link(LINK)
        config["outbounds"].append(dict(protocol="freedom",tag="direct"))
        cfg = probes.isolated(config,50123)
        self.assertEqual(len(cfg["inbounds"]),1)
        inbound = cfg["inbounds"][0]
        self.assertEqual((inbound["listen"],inbound["port"],inbound["protocol"]),("127.0.0.1",50123,"socks"))
        self.assertEqual(config["outbounds"][-1]["protocol"],"freedom")
        self.assertEqual(cfg["outbounds"][-1]["protocol"],"blackhole")
        with patch.object(probes,"core",return_value=["xray"]), patch.object(probes.subprocess,"Popen") as proc, \
                patch.object(probes.STOP,"wait",return_value=True):
            with self.assertRaises(OSError):
                probes.tunnel(config)
            proc.return_value.kill.assert_called_once()
            proc.return_value.wait.assert_called_once()
        self.assertFalse(self.lib.live.exists())
