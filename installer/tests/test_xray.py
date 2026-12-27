"""Xray profile handling and switching without touching host networking."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))
import panel
import split_routing
import xray_client

LINK = "vless://secret-id@example.org:443?security=reality&pbk=secret-key&type=xhttp&path=%2Fa#Example"


class XrayTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        settings = {"history_dir": str(self.root / "configs"), "awg_conf": str(self.root / "awg0.conf"),
                    "vpn_if": "awg0", "ap_if": "wlan0"}
        mocks = patch.multiple(panel, MODE_PATH=self.root / "mode", LOCK_PATH=str(self.root / "lock"),
                               SETTINGS=settings)
        mocks.start()
        self.addCleanup(mocks.stop)
        address = patch.object(panel, "iface_ipv4", return_value="10.66.66.1")
        address.start()
        self.addCleanup(address.stop)
        self.lib = panel.xray_library()
        self.item = self.lib.save({"text": LINK})
        self.path = "/api/xray/" + self.item["id"]

    def test_gateway_preserves_advanced_settings(self):
        source = xray_client.from_link(LINK)
        source["dns"] = {"servers": ["https://1.1.1.1/dns-query"]}
        source["routing"] = {"rules": [{"inboundTag": ["in"], "outboundTag": "proxy", "network": "tcp,udp"}]}
        source["inbounds"] = [{"protocol": "socks", "tag": "in", "listen": "0.0.0.0", "port": 1080}]
        source["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"] = {"xPaddingBytes": "100-200"}
        item = self.lib.save({"text": json.dumps(source)})
        self.assertEqual(self.lib.read(item["id"])["config"], source)
        gateway = xray_client.gateway(source)
        self.assertEqual(gateway["outbounds"], source["outbounds"])
        self.assertEqual(gateway["dns"], source["dns"])
        self.assertEqual(gateway["routing"]["rules"][0]["inboundTag"], ["in", "wifi-check", "wifi-dns"])
        self.assertTrue(all(i["listen"] == "127.0.0.1" for i in gateway["inbounds"]))
        self.assertEqual(source["routing"]["rules"][0]["inboundTag"], ["in"])

    def test_private_preview_and_validation(self):
        detail = panel.xray_request("GET", self.path, {})
        self.assertNotIn("secret", json.dumps(detail))
        self.assertEqual(detail["address"], "VLESS · XHTTP · REALITY")
        self.assertEqual(self.lib.path(self.item["id"]).stat().st_mode & 0o777, 0o600)
        for text in [LINK, "{}", "[]", "vless://broken", '{"outbounds":[null]}']:
            with self.assertRaises(ValueError):
                self.lib.save({"text": text})

    @patch.object(panel.time, "sleep")
    @patch.object(panel, "xray_ping", return_value={"ok": True})
    @patch.object(panel, "run_cmd")
    def test_switch_and_delete(self, run, ping, sleep):
        panel.write_tunnel_mode("vpn")
        panel.xray_request("POST", self.path + "/activate", {})
        self.assertEqual(panel.tunnel_mode(), "xray")
        traffic, dns, check = json.loads(self.lib.live.read_text())["inbounds"]
        self.assertEqual(dns["listen"], "10.66.66.1")
        self.assertNotIn("streamSettings", dns)
        self.assertEqual([traffic["listen"], check["listen"]], ["127.0.0.1"] * 2)
        self.assertTrue(panel.xray_request("GET", "/api/xray", {})["items"][0]["active"])
        self.assertIn(["systemctl", "stop", "awg-quick@awg0.service"], [c.args[0] for c in run.call_args_list])
        panel.xray_request("DELETE", self.path, {})
        self.assertEqual(panel.tunnel_mode(), "direct")
        self.assertFalse(self.lib.live.exists())

    @patch.object(panel.time, "sleep")
    @patch.object(panel, "xray_ping", return_value={"ok": False})
    @patch.object(panel, "run_cmd")
    def test_rollback(self, run, ping, sleep):
        for mode in ("direct", "vpn", "xray"):
            panel.write_tunnel_mode(mode)
            panel.atomic_write(self.lib.live, "previous")
            with self.assertRaises(panel.ClientError):
                panel.xray_request("POST", self.path + "/activate", {})
            self.assertEqual(panel.tunnel_mode(), mode)
            self.assertEqual(self.lib.live.read_text(), "previous")

    def test_tproxy(self):
        script = split_routing.nft_script("vrc-ap", "xray", {}, "wlan0", "eth0", "awg0", "10.0.0.0/24")
        self.assertIn("tproxy to 127.0.0.1:12345", script)
        self.assertNotIn("tproxy to 127.0.0.1:12346", script)
        self.assertIn("th dport 53 fib daddr type local counter redirect to :12346", script)
        self.assertIn('iifname != "wlan0" meta l4proto { tcp, udp } th dport 12346 drop', script)
        self.assertIn('forward iifname "wlan0" drop', script)
        self.assertNotIn("masquerade", script)
