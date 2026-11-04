"""Check the new-device lifecycle without starting system services."""

import importlib.util
import pathlib
import tempfile
import unittest


PANEL = pathlib.Path(__file__).resolve().parents[1] / "files/panel.py"
CONFIG = """[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.6/32

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0
"""


class FirstRunTest(unittest.TestCase):
    def test_config_added_after_direct_first_boot(self):
        spec = importlib.util.spec_from_file_location("installer_panel_test", PANEL)
        panel = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(panel)
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            panel.SETTINGS = {
                "history_dir": str(root / "configs"),
                "awg_conf": str(root / "awg0.conf"),
                "vpn_if": "awg0",
            }
            panel.MODE_PATH = root / "mode"
            panel.LOCK_PATH = str(root / "lock")
            panel.write_tunnel_mode("direct")
            calls = []
            panel.apply_network = lambda: calls.append("vpn")
            panel.apply_direct_network = lambda: calls.append("direct")
            panel.wait_online = lambda: None
            panel.tunnel_service_active = lambda: False

            self.assertEqual(panel.list_configs()["items"], [])
            self.assertFalse(pathlib.Path(panel.SETTINGS["awg_conf"]).exists())
            item = panel.save_config("Test", CONFIG)
            self.assertEqual(panel.tunnel_mode(), "direct")
            self.assertFalse(pathlib.Path(panel.SETTINGS["awg_conf"]).exists())
            panel.activate(item["id"])
            self.assertEqual(panel.tunnel_mode(), "vpn")
            self.assertEqual(panel.list_configs()["active_id"], item["id"])
            self.assertEqual(calls, ["vpn"])
            panel.delete_config(item["id"])
            self.assertEqual(panel.tunnel_mode(), "direct")
            self.assertFalse(pathlib.Path(panel.SETTINGS["awg_conf"]).exists())
            self.assertFalse(panel.read_active())
            self.assertEqual(calls, ["vpn", "direct"])


if __name__ == "__main__":
    unittest.main()
