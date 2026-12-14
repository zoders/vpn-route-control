"""Check list parsing and the routes generated for both split modes."""

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "files"))
import split_routing


class SplitRoutingTest(unittest.TestCase):
    def test_amnezia_json_collapses_ipv4_only(self):
        raw = json.dumps([
            {"hostname": "203.0.113.0/25", "ip": ""},
            {"hostname": "203.0.113.128/25", "ip": ""},
            {"hostname": "2001:db8::/32", "ip": ""},
            {"hostname": "example.org", "ip": ""},
        ])
        parsed = split_routing.parse_list(raw)
        self.assertEqual(parsed["entries"], 4)
        self.assertEqual(parsed["prefixes"], ["203.0.113.0/24"])

    def test_rejects_empty_list(self):
        with self.assertRaises(ValueError):
            split_routing.parse_list('[{"hostname":"example.org","ip":""}]')

    def test_split_forwarding_requires_expected_interface(self):
        state = split_routing.empty_state()
        state.update(enabled=True, prefixes=["203.0.113.0/24"])
        args = ("vrc-ap", "vpn", state, "wlan0", "eth0", "awg0", "10.66.66.0/24")
        only = split_routing.nft_script(*args)
        self.assertIn('ip daddr @targets oifname "awg0" accept', only)
        self.assertIn('ip daddr @targets drop', only)
        self.assertIn('oifname "eth0" accept', only)
        state["route_mode"] = "bypass"
        bypass = split_routing.nft_script(*args)
        self.assertIn('ip daddr @targets oifname "eth0" accept', bypass)
        self.assertIn('oifname "awg0" accept', bypass)


if __name__ == "__main__":
    unittest.main()
