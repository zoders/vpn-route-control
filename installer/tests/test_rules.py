"""Exercise the two gateway routes without touching the host network."""

import os
import pathlib
import subprocess
import tempfile
import unittest


SOURCE = pathlib.Path(__file__).resolve().parents[1] / "files/vpn-route-control-rules.sh"


class RulesTest(unittest.TestCase):
    def run_rules(self, mode):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            config = root / "network.conf"
            config.write_text(
                "WAN_IF=eth0\nAP_IF=wlan0\nAP_NET=10.66.66.0/24\n"
                "VPN_IF=awg0\nAWG_CONF=/missing.conf\n"
            )
            mode_file = root / "mode"
            mode_file.write_text(mode + "\n")
            state = root / "endpoint-state"
            endpoint = root / "endpoint.sh"
            endpoint.write_text("#!/bin/sh\necho 203.0.113.10\n")
            endpoint.chmod(0o755)
            script = root / "rules.sh"
            script.write_text(
                SOURCE.read_text()
                .replace("/etc/vpn-route-control/network.conf", str(config))
                .replace("/var/lib/vpn-route-control/tunnel-mode", str(mode_file))
                .replace("/run/vpn-route-control.endpoint", str(state))
                .replace("/usr/local/sbin/vpn-route-control-endpoint.sh", str(endpoint))
                .replace("python3 /usr/local/sbin/split_routing.py", "split-helper")
            )
            calls = root / "calls"
            bindir = root / "bin"
            bindir.mkdir()
            for name in ("sysctl", "ip", "split-helper", "systemctl"):
                path = bindir / name
                path.write_text(
                    "#!/bin/sh\n"
                    f'echo "{name} $*" >> "$CALLS"\n'
                    'if [ "$1 $2 $3 $4" = "-4 route show default" ]; then '
                    'echo "default via 192.0.2.1 dev eth0"; fi\n'
                )
                path.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = str(bindir) + os.pathsep + env["PATH"]
            env["CALLS"] = str(calls)
            result = subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            return calls.read_text(), state.read_text() if state.exists() else ""

    def test_direct_mode_without_vpn_config(self):
        calls, state = self.run_rules("direct")
        self.assertIn('split-helper --table vrc-ap --mode direct', calls)
        self.assertEqual(state, "")

    def test_xray_mode(self):
        calls, state = self.run_rules("xray")
        self.assertIn("split-helper --table vrc-ap --mode xray", calls)
        self.assertNotIn("systemctl stop", calls)
        self.assertEqual(state, "")

    def test_vpn_mode_with_endpoint_bypass(self):
        calls, state = self.run_rules("vpn")
        self.assertIn('route replace 203.0.113.10/32 via 192.0.2.1 dev eth0', calls)
        self.assertIn('split-helper --table vrc-ap --mode vpn', calls)
        self.assertEqual(state.strip(), '203.0.113.10')


if __name__ == "__main__":
    unittest.main()
