import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))
from route_guard import RouteGuard


class RouteGuardTests(unittest.TestCase):
    def setUp(self):
        self.guard = RouteGuard(RuntimeError)
        self.revision = self.guard.status(dict)["revision"]

    def test_second_click_is_rejected_without_waiting(self):
        entered = threading.Event()
        finish = threading.Event()

        def switch():
            entered.set()
            finish.wait(3)

        worker = threading.Thread(target=self.guard.change, args=(self.revision, switch))
        worker.start()
        try:
            self.assertTrue(entered.wait(2))
            self.assertEqual(self.guard.status(self.fail), {"switching": True})
            with self.assertRaises(RuntimeError):
                self.guard.change(self.revision, self.fail)
        finally:
            finish.set()
            worker.join()
        with self.assertRaises(RuntimeError):
            self.guard.change(self.revision, self.fail)

    def test_stale_disable_after_switch(self):
        mode = {"mode": "vpn"}
        self.guard.change(self.revision, mode.update, {"mode": "xray"})
        for old in [None, self.revision]:
            with self.assertRaises(RuntimeError):
                self.guard.change(old, mode.update, {"mode": "direct"})
        self.assertEqual(mode["mode"], "xray")
        current = self.guard.status(mode.copy)
        self.guard.change(current["revision"], mode.update, {"mode": "direct"})
        self.assertEqual(mode["mode"], "direct")

    def test_rollback_unlocks_but_invalidates_old_confirmation(self):
        with self.assertRaises(ValueError):
            self.guard.change(self.revision, int, "error")
        self.assertFalse(self.guard.status(dict)["switching"])
        with self.assertRaises(RuntimeError):
            self.guard.change(self.revision, self.fail)

    def test_status_during_switch_is_discarded(self):
        def collect():
            self.guard.change(self.revision, dict)
            return {"mode": "vpn"}
        self.assertEqual(self.guard.status(collect), {"switching": True})
