"""AegisOps v8 detector tests: every new check fires on the weak target and
stays silent on the fixed target (loopback only)."""
import os
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import tools
from demo.fixed_target_server import FixedHandler
from demo.target_server import WeakHandler

WEAK_PORT = 28765
FIXED_PORT = 28766
WEAK = f"http://127.0.0.1:{WEAK_PORT}"
FIXED = f"http://127.0.0.1:{FIXED_PORT}"


def serve(handler, port):
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class V8DetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.weak_server = serve(WeakHandler, WEAK_PORT)
        cls.fixed_server = serve(FixedHandler, FIXED_PORT)

    @classmethod
    def tearDownClass(cls):
        cls.weak_server.shutdown(); cls.weak_server.server_close()
        cls.fixed_server.shutdown(); cls.fixed_server.server_close()

    def assertFiresAndSilent(self, fn, check_name):
        weak = fn(WEAK)
        self.assertTrue(weak, f"{check_name} should fire on weak target")
        self.assertTrue(all(f["check"] == check_name for f in weak))
        fixed = fn(FIXED)
        self.assertEqual(fixed, [], f"{check_name} must stay silent on fixed target")

    def test_cache_key(self):
        self.assertFiresAndSilent(tools.check_cache_key, "cache-key")
        titles = [f["title"] for f in tools.check_cache_key(WEAK)]
        self.assertTrue(any("cache poisoning" in t for t in titles))

    def test_idor_bac(self):
        self.assertFiresAndSilent(tools.check_idor_bac, "idor-bac")
        f = tools.check_idor_bac(WEAK)[0]
        self.assertEqual(f["severity"], "critical")  # PII + unauthenticated write

    def test_state_transitions(self):
        self.assertFiresAndSilent(tools.check_state_transitions, "state-machine")
        titles = [f["title"] for f in tools.check_state_transitions(WEAK)]
        self.assertTrue(any("cancelled" in t for t in titles))
        self.assertTrue(any("Double payment" in t for t in titles))
        self.assertTrue(any("Negative quantity" in t for t in titles))

    def test_idempotency_race(self):
        self.assertFiresAndSilent(tools.check_idempotency_race, "race")

    def test_ssrf_surface(self):
        self.assertFiresAndSilent(tools.check_ssrf_surface, "ssrf")
        f = tools.check_ssrf_surface(WEAK)[0]
        self.assertEqual(f["severity"], "critical")
        self.assertIn("canary", f["evidence"])

    def test_template_injection(self):
        self.assertFiresAndSilent(tools.check_template_injection, "template-injection")

    def test_sibling_sweep(self):
        self.assertFiresAndSilent(tools.check_sibling_sweep, "sibling-sweep")
        titles = [f["title"] for f in tools.check_sibling_sweep(WEAK)]
        self.assertTrue(any("/admin/" in t for t in titles))
        self.assertTrue(any("protocol-relative" in t for t in titles))


if __name__ == "__main__":
    unittest.main()
