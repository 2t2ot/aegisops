"""AegisOps v9 detector tests: each new detector fires on the weak target
and stays silent on the fixed target. Loopback only."""
import os
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import tools
from aegisops.agent import AegisAgent
from aegisops.authz import context_for_targets
from demo.fixed_target_server import FixedHandler
from demo.target_server import WeakHandler

WEAK_PORT = 18785
FIXED_PORT = 18786
WEAK = f"http://127.0.0.1:{WEAK_PORT}"
FIXED = f"http://127.0.0.1:{FIXED_PORT}"


def serve(handler, port):
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class V9DetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.weak_server = serve(WeakHandler, WEAK_PORT)
        cls.fixed_server = serve(FixedHandler, FIXED_PORT)

    @classmethod
    def tearDownClass(cls):
        cls.weak_server.shutdown(); cls.weak_server.server_close()
        cls.fixed_server.shutdown(); cls.fixed_server.server_close()

    def assertFiresAndSilent(self, check_fn, check_name, severity):
        weak = check_fn(WEAK)
        self.assertEqual(len(weak), 1, f"{check_name} should fire once on weak")
        self.assertEqual(weak[0]["check"], check_name)
        self.assertEqual(weak[0]["severity"], severity)
        self.assertTrue(weak[0]["evidence"])
        fixed = check_fn(FIXED)
        self.assertEqual(fixed, [], f"{check_name} must stay silent on fixed")

    def test_jwt_none(self):
        self.assertFiresAndSilent(tools.check_jwt_none, "jwt-none", "critical")

    def test_path_traversal(self):
        self.assertFiresAndSilent(tools.check_path_traversal, "path-traversal", "high")

    def test_mass_assignment(self):
        self.assertFiresAndSilent(tools.check_mass_assignment, "mass-assignment", "high")

    def test_object_injection(self):
        self.assertFiresAndSilent(tools.check_object_injection, "object-injection", "high")

    def test_graphql_introspection(self):
        # Weak schema names an AdminMutation type -> escalated to high.
        self.assertFiresAndSilent(tools.check_graphql_introspection,
                                  "graphql-introspection", "high")

    def test_reset_host_poisoning(self):
        self.assertFiresAndSilent(tools.check_reset_host_poisoning,
                                  "reset-poisoning", "high")

    def test_full_run_counts_and_verify(self):
        # v14: deep run needs an authorization context (test-owned fixture).
        agent = AegisAgent([WEAK], [("lodash", "4.17.20", "npm"),
                                    ("express", "4.17.1", "npm")],
                           log=lambda *_: None, mode="deep",
                           authorization_context=context_for_targets(
                               [WEAK, FIXED], "test-fixture"))
        result = agent.run()
        checks = {f["check"] for f in result["findings"]}
        for expected in ("jwt-none", "path-traversal", "mass-assignment",
                         "object-injection", "graphql-introspection",
                         "reset-poisoning"):
            self.assertIn(expected, checks)
        v9 = [f for f in result["findings"] if f["check"] in
              ("jwt-none", "path-traversal", "mass-assignment",
               "object-injection", "graphql-introspection", "reset-poisoning")]
        self.assertEqual(len(v9), 6)
        verify = agent.verify_against([FIXED])
        self.assertEqual(verify["new"], [])
        still = set(verify["still_open"])
        for f in v9:
            self.assertNotIn(f["title"], still,
                             f"v9 finding not resolved on fixed: {f['title']}")


if __name__ == "__main__":
    unittest.main()
