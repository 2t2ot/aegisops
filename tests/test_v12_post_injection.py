"""v12 POST/JSON injection suite tests.

Covers: the NoSQL differential evaluator (pure), POST candidate
construction from discovered routes, live weak-fire/fixed-silent
proof against demo/weak_post_app.py, and mapping sync for the two
new checks.
"""
import os, subprocess, sys, time, unittest, urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aegisops import tools
from aegisops.discovery import discover_routes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestNosqliEvaluator(unittest.TestCase):
    def test_confirmed_requires_all_three_legs(self):
        v = tools.evaluate_nosqli_differential(
            401, '{"error": "invalid credentials"}',
            200, '{"success": true, "token": "tok-admin"}',
            401, '{"error": "invalid credentials"}')
        self.assertEqual(v["verdict"], "confirmed")

    def test_accept_everything_endpoint_is_candidate_not_confirmed(self):
        v = tools.evaluate_nosqli_differential(
            401, "invalid", 200, '{"token": "x"}', 200, '{"token": "x"}')
        self.assertEqual(v["verdict"], "candidate")

    def test_operator_rejected_is_silent(self):
        v = tools.evaluate_nosqli_differential(
            401, "invalid", 401, "invalid", 401, "invalid")
        self.assertIsNone(v["verdict"])

    def test_wrong_credentials_accepted_is_silent(self):
        # An endpoint that accepts plain wrong creds proves nothing
        # about operators.
        v = tools.evaluate_nosqli_differential(
            200, '{"token": "x"}', 200, '{"token": "x"}', 401, "invalid")
        self.assertIsNone(v["verdict"])

    def test_welcome_marker_counts_as_accepted(self):
        v = tools.evaluate_nosqli_differential(
            401, "denied", 200, "Welcome back", 401, "denied")
        self.assertEqual(v["verdict"], "confirmed")

    def test_error_body_with_200_is_not_accepted(self):
        v = tools.evaluate_nosqli_differential(
            401, "invalid", 200, '{"error": "invalid credentials"}',
            401, "invalid")
        self.assertIsNone(v["verdict"])


class TestPostCandidates(unittest.TestCase):
    def test_discovered_post_routes_come_first_with_form_fields(self):
        routes = [{"path": "/checkout/search", "method": "POST",
                   "params": [], "source": "html-form",
                   "form_fields": ["term", "page"]}]
        cands = tools._post_candidates(routes)
        self.assertEqual(cands[0], ("/checkout/search", ("term", "page")))

    def test_get_routes_do_not_become_post_candidates(self):
        routes = [{"path": "/only-get", "method": "GET", "params": ["q"],
                   "source": "html-link", "form_fields": []}]
        paths = [p for p, _f in tools._post_candidates(routes)]
        self.assertNotIn("/only-get", paths)

    def test_conventional_endpoints_present_without_discovery(self):
        paths = [p for p, _f in tools._post_candidates(None)]
        for expected in ("/search", "/api/search", "/api/login"):
            self.assertIn(expected, paths)

    def test_path_templates_skipped(self):
        routes = [{"path": "/api/items/{id}", "method": "POST",
                   "params": ["id"], "source": "openapi", "form_fields": []}]
        paths = [p for p, _f in tools._post_candidates(routes)]
        self.assertNotIn("/api/items/{id}", paths)

    def test_candidate_cap(self):
        routes = [{"path": f"/r{i}", "method": "POST", "params": ["q"],
                   "source": "openapi", "form_fields": []} for i in range(40)]
        self.assertLessEqual(len(tools._post_candidates(routes)), 16)


def _wait_up(port):
    for _ in range(50):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1)
            return True
        except Exception:
            time.sleep(0.1)
    return False


class TestLiveWeakFixed(unittest.TestCase):
    """End-to-end: probes fire on the weak app, silent on fixed."""

    @classmethod
    def setUpClass(cls):
        cls.procs = []
        cls.results = {}
        for mode, port in (("weak", 8893), ("fixed", 8894)):
            proc = subprocess.Popen(
                [sys.executable, os.path.join(ROOT, "demo", "weak_post_app.py"),
                 mode, str(port)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            cls.procs.append(proc)
            assert _wait_up(port), f"{mode} app failed to start"
            base = f"http://127.0.0.1:{port}"
            _s, _h, body = tools.http_get(base + "/")
            routes, _src = discover_routes(base, body)
            cls.results[mode] = (tools.check_sqli_post(base, routes)
                                 + tools.check_nosqli(base, routes))

    @classmethod
    def tearDownClass(cls):
        for p in cls.procs:
            p.terminate()
            p.wait(timeout=5)

    def test_weak_form_sqli_confirmed(self):
        hits = [f for f in self.results["weak"]
                if f["check"] == "sqli-post" and "/search" in f["title"]
                and "form" in f["title"] and f["severity"] == "critical"]
        self.assertEqual(len(hits), 1)

    def test_weak_json_sqli_confirmed(self):
        hits = [f for f in self.results["weak"]
                if f["check"] == "sqli-post" and "/api/search" in f["title"]
                and "JSON" in f["title"] and f["severity"] == "critical"]
        self.assertEqual(len(hits), 1)

    def test_weak_nosqli_auth_bypass_confirmed(self):
        hits = [f for f in self.results["weak"]
                if f["check"] == "nosqli" and f["severity"] == "critical"]
        self.assertEqual(len(hits), 1)
        self.assertIn("$eq control rejected", hits[0]["evidence"])

    def test_fixed_app_is_silent(self):
        self.assertEqual(self.results["fixed"], [])

    def test_evidence_names_both_differentials(self):
        for f in self.results["weak"]:
            if f["check"] == "sqli-post":
                self.assertIn("error signature", f["evidence"])
                self.assertIn("boolean pair", f["evidence"])


class TestV12Mappings(unittest.TestCase):
    def test_new_checks_mapped_everywhere(self):
        from aegisops import attackpath, compliance, owasp
        for check in ("sqli-post", "nosqli"):
            self.assertIn(check, owasp.MAPPING)
            self.assertIn(check, compliance.MAPPING)
            self.assertIn(check, compliance.ISO_MAPPING)
            self.assertIn(check, attackpath.CHAIN_RULES)
            self.assertIn(check, attackpath.STEP_LABELS)

    def test_nosqli_maps_to_cwe_943(self):
        from aegisops import owasp
        self.assertEqual(owasp.MAPPING["nosqli"][1], "CWE-943")

    def test_agent_registers_both_probes(self):
        from aegisops.agent import AegisAgent
        agent = AegisAgent(["http://127.0.0.1:9"], passive=False, log=lambda *a: None)
        names = [n for n, _fn in agent._probe_tasks("http://127.0.0.1:9", {}, 200, [], "")]
        self.assertIn("sqli-post", names)
        self.assertIn("nosqli", names)


if __name__ == "__main__":
    unittest.main()
