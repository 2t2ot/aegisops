"""AegisOps regression tests (stdlib unittest; loopback only, no external calls)."""
import os
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops.agent import AegisAgent, main, posture_score
from aegisops.authz import context_for_targets
from aegisops.report import render_html, render_markdown
from aegisops.tools import parse_requirements
from demo.fixed_target_server import FixedHandler
from demo.target_server import WeakHandler

WEAK_PORT = 18765
FIXED_PORT = 18766
WEAK = f"http://127.0.0.1:{WEAK_PORT}"
FIXED = f"http://127.0.0.1:{FIXED_PORT}"


def serve(handler, port):
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class AegisOpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.weak_server = serve(WeakHandler, WEAK_PORT)
        cls.fixed_server = serve(FixedHandler, FIXED_PORT)

    @classmethod
    def tearDownClass(cls):
        cls.weak_server.shutdown(); cls.weak_server.server_close()
        cls.fixed_server.shutdown(); cls.fixed_server.server_close()

    def run_agent(self, url):
        # v14: active probing requires an authorization context; the
        # test owns these loopback fixture servers.
        ctx = context_for_targets([WEAK, FIXED], "test-fixture")
        return AegisAgent([url], log=lambda *_: None, mode="deep",
                          authorization_context=ctx).run()

    def test_weak_target_findings(self):
        result = self.run_agent(WEAK)
        findings = result["findings"]
        criticals = [f for f in findings if f["severity"] == "critical"]
        checks = {f["check"] for f in findings}
        self.assertGreaterEqual(len(criticals), 3)
        self.assertIn("cors", checks)
        self.assertIn("reflection", checks)
        self.assertIn("cookies", checks)
        for v8_check in ("cache-key", "idor-bac", "state-machine", "race",
                         "ssrf", "template-injection", "sibling-sweep"):
            self.assertIn(v8_check, checks)
        # Server-only weak target (no OSV packages in tests): 13/100.
        self.assertEqual(result["score"], 13)

    def test_posture_score_full_demo_counts(self):
        # v8 full-demo counts: 6C/8H/11M/7L/1I -> capped deductions 48+24+10+5 = 87.
        findings = ([{"severity": "critical"}] * 6 + [{"severity": "high"}] * 8 +
                    [{"severity": "medium"}] * 11 + [{"severity": "low"}] * 7 +
                    [{"severity": "info"}] * 1)
        self.assertEqual(posture_score(findings), 13)
        self.assertLess(posture_score(findings), 20)

    def test_fixed_target_is_clean(self):
        result = self.run_agent(FIXED)
        bad = [f for f in result["findings"] if f["severity"] in ("critical", "high")]
        self.assertEqual(bad, [])
        self.assertEqual(posture_score(result["findings"]), 100)
        self.assertEqual(result["score"], 100)

    def test_verify_against_fixed_target(self):
        ctx = context_for_targets([WEAK, FIXED], "test-fixture")
        agent = AegisAgent([WEAK], log=lambda *_: None, mode="deep",
                           authorization_context=ctx)
        agent.run()
        verify = agent.verify_against([FIXED])
        self.assertEqual(verify["still_open"], [])
        self.assertEqual(verify["new"], [])
        self.assertGreater(len(verify["resolved"]), 10)

    def test_reports_render_top_finding(self):
        result = self.run_agent(WEAK)
        top_title = result["findings"][0]["title"]
        self.assertIn(top_title, render_markdown(result))
        self.assertIn(top_title, render_html(result))

    def test_cli_fail_on_high_exits_1(self):
        old = os.environ.get("AEGISOPS_OUT")
        os.environ["AEGISOPS_OUT"] = "/tmp/aegisops-test-report.json"
        try:
            self.assertEqual(main([WEAK, "--fail-on", "high"]), 1)
        finally:
            if old is None:
                os.environ.pop("AEGISOPS_OUT", None)
            else:
                os.environ["AEGISOPS_OUT"] = old

    def test_parse_requirements(self):
        pkgs = parse_requirements("# comment\nrequests==2.32.3\nflask>=3.0\nuvicorn==0.30.6\n")
        self.assertEqual(pkgs, [("requests", "2.32.3", "PyPI"), ("uvicorn", "0.30.6", "PyPI")])


if __name__ == "__main__":
    unittest.main()
