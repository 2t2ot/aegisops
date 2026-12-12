"""AegisOps v9 tests: SARIF export, downloadable artifacts, passive mode,
interactive-demo data integrity. Loopback only for agent runs; demo-data
checks read bundled files (no network)."""
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops.agent import AegisAgent, build_downloadable_artifacts, main, write_artifacts
from aegisops.authz import context_for_targets
from aegisops.sarif import LEVEL, SECURITY_SEVERITY, render_sarif, validate_sarif
from demo.fixed_target_server import FixedHandler
from demo.target_server import WeakHandler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEAK_PORT = 18775
FIXED_PORT = 18776
WEAK = f"http://127.0.0.1:{WEAK_PORT}"
FIXED = f"http://127.0.0.1:{FIXED_PORT}"
PASSIVE_CHECKS = {"security-headers", "info-leak", "cookies", "cache",
                  "security-txt", "tls"}


def serve(handler, port):
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class SarifTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.weak_server = serve(WeakHandler, WEAK_PORT)
        cls.fixed_server = serve(FixedHandler, FIXED_PORT)
        # v14: deep run needs an authorization context (test-owned fixture).
        cls.result = AegisAgent(
            [WEAK], log=lambda *_: None, mode="deep",
            authorization_context=context_for_targets([WEAK, FIXED], "test-fixture")).run()
        cls.sarif = render_sarif(cls.result)

    @classmethod
    def tearDownClass(cls):
        cls.weak_server.shutdown(); cls.weak_server.server_close()
        cls.fixed_server.shutdown(); cls.fixed_server.server_close()

    def test_sarif_structure_and_crossrefs(self):
        self.assertEqual(validate_sarif(self.sarif), [])
        run = self.sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "AegisOps")
        self.assertEqual(len(run["results"]), len(self.result["findings"]))
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        for res in run["results"]:
            self.assertIn(res["ruleId"], rule_ids)
            self.assertTrue(res["locations"][0]["physicalLocation"]
                            ["artifactLocation"]["uri"])

    def test_sarif_severity_mapping(self):
        run = self.sarif["runs"][0]
        crit = [r for r in run["results"]
                if r["properties"]["severity"] == "critical"]
        self.assertTrue(crit)
        for r in crit:
            self.assertEqual(r["level"], LEVEL["critical"])
        rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
        ssrf_rule = rules["aegisops/ssrf"]
        self.assertGreaterEqual(float(ssrf_rule["properties"]["security-severity"]), 9.0)
        self.assertEqual(SECURITY_SEVERITY["critical"], "9.5")

    def test_sarif_validator_catches_broken_crossref(self):
        broken = json.loads(json.dumps(self.sarif))
        broken["runs"][0]["results"][0]["ruleId"] = "aegisops/nonexistent"
        errors = validate_sarif(broken)
        self.assertTrue(any("not in rules" in e for e in errors))

    def test_downloadable_artifacts_generated_and_written(self):
        types = {a["type"] for a in self.result["actions"]}
        for expected in ("nginx-config", "apache-config", "patch", "security-txt"):
            self.assertIn(expected, types)
        patch = next(a for a in self.result["actions"] if a["type"] == "patch")
        self.assertIn("--- a/nginx.conf", patch["body"])
        self.assertIn("add_header Content-Security-Policy", patch["body"])
        nginx = next(a for a in self.result["actions"] if a["type"] == "nginx-config")
        self.assertIn("location = /.env", nginx["body"])
        with tempfile.TemporaryDirectory() as tmp:
            written = write_artifacts(self.result["actions"], tmp)
            names = {os.path.basename(p) for p in written}
            for expected in ("aegisops-nginx-hardening.conf",
                             "aegisops-apache-hardening.conf",
                             "aegisops-hardening.patch", "security.txt",
                             "aegisops-fix-plan.md"):
                self.assertIn(expected, names)
            self.assertTrue(any(n.startswith("issue-") for n in names))

    def test_build_downloadable_artifacts_pure(self):
        arts = build_downloadable_artifacts(self.result["findings"], [WEAK])
        self.assertEqual({a["type"] for a in arts},
                         {"nginx-config", "apache-config", "patch", "security-txt"})

    def test_passive_mode_excludes_intrusive_checks(self):
        result = AegisAgent([WEAK], log=lambda *_: None, passive=True).run()
        checks = {f["check"] for f in result["findings"]}
        self.assertTrue(checks <= PASSIVE_CHECKS, f"non-passive checks ran: {checks - PASSIVE_CHECKS}")
        for intrusive in ("ssrf", "idor-bac", "race", "state-machine",
                          "template-injection", "sibling-sweep", "exposed-files",
                          "reflection", "open-redirect"):
            self.assertNotIn(intrusive, checks)
        # Passive still sees real posture signal on the weak target.
        titles = {f["title"] for f in result["findings"]}
        self.assertIn("Missing Content-Security-Policy header", titles)

    def test_cli_sarif_format(self):
        old = os.environ.get("AEGISOPS_OUT")
        out = "/tmp/aegisops-test-report.sarif.json"
        os.environ["AEGISOPS_OUT"] = out
        try:
            self.assertEqual(main([WEAK, "--format", "sarif"]), 0)
        finally:
            if old is None:
                os.environ.pop("AEGISOPS_OUT", None)
            else:
                os.environ["AEGISOPS_OUT"] = old
        doc = json.load(open(out))
        self.assertEqual(validate_sarif(doc), [])


class DemoDataTests(unittest.TestCase):
    """Bundled interactive-demo data must match the v9 recorded run exactly."""

    @classmethod
    def setUpClass(cls):
        cls.data = json.load(open(os.path.join(ROOT, "static-demo", "demo-data.json")))
        cls.v9 = json.load(open(os.path.join(ROOT, "docs/history/aegisops-report-v9.json")))

    def test_demo_data_matches_v9_recorded_run(self):
        rec = self.data["recordedRun"]
        self.assertEqual(len(rec["findings"]), len(self.v9["findings"]))
        from collections import Counter
        self.assertEqual(Counter(f["severity"] for f in rec["findings"]),
                         Counter(f["severity"] for f in self.v9["findings"]))
        self.assertEqual(rec["scoreBefore"], 13)
        self.assertEqual(rec["scoreAfter"], 100)
        self.assertEqual(rec["verify"]["resolved"], 38)
        self.assertEqual(rec["verify"]["stillOpen"], 5)
        self.assertEqual(rec["verify"]["newlyIntroduced"], 0)
        # Every finding carries OWASP + CWE mapping.
        for f in rec["findings"]:
            self.assertTrue(f.get("owasp"), f"missing owasp: {f['title']}")
            self.assertTrue(f.get("cwe"), f"missing cwe: {f['title']}")
        # OWASP coverage table + drift diff are bundled.
        self.assertEqual(sum(r["probes"] for r in self.data["owasp"]), 26)
        self.assertIn("Sensitive file publicly reachable: /.aws/credentials",
                      self.data["drift"]["new"])
        self.assertTrue(any("reflected" in t for t in self.data["drift"]["resolved"]))
        # 26 probes in the before/after matrix.
        self.assertEqual(len(rec["probes"]), 26)

    def test_demo_sarif_validates(self):
        self.assertEqual(validate_sarif(self.data["sarif"]), [])

    def test_demo_artifact_files_exist(self):
        art_dir = os.path.join(ROOT, "static-demo", "artifacts")
        for name in ("aegisops-report.sarif.json", "aegisops-nginx-hardening.conf",
                     "aegisops-apache-hardening.conf", "aegisops-hardening.patch",
                     "security.txt", "aegisops-fix-plan.md"):
            path = os.path.join(art_dir, name)
            self.assertTrue(os.path.isfile(path), f"missing demo artifact {name}")
            self.assertGreater(os.path.getsize(path), 0)

    def test_demo_labels_recorded_vs_live(self):
        html = open(os.path.join(ROOT, "static-demo", "index.html")).read()
        self.assertIn("Recorded run", html)
        self.assertIn("requires local agent run", html)
        self.assertIn("Live Web Posture Agent", html)
        self.assertIn("Judge Mode", html)
        self.assertIn("Run on your URL", html)
        self.assertIn("Drift monitoring", html)
        self.assertIn("OWASP Top 10", html)


if __name__ == "__main__":
    unittest.main()
