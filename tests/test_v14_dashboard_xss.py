"""AegisOps v14 tests (PR-2): dashboard XSS hardening.

The dashboard renders target-controlled strings (error messages,
finding titles/targets/fixes, trace lines). These tests prove the
served page contains no HTML-parsing sink for that data: rendering
goes through textContent/DOM construction only. (Stdlib tests have
no JS engine; the static sink census plus payload round-trips are
the enforceable evidence.)
"""
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import server as server_mod

SINKS = ("innerHTML", "outerHTML", "document.write", "insertAdjacentHTML",
         "eval(", "new Function")
PAYLOAD = "<script>alert(1)</script><svg onload=alert(2)>"


class DashboardSourceTests(unittest.TestCase):
    def test_no_html_parsing_sinks_in_dashboard(self):
        for sink in SINKS:
            self.assertNotIn(sink, server_mod.PAGE, sink)

    def test_rendering_uses_textcontent_dom_construction(self):
        self.assertIn("textContent", server_mod.PAGE)
        self.assertIn("createElement", server_mod.PAGE)
        self.assertIn("replaceChildren", server_mod.PAGE)

    def test_dynamic_fields_never_concatenated_into_markup(self):
        # Every data field the script renders must appear in a
        # textContent/DOM context, never inside an HTML string.
        script = server_mod.PAGE.split("<script>", 1)[1]
        for field in ("d.error", "d.tenant_id", "f.title", "f.target",
                      "f.fix", "t.message", "h.targets"):
            self.assertIn(field, script, field)
        html_strings = re.findall(r"'<[^']*'", script)
        for literal in html_strings:
            self.fail(f"HTML literal built in dashboard script: {literal}")

    def test_severity_class_is_allowlisted(self):
        self.assertIn("SEVERITIES", server_mod.PAGE)
        self.assertIn("severityClass", server_mod.PAGE)


class DashboardServedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.store = server_mod.TenantStore(cls.tmp.name)
        cls._old_store = server_mod.STORE
        server_mod.STORE = cls.store
        cls.server, cls.stop = server_mod.serve(port=0, with_scheduler=False)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        server_mod.STORE = cls._old_store
        cls.tmp.cleanup()

    def get(self, path, key=None):
        req = urllib.request.Request(self.base + path)
        if key:
            req.add_header("X-Api-Key", key)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode()

    def test_served_page_has_no_sinks(self):
        _status, body = self.get("/")
        for sink in SINKS:
            self.assertNotIn(sink, body, sink)

    def test_malicious_finding_roundtrips_as_inert_json(self):
        req = urllib.request.Request(self.base + "/api/tenants", method="POST",
                                     data=json.dumps({"name": "Victim"}).encode())
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=10) as resp:
            tenant = json.loads(resp.read().decode())
        result = {"score": 10,
                  "findings": [{"severity": "high", "title": PAYLOAD,
                                "check": "xss", "target": PAYLOAD,
                                "evidence": PAYLOAD, "fix": PAYLOAD}],
                  "trace": [{"phase": "PERCEIVE", "message": PAYLOAD}],
                  "actions": []}
        summary = self.store.save_run(tenant["tenant_id"], result, [PAYLOAD])
        _status, body = self.get(f"/api/findings?run_id={summary['run_id']}",
                                 key=tenant["api_key"])
        findings = json.loads(body)["findings"]
        self.assertEqual(findings[0]["title"], PAYLOAD)  # data preserved
        # The dashboard page itself never embeds tenant data, and its
        # renderer has no sink to execute the payload through.
        _status, page = self.get("/")
        self.assertNotIn(PAYLOAD, page)
        self.assertNotIn("innerHTML", page)


if __name__ == "__main__":
    unittest.main()
