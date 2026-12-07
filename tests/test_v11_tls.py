"""AegisOps v11 TLS-perception tests.

v10 weak-apps eval: the TLS-untrusted shop collapsed to 20.8% recall —
every request died at certificate verification, status 0 triggered the
blocked-response guard, and all posture claims were suppressed. v11:
certificate failure retries once unverified (recorded with an explicit
marker), so HTTP-layer probes perceive the site while check_tls still
reports the certificate findings.
"""
import os
import shutil
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import tools
from aegisops.agent import AegisAgent

TLS_PORT = 28841  # unique across v11 test stubs (28831 = SQLi JuiceLike stub)


@unittest.skipUnless(shutil.which("openssl"), "openssl required for demo cert")
class TlsPerceptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from demo.tls_target import serve_tls_weak
        cls.server, cls.base = serve_tls_weak(TLS_PORT)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_http_get_retries_unverified(self):
        status, _headers, body = tools.http_get(self.base + "/", timeout=8)
        self.assertNotEqual(status, 0)
        self.assertTrue(body)

    def test_unverified_host_recorded(self):
        tools.http_get(self.base + "/", timeout=8)
        self.assertIn("127.0.0.1", tools.tls_unverified_hosts())

    def test_exchange_carries_marker(self):
        tools.start_evidence_recording()
        tools.http_get(self.base + "/", timeout=8)
        records = tools.stop_evidence_recording()
        marked = [r for r in records
                  if tools.TLS_UNVERIFIED_MARKER in str(r.get("request_headers", ""))]
        self.assertTrue(marked, records)

    def test_agent_perceives_beyond_tls(self):
        agent = AegisAgent([self.base], seed=42)
        result = agent.run()
        checks = {f["check"] for f in result["findings"]}
        # The collapse signature was: TLS findings only + inconclusive
        # infos. v11 must perceive HTTP-layer posture too.
        self.assertIn("tls", checks)
        http_layer = checks & {"security-headers", "exposed-files", "cookies",
                               "cors", "reflection", "cache"}
        self.assertTrue(http_layer, checks)
        inconclusive = [f for f in result["findings"]
                        if "inconclusive" in f["title"]]
        self.assertEqual(inconclusive, [])

    def test_cert_failure_classifier(self):
        self.assertTrue(tools._is_cert_failure(
            Exception("SSL: CERTIFICATE_VERIFY_FAILED")))
        self.assertTrue(tools._is_cert_failure(
            Exception("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")))
        self.assertFalse(tools._is_cert_failure(Exception("Connection refused")))
        self.assertFalse(tools._is_cert_failure(Exception("timed out")))


if __name__ == "__main__":
    unittest.main()
