"""AegisOps v10 arsenal-pack tests (full-arsenal directive, Dec 7 13:32 EET).

Studied techniques added as honest probes: JWT kid path traversal, login
user enumeration, CORS null-origin reflection, cookie-prefix rules, and
the HTTP->HTTPS redirect check — plus the pre-connected-socket race
detector. Every detector fires on the seeded weak target and stays
silent on the fixed twin (loopback only).
"""
import base64
import hashlib
import hmac
import os
import re
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import attackpath, compliance, mutations, owasp, tools
from demo.fixed_target_server import FixedHandler, LOGIN_FAILURES
from demo.target_server import WeakHandler, STATE

WEAK_PORT = 28791
FIXED_PORT = 28792
REDIRECT_PORT = 28793
WEAK = f"http://127.0.0.1:{WEAK_PORT}"
FIXED = f"http://127.0.0.1:{FIXED_PORT}"
AUTH = {"username": "alice", "password": "wonderland"}


def serve(handler, port):
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.allow_reuse_address = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class _RedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(301)
        self.send_header("Location", f"https://127.0.0.1:{REDIRECT_PORT}/")
        self.end_headers()

    def log_message(self, *args):
        pass


ENUM_STUB_PORT = 28794


class _EnumStubHandler(BaseHTTPRequestHandler):
    """Login stub where 'admin' exists and errors enumerate users."""

    def do_POST(self):
        import json as _json
        length = int(self.headers.get("Content-Length", 0))
        data = _json.loads(self.rfile.read(length) or b"{}")
        if data.get("username") == "admin":
            body = b'{"error": "wrong password"}'
        else:
            body = b'{"error": "user not found"}'
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class ArsenalDetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        STATE["coupons"].clear()
        LOGIN_FAILURES.clear()
        cls.weak_server = serve(WeakHandler, WEAK_PORT)
        cls.fixed_server = serve(FixedHandler, FIXED_PORT)
        cls.redirect_server = serve(_RedirectHandler, REDIRECT_PORT)
        cls.enum_stub_server = serve(_EnumStubHandler, ENUM_STUB_PORT)

    @classmethod
    def tearDownClass(cls):
        for s in (cls.weak_server, cls.fixed_server, cls.redirect_server,
                  cls.enum_stub_server):
            s.shutdown(); s.server_close()

    # -- JWT kid traversal -------------------------------------------------
    def test_jwt_kid_fires_on_weak(self):
        findings = tools.check_jwt_kid(WEAK)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["check"], "jwt-kid")
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertIn("kid", findings[0]["title"])
        self.assertIn("control", findings[0]["evidence"])

    def test_jwt_kid_silent_on_fixed(self):
        self.assertEqual(tools.check_jwt_kid(FIXED), [])

    def test_jwt_kid_silent_when_endpoint_absent(self):
        self.assertEqual(tools.check_jwt_kid("http://127.0.0.1:1"), [])

    def test_jwt_hs256_signature_verifies(self):
        token = tools._jwt_hs256({"alg": "HS256", "kid": "key1"},
                                 {"sub": "x", "role": "admin"}, b"secret")
        h, p, s = token.split(".")
        expected = hmac.new(b"secret", f"{h}.{p}".encode(), hashlib.sha256).digest()
        actual = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        self.assertTrue(hmac.compare_digest(expected, actual))

    # -- Login user enumeration ---------------------------------------------
    def test_user_enumeration_fires_on_weak(self):
        findings = tools.check_user_enumeration(WEAK, AUTH)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["check"], "user-enumeration")
        self.assertIn("user not found", findings[0]["evidence"])
        self.assertIn("wrong password", findings[0]["evidence"])

    def test_user_enumeration_silent_on_fixed(self):
        self.assertEqual(tools.check_user_enumeration(FIXED, AUTH), [])

    def test_user_enumeration_inconclusive_when_unreachable(self):
        self.assertEqual(tools.check_user_enumeration("http://127.0.0.1:1", AUTH), [])

    def test_user_enumeration_common_usernames_without_auth(self):
        # Stub where 'admin' exists: common-username candidates detect it.
        findings = tools.check_user_enumeration(f"http://127.0.0.1:{ENUM_STUB_PORT}")
        self.assertEqual(len(findings), 1)
        self.assertIn("'admin'", findings[0]["evidence"])

    def test_user_enumeration_no_known_user_silent(self):
        # Weak estate has no common username (alice/bob only): without a
        # configured test account the probe honestly stays silent.
        self.assertEqual(tools.check_user_enumeration(WEAK), [])

    # -- CORS null-origin reflection -----------------------------------------
    def test_cors_null_origin_fires_on_weak(self):
        titles = [f["title"] for f in tools.check_cors(WEAK)]
        self.assertTrue(any("null origin" in t for t in titles))

    def test_cors_silent_on_fixed(self):
        self.assertEqual(tools.check_cors(FIXED), [])

    # -- Cookie-prefix rules ---------------------------------------------------
    def test_cookie_prefix_fires_on_weak(self):
        _s, headers, _b = tools.http_get(WEAK + "/")
        titles = [f["title"] for f in tools.check_cookies(WEAK, headers)]
        self.assertTrue(any("prefix" in t for t in titles))

    def test_cookie_prefix_silent_on_fixed(self):
        _s, headers, _b = tools.http_get(FIXED + "/")
        self.assertEqual(tools.check_cookies(FIXED, headers), [])

    def test_host_prefix_compliant_cookie_silent(self):
        headers = {"Set-Cookie": "__Host-a=1; Secure; Path=/; HttpOnly; SameSite=Lax"}
        findings = tools.check_cookies("https://example.com/", headers)
        self.assertEqual([f for f in findings if "prefix" in f["title"]], [])

    def test_host_prefix_domain_violation(self):
        headers = {"Set-Cookie": "__Host-a=1; Secure; Path=/; Domain=example.com; HttpOnly; SameSite=Lax"}
        titles = [f["title"] for f in tools.check_cookies("https://example.com/", headers)]
        self.assertTrue(any("prefix" in t for t in titles))

    def test_host_prefix_path_violation(self):
        headers = {"Set-Cookie": "__Host-a=1; Secure; Path=/app; HttpOnly; SameSite=Lax"}
        titles = [f["title"] for f in tools.check_cookies("https://example.com/", headers)]
        self.assertTrue(any("prefix" in t for t in titles))

    def test_secure_prefix_requires_secure(self):
        bad = {"Set-Cookie": "__Secure-a=1; Path=/; HttpOnly; SameSite=Lax"}
        titles = [f["title"] for f in tools.check_cookies("https://example.com/", bad)]
        self.assertTrue(any("__Secure-" in t for t in titles))
        good = {"Set-Cookie": "__Secure-a=1; Secure; Path=/; HttpOnly; SameSite=Lax"}
        titles = [f["title"] for f in tools.check_cookies("https://example.com/", good)]
        self.assertEqual([t for t in titles if "prefix" in t], [])

    def test_plain_cookie_no_prefix_finding(self):
        headers = {"Set-Cookie": "session=1; Secure; Path=/; HttpOnly; SameSite=Lax"}
        findings = tools.check_cookies("https://example.com/", headers)
        self.assertEqual(findings, [])

    # -- HTTPS redirect ---------------------------------------------------------
    def test_https_redirect_evaluator_200_fires(self):
        findings = tools.evaluate_https_redirect(200, {}, "https://example.com/")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["check"], "https-redirect")

    def test_https_redirect_evaluator_good_redirect_silent(self):
        self.assertEqual(tools.evaluate_https_redirect(
            301, {"Location": "https://example.com/"}, "https://example.com/"), [])

    def test_https_redirect_evaluator_http_redirect_fires(self):
        findings = tools.evaluate_https_redirect(
            302, {"Location": "http://example.com/"}, "https://example.com/")
        self.assertEqual(len(findings), 1)

    def test_https_redirect_evaluator_foreign_host_fires(self):
        findings = tools.evaluate_https_redirect(
            301, {"Location": "https://other.example/"}, "https://example.com/")
        self.assertEqual(len(findings), 1)

    def test_https_redirect_evaluator_inconclusive_silent(self):
        for status in (0, 404, 500):
            self.assertEqual(tools.evaluate_https_redirect(
                status, {}, "https://example.com/"), [])

    def test_https_redirect_live_fires_on_http_server(self):
        findings = tools.check_https_redirect(f"https://127.0.0.1:{WEAK_PORT}/")
        self.assertEqual(len(findings), 1)

    def test_https_redirect_live_silent_on_redirector(self):
        self.assertEqual(
            tools.check_https_redirect(f"https://127.0.0.1:{REDIRECT_PORT}/"), [])

    def test_https_redirect_skips_http_targets(self):
        self.assertEqual(tools.check_https_redirect(WEAK + "/"), [])

    # -- Race detector (pre-connected sockets) -----------------------------------
    def test_race_preconnected_fires(self):
        STATE["coupons"].clear()
        findings = tools.check_idempotency_race(WEAK)
        self.assertEqual(len(findings), 1)
        m = re.search(r"-> (\d+) x HTTP 200", findings[0]["evidence"])
        self.assertIsNotNone(m)
        self.assertGreaterEqual(int(m.group(1)), 2)

    def test_race_silent_on_fixed(self):
        self.assertEqual(tools.check_idempotency_race(FIXED), [])

    # -- Fix-survival mutations for the new checks --------------------------------
    def test_jwt_kid_mutations_resisted_on_fixed(self):
        results = mutations._mut_jwt_kid(FIXED)
        self.assertEqual(len(results), 5)
        self.assertTrue(all(not breached for _n, breached, _d in results))

    def test_jwt_kid_mutation_breaches_weak(self):
        results = mutations._mut_jwt_kid(WEAK)
        self.assertTrue(any(breached for _n, breached, _d in results))

    def test_user_enumeration_mutations_resisted_on_fixed(self):
        results = mutations._mut_user_enumeration(FIXED)
        self.assertEqual(len(results), 3)
        self.assertTrue(all(not breached for _n, breached, _d in results))

    def test_user_enumeration_mutation_breaches_weak(self):
        results = mutations._mut_user_enumeration(WEAK)
        self.assertTrue(any(breached for _n, breached, _d in results))

    # -- Mappings + attack paths -----------------------------------------------------
    def test_owasp_mapping_new_probes(self):
        self.assertEqual(owasp.MAPPING["jwt-kid"][1], "CWE-347")
        self.assertEqual(owasp.MAPPING["user-enumeration"][1], "CWE-204")
        self.assertEqual(owasp.MAPPING["https-redirect"][1], "CWE-319")
        # 42 at v10; v11 adds 8 probe classes (sqli, xxe, dom-xss,
        # prototype-pollution, subdomain-takeover, 3 discovered-*).
        self.assertEqual(len(owasp.MAPPING), 52)

    def test_compliance_mapping_new_probes(self):
        for check in ("jwt-kid", "user-enumeration", "https-redirect"):
            self.assertIn(check, compliance.MAPPING)
            self.assertIn(check, compliance.ISO_MAPPING)
        findings = [{"check": "jwt-kid", "title": "x"},
                    {"check": "user-enumeration", "title": "y"}]
        compliance.annotate_compliance(findings)
        self.assertIn("T1606.001", findings[0]["attack"])
        self.assertIn("T1087", findings[1]["attack"])

    def test_attack_path_jwt_kid_admin(self):
        findings = [{"check": "jwt-kid", "severity": "critical",
                     "title": "JWT kid path traversal", "target": WEAK + "/api/profile2"}]
        paths = attackpath.build_paths(findings)
        self.assertTrue(any(p["impact"] == "admin-access" for p in paths))

    def test_attack_path_https_redirect_session(self):
        findings = [{"check": "https-redirect", "severity": "medium",
                     "title": "HTTP not redirected", "target": "https://example.com/"}]
        paths = attackpath.build_paths(findings)
        self.assertTrue(any(p["impact"] == "session" for p in paths))


if __name__ == "__main__":
    unittest.main()
