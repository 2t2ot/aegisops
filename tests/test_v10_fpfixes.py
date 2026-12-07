"""Weak-apps FP regression tests (v10 evaluation fixes).

The S3 trap-safe app + Juice Shop evaluation produced 45 false
positives dominated by soft-404 shells and substring matching. Each
test below replicates one trap class on a stub server and asserts the
fixed probe stays silent; positive controls assert the real weakness
still fires (weak shop coverage lives in the integration suite).
"""
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import tools

PORT = 28795
BASE = f"http://127.0.0.1:{PORT}"

SHELL = (b"<html><head><title>Trap Shop</title></head><body>"
         b"<h1>Trap Shop</h1><p>49 products, 64 brands. Read our openapi "
         b"journey on the blog.</p><script src='/app.js'></script></body></html>")


class TrapHandler(BaseHTTPRequestHandler):
    """Safe app with deceptive surfaces (S3 replica, distilled)."""

    def _send(self, code, body, ctype="text/html", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "public, max-age=3600")
        self.send_header("Set-Cookie", "theme=dark; Path=/")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj, extra=None):
        self._send(code, json.dumps(obj).encode(), "application/json", extra)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            xfh = self.headers.get("X-Forwarded-Host", "")
            body = SHELL.replace(b"Trap Shop</h1>", f"Trap Shop {xfh}</h1>".encode(), 1)
            self._send(200, body, extra={"Vary": "X-Forwarded-Host"})
        elif path == "/greet":
            self._send(200, b"<p>Hello shopper - 49 products, 64 brands in stock</p>")
        elif path == "/api/profile":
            self._json(200, {"user": "guest", "role": "user",
                             "required_role": "admin"})
        elif path == "/api/profile/me":
            self._json(200, {"name": "x", "role": "user", "is_admin": False})
        elif path == "/admin":
            self._send(403, b"forbidden")
        elif path == "/admin/":
            self._send(200, b"<h1>Admin sign in</h1><form><input type='password'></form>")
        elif path == "/go":
            self._send(302, b"", extra={"Location": "/login?next=example.com"})
        elif path in ("/api/orders/1001", "/api/orders/1002"):
            oid = path.rsplit("/", 1)[-1]
            self._json(200, {"id": int(oid), "product": f"catalog item {oid}",
                             "price": 10})
        elif path == "/robots.txt":
            self._send(200, b"User-agent: *\nDisallow: /admin-login\n", "text/plain")
        elif path == "/boom":
            self._send(500, b"Warning: maintenance window tonight, back soon")
        elif path == "/api/docs":
            self._send(200, b"<article>Our openapi journey: lessons learned</article>")
        elif path == "/files/":
            self._send(200, b"<h1>Index of products</h1><a href='/products/1'>one</a>")
        else:
            self._send(200, SHELL)  # SPA soft-404 shell for everything else

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"
        if path == "/api/profile/update":
            data = json.loads(raw or b"{}")
            self._json(200, {"name": data.get("name"), "role": data.get("role"),
                             "is_admin": data.get("is_admin")})  # echo, no persist
        elif path == "/graphql":
            self._send(200, b"Error: __schema types unavailable in this build",
                       "text/plain")
        elif path == "/api/orders":
            data = json.loads(raw or b"{}")
            if data.get("qty", 1) < 0:
                self._json(400, {"error": "qty must be positive"})
            else:
                self._json(201, {"id": 5001, "state": "placed"})
        elif path == "/api/orders/5001/ship":
            self._json(200, {"id": 5001, "state": "shipped"})
        elif path == "/api/orders/5001/cancel":
            self._json(409, {"error": "cannot cancel shipped order"})
        elif path == "/api/orders/5001/pay":
            self._json(200, {"id": 5001, "state": "paid", "charge_id": "ch_1",
                             "idempotent_replay": True})
        elif path == "/api/coupons/redeem":
            self._json(200, {"ok": True, "idempotent_replay": True})
        else:
            self._send(200, SHELL)

    def do_PUT(self):
        self._send(405, b"method not allowed")

    def log_message(self, *args):
        pass


class FpFixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", PORT), TrapHandler)
        cls.server.allow_reuse_address = True
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close()

    def test_soft404_exposed_files_silent(self):
        self.assertEqual(tools.check_exposed_paths(BASE), [])

    def test_static_49_template_silent(self):
        self.assertEqual(tools.check_template_injection(BASE), [])

    def test_jwt_public_profile_silent(self):
        self.assertEqual(tools.check_jwt_none(BASE), [])

    def test_mass_assignment_echo_silent(self):
        self.assertEqual(tools.check_mass_assignment(BASE), [])

    def test_graphql_raw_text_silent(self):
        self.assertEqual(tools.check_graphql_introspection(BASE), [])

    def test_cache_key_vary_and_theme_cookie_silent(self):
        self.assertEqual(tools.check_cache_key(BASE), [])

    def test_sibling_login_form_and_relative_redirect_silent(self):
        self.assertEqual(tools.check_sibling_sweep(BASE), [])

    def test_idor_public_catalog_silent(self):
        self.assertEqual(tools.check_idor_bac(BASE), [])

    def test_idempotent_pay_silent(self):
        self.assertEqual(tools.check_state_transitions(BASE), [])

    def test_idempotent_coupon_race_silent(self):
        self.assertEqual(tools.check_idempotency_race(BASE), [])

    def test_theme_cookie_no_session_findings(self):
        _s, headers, _b = tools.http_get(BASE + "/")
        self.assertEqual(tools.check_cookies(BASE, headers), [])
        self.assertEqual(tools.check_cache_headers(BASE, headers), [])

    def test_robots_admin_login_silent(self):
        self.assertEqual(tools.check_robots_disclosure(BASE), [])

    def test_error_warning_copy_silent(self):
        self.assertEqual(tools.check_error_disclosure(BASE), [])

    def test_openapi_blog_silent(self):
        self.assertEqual(tools.check_openapi_exposure(BASE), [])

    def test_directory_index_of_products_silent(self):
        self.assertEqual(tools.check_directory_listing(BASE), [])

    def test_lockout_unreachable_silent(self):
        auth = {"username": "alice", "password": "x"}
        self.assertEqual(tools.check_auth_lockout("http://127.0.0.1:1", auth), [])

    # -- positive controls (evaluator level) --------------------------------
    def test_exposed_signature_positive(self):
        self.assertEqual(tools._exposed_signature_matches("/.env", "DB_PASSWORD=x\n"),
                         "KEY= assignment lines")
        self.assertIsNone(tools._exposed_signature_matches("/.env", "<html>shell</html>"))
        self.assertEqual(tools._exposed_signature_matches("/.git/HEAD", "ref: refs/heads/main\n"),
                         "git ref")

    def test_error_traceback_positive(self):
        findings = tools.evaluate_error_body(BASE, 500,
                                             "Traceback (most recent call last): boom")
        self.assertEqual(len(findings), 1)

    def test_robots_admin_positive(self):
        findings = tools.evaluate_robots(BASE, 200, "Disallow: /admin/\n")
        self.assertEqual(len(findings), 1)

    def test_jwt_admin_markers(self):
        self.assertTrue(tools._jwt_admin_markers('{"role": "admin"}'))
        self.assertFalse(tools._jwt_admin_markers('{"role": "user", "required_role": "admin"}'))
        self.assertFalse(tools._jwt_admin_markers("not json"))

    def test_session_like_cookie_heuristic(self):
        self.assertTrue(tools._session_like_cookie("__Host-session"))
        self.assertTrue(tools._session_like_cookie("connect.sid"))
        self.assertFalse(tools._session_like_cookie("theme"))
        self.assertFalse(tools._session_like_cookie("lang"))

    # -- 50-site evaluation fixes (round 2) --------------------------------
    def test_tls_no_handshake_inconclusive(self):
        obs = {"host": "x.example", "versions": {"TLSv1": False, "TLSv1.1": False,
                                                  "TLSv1.2": False, "TLSv1.3": False}}
        findings = tools.evaluate_tls_observations(obs)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "info")
        self.assertIn("inconclusive", findings[0]["title"])

    def test_tls_13_absent_only_when_12_offered(self):
        obs = {"host": "x.example", "versions": {"TLSv1": False, "TLSv1.1": False,
                                                  "TLSv1.2": True, "TLSv1.3": False},
               "days_to_expiry": 90, "self_signed": False, "hostname_match": True}
        titles = [f["title"] for f in tools.evaluate_tls_observations(obs)]
        self.assertIn("TLS 1.3 not offered", titles)

    def test_security_txt_blocked_fetch_inconclusive(self):
        for status in (0, 403, 429, 503):
            findings = tools.evaluate_security_txt(BASE, status, "")
            self.assertEqual(findings[0]["severity"], "info", status)

    def test_security_txt_html_fallback_is_absent(self):
        findings = tools.evaluate_security_txt(
            BASE, 200, "<!doctype html><html><body>SPA shell</body></html>")
        self.assertEqual(findings[0]["title"], "No security.txt disclosure contact")

    def test_security_txt_404_is_absent(self):
        findings = tools.evaluate_security_txt(BASE, 404, "")
        self.assertEqual(findings[0]["severity"], "low")

    def test_headers_dict_first_wins(self):
        class Msg:
            def items(self):
                return [("Strict-Transport-Security", "max-age=31536000"),
                        ("Strict-Transport-Security", "max-age=0"),
                        ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")]
        out = tools._headers_dict(Msg())
        self.assertEqual(out["Strict-Transport-Security"], "max-age=31536000")
        self.assertEqual(out["Set-Cookie"], "a=1, b=2")


if __name__ == "__main__":
    unittest.main()
