"""AegisOps v11 probe-class tests (loopback only).

New classes target the v10 weak-apps misses (SQLi, XXE, DOM XSS) plus
discovery-driven differentials on shifted routes, prototype pollution
with read-back proof, and dangling-CNAME takeover. Every detector
fires on its vulnerable stub and stays silent on the fixed twin.
"""
import json
import os
import sqlite3
import sys
import threading
import unittest
import urllib.request
import xml.parsers.expat
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import tools
from aegisops.discovery import discover_routes

SHIFTED_PORT = 28821
SHIFTED_FIXED_PORT = 28822
SQLI_PORT = 28823
SQLI_FIXED_PORT = 28824
XXE_PORT = 28825
XXE_FIXED_PORT = 28826
PP_PORT = 28827
PP_FIXED_PORT = 28828


def serve(handler, port):
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.allow_reuse_address = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _send(handler, code, body, ctype="text/html", extra=None):
    data = body.encode() if isinstance(body, str) else body
    handler.send_response(code)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(data)))
    for k, v in (extra or {}).items():
        handler.send_header(k, v)
    handler.end_headers()
    handler.wfile.write(data)


# ---------------------------------------------------------------------------
# Shifted-route stub: vulns live ONLY at non-conventional routes, which
# are discoverable from the home page, JS bundle, and OpenAPI spec.
# ---------------------------------------------------------------------------

class ShiftedWeak(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        path = parsed.path
        if path == "/":
            _send(self, 200, "<h1>Shop</h1><a href='/find?term=x'>find</a>"
                             "<script src='/js/main.js'></script>"
                             "<script src='/app.js'></script>")
        elif path == "/js/main.js":
            _send(self, 200, "fetch('/hello?who='); fetch('/go?dest=');",
                  "application/javascript")
        elif path == "/api/spec.json":
            _send(self, 200, json.dumps({"openapi": "3.0.0", "paths": {
                "/find": {"get": {"parameters": [{"name": "term", "in": "query"}]}},
                "/hello": {"get": {"parameters": [{"name": "who", "in": "query"}]}},
                "/go": {"get": {"parameters": [{"name": "dest", "in": "query"}]}},
            }}), "application/json")
        elif path == "/find":
            term = qs.get("term", [""])[0]
            _send(self, 200, f"<p>Results for {term}</p>")  # reflected raw
        elif path == "/hello":
            who = qs.get("who", [""])[0]
            for expr, val in (("{{7*7}}", "49"), ("{{8*8}}", "64"),
                              ("${7*7}", "49"), ("${8*8}", "64")):
                who = who.replace(expr, val)
            _send(self, 200, f"<p>Hello {who}</p>")
        elif path == "/go":
            dest = qs.get("dest", [""])[0]
            _send(self, 302, "", extra={"Location": dest or "/"})
        elif path == "/app.js":
            _send(self, 200, "var q = location.hash.slice(1);\n"
                             "document.getElementById('x').innerHTML = q;",
                  "application/javascript")
        else:
            _send(self, 404, "no")

    def log_message(self, *args):
        pass


class ShiftedFixed(ShiftedWeak):
    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        path = parsed.path
        if path == "/find":
            term = qs.get("term", [""])[0]
            esc = term.replace("<", "&lt;").replace(">", "&gt;")
            _send(self, 200, f"<p>Results for {esc}</p>")
        elif path == "/hello":
            who = qs.get("who", [""])[0]
            esc = who.replace("<", "&lt;").replace(">", "&gt;")
            _send(self, 200, f"<p>Hello {esc}</p>")  # literal, no eval
        elif path == "/go":
            _send(self, 302, "", extra={"Location": "/"})
        elif path == "/app.js":
            _send(self, 200, "var q = location.hash.slice(1);\n"
                             "document.getElementById('x').textContent = q;",
                  "application/javascript")
        elif path == "/":
            _send(self, 200, "<h1>Shop</h1><a href='/find?term=x'>find</a>"
                             "<script src='/app.js'></script>")
        else:
            _send(self, 404, "no")


class DiscoveredRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.weak = serve(ShiftedWeak, SHIFTED_PORT)
        cls.fixed = serve(ShiftedFixed, SHIFTED_FIXED_PORT)

    @classmethod
    def tearDownClass(cls):
        cls.weak.shutdown()
        cls.fixed.shutdown()

    def test_discovery_finds_shifted_routes(self):
        routes, _ = discover_routes(f"http://127.0.0.1:{SHIFTED_PORT}")
        paths = {r["path"] for r in routes}
        self.assertTrue({"/find", "/hello", "/go"} <= paths)

    def test_reflection_fires_on_shifted_route(self):
        base = f"http://127.0.0.1:{SHIFTED_PORT}"
        routes, _ = discover_routes(base)
        findings = tools.check_discovered_routes(base, routes)
        self.assertTrue(any(f["check"] == "discovered-reflection" for f in findings))

    def test_ssti_fires_on_shifted_route(self):
        base = f"http://127.0.0.1:{SHIFTED_PORT}"
        routes, _ = discover_routes(base)
        findings = tools.check_discovered_routes(base, routes)
        self.assertTrue(any(f["check"] == "discovered-ssti" for f in findings))

    def test_open_redirect_fires_on_shifted_route(self):
        base = f"http://127.0.0.1:{SHIFTED_PORT}"
        routes, _ = discover_routes(base)
        findings = tools.check_discovered_routes(base, routes)
        self.assertTrue(any(f["check"] == "discovered-open-redirect" for f in findings))

    def test_fixed_twin_silent(self):
        base = f"http://127.0.0.1:{SHIFTED_FIXED_PORT}"
        routes, _ = discover_routes(base)
        findings = tools.check_discovered_routes(base, routes)
        self.assertEqual(findings, [])

    def test_dom_xss_fires_and_fixed_silent(self):
        weak = tools.check_dom_xss(f"http://127.0.0.1:{SHIFTED_PORT}")
        self.assertTrue(any(f["check"] == "dom-xss" for f in weak))
        fixed = tools.check_dom_xss(f"http://127.0.0.1:{SHIFTED_FIXED_PORT}")
        self.assertEqual(fixed, [])


class DomXssUnitTests(unittest.TestCase):
    def test_tainted_variable_flow(self):
        js = "const name = new URLSearchParams(location.search).get('n');\n" \
             "el.innerHTML = '<b>' + name + '</b>';"
        findings = tools.evaluate_dom_xss(js, "http://x/a.js")
        self.assertEqual(len(findings), 1)

    def test_sanitized_flow_silent(self):
        js = "const name = location.hash;\nel.innerHTML = DOMPurify.sanitize(name);"
        self.assertEqual(tools.evaluate_dom_xss(js, "http://x/a.js"), [])

    def test_textcontent_silent(self):
        js = "const name = location.hash;\nel.textContent = name;"
        self.assertEqual(tools.evaluate_dom_xss(js, "http://x/a.js"), [])

    def test_untainted_sink_silent(self):
        js = "el.innerHTML = '<b>static</b>';"
        self.assertEqual(tools.evaluate_dom_xss(js, "http://x/a.js"), [])

    def test_eval_sink(self):
        js = "var code = document.referrer;\neval(code);"
        self.assertEqual(len(tools.evaluate_dom_xss(js, "http://x/a.js")), 1)

    def test_transitive_taint(self):
        js = "var a = location.search;\nvar b = a;\ndocument.write(b);"
        self.assertEqual(len(tools.evaluate_dom_xss(js, "http://x/a.js")), 1)

    def test_empty_js(self):
        self.assertEqual(tools.evaluate_dom_xss("", "http://x/a.js"), [])


# ---------------------------------------------------------------------------
# SQLi stub: real sqlite, string-concatenated vs parameterized.
# ---------------------------------------------------------------------------

def _make_db():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE items (id INTEGER, name TEXT)")
    conn.execute("INSERT INTO items VALUES (1, 'aegisops1 widget')")
    conn.commit()
    return conn


class SqliWeak(BaseHTTPRequestHandler):
    DB = _make_db()

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/lookup":
            code = qs.get("code", [""])[0]
            try:
                rows = self.DB.execute(
                    f"SELECT name FROM items WHERE name LIKE '%{code}%'").fetchall()
                body = "found: " + ", ".join(r[0] for r in rows) if rows else "no results found"
                _send(self, 200, body)
            except sqlite3.Error as e:
                _send(self, 500, f"sqlite3.OperationalError: {e}")
        else:
            _send(self, 404, "no")

    def log_message(self, *args):
        pass


class SqliFixed(BaseHTTPRequestHandler):
    DB = _make_db()

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/lookup":
            code = qs.get("code", [""])[0]
            rows = self.DB.execute(
                "SELECT name FROM items WHERE name LIKE ?", (f"%{code}%",)).fetchall()
            body = "found: " + ", ".join(r[0] for r in rows) if rows else "no results found"
            _send(self, 200, body)
        else:
            _send(self, 404, "no")

    def log_message(self, *args):
        pass


class SqliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.weak = serve(SqliWeak, SQLI_PORT)
        cls.fixed = serve(SqliFixed, SQLI_FIXED_PORT)

    @classmethod
    def tearDownClass(cls):
        cls.weak.shutdown()
        cls.fixed.shutdown()

    def test_confirmed_on_vulnerable_stub(self):
        routes = [{"path": "/lookup", "method": "GET", "params": ["code"],
                   "source": "openapi", "form_fields": []}]
        findings = tools.check_sqli(f"http://127.0.0.1:{SQLI_PORT}", routes)
        confirmed = [f for f in findings if f["severity"] == "critical"]
        self.assertTrue(confirmed, findings)
        self.assertIn("sqlite", confirmed[0]["evidence"])

    def test_confirmed_on_parenthesized_double_like(self):
        """Juice Shop shape: ((name LIKE '%q%' OR desc LIKE '%q%') AND
        deletedAt IS NULL) ORDER BY — comment termination unbalances
        the parens; string-closing LIKE pair must separate."""
        class JuiceLike(BaseHTTPRequestHandler):
            DB = _make_db()

            def do_GET(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                if parsed.path == "/search":
                    q = qs.get("q", [""])[0]
                    try:
                        rows = self.DB.execute(
                            f"SELECT name FROM items WHERE ((name LIKE '%{q}%' "
                            f"OR name LIKE '%{q}%') AND id IS NOT NULL) ORDER BY name").fetchall()
                        body = "found: " + ", ".join(r[0] for r in rows) if rows else "no results found"
                        _send(self, 200, body)
                    except sqlite3.Error as e:
                        _send(self, 500, f"sqlite3.OperationalError: {e}")
                else:
                    _send(self, 404, "no")

            def log_message(self, *args):
                pass

        server = serve(JuiceLike, 28831)
        try:
            routes = [{"path": "/search", "method": "GET", "params": ["q"],
                       "source": "js-bundle", "form_fields": []}]
            findings = tools.check_sqli("http://127.0.0.1:28831", routes)
            confirmed = [f for f in findings if f["severity"] == "critical"]
            self.assertTrue(confirmed, findings)
        finally:
            server.shutdown()

    def test_parameterized_twin_silent(self):
        routes = [{"path": "/lookup", "method": "GET", "params": ["code"],
                   "source": "openapi", "form_fields": []}]
        findings = tools.check_sqli(f"http://127.0.0.1:{SQLI_FIXED_PORT}", routes)
        self.assertEqual(findings, [])

    def test_numeric_context_confirmed(self):
        """id = {input} concatenation: numeric boolean pair separates."""
        class NumericWeak(BaseHTTPRequestHandler):
            DB = _make_db()

            def do_GET(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                if parsed.path == "/item":
                    iid = qs.get("id", [""])[0]
                    try:
                        rows = self.DB.execute(
                            f"SELECT name FROM items WHERE id = {iid}").fetchall()
                        body = "found: " + ", ".join(r[0] for r in rows) if rows else "no results found"
                        _send(self, 200, body)
                    except sqlite3.Error as e:
                        _send(self, 500, f"sqlite3.OperationalError: {e}")
                else:
                    _send(self, 404, "no")

            def log_message(self, *args):
                pass

        server = serve(NumericWeak, 28833)
        try:
            routes = [{"path": "/item", "method": "GET", "params": ["id"],
                       "source": "openapi", "form_fields": []}]
            findings = tools.check_sqli("http://127.0.0.1:28833", routes)
            self.assertTrue(any(f["severity"] == "critical" for f in findings), findings)
        finally:
            server.shutdown()

    def test_evaluate_confirmed(self):
        v = tools.evaluate_sqli_differential(
            "found: aegisops1 widget", "sqlite3.OperationalError: near x",
            "found: aegisops1 widget", "no results found")
        self.assertEqual(v["verdict"], "confirmed")

    def test_evaluate_error_only_is_candidate(self):
        v = tools.evaluate_sqli_differential(
            "found: aegisops1 widget", "You have an error in your SQL syntax",
            "found: aegisops1 widget", "found: aegisops1 widget")
        self.assertEqual(v["verdict"], "candidate")
        self.assertEqual(v["error_engine"], "mysql")

    def test_evaluate_baseline_error_not_differential(self):
        v = tools.evaluate_sqli_differential(
            "database error page", "database error page",
            "database error page", "database error page")
        self.assertIsNone(v["verdict"])

    def test_evaluate_clean(self):
        v = tools.evaluate_sqli_differential("ok", "ok", "ok", "ok")
        self.assertIsNone(v["verdict"])

    def test_similarity(self):
        self.assertEqual(tools._body_similarity("a b c", "a b c"), 1.0)
        self.assertEqual(tools._body_similarity("", ""), 1.0)
        self.assertLess(tools._body_similarity("alpha beta", "gamma delta"), 0.5)


# ---------------------------------------------------------------------------
# XXE stub: expat with an external-entity handler that really fetches
# (vulnerable parser model) vs a DOCTYPE-rejecting twin.
# ---------------------------------------------------------------------------

def _parse_xml(data, fetch_external):
    parser = xml.parsers.expat.ParserCreate()
    out = []

    def ext_handler(context, base, system_id, public_id):
        if fetch_external and system_id:
            try:
                with urllib.request.urlopen(system_id, timeout=3) as r:
                    out.append(r.read().decode("utf-8", "replace"))
            except Exception:
                pass
        return 1

    parser.ExternalEntityRefHandler = ext_handler
    parser.CharacterDataHandler = lambda d: out.append(d)
    parser.Parse(data, True)
    return "".join(out)


class XxeWeak(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length)
        if urlparse(self.path).path == "/parse-xml":
            try:
                text = _parse_xml(data, fetch_external=True)
                _send(self, 200, f"<result>{text}</result>", "application/xml")
            except Exception as e:
                _send(self, 400, f"parse error: {e}")
        else:
            _send(self, 404, "no")

    def log_message(self, *args):
        pass


class XxeFixed(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length)
        if urlparse(self.path).path == "/parse-xml":
            if b"<!DOCTYPE" in data:
                _send(self, 400, "DOCTYPE rejected")
                return
            try:
                text = _parse_xml(data, fetch_external=False)
                _send(self, 200, f"<result>{text}</result>", "application/xml")
            except Exception as e:
                _send(self, 400, f"parse error: {e}")
        else:
            _send(self, 404, "no")

    def log_message(self, *args):
        pass


class XxeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.weak = serve(XxeWeak, XXE_PORT)
        cls.fixed = serve(XxeFixed, XXE_FIXED_PORT)

    @classmethod
    def tearDownClass(cls):
        cls.weak.shutdown()
        cls.fixed.shutdown()

    def test_external_entity_canary_proven(self):
        routes = [{"path": "/parse-xml", "method": "POST", "params": [],
                   "source": "openapi", "form_fields": []}]
        findings = tools.check_xxe(f"http://127.0.0.1:{XXE_PORT}", routes)
        critical = [f for f in findings if f["severity"] == "critical"]
        self.assertTrue(critical, findings)

    def test_fixed_twin_silent(self):
        routes = [{"path": "/parse-xml", "method": "POST", "params": [],
                   "source": "openapi", "form_fields": []}]
        findings = tools.check_xxe(f"http://127.0.0.1:{XXE_FIXED_PORT}", routes)
        self.assertEqual(findings, [])


# ---------------------------------------------------------------------------
# Prototype-pollution stub: JS-prototype semantics modeled with a shared
# defaults dict that __proto__ merges pollute.
# ---------------------------------------------------------------------------

class PpWeak(BaseHTTPRequestHandler):
    DEFAULTS = {}

    def do_GET(self):
        if urlparse(self.path).path == "/api/profile":
            profile = {"name": "alice"}
            merged = dict(self.DEFAULTS)
            merged.update(profile)
            _send(self, 200, json.dumps(merged), "application/json")
        else:
            _send(self, 404, "no")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(length) or b"{}")
        if urlparse(self.path).path == "/api/profile":
            proto = data.get("__proto__") or {}
            self.DEFAULTS.update(proto)  # the bug: pollutes shared defaults
            _send(self, 200, '{"ok": true}', "application/json")
        else:
            _send(self, 404, "no")

    def log_message(self, *args):
        pass


class PpFixed(BaseHTTPRequestHandler):
    def do_GET(self):
        if urlparse(self.path).path == "/api/profile":
            _send(self, 200, json.dumps({"name": "alice"}), "application/json")
        else:
            _send(self, 404, "no")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(length) or b"{}")
        if urlparse(self.path).path == "/api/profile":
            if "__proto__" in data:
                _send(self, 400, '{"error": "forbidden key"}', "application/json")
                return
            _send(self, 200, '{"ok": true}', "application/json")
        else:
            _send(self, 404, "no")

    def log_message(self, *args):
        pass


class PrototypePollutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        PpWeak.DEFAULTS.clear()
        cls.weak = serve(PpWeak, PP_PORT)
        cls.fixed = serve(PpFixed, PP_FIXED_PORT)

    @classmethod
    def tearDownClass(cls):
        cls.weak.shutdown()
        cls.fixed.shutdown()

    def test_pollution_readback_proven(self):
        findings = tools.check_prototype_pollution(f"http://127.0.0.1:{PP_PORT}")
        self.assertTrue(any(f["check"] == "prototype-pollution" for f in findings))

    def test_fixed_twin_silent(self):
        findings = tools.check_prototype_pollution(f"http://127.0.0.1:{PP_FIXED_PORT}")
        self.assertEqual(findings, [])

    def test_stored_proto_echo_not_pollution(self):
        """Python-dict stores keep '__proto__' as a literal key and
        echo it (S2 eval FP) — that is stored data, not pollution."""
        class EchoStore(BaseHTTPRequestHandler):
            STORE = {}

            def do_GET(self):
                if urlparse(self.path).path == "/api/settings":
                    _send(self, 200, json.dumps(self.STORE), "application/json")
                else:
                    _send(self, 404, "no")

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                data = json.loads(self.rfile.read(length) or b"{}")
                if urlparse(self.path).path == "/api/settings":
                    self.STORE.update(data)
                    _send(self, 200, json.dumps(self.STORE), "application/json")
                else:
                    _send(self, 404, "no")

            def log_message(self, *args):
                pass

        EchoStore.STORE.clear()
        server = serve(EchoStore, 28832)
        try:
            findings = tools.check_prototype_pollution("http://127.0.0.1:28832")
            self.assertEqual(findings, [])
        finally:
            server.shutdown()

    def test_marker_inherited_units(self):
        self.assertTrue(tools._pp_marker_inherited(
            '{"name": "alice", "aegisops_pp_7f3a": "polluted"}', "aegisops_pp_7f3a"))
        self.assertFalse(tools._pp_marker_inherited(
            '{"__proto__": {"aegisops_pp_7f3a": "polluted"}}', "aegisops_pp_7f3a"))
        self.assertFalse(tools._pp_marker_inherited('{"name": "alice"}', "aegisops_pp_7f3a"))


# ---------------------------------------------------------------------------
# Subdomain takeover: pure verdict + full check with stubbed DoH/HTTP.
# ---------------------------------------------------------------------------

class TakeoverTests(unittest.TestCase):
    def test_evaluate_requires_both_legs(self):
        self.assertIsNotNone(tools.evaluate_takeover(
            "old.example.com", "old.s3.amazonaws.com", "NoSuchBucket"))
        self.assertIsNone(tools.evaluate_takeover(
            "old.example.com", "old.s3.amazonaws.com", "welcome to the bucket"))
        self.assertIsNone(tools.evaluate_takeover(
            "old.example.com", "real-server.example.net", "NoSuchBucket"))
        self.assertIsNone(tools.evaluate_takeover("old.example.com", None, "x"))

    def test_github_pages_fingerprint(self):
        v = tools.evaluate_takeover(
            "docs.example.com", "user.github.io",
            "There isn't a GitHub Pages site here.")
        self.assertEqual(v["service"], "github.io")

    def test_full_check_with_stubs(self):
        page = "<a href='https://old.example.com/x'>old</a>"

        def fake_get(url, timeout=8):
            if url.startswith("https://old.example.com"):
                return 404, {}, "<Code>NoSuchBucket</Code>"
            return 200, {}, page

        with mock.patch.object(tools, "DOH_RESOLVER",
                               lambda host: "old.s3.amazonaws.com"):
            with mock.patch.object(tools, "http_get", fake_get):
                findings = tools.check_subdomain_takeover(
                    "https://www.example.com", page)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["check"], "subdomain-takeover")

    def test_no_cname_no_finding(self):
        page = "<a href='https://old.example.com/x'>old</a>"
        with mock.patch.object(tools, "DOH_RESOLVER", lambda host: None):
            findings = tools.check_subdomain_takeover(
                "https://www.example.com", page)
        self.assertEqual(findings, [])

    def test_registrable(self):
        self.assertEqual(tools._registrable("a.b.example.com"), "example.com")
        self.assertEqual(tools._registrable("example.com"), "example.com")


# ---------------------------------------------------------------------------
# Discovery-extended exposed-files / directory-listing (S2 class-only).
# ---------------------------------------------------------------------------

EXPOSED_PORT = 28829


class ExposedStub(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            _send(self, 200, "<h1>Shop</h1>")
        elif path == "/private/keys.txt":
            _send(self, 200, "-----BEGIN RSA PRIVATE KEY-----\nMIIfake\n-----END RSA PRIVATE KEY-----",
                  "text/plain")
        elif path == "/assets/":
            _send(self, 200, "<h1>Index of /assets/</h1><a href='app.js'>app.js</a>"
                             "<a href='logo.png'>logo.png</a>")
        elif path == "/private/readme.txt":
            _send(self, 200, "nothing sensitive here, just a readme", "text/plain")
        else:
            _send(self, 404, "no")

    def log_message(self, *args):
        pass


class DiscoveryExtendedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = serve(ExposedStub, EXPOSED_PORT)
        cls.base = f"http://127.0.0.1:{EXPOSED_PORT}"
        cls.routes = [
            {"path": "/private/keys.txt", "method": "GET", "params": [],
             "source": "robots", "form_fields": []},
            {"path": "/private/readme.txt", "method": "GET", "params": [],
             "source": "robots", "form_fields": []},
            {"path": "/assets/", "method": "GET", "params": [],
             "source": "sitemap", "form_fields": []},
        ]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_discovered_private_key_fires(self):
        findings = tools.check_exposed_paths(self.base, self.routes)
        self.assertTrue(any("/private/keys.txt" in f["target"] for f in findings))

    def test_discovered_benign_file_silent(self):
        findings = tools.check_exposed_paths(self.base, self.routes)
        self.assertFalse(any("readme" in f["target"] for f in findings))

    def test_without_routes_private_key_missed(self):
        findings = tools.check_exposed_paths(self.base)
        self.assertFalse(any("/private/keys.txt" in f["target"] for f in findings))

    def test_discovered_directory_listing_fires(self):
        findings = tools.check_directory_listing(self.base, self.routes)
        self.assertTrue(any("/assets/" in f["target"] for f in findings))

    def test_secret_filename_under_discovered_dir(self):
        routes = [{"path": "/private/", "method": "GET", "params": [],
                   "source": "robots", "form_fields": []}]
        findings = tools.check_exposed_paths(self.base, routes)
        self.assertTrue(any("/private/keys.txt" in f["target"] for f in findings))

    def test_secret_named_plain_text_signature(self):
        self.assertEqual(
            tools._exposed_signature_matches("/private/keys.txt", "s2-private-key-material\n"),
            "secret-named file served as plain text")
        self.assertIsNone(
            tools._exposed_signature_matches("/private/keys.txt", "<html><body>shell</body></html>"))

    def test_generic_signature_units(self):
        self.assertEqual(
            tools._exposed_signature_matches("/private/keys.txt", "-----BEGIN PRIVATE KEY-----"),
            "private key material")
        self.assertEqual(
            tools._exposed_signature_matches("/private/keys.txt", "hello world"),
            "secret-named file served as plain text")
        self.assertIsNone(
            tools._exposed_signature_matches("/about", "-----BEGIN PRIVATE KEY-----"))


if __name__ == "__main__":
    unittest.main()
