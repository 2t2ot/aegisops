"""AegisOps v11 route-discovery tests.

Discovery is the fix for the weakest v10 generalization signal (S2
shifted routes 47.9%): harvest routes from HTML links/forms, JS bundle
path strings, robots.txt, sitemap.xml, and OpenAPI specs. Pure
extractors are tested offline; the network driver runs against a
loopback stub (same-origin only, deterministic merge).
"""
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import discovery, tools

BASE = "http://127.0.0.1:28811"


class HtmlExtractionTests(unittest.TestCase):
    def test_links_extracted_with_params(self):
        html = '<a href="/find?term=shoes&page=2">Find</a>'
        routes = discovery.extract_html_routes(BASE, html)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]["path"], "/find")
        self.assertEqual(routes[0]["params"], ["page", "term"])
        self.assertEqual(routes[0]["source"], "html-link")

    def test_external_links_rejected(self):
        html = '<a href="https://evil.example/phish">x</a><a href="//evil.example/y">y</a>'
        self.assertEqual(discovery.extract_html_routes(BASE, html), [])

    def test_fragment_and_js_links_rejected(self):
        html = '<a href="#top">t</a><a href="javascript:void(0)">j</a><a href="mailto:a@b.c">m</a>'
        self.assertEqual(discovery.extract_html_routes(BASE, html), [])

    def test_assets_rejected(self):
        html = '<link href="/style.css"><a href="/img/logo.png">i</a>'
        self.assertEqual(discovery.extract_html_routes(BASE, html), [])

    def test_form_extracted_with_fields_and_method(self):
        html = ('<form action="/checkout" method="post">'
                '<input name="coupon"><input name="qty"></form>')
        routes = discovery.extract_html_routes(BASE, html)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]["method"], "POST")
        self.assertEqual(routes[0]["form_fields"], ["coupon", "qty"])
        self.assertEqual(routes[0]["source"], "html-form")

    def test_form_defaults_to_get_and_root(self):
        html = '<form><input name="q"></form>'
        routes = discovery.extract_html_routes(BASE, html)
        self.assertEqual(routes[0]["method"], "GET")
        self.assertEqual(routes[0]["path"], "/")

    def test_relative_links_resolved(self):
        html = '<a href="catalog/item?id=5">i</a>'
        routes = discovery.extract_html_routes(BASE, html)
        self.assertEqual(routes[0]["path"], "/catalog/item")
        self.assertEqual(routes[0]["params"], ["id"])

    def test_empty_html(self):
        self.assertEqual(discovery.extract_html_routes(BASE, ""), [])
        self.assertEqual(discovery.extract_html_routes(BASE, None), [])

    def test_script_srcs_same_origin_only(self):
        html = ('<script src="/js/main.js"></script>'
                '<script src="https://cdn.example/lib.js"></script>')
        srcs = discovery.extract_script_srcs(BASE, html)
        self.assertEqual(srcs, [BASE + "/js/main.js"])


class JsExtractionTests(unittest.TestCase):
    def test_api_paths_extracted(self):
        js = "fetch('/api/invoices?status=open'); const u = \"/api/users\";"
        routes = discovery.extract_js_routes(BASE, js)
        paths = {r["path"] for r in routes}
        self.assertIn("/api/invoices", paths)
        self.assertIn("/api/users", paths)

    def test_template_placeholders_become_params(self):
        js = "fetch(`/api/orders/${orderId}/items`);"
        routes = discovery.extract_js_routes(BASE, js)
        self.assertTrue(any("orderId" in r["params"] for r in routes))

    def test_asset_paths_rejected(self):
        js = "load('/static/app.css'); img('/img/x.png');"
        self.assertEqual(discovery.extract_js_routes(BASE, js), [])

    def test_no_paths_no_routes(self):
        self.assertEqual(discovery.extract_js_routes(BASE, "var x = 1;"), [])


class RobotsSitemapTests(unittest.TestCase):
    def test_robots_disallow_paths(self):
        routes = discovery.extract_robots_routes(
            BASE, "User-agent: *\nDisallow: /internal/\nAllow: /public\n")
        paths = {r["path"] for r in routes}
        self.assertIn("/internal/", paths)
        self.assertIn("/public", paths)

    def test_robots_wildcards_stripped(self):
        routes = discovery.extract_robots_routes(BASE, "Disallow: /admin/*.json$")
        self.assertEqual(routes[0]["path"], "/admin/.json")

    def test_sitemap_locs(self):
        xml = "<urlset><url><loc>http://127.0.0.1:28811/catalog?a=1</loc></url></urlset>"
        routes = discovery.extract_sitemap_routes(BASE, xml)
        self.assertEqual(routes[0]["path"], "/catalog")
        self.assertEqual(routes[0]["params"], ["a"])

    def test_sitemap_external_rejected(self):
        xml = "<loc>https://other.example/x</loc>"
        self.assertEqual(discovery.extract_sitemap_routes(BASE, xml), [])


class OpenApiTests(unittest.TestCase):
    SPEC = {
        "openapi": "3.0.0",
        "paths": {
            "/api/invoices": {
                "get": {"parameters": [{"name": "status", "in": "query"}]},
                "post": {"requestBody": {"content": {"application/json": {
                    "schema": {"properties": {"amount": {}, "note": {}}}}}}},
            },
            "/api/orders/{orderId}": {
                "get": {"parameters": [{"name": "orderId", "in": "path"}]},
            },
        },
    }

    def test_paths_methods_params(self):
        routes = discovery.extract_openapi_routes(BASE, self.SPEC)
        by_key = {(r["method"], r["path"]): r for r in routes}
        self.assertIn(("GET", "/api/invoices"), by_key)
        self.assertEqual(by_key[("GET", "/api/invoices")]["params"], ["status"])
        self.assertIn(("POST", "/api/invoices"), by_key)
        self.assertEqual(by_key[("POST", "/api/invoices")]["form_fields"],
                         ["amount", "note"])

    def test_path_placeholders_become_params(self):
        routes = discovery.extract_openapi_routes(BASE, self.SPEC)
        order = [r for r in routes if r["path"] == "/api/orders/{orderId}"][0]
        self.assertEqual(order["params"], ["orderId"])

    def test_non_spec_rejected(self):
        self.assertEqual(discovery.extract_openapi_routes(BASE, {"nope": 1}), [])
        self.assertEqual(discovery.extract_openapi_routes(BASE, "text"), [])
        self.assertEqual(discovery.extract_openapi_routes(BASE, None), [])

    def test_unknown_methods_ignored(self):
        spec = {"paths": {"/x": {"parameters": [], "get": {}}}}
        routes = discovery.extract_openapi_routes(BASE, spec)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]["method"], "GET")


class MergeTests(unittest.TestCase):
    def test_dedupe_unions_params(self):
        a = [discovery._route("/find", "GET", ["term"], "html-link")]
        b = [discovery._route("/find", "GET", ["page"], "openapi")]
        merged = discovery.merge_routes([a, b])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["params"], ["page", "term"])
        self.assertEqual(merged[0]["source"], "html-link")

    def test_deterministic_sort_and_cap(self):
        routes = [discovery._route(f"/r{i:03d}") for i in range(120)]
        merged = discovery.merge_routes([routes], cap=10)
        self.assertEqual(len(merged), 10)
        self.assertEqual(merged[0]["path"], "/r000")

    def test_method_distinguishes_routes(self):
        a = [discovery._route("/x", "GET"), discovery._route("/x", "POST")]
        self.assertEqual(len(discovery.merge_routes([a])), 2)


class _StubHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        routes = {
            "/": (200, "text/html",
                  "<h1>Shop</h1><a href='/find?term=x'>find</a>"
                  "<script src='/js/main.js'></script>"),
            "/js/main.js": (200, "application/javascript",
                            "fetch('/api/invoices?status=open');"),
            "/robots.txt": (200, "text/plain", "Disallow: /internal/"),
            "/sitemap.xml": (200, "application/xml",
                             "<urlset><url><loc>http://127.0.0.1:28811/catalog</loc></url></urlset>"),
            "/api/spec.json": (200, "application/json",
                               '{"openapi":"3.0.0","paths":{"/api/orders":{"get":'
                               '{"parameters":[{"name":"state","in":"query"}]}}}}'),
        }
        code, ctype, body = routes.get(self.path, (404, "text/plain", "no"))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class DriverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 28811), _StubHandler)
        cls.server.allow_reuse_address = True
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_discover_routes_harvests_all_sources(self):
        routes, sources = discovery.discover_routes(BASE)
        paths = {(r["method"], r["path"]) for r in routes}
        self.assertIn(("GET", "/find"), paths)          # html
        self.assertIn(("GET", "/api/invoices"), paths)  # js
        self.assertIn(("GET", "/internal/"), paths)     # robots
        self.assertIn(("GET", "/catalog"), paths)       # sitemap
        self.assertIn(("GET", "/api/orders"), paths)    # openapi
        for name in ("html", "js", "robots", "sitemap", "openapi"):
            self.assertIn(name, sources)

    def test_discover_routes_uses_initial_body(self):
        routes, _ = discovery.discover_routes(
            BASE, "<a href='/from-body?x=1'>b</a>")
        self.assertIn("/from-body", {r["path"] for r in routes})


class RelativeJsRouteTests(unittest.TestCase):
    """SPA bundles join relative API paths onto a host variable
    (Juice Shop: `rest/products/search?q=${t}`) — discovery must
    normalize them to absolute routes."""

    def test_relative_rest_path(self):
        routes = discovery.extract_js_routes(
            BASE, "get(`rest/products/search?q=${t}`)")
        paths = {r["path"]: r for r in routes}
        self.assertIn("/rest/products/search", paths)
        self.assertIn("q", paths["/rest/products/search"]["params"])

    def test_relative_api_path(self):
        routes = discovery.extract_js_routes(BASE, "this.host+`/api/Users`")
        self.assertIn("/api/Users", {r["path"] for r in routes})

    def test_template_host_prefix_path(self):
        routes = discovery.extract_js_routes(
            BASE, "get(`${this.hostServer}/rest/products/search?q=${t}`)")
        paths = {r["path"]: r for r in routes}
        self.assertIn("/rest/products/search", paths)
        self.assertIn("q", paths["/rest/products/search"]["params"])

    def test_relative_non_api_ignored(self):
        routes = discovery.extract_js_routes(BASE, "load('assets/logo.png')")
        self.assertEqual(routes, [])


class RecordingRoutesTests(unittest.TestCase):
    """v11 recordings store the route inventory; replay reuses it."""

    def test_build_recording_stores_routes(self):
        from aegisops.replay import build_recording
        result = {"findings": [], "score": 100, "probeTimings": [],
                  "discoveredRoutes": {"http://x": [{"path": "/a"}]}}
        rec = build_recording(result, [], [], {})
        self.assertEqual(rec["routes"]["http://x"][0]["path"], "/a")

    def test_replay_routes_round_trip(self):
        tools.set_replay_routes({"http://x": [{"path": "/a"}]})
        try:
            self.assertEqual(tools.replay_routes()["http://x"][0]["path"], "/a")
        finally:
            tools.set_replay_routes(None)
        self.assertIsNone(tools.replay_routes())


class RoutePriorityTests(unittest.TestCase):
    def test_parameterized_api_route_survives_cap(self):
        junk = [discovery._route(f"/page{i}", "GET", (), "js-bundle")
                for i in range(90)]
        target = discovery._route("/rest/products/search", "GET", ("q",), "js-bundle")
        out = discovery.merge_routes([junk + [target]], cap=80)
        self.assertIn("/rest/products/search", {r["path"] for r in out})

    def test_numeric_fragments_dropped(self):
        routes = [discovery._route("/10", "GET", (), "js-bundle"),
                  discovery._route("/about", "GET", (), "js-bundle")]
        out = discovery.merge_routes([routes])
        self.assertEqual({r["path"] for r in out}, {"/about"})

    def test_openapi_empty_ops_path_kept(self):
        spec = {"paths": {"/api/invoices": {}, "/admin/panel": {}}}
        routes = discovery.extract_openapi_routes(BASE, spec)
        self.assertEqual({r["path"] for r in routes},
                         {"/api/invoices", "/admin/panel"})


if __name__ == "__main__":
    unittest.main()
