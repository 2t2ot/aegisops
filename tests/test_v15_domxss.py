"""AegisOps v15: framework-aware DOM-XSS dataflow tests (loopback only).

The v11 line scan missed multi-hop flows through helper functions,
framework sinks (React/Vue/Angular/Svelte/jQuery), router sources,
and postMessage handlers without origin checks — and could not prove
a sanitizer alias or a clean reassignment safe. v15 replaces it with
flow-sensitive taint tracking; every pattern below fires on the weak
form and stays silent on the fixed form.
"""
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import tools

WEAK_PORT = 28831
FIXED_PORT = 28832


def fires(js):
    return tools.evaluate_dom_xss(js, "http://x/app.js")


class DataflowUnitTests(unittest.TestCase):
    # -- multi-hop / flow sensitivity ----------------------------------
    def test_transitive_taint(self):
        js = "var a = location.search;\nvar b = a;\ndocument.write(b);"
        self.assertEqual(len(fires(js)), 1)

    def test_three_hop_chain_path_in_evidence(self):
        js = ("const a = location.hash;\nconst b = a;\nconst c = '<p>' + b;\n"
              "el.innerHTML = c;")
        got = fires(js)
        self.assertEqual(len(got), 1)
        self.assertIn("location.hash", got[0]["evidence"])
        self.assertIn("sink", got[0]["evidence"])

    def test_clean_reassignment_kills_taint(self):
        js = "let q = location.hash;\nq = 'safe';\nel.innerHTML = q;"
        self.assertEqual(fires(js), [])

    def test_sanitizer_assignment_kills_taint(self):
        js = "let q = location.hash;\nq = DOMPurify.sanitize(q);\nel.innerHTML = q;"
        self.assertEqual(fires(js), [])

    def test_plus_equals_propagates(self):
        js = "let h = '<div>';\nh += location.search;\nel.innerHTML = h;"
        self.assertEqual(len(fires(js)), 1)

    def test_destructured_router_param(self):
        js = "const { id } = useParams();\nel.innerHTML = id;"
        self.assertEqual(len(fires(js)), 1)

    def test_template_literal_sink(self):
        js = "const q = location.search;\nel.innerHTML = `<p>${q}</p>`;"
        self.assertEqual(len(fires(js)), 1)

    def test_member_flow(self):
        js = "const o = {};\no.html = location.hash;\nel.innerHTML = o.html;"
        self.assertEqual(len(fires(js)), 1)

    # -- interprocedural --------------------------------------------------
    def test_helper_sink_function(self):
        js = ("function render(x) { el.innerHTML = x; }\n"
              "const q = location.hash;\nrender(q);")
        got = fires(js)
        self.assertEqual(len(got), 1)
        self.assertIn("render()", got[0]["evidence"])

    def test_helper_return_taint(self):
        js = ("function wrap(x) { return '<b>' + x + '</b>'; }\n"
              "const q = location.search;\nel.innerHTML = wrap(q);")
        self.assertEqual(len(fires(js)), 1)

    def test_helper_sanitizing_return_silent(self):
        js = ("function clean(x) { return DOMPurify.sanitize(x); }\n"
              "const q = location.search;\nel.innerHTML = clean(q);")
        self.assertEqual(fires(js), [])

    def test_helper_called_with_static_silent(self):
        js = ("function render(x) { el.innerHTML = x; }\n"
              "render('<b>static</b>');")
        self.assertEqual(fires(js), [])

    def test_arrow_helper_sink(self):
        js = ("const show = (v) => { box.innerHTML = v; };\n"
              "show(document.referrer);")
        self.assertEqual(len(fires(js)), 1)

    def test_chained_helpers(self):
        js = ("function inner(x) { return x; }\n"
              "function outer(x) { return inner(x); }\n"
              "el.innerHTML = outer(location.hash);")
        self.assertEqual(len(fires(js)), 1)

    # -- sanitizer modeling ----------------------------------------------
    def test_sanitizer_alias(self):
        js = ("const clean = DOMPurify.sanitize;\n"
              "const q = location.hash;\nel.innerHTML = clean(q);")
        self.assertEqual(fires(js), [])

    def test_sanitizer_destructured_alias(self):
        js = ("const { sanitize } = DOMPurify;\n"
              "el.innerHTML = sanitize(location.hash);")
        self.assertEqual(fires(js), [])

    def test_numeric_coercion_silent(self):
        self.assertEqual(fires("el.innerHTML = Number(location.hash);"), [])

    def test_partial_sanitize_still_fires(self):
        js = ("const a = location.hash;\nconst b = location.search;\n"
              "el.innerHTML = DOMPurify.sanitize(a) + b;")
        self.assertEqual(len(fires(js)), 1)

    def test_encode_uri_component_silent(self):
        self.assertEqual(fires("el.innerHTML = encodeURIComponent(location.hash);"), [])

    # -- framework sinks ---------------------------------------------------
    def test_react_dangerously_set_inner_html(self):
        js = ("const { id } = useParams();\n"
              "const el = <div dangerouslySetInnerHTML={{__html: id}} />;")
        got = fires(js)
        self.assertEqual(len(got), 1)
        self.assertIn("dangerouslySetInnerHTML", got[0]["evidence"])

    def test_react_text_interpolation_silent(self):
        js = "const q = location.hash;\nconst el = <div>{q}</div>;"
        self.assertEqual(fires(js), [])

    def test_react_sanitized_html_silent(self):
        js = ("const q = location.hash;\n"
              "const el = <div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(q)}} />;")
        self.assertEqual(fires(js), [])

    def test_vue_v_html(self):
        js = "const q = route.query.q;\nconst tpl = '<div v-html=\"q\"></div>';"
        self.assertEqual(len(fires(js)), 1)

    def test_vue_interpolation_silent(self):
        js = "const q = route.query.q;\nconst tpl = '<div>{{ q }}</div>';"
        self.assertEqual(fires(js), [])

    def test_angular_trust_bypass(self):
        js = ("const q = route.params.id;\n"
              "this.html = this.sanitizer.bypassSecurityTrustHtml(q);")
        self.assertEqual(len(fires(js)), 1)

    def test_angular_innerhtml_binding(self):
        js = "const q = route.query.q;\nconst tpl = '<div [innerHTML]=\"q\"></div>';"
        self.assertEqual(len(fires(js)), 1)

    def test_svelte_html_block(self):
        js = "const q = location.search;\nconst tpl = '{@html q}';"
        self.assertEqual(len(fires(js)), 1)

    def test_jquery_html_sink(self):
        js = "const h = location.hash;\n$('#x').html(h);"
        self.assertEqual(len(fires(js)), 1)

    def test_jquery_text_silent(self):
        js = "const h = location.hash;\n$('#x').text(h);"
        self.assertEqual(fires(js), [])

    def test_jquery_constructor_sink(self):
        js = "const h = location.hash;\n$(h).appendTo('#x');"
        self.assertEqual(len(fires(js)), 1)

    def test_jquery_static_constructor_silent(self):
        self.assertEqual(fires("const el = $('<div>hi</div>');"), [])

    def test_insert_adjacent_html(self):
        js = "el.insertAdjacentHTML('beforeend', location.search);"
        self.assertEqual(len(fires(js)), 1)

    def test_srcdoc_sink(self):
        js = "frame.srcdoc = location.hash;"
        self.assertEqual(len(fires(js)), 1)

    def test_eval_is_high_severity(self):
        got = fires("eval(location.hash);")
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["severity"], "high")

    def test_settimeout_string_sink(self):
        js = "const c = location.hash;\nsetTimeout(c, 100);"
        self.assertEqual(len(fires(js)), 1)

    def test_settimeout_function_silent(self):
        js = "const c = location.hash;\nsetTimeout(() => tick(c), 100);"
        self.assertEqual(fires(js), [])

    # -- postMessage ---------------------------------------------------------
    def test_postmessage_unchecked_fires(self):
        js = "window.addEventListener('message', (e) => { el.innerHTML = e.data; });"
        got = fires(js)
        self.assertEqual(len(got), 1)
        self.assertIn("postMessage", got[0]["evidence"])

    def test_postmessage_origin_checked_silent(self):
        js = ("window.addEventListener('message', (e) => { "
              "if (e.origin !== 'https://ok.example') return; "
              "el.innerHTML = e.data; });")
        self.assertEqual(fires(js), [])

    def test_postmessage_allowlist_silent(self):
        js = ("window.addEventListener('message', (e) => { "
              "if (!allowedOrigins.includes(e.origin)) return; "
              "el.innerHTML = e.data; });")
        self.assertEqual(fires(js), [])

    def test_postmessage_named_handler_unchecked(self):
        js = ("function onMsg(e) { el.innerHTML = e.data; }\n"
              "window.addEventListener('message', onMsg);")
        self.assertEqual(len(fires(js)), 1)

    def test_postmessage_sanitized_data_silent(self):
        js = ("window.addEventListener('message', (e) => { "
              "el.innerHTML = DOMPurify.sanitize(e.data); });")
        self.assertEqual(fires(js), [])

    def test_postmessage_textcontent_silent(self):
        js = "window.addEventListener('message', (e) => { el.textContent = e.data; });"
        self.assertEqual(fires(js), [])

    # -- precision guards ------------------------------------------------------
    def test_comparison_does_not_taint(self):
        js = "const a = 'x';\nif (a == location.hash) { tick(); }\nel.innerHTML = a;"
        self.assertEqual(fires(js), [])

    def test_untainted_sink_silent(self):
        self.assertEqual(fires("el.innerHTML = '<b>static</b>';"), [])

    def test_commented_sink_silent(self):
        js = "// el.innerHTML = location.hash;\nel.textContent = 'hi';"
        self.assertEqual(fires(js), [])

    def test_router_searchparams_source(self):
        js = ("const [sp] = useSearchParams();\n"
              "el.innerHTML = sp.get('q');")
        self.assertEqual(len(fires(js)), 1)


# ---------------------------------------------------------------------------
# Integration: weak SPA bundle vs fixed twin over HTTP (check_dom_xss)
# ---------------------------------------------------------------------------

WEAK_JS = """
function render(x) { document.getElementById('out').innerHTML = x; }
const { id } = useParams();
render(id);
window.addEventListener('message', (e) => { document.getElementById('msg').innerHTML = e.data; });
const q = route.query.q;
const tpl = '<div v-html="q"></div>';
"""

FIXED_JS = """
function render(x) { document.getElementById('out').textContent = x; }
const { id } = useParams();
render(id);
window.addEventListener('message', (e) => {
  if (e.origin !== 'https://ok.example') return;
  document.getElementById('msg').innerHTML = DOMPurify.sanitize(e.data);
});
const q = route.query.q;
const tpl = '<div>{{ q }}</div>';
"""


def _handler(js):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/app.js":
                body, ctype = js, "application/javascript"
            else:
                body, ctype = "<html><script src='/app.js'></script></html>", "text/html"
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass
    return H


class DomXssIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = []
        for port, js in ((WEAK_PORT, WEAK_JS), (FIXED_PORT, FIXED_JS)):
            srv = ThreadingHTTPServer(("127.0.0.1", port), _handler(js))
            srv.allow_reuse_address = True
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            cls.servers.append(srv)

    @classmethod
    def tearDownClass(cls):
        for srv in cls.servers:
            srv.shutdown()

    def test_weak_bundle_fires_multiple_patterns(self):
        got = tools.check_dom_xss(f"http://127.0.0.1:{WEAK_PORT}")
        dom = [f for f in got if f["check"] == "dom-xss"]
        self.assertGreaterEqual(len(dom), 3)
        joined = " ".join(f["evidence"] for f in dom)
        self.assertIn("render()", joined)
        self.assertIn("postMessage", joined)
        self.assertIn("v-html", joined)

    def test_fixed_bundle_silent(self):
        got = tools.check_dom_xss(f"http://127.0.0.1:{FIXED_PORT}")
        self.assertEqual(got, [])

    def test_agent_deep_run_with_lab_context_fires_dom_xss(self):
        # End-to-end: the v14 authorization gate refuses deep probing
        # without a context; with an explicit loopback lab context the
        # agent's dom-xss probe runs and the dataflow finding lands in
        # the run report (this is the path demo/run_benchmark.py uses).
        from aegisops.agent import AegisAgent
        from aegisops.authz import context_for_targets
        target = f"http://127.0.0.1:{WEAK_PORT}"
        ctx = context_for_targets([target], method="local-lab",
                                  operator="test", ownership_verified=True)
        result = AegisAgent([target], mode="deep",
                            authorization_context=ctx,
                            log=lambda *_: None, seed=42).run()
        dom = [f for f in result["findings"] if f["check"] == "dom-xss"]
        self.assertGreaterEqual(len(dom), 3)


if __name__ == "__main__":
    unittest.main()
