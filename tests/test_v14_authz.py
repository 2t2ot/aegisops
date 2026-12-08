"""v14 PR-1: centralized authorization & scope engine.

Every entry path (agent gate, CLI, /api/run, scheduler, retest,
webhook-via-retest, MCP) must refuse active probing without a valid
AuthorizationContext + satisfied ownership, while passive/safe scans
keep working with no context. Loopback fixtures only.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import mcp_server, safety
from aegisops.agent import AegisAgent, main
from aegisops.authz import (AuthorizationContext, check_scope,
                            context_for_targets, context_from_ownership)
import aegisops.server as server_mod
from demo.target_server import WeakHandler

TOKEN = "aegisops-verify=0123456789abcdef0123456789abcdef"
PASSIVE_CHECKS = {"security-headers", "cookies", "cache", "security-txt",
                  "tls", "https-redirect", "info-leak"}


class StubHandler(BaseHTTPRequestHandler):
    routes = {}
    hits = []

    def do_GET(self):
        StubHandler.hits.append(self.path)
        status, headers, body = self.routes.get(
            ("GET", self.path), (404, {}, "not found"))
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def deep_ctx(url, **over):
    ctx = context_for_targets([url], "test-fixture")
    for k, v in over.items():
        setattr(ctx, k, v)
    return ctx


class CheckScopeTests(unittest.TestCase):
    def ctx(self, **kw):
        base = dict(tenant_id="t1", authorized_domains=["example.com"],
                    allowed_ports=[443], scan_mode="deep",
                    ownership_verified=True)
        base.update(kw)
        return AuthorizationContext(**base)

    def test_valid_deep_in_scope(self):
        ok, reason = check_scope(self.ctx(), "https://example.com/x", "deep")
        self.assertTrue(ok, reason)

    def test_unknown_mode_refused(self):
        ok, reason = check_scope(self.ctx(), "https://example.com", "turbo")
        self.assertFalse(ok)
        self.assertIn("unknown scan mode", reason)

    def test_no_context_refused(self):
        ok, reason = check_scope(None, "https://example.com", "deep")
        self.assertFalse(ok)
        self.assertIn("no AuthorizationContext", reason)

    def test_expired_refused(self):
        ctx = self.ctx(expires_at=datetime.now(timezone.utc) - timedelta(hours=1))
        ok, reason = check_scope(ctx, "https://example.com", "deep")
        self.assertFalse(ok)
        self.assertIn("expired", reason)

    def test_revoked_refused(self):
        ok, reason = check_scope(self.ctx(revoked=True), "https://example.com", "deep")
        self.assertFalse(ok)
        self.assertIn("revoked", reason)

    def test_out_of_scope_domain_refused(self):
        ok, reason = check_scope(self.ctx(), "https://other.example", "deep")
        self.assertFalse(ok)
        self.assertIn("not in authorized domains", reason)

    def test_out_of_scope_port_refused(self):
        ok, reason = check_scope(self.ctx(), "https://example.com:8443", "deep")
        self.assertFalse(ok)
        self.assertIn("port 8443", reason)

    def test_default_ports_when_empty(self):
        ctx = self.ctx(allowed_ports=[])
        self.assertTrue(check_scope(ctx, "https://example.com", "deep")[0])
        self.assertTrue(check_scope(ctx, "http://example.com", "deep")[0])
        self.assertFalse(check_scope(ctx, "http://example.com:8080", "deep")[0])

    def test_subdomain_only_when_permitted(self):
        url = "https://api.example.com"
        self.assertFalse(check_scope(self.ctx(), url, "deep")[0])
        self.assertTrue(check_scope(
            self.ctx(allowed_subdomains=True), url, "deep")[0])
        self.assertTrue(check_scope(
            self.ctx(allowed_subdomains=["example.com"]), url, "deep")[0])
        self.assertTrue(check_scope(
            self.ctx(authorized_domains=["*.example.com"]), url, "deep")[0])
        self.assertFalse(check_scope(
            self.ctx(allowed_subdomains=["other.example"]), url, "deep")[0])

    def test_deep_requires_deep_context(self):
        ok, reason = check_scope(self.ctx(scan_mode="safe"),
                                 "https://example.com", "deep")
        self.assertFalse(ok)
        self.assertIn("scan_mode='deep'", reason)
        self.assertTrue(check_scope(self.ctx(scan_mode="safe"),
                                    "https://example.com", "safe")[0])

    def test_context_from_ownership_covers_target(self):
        ctx = context_from_ownership("http://127.0.0.1:9999/x", "well-known")
        self.assertTrue(ctx.ownership_verified)
        self.assertTrue(check_scope(ctx, "http://127.0.0.1:9999/y", "deep")[0])
        self.assertFalse(check_scope(ctx, "http://127.0.0.1:8888/y", "deep")[0])

    def test_dict_roundtrip(self):
        ctx = self.ctx(expires_at=datetime.now(timezone.utc) + timedelta(days=1))
        back = AuthorizationContext.from_dict(ctx.to_dict())
        self.assertEqual(back.authorized_domains, ["example.com"])
        self.assertEqual(back.allowed_ports, [443])
        self.assertTrue(back.ownership_verified)
        self.assertFalse(back.is_expired())


class AgentGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stub_server, cls.stub = serve(StubHandler)

    @classmethod
    def tearDownClass(cls):
        cls.stub_server.shutdown(); cls.stub_server.server_close()

    def setUp(self):
        StubHandler.routes = {("GET", "/"): (200, {}, "ok")}
        StubHandler.hits = []

    def run_agent(self, **kw):
        kw.setdefault("log", lambda *_: None)
        return AegisAgent([self.stub], **kw).run()

    def test_default_is_passive_and_works_without_context(self):
        result = self.run_agent()
        self.assertTrue(result["passive"])
        self.assertEqual(result["scanMode"], "safe")
        self.assertLessEqual({f["check"] for f in result["findings"]},
                             PASSIVE_CHECKS)

    def test_deep_without_context_refused_before_traffic(self):
        with self.assertRaises(safety.ScopeError) as cm:
            self.run_agent(mode="deep")
        self.assertIn("AuthorizationContext", str(cm.exception))
        self.assertEqual(StubHandler.hits, [])

    def test_passive_false_without_context_refused(self):
        with self.assertRaises(safety.ScopeError):
            self.run_agent(passive=False)
        self.assertEqual(StubHandler.hits, [])

    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError) as cm:
            AegisAgent([self.stub], mode="turbo", log=lambda *_: None)
        self.assertIn("unknown scan mode", str(cm.exception))

    def test_expired_context_refused(self):
        ctx = deep_ctx(self.stub,
                       expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))
        with self.assertRaises(safety.ScopeError) as cm:
            self.run_agent(mode="deep", authorization_context=ctx)
        self.assertIn("expired", str(cm.exception))

    def test_revoked_context_refused(self):
        with self.assertRaises(safety.ScopeError) as cm:
            self.run_agent(mode="deep",
                           authorization_context=deep_ctx(self.stub, revoked=True))
        self.assertIn("revoked", str(cm.exception))

    def test_out_of_scope_domain_refused(self):
        ctx = deep_ctx(self.stub, authorized_domains=["example.com"])
        with self.assertRaises(safety.ScopeError) as cm:
            self.run_agent(mode="deep", authorization_context=ctx)
        self.assertIn("not in authorized domains", str(cm.exception))

    def test_out_of_scope_port_refused(self):
        ctx = deep_ctx(self.stub, allowed_ports=[443])
        with self.assertRaises(safety.ScopeError) as cm:
            self.run_agent(mode="deep", authorization_context=ctx)
        self.assertIn("allowed ports", str(cm.exception))

    def test_context_without_ownership_refused(self):
        ctx = deep_ctx(self.stub, ownership_verified=False, ownership_method="")
        with self.assertRaises(safety.ScopeError) as cm:
            self.run_agent(mode="deep", authorization_context=ctx)
        self.assertIn("ownership not verified", str(cm.exception))

    def test_valid_context_allows_deep(self):
        result = self.run_agent(mode="deep",
                                authorization_context=deep_ctx(self.stub))
        self.assertFalse(result["passive"])
        probes = {t["probe"] for t in result["probeTimings"]}
        self.assertIn("ssrf", probes)

    def test_legacy_ownership_token_flow_allows_deep(self):
        StubHandler.routes[("GET", "/.well-known/aegisops-verification.txt")] = \
            (200, {}, TOKEN)
        result = self.run_agent(mode="deep", require_ownership=True,
                                ownership_token=TOKEN)
        self.assertFalse(result["passive"])

    def test_bad_ownership_token_refused(self):
        with self.assertRaises(safety.ScopeError) as cm:
            self.run_agent(mode="deep", require_ownership=True,
                           ownership_token=TOKEN)
        self.assertIn("ownership not verified", str(cm.exception))


class CliGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stub_server, cls.stub = serve(StubHandler)
        cls.weak_server, cls.weak = serve(WeakHandler)

    @classmethod
    def tearDownClass(cls):
        cls.stub_server.shutdown(); cls.stub_server.server_close()
        cls.weak_server.shutdown(); cls.weak_server.server_close()

    def setUp(self):
        StubHandler.routes = {("GET", "/"): (200, {}, "ok")}
        StubHandler.hits = []

    def run_cli(self, argv):
        tmp = tempfile.mkdtemp(prefix="aegisops-v14-cli-")
        out = os.path.join(tmp, "report.json")
        old = os.environ.get("AEGISOPS_OUT")
        os.environ["AEGISOPS_OUT"] = out
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                code = main(argv)
        finally:
            if old is None:
                os.environ.pop("AEGISOPS_OUT", None)
            else:
                os.environ["AEGISOPS_OUT"] = old
        return code, out, buf.getvalue()

    def authz_file(self, url):
        path = os.path.join(tempfile.mkdtemp(prefix="aegisops-v14-authz-"),
                            "ctx.json")
        with open(path, "w") as fh:
            json.dump(deep_ctx(url).to_dict(), fh)
        return path

    def test_cli_default_is_safe(self):
        code, out, _ = self.run_cli([self.stub])
        self.assertEqual(code, 0)
        result = json.load(open(out))
        self.assertTrue(result["passive"])

    def test_cli_deep_without_authorization_refused(self):
        code, _out, stdout = self.run_cli([self.stub, "--deep"])
        self.assertEqual(code, 3)
        self.assertIn("REFUSED", stdout)
        self.assertIn("AuthorizationContext", stdout)

    def test_cli_unknown_mode_refused(self):
        code, _out, stdout = self.run_cli([self.stub, "--mode", "turbo"])
        self.assertEqual(code, 3)
        self.assertIn("unknown scan mode", stdout)

    def test_cli_deep_with_authz_file_runs(self):
        code, out, _ = self.run_cli(
            [self.weak, "--deep", "--authz-file", self.authz_file(self.weak)])
        self.assertEqual(code, 0)
        checks = {f["check"] for f in json.load(open(out))["findings"]}
        self.assertIn("cors", checks)

    def test_cli_deep_with_ownership_token_runs(self):
        StubHandler.routes[("GET", "/.well-known/aegisops-verification.txt")] = \
            (200, {}, TOKEN)
        code, _out, _ = self.run_cli(
            [self.stub, "--deep", "--require-ownership",
             "--ownership-token", TOKEN])
        self.assertEqual(code, 0)


class ServerGateTests(unittest.TestCase):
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
        cls.weak_server, cls.weak = serve(WeakHandler)
        cls.stub_server, cls.stub = serve(StubHandler)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close()
        cls.weak_server.shutdown(); cls.weak_server.server_close()
        cls.stub_server.shutdown(); cls.stub_server.server_close()
        server_mod.STORE = cls._old_store
        cls.tmp.cleanup()

    def setUp(self):
        StubHandler.routes = {("GET", "/"): (200, {}, "ok")}
        StubHandler.hits = []
        self.tenant_id, self.key = self.store.create_tenant("GateCo")

    def call(self, method, path, body=None, key=None):
        req = urllib.request.Request(self.base + path, method=method)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        if key:
            req.add_header("X-Api-Key", key)
        try:
            with urllib.request.urlopen(req, data=data, timeout=180) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    # -- /api/run -----------------------------------------------------------
    def test_api_run_default_is_safe(self):
        status, body = self.call("POST", "/api/run", {"url": self.weak},
                                 key=self.key)
        self.assertEqual(status, 200)
        checks = {f["check"] for f in json.loads(body)["findings"]}
        self.assertLessEqual(checks, PASSIVE_CHECKS)

    def test_api_run_deep_without_authorization_refused(self):
        status, body = self.call("POST", "/api/run",
                                 {"url": self.weak, "mode": "deep"},
                                 key=self.key)
        self.assertEqual(status, 403)
        self.assertIn("authorization", body)

    def test_api_run_unknown_mode_rejected(self):
        status, body = self.call("POST", "/api/run",
                                 {"url": self.weak, "mode": "turbo"},
                                 key=self.key)
        self.assertEqual(status, 400)
        self.assertIn("unknown scan mode", body)

    def test_api_run_deep_with_verified_token_runs_and_stores_context(self):
        StubHandler.routes[("GET", "/.well-known/aegisops-verification.txt")] = \
            (200, {}, TOKEN)
        status, body = self.call(
            "POST", "/api/run",
            {"url": self.stub, "mode": "deep", "ownership_token": TOKEN},
            key=self.key)
        self.assertEqual(status, 200, body)
        # Stored context now authorizes a second deep run without a token.
        status, body = self.call("POST", "/api/run",
                                 {"url": self.stub, "mode": "deep"},
                                 key=self.key)
        self.assertEqual(status, 200, body)

    def test_api_run_caller_dict_cannot_forge_ownership(self):
        forged = deep_ctx(self.weak).to_dict()
        status, body = self.call(
            "POST", "/api/run",
            {"url": self.weak, "mode": "deep", "authorization": forged},
            key=self.key)
        self.assertEqual(status, 403)
        self.assertIn("ownership not verified", body)

    # -- scheduler ------------------------------------------------------------
    def test_scheduler_deep_without_context_refused(self):
        self.store.add_schedule(self.tenant_id, self.weak, 86400, passive=False)
        executed = server_mod.run_scheduled_once(self.store)
        self.assertEqual(len(executed), 1)
        self.assertIn("refused", executed[0])
        self.assertEqual(self.store.list_runs(self.tenant_id), [])

    def test_scheduler_default_passive_runs(self):
        self.store.add_schedule(self.tenant_id, self.weak, 86400,
                                           passive=True)
        executed = server_mod.run_scheduled_once(self.store)
        self.assertEqual(len(executed), 1)
        self.assertNotIn("refused", executed[0])
        self.assertEqual(len(self.store.list_runs(self.tenant_id)), 1)

    def test_scheduler_deep_with_valid_context_runs(self):
        schedule = self.store.add_schedule(self.tenant_id, self.weak, 86400,
                                           passive=False)
        schedule["authorization"] = deep_ctx(self.weak).to_dict()
        self.store._save()
        executed = server_mod.run_scheduled_once(self.store)
        self.assertEqual(len(executed), 1)
        self.assertNotIn("refused", executed[0])
        run = self.store.get_run(self.tenant_id, executed[0]["run_id"])
        checks = {f["check"] for f in run["result"]["findings"]}
        self.assertIn("cors", checks)

    def test_scheduler_revoked_context_refused(self):
        schedule = self.store.add_schedule(self.tenant_id, self.weak, 86400,
                                           passive=False)
        schedule["authorization"] = deep_ctx(self.weak, revoked=True).to_dict()
        self.store._save()
        executed = server_mod.run_scheduled_once(self.store)
        self.assertIn("refused", executed[0])
        self.assertIn("revoked", executed[0]["refused"])

    def test_scheduler_expired_context_refused(self):
        schedule = self.store.add_schedule(self.tenant_id, self.weak, 86400,
                                           passive=False)
        schedule["authorization"] = deep_ctx(
            self.weak,
            expires_at=datetime.now(timezone.utc) - timedelta(hours=1)).to_dict()
        self.store._save()
        executed = server_mod.run_scheduled_once(self.store)
        self.assertIn("refused", executed[0])
        self.assertIn("expired", executed[0]["refused"])

    # -- retest ---------------------------------------------------------------
    def _stored_deep_run(self):
        result = AegisAgent([self.weak], log=lambda *_: None, mode="deep",
                            authorization_context=deep_ctx(self.weak)).run()
        return self.store.save_run(self.tenant_id, result, [self.weak])

    def test_retest_deep_run_without_context_refused(self):
        summary = self._stored_deep_run()
        record = server_mod.retest_run(self.store, self.tenant_id,
                                       summary["run_id"], self.weak)
        self.assertTrue(record.get("refused"))
        self.assertIn("authorization", record["error"])

    def test_retest_deep_run_with_valid_context_runs(self):
        summary = self._stored_deep_run()
        record = server_mod.retest_run(
            self.store, self.tenant_id, summary["run_id"], self.weak,
            authorization_context=deep_ctx(self.weak))
        self.assertNotIn("error", record)
        self.assertIn("score_after", record)

    def test_retest_passive_run_stays_passive_without_context(self):
        result = AegisAgent([self.weak], log=lambda *_: None).run()
        summary = self.store.save_run(self.tenant_id, result, [self.weak])
        record = server_mod.retest_run(self.store, self.tenant_id,
                                       summary["run_id"], self.weak)
        self.assertNotIn("error", record)


class McpGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stub_server, cls.stub = serve(StubHandler)
        cls.weak_server, cls.weak = serve(WeakHandler)

    @classmethod
    def tearDownClass(cls):
        cls.stub_server.shutdown(); cls.stub_server.server_close()
        cls.weak_server.shutdown(); cls.weak_server.server_close()

    def setUp(self):
        StubHandler.routes = {("GET", "/"): (200, {}, "ok")}
        StubHandler.hits = []

    def test_mcp_passive_scan_works_without_context(self):
        state = mcp_server.MCPState()
        out = mcp_server.call_tool(state, "scan_target",
                                   {"url": self.weak, "passive": True})
        self.assertIn("score", out)

    def test_mcp_active_without_authorization_refused(self):
        state = mcp_server.MCPState()
        out = mcp_server.call_tool(state, "scan_target",
                                   {"url": self.stub, "passive": False})
        self.assertIn("error", out)
        self.assertIn("AuthorizationContext", out["error"])
        self.assertEqual(StubHandler.hits, [])

    def test_mcp_unknown_mode_refused(self):
        state = mcp_server.MCPState()
        out = mcp_server.call_tool(state, "scan_target",
                                   {"url": self.stub, "mode": "turbo"})
        self.assertIn("unknown scan mode", out["error"])

    def test_mcp_deep_with_context_runs(self):
        state = mcp_server.MCPState()
        out = mcp_server.call_tool(
            state, "scan_target",
            {"url": self.weak, "mode": "deep",
             "authorization": deep_ctx(self.weak).to_dict()})
        self.assertIn("score", out)
        self.assertTrue(any(f["check"] == "cors" for f in out["findings"]))

    def test_mcp_retest_refused_after_context_revoked(self):
        state = mcp_server.MCPState()
        out = mcp_server.call_tool(
            state, "scan_target",
            {"url": self.weak, "mode": "deep",
             "authorization": deep_ctx(self.weak).to_dict()})
        self.assertIn("score", out)
        state.agent.authorization_context.revoked = True
        out = mcp_server.call_tool(state, "retest", {"target": self.weak})
        self.assertIn("error", out)
        self.assertIn("revoked", out["error"])


if __name__ == "__main__":
    unittest.main()
