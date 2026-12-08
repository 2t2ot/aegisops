"""AegisOps v10 tests: safety/trust layer, vibe-coding detector pack,
Jira/PR/alert/badge/LLM/triage/MCP product surface, compliance report.

Covers safety.py (ownership, scope, rate limiting, audit chain,
encrypted credential store, kill switch), the agent's safety gates and
safe/deep modes, tools.py vibe evaluators (JS-bundle secrets, Supabase
RLS, Firebase rules), and the offline-provable integrations.
"""
import base64
import contextlib
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import alerts, badge, jira, llm, mcp_server, prloop, safety, tools, triage
from aegisops.agent import AegisAgent, main
from aegisops.authz import context_for_targets
from aegisops.compliance_report import (
    _control_rows, _pdf_escape, render_compliance_html, render_compliance_pdf,
    write_compliance_report,
)
from aegisops.evidence import bundle_completeness
from demo.fixed_target_server import FixedHandler
from demo.target_server import WeakHandler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _param(cls, cases, make):
    for name, case in cases:
        setattr(cls, f"test_{name}", make(case))
    return cls


def F(check="ssrf", severity="critical", title="T", target="http://x.example/",
      evidence="ev", why="why", fix="fix", **kw):
    f = {"check": check, "severity": severity, "title": title, "target": target,
         "evidence": evidence, "why": why, "fix": fix}
    f.update(kw)
    return f


class StubHandler(BaseHTTPRequestHandler):
    routes = {}
    hits = []
    dynamic = None

    def _handle(self, method):
        type(self).hits.append((method, self.path))
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        route = type(self).routes.get((method, self.path.split("?")[0]))
        if route is None and type(self).dynamic is not None:
            route = type(self).dynamic(method, self.path, dict(self.headers), body)
        if route is None:
            route = (404, {}, "not found")
        status, headers, payload = route
        data = payload.encode() if isinstance(payload, str) else payload
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def log_message(self, *a):
        pass


def serve_stub():
    StubHandler.routes = {}
    StubHandler.hits = []
    StubHandler.dynamic = None
    srv = ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def serve_handler(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


# ---------------------------------------------------------------------------
# Ownership verification
# ---------------------------------------------------------------------------

class OwnershipTests(unittest.TestCase):
    def test_token_shape_and_uniqueness(self):
        t1, t2 = safety.generate_verification_token(), safety.generate_verification_token()
        self.assertTrue(t1.startswith("aegisops-verify="))
        self.assertEqual(len(t1), len("aegisops-verify=") + 32)
        int(t1.split("=")[1], 16)
        self.assertNotEqual(t1, t2)

    def test_dns_records_via_injected_resolver(self):
        records = safety.dns_txt_records("x.example", resolver=lambda h: ["a", "b"])
        self.assertEqual(records, ["a", "b"])

    def test_verify_dns_hit_and_miss(self):
        token = "aegisops-verify=0123456789abcdef0123456789abcdef"
        self.assertTrue(safety.verify_ownership_dns(
            "x.example", token, resolver=lambda h: ["other", token]))
        self.assertFalse(safety.verify_ownership_dns(
            "x.example", token, resolver=lambda h: ["other"]))

    def test_verify_dns_resolver_error_is_false(self):
        def boom(host):
            raise OSError("dns down")

        self.assertFalse(safety.verify_ownership_dns("x.example", "t", resolver=boom))

    def test_wellknown_hit(self):
        seen = {}

        def fetcher(url):
            seen["url"] = url
            return 200, "aegisops-verify=0123456789abcdef0123456789abcdef\n"

        self.assertTrue(safety.verify_ownership_wellknown(
            "http://x.example/", "aegisops-verify=0123456789abcdef0123456789abcdef", fetcher=fetcher))
        self.assertEqual(seen["url"], "http://x.example/.well-known/aegisops-verification.txt")

    def test_wellknown_miss_cases(self):
        self.assertFalse(safety.verify_ownership_wellknown(
            "http://x.example", "aegisops-verify=0123456789abcdef0123456789abcdef", fetcher=lambda u: (200, "nope")))
        self.assertFalse(safety.verify_ownership_wellknown(
            "http://x.example", "aegisops-verify=0123456789abcdef0123456789abcdef", fetcher=lambda u: (404, "aegisops-verify=0123456789abcdef0123456789abcdef")))

        def boom(url):
            raise OSError("down")

        self.assertFalse(safety.verify_ownership_wellknown("http://x.example", "aegisops-verify=0123456789abcdef0123456789abcdef", fetcher=boom))

    def test_verify_ownership_dns_wins(self):
        ok, method = safety.verify_ownership(
            "http://x.example", "aegisops-verify=0123456789abcdef0123456789abcdef", resolver=lambda h: ["aegisops-verify=0123456789abcdef0123456789abcdef"],
            fetcher=lambda u: (404, ""))
        self.assertEqual((ok, method), (True, "dns-txt"))

    def test_verify_ownership_wellknown_fallback(self):
        ok, method = safety.verify_ownership(
            "http://x.example", "aegisops-verify=0123456789abcdef0123456789abcdef", resolver=lambda h: [],
            fetcher=lambda u: (200, "aegisops-verify=0123456789abcdef0123456789abcdef"))
        self.assertEqual((ok, method), (True, "well-known"))

    def test_verify_ownership_both_miss(self):
        ok, method = safety.verify_ownership(
            "http://x.example", "aegisops-verify=0123456789abcdef0123456789abcdef", resolver=lambda h: [],
            fetcher=lambda u: (404, ""))
        self.assertEqual((ok, method), (False, ""))


# ---------------------------------------------------------------------------
# Scope allowlist
# ---------------------------------------------------------------------------

SCOPE_CASES = [
    ("empty_allowlist_allows_all", "http://anything.example/", [], True),
    ("exact_host", "http://example.com/a", ["example.com"], True),
    ("exact_host_rejects_subdomain", "http://sub.example.com/", ["example.com"], False),
    ("wildcard_subdomain", "http://sub.example.com/", ["*.example.com"], True),
    ("wildcard_apex", "http://example.com/", ["*.example.com"], True),
    ("wildcard_deep", "http://a.b.example.com/", ["*.example.com"], True),
    ("wildcard_rejects_other", "http://example.org/", ["*.example.com"], False),
    ("wildcard_rejects_suffix_spoof", "http://badexample.com/", ["*.example.com"], False),
    ("case_insensitive", "http://EXAMPLE.COM/", ["Example.Com"], True),
    ("port_ignored", "http://example.com:8080/", ["example.com"], True),
    ("second_pattern_matches", "http://b.example/", ["a.example", "b.example"], True),
    ("no_pattern_matches", "http://c.example/", ["a.example", "b.example"], False),
    ("pattern_whitespace_trimmed", "http://example.com/", ["  example.com  "], True),
    ("loopback_exact", "http://127.0.0.1:8765/", ["127.0.0.1"], True),
]


class ScopeTests(unittest.TestCase):
    def test_enforce_scope_returns_targets(self):
        targets = ["http://a.example/", "http://b.example/"]
        self.assertEqual(safety.enforce_scope(targets, ["*.example"]), targets)

    def test_enforce_scope_lists_only_refused(self):
        with self.assertRaises(safety.ScopeError) as ctx:
            safety.enforce_scope(["http://ok.example/", "http://bad.other/"], ["*.example"])
        self.assertIn("http://bad.other/", str(ctx.exception))
        self.assertNotIn("ok.example", str(ctx.exception))
        self.assertIn("refused before probing", str(ctx.exception))


def _scope_make(case):
    _name, url, allowlist, expected = case

    def test(self):
        self.assertEqual(safety.in_scope(url, allowlist), expected)

    return test


_param(ScopeTests, [(c[0], c) for c in SCOPE_CASES], _scope_make)


# ---------------------------------------------------------------------------
# Rate limiter (fake clock)
# ---------------------------------------------------------------------------

class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class RateLimiterTests(unittest.TestCase):
    def limiter(self, rate=5.0, burst=5):
        clock = FakeClock()
        return safety.RateLimiter(rate_per_second=rate, burst=burst,
                                  clock=clock.time, sleep=clock.sleep), clock

    def test_burst_then_exhausted(self):
        limiter, _ = self.limiter()
        self.assertEqual([limiter.try_acquire("h") for _ in range(6)],
                         [True] * 5 + [False])

    def test_refill_over_time(self):
        limiter, clock = self.limiter()
        for _ in range(5):
            limiter.try_acquire("h")
        clock.now += 0.2  # 5 rps -> exactly one token
        self.assertTrue(limiter.try_acquire("h"))
        self.assertFalse(limiter.try_acquire("h"))

    def test_refill_capped_at_burst(self):
        limiter, clock = self.limiter()
        limiter.try_acquire("h")
        clock.now += 1000
        self.assertEqual([limiter.try_acquire("h") for _ in range(6)],
                         [True] * 5 + [False])

    def test_per_host_isolation(self):
        limiter, _ = self.limiter(burst=1)
        self.assertTrue(limiter.try_acquire("a.example"))
        self.assertFalse(limiter.try_acquire("a.example"))
        self.assertTrue(limiter.try_acquire("b.example"))

    def test_acquire_blocks_until_token(self):
        limiter, clock = self.limiter(rate=10.0, burst=1)
        limiter.acquire("h")
        limiter.acquire("h")  # must sleep ~0.1s of fake time
        self.assertGreater(clock.now, 0)
        self.assertTrue(clock.sleeps)

    def test_failed_try_acquire_consumes_nothing(self):
        limiter, clock = self.limiter(rate=1.0, burst=1)
        self.assertTrue(limiter.try_acquire("h"))
        self.assertFalse(limiter.try_acquire("h"))
        clock.now += 1.0
        self.assertTrue(limiter.try_acquire("h"))


# ---------------------------------------------------------------------------
# Audit log chain
# ---------------------------------------------------------------------------

class AuditLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def test_initial_head_is_seed_hash(self):
        log = safety.AuditLog(self.path)
        self.assertEqual(log.head, hashlib.sha256(safety.AUDIT_SEED.encode()).hexdigest())

    def test_append_and_verify(self):
        log = safety.AuditLog(self.path)
        e1 = log.append("run_start", {"targets": ["http://x.example"]})
        e2 = log.append("run_complete", {"score": 42})
        self.assertNotEqual(e1["chain"], e2["chain"])
        self.assertEqual(log.head, e2["chain"])
        ok, entries, errors = safety.verify_audit_log(self.path)
        self.assertTrue(ok)
        self.assertEqual(errors, [])
        self.assertEqual([e["type"] for e in entries], ["run_start", "run_complete"])

    def test_resume_continues_chain(self):
        safety.AuditLog(self.path).append("one")
        safety.AuditLog(self.path).append("two")
        ok, entries, _ = safety.verify_audit_log(self.path)
        self.assertTrue(ok)
        self.assertEqual(len(entries), 2)

    def test_tampered_detail_detected(self):
        safety.AuditLog(self.path).append("run_complete", {"score": 42})
        lines = open(self.path).read().replace('"score": 42', '"score": 100')
        open(self.path, "w").write(lines)
        ok, _entries, errors = safety.verify_audit_log(self.path)
        self.assertFalse(ok)
        self.assertTrue(any("chain mismatch" in e for e in errors))

    def test_tampered_chain_detected(self):
        safety.AuditLog(self.path).append("one")
        entry = json.loads(open(self.path).read())
        entry["chain"] = "0" * 64
        open(self.path, "w").write(json.dumps(entry) + "\n")
        ok, _e, errors = safety.verify_audit_log(self.path)
        self.assertFalse(ok)
        self.assertTrue(errors)

    def test_missing_log(self):
        ok, entries, errors = safety.verify_audit_log(os.path.join(self.tmp.name, "nope.jsonl"))
        self.assertEqual((ok, entries), (False, []))
        self.assertEqual(errors, ["audit log missing"])

    def test_invalid_json_line_reported(self):
        safety.AuditLog(self.path).append("one")
        with open(self.path, "a") as fh:
            fh.write("{broken\n")
        ok, entries, errors = safety.verify_audit_log(self.path)
        self.assertFalse(ok)
        self.assertEqual(len(entries), 1)
        self.assertTrue(any("invalid JSON" in e for e in errors))

    def test_creates_parent_dirs(self):
        nested = os.path.join(self.tmp.name, "a", "b", "audit.jsonl")
        safety.AuditLog(nested).append("one")
        self.assertTrue(os.path.isfile(nested))


# ---------------------------------------------------------------------------
# Encrypted credential store
# ---------------------------------------------------------------------------

class CredentialStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.keyfile = os.path.join(self.tmp.name, "key.bin")
        self.store = os.path.join(self.tmp.name, "creds.json")
        safety.create_keyfile(self.keyfile)

    def tearDown(self):
        self.tmp.cleanup()

    def test_keyfile_shape_and_mode(self):
        self.assertEqual(os.path.getsize(self.keyfile), 32)
        self.assertEqual(stat.S_IMODE(os.stat(self.keyfile).st_mode), 0o600)

    def test_roundtrip(self):
        auth = {"username": "alice", "password": "wonderland",
                "other_user": {"username": "bob", "password": "builder"}}
        safety.save_credentials(self.store, self.keyfile, auth)
        self.assertEqual(safety.load_credentials(self.store, self.keyfile), auth)

    def test_plaintext_not_on_disk(self):
        safety.save_credentials(self.store, self.keyfile, {"password": "wonderland"})
        raw = open(self.store).read()
        self.assertNotIn("wonderland", raw)
        blob = json.loads(raw)
        # v14: new saves use the AEAD v2 envelope (v1 remains readable).
        self.assertEqual(blob["format"], "aegisops-creds-v2")
        self.assertIn(blob["alg"], ("aes-256-gcm", "chacha20-poly1305"))
        self.assertEqual(stat.S_IMODE(os.stat(self.store).st_mode), 0o600)

    def test_tampered_ciphertext_rejected(self):
        safety.save_credentials(self.store, self.keyfile, {"password": "x"})
        blob = json.load(open(self.store))
        blob["ciphertext"] = base64.b64encode(b"\x00" * 10).decode()
        json.dump(blob, open(self.store, "w"))
        with self.assertRaises(ValueError):
            safety.load_credentials(self.store, self.keyfile)

    def test_wrong_key_rejected(self):
        safety.save_credentials(self.store, self.keyfile, {"password": "x"})
        other = os.path.join(self.tmp.name, "other.bin")
        safety.create_keyfile(other)
        with self.assertRaises(ValueError):
            safety.load_credentials(self.store, other)

    def test_bad_keyfile_length_rejected_on_save(self):
        bad = os.path.join(self.tmp.name, "bad.bin")
        open(bad, "wb").write(b"short")
        with self.assertRaises(ValueError):
            safety.save_credentials(self.store, bad, {"password": "x"})

    def test_distinct_nonces_per_save(self):
        safety.save_credentials(self.store, self.keyfile, {"password": "x"})
        first = json.load(open(self.store))["nonce"]
        safety.save_credentials(self.store, self.keyfile, {"password": "x"})
        self.assertNotEqual(first, json.load(open(self.store))["nonce"])


class KillSwitchTests(unittest.TestCase):
    def test_event_trigger(self):
        switch = safety.KillSwitch()
        self.assertFalse(switch.triggered())
        switch.stop()
        self.assertTrue(switch.triggered())

    def test_kill_file_trigger(self):
        with tempfile.TemporaryDirectory() as tmp:
            kill_file = os.path.join(tmp, "STOP")
            switch = safety.KillSwitch(kill_file)
            self.assertFalse(switch.triggered())
            open(kill_file, "w").write("stop")
            self.assertTrue(switch.triggered())


# ---------------------------------------------------------------------------
# Agent safety gates: modes, scope, ownership, kill switch, audit, limiter
# ---------------------------------------------------------------------------

class AgentSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stub_server, cls.stub = serve_stub()
        cls.weak_server, cls.weak = serve_handler(WeakHandler)

    @classmethod
    def tearDownClass(cls):
        cls.stub_server.shutdown(); cls.stub_server.server_close()
        cls.weak_server.shutdown(); cls.weak_server.server_close()

    def setUp(self):
        StubHandler.routes = {}
        StubHandler.hits = []
        StubHandler.dynamic = None
        tools.set_rate_limiter(None)

    def test_safe_mode_forces_passive(self):
        agent = AegisAgent([self.stub], mode="safe", passive=False, log=lambda *_: None)
        self.assertTrue(agent.passive)
        names = [n for n, _ in agent._probe_tasks(self.stub, {})]
        self.assertEqual(names, ["security-headers", "cookies", "cache", "security-txt"])

    def test_deep_mode_loopback_no_ownership_gate(self):
        agent = AegisAgent([self.stub], mode="deep", passive=True, log=lambda *_: None)
        self.assertFalse(agent.passive)
        self.assertFalse(agent.require_ownership)

    def test_deep_mode_remote_requires_ownership(self):
        agent = AegisAgent(["https://shop.example"], mode="deep", log=lambda *_: None)
        self.assertTrue(agent.require_ownership)
        self.assertFalse(agent.passive)

    def test_scope_refusal_before_any_traffic(self):
        agent = AegisAgent([self.stub], scope=["other.example"], log=lambda *_: None)
        with self.assertRaises(safety.ScopeError):
            agent.run()
        self.assertEqual(StubHandler.hits, [])

    def test_scope_allows_listed_host(self):
        StubHandler.routes = {("GET", "/"): (200, {}, "ok")}
        agent = AegisAgent([self.stub], scope=["127.0.0.1"], passive=True,
                           log=lambda *_: None)
        result = agent.run()
        self.assertTrue(StubHandler.hits)
        self.assertIn("score", result)

    def test_ownership_gate_blocks_unverified(self):
        agent = AegisAgent([self.stub], require_ownership=True, mode="deep",
                           ownership_token="aegisops-verify=0123456789abcdef0123456789abcdef", log=lambda *_: None)
        with self.assertRaises(safety.ScopeError) as ctx:
            agent.run()
        self.assertIn("ownership not verified", str(ctx.exception))

    def test_ownership_gate_passes_with_wellknown_token(self):
        StubHandler.routes = {
            ("GET", "/"): (200, {}, "ok"),
            ("GET", "/.well-known/aegisops-verification.txt"):
                (200, {}, "aegisops-verify=0123456789abcdef0123456789abcdef"),
        }
        agent = AegisAgent([self.stub], require_ownership=True,
                           ownership_token="aegisops-verify=0123456789abcdef0123456789abcdef", passive=True,
                           log=lambda *_: None)
        # Passive mode skips the gate by design; deep (non-passive) proves it.
        agent.passive = False
        result = agent.run()
        self.assertIn("score", result)
        self.assertTrue(any("Ownership verified" in t["message"] and "well-known" in t["message"]
                            for t in agent.trace))

    def test_ownership_gate_skipped_in_passive_mode(self):
        StubHandler.routes = {("GET", "/"): (200, {}, "ok")}
        agent = AegisAgent([self.stub], require_ownership=True,
                           ownership_token="aegisops-verify=0123456789abcdef0123456789abcdef", passive=True,
                           log=lambda *_: None)
        result = agent.run()
        self.assertIn("score", result)

    def test_kill_switch_pretriggered_halts(self):
        switch = safety.KillSwitch()
        switch.stop()
        agent = AegisAgent([self.weak], kill_switch=switch, log=lambda *_: None)
        result = agent.run()
        self.assertTrue(result["halted"])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["score"], 100)
        self.assertTrue(any("Kill switch triggered" in t["message"] for t in agent.trace))

    def test_kill_switch_mid_run_skips_probes(self):
        class FlipSwitch(safety.KillSwitch):
            def __init__(self):
                super().__init__()
                self.calls = 0

            def triggered(self):
                self.calls += 1
                return self.calls > 1  # first check (target loop) passes

        agent = AegisAgent([self.weak], kill_switch=FlipSwitch(), log=lambda *_: None)
        result = agent.run()
        self.assertTrue(result["halted"])
        self.assertEqual(result["findings"], [])

    def test_audit_log_records_run_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            agent = AegisAgent([self.weak], passive=True, audit_log_path=path,
                               log=lambda *_: None)
            agent.run()
            ok, entries, errors = safety.verify_audit_log(path)
            self.assertTrue(ok, errors)
            types = [e["type"] for e in entries]
            self.assertEqual(types[0], "run_start")
            self.assertEqual(types[-1], "run_complete")
            self.assertIn("probe_complete", types)

    def test_rate_limiter_installed_and_cleared(self):
        seen = {}

        class RecordingLimiter:
            def acquire(self, host):
                seen.setdefault("hosts", []).append(host)

        # Direct transport check: limiter consulted on live requests only.
        StubHandler.routes = {("GET", "/"): (200, {}, "ok")}
        tools.set_rate_limiter(RecordingLimiter())
        try:
            tools.http_get(self.stub + "/")
            self.assertEqual(seen["hosts"], ["127.0.0.1"])
            tools.set_replay([{"method": "GET", "url": self.stub + "/",
                               "request_headers": {}, "request_body": "",
                               "status": 200, "response_headers": {},
                               "response_body": "replayed"}])
            tools.http_get(self.stub + "/")
            self.assertEqual(seen["hosts"], ["127.0.0.1"])  # replay bypasses limiter
        finally:
            tools.clear_replay()
            tools.set_rate_limiter(None)
        # Agent run with a real limiter completes and clears it afterwards.
        agent = AegisAgent([self.weak], passive=True, rate_limit_rps=1000,
                           log=lambda *_: None)
        agent.run()
        self.assertIsNone(tools._RATE_LIMITER)


# ---------------------------------------------------------------------------
# Vibe-coding pack evaluators
# ---------------------------------------------------------------------------

def _jwt(payload):
    def enc(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return enc({"alg": "HS256", "typ": "JWT"}) + "." + enc(payload) + ".sig"


JS_CASES = [
    ("openai_key", "const k='sk-" + "A" * 24 + "';",
     [("OpenAI API key exposed in client JS bundle", "critical")]),
    ("openai_proj_key", "const k='sk-proj-" + "B" * 24 + "';",
     [("OpenAI API key exposed in client JS bundle", "critical")]),
    ("stripe_live", "const k='sk_live_" + "C" * 20 + "';",
     [("Stripe live secret key exposed in client JS bundle", "critical")]),
    ("aws_key_id", "const k='AKIA" + "D" * 16 + "';",
     [("AWS access key id exposed in client JS bundle", "critical")]),
    ("github_token", "const k='ghp_" + "E" * 24 + "';",
     [("GitHub token exposed in client JS bundle", "high")]),
    ("slack_token", "const k='xoxb-" + "F" * 14 + "';",
     [("Slack token exposed in client JS bundle", "high")]),
    ("private_key_block", "-----BEGIN RSA PRIVATE KEY-----",
     [("private key block exposed in client JS bundle", "critical")]),
    ("clean_bundle", "console.log('hello'); const x = 42;", []),
    ("short_sk_not_a_key", "const k='sk-short';", []),
    ("stripe_test_key_not_live", "const k='sk_test_" + "G" * 20 + "';", []),
]


class JsBundleTests(unittest.TestCase):
    def test_evidence_is_redacted(self):
        secret = "sk_live_" + "Z" * 20
        findings = tools.evaluate_js_bundle("http://x.example/app.js", f"const k='{secret}';")
        self.assertEqual(len(findings), 1)
        self.assertNotIn(secret, findings[0]["evidence"])
        self.assertIn("sha256:", findings[0]["evidence"])
        self.assertIn("redacted", findings[0]["evidence"])

    def test_multiple_patterns_multiple_findings(self):
        body = "sk_live_" + "A" * 20 + " AKIA" + "B" * 16
        findings = tools.evaluate_js_bundle("http://x.example/app.js", body)
        self.assertEqual(len(findings), 2)

    def test_supabase_service_role_jwt(self):
        token = _jwt({"role": "service_role", "iss": "supabase"})
        findings = tools.evaluate_js_bundle("http://x.example/app.js", f"const k='{token}';")
        self.assertEqual([(f["title"], f["severity"]) for f in findings],
                         [("Supabase service_role key exposed in client JS bundle", "critical")])
        self.assertNotIn(token, findings[0]["evidence"])

    def test_supabase_anon_jwt_silent(self):
        token = _jwt({"role": "anon"})
        self.assertEqual(tools.evaluate_js_bundle("http://x.example/app.js", token), [])

    def test_jwt_role_helper(self):
        self.assertEqual(tools._jwt_role(_jwt({"role": "anon"})), "anon")
        self.assertEqual(tools._jwt_role("not-a-jwt"), "")
        self.assertEqual(tools._jwt_role("a.b.c"), "")

    def test_redact_format(self):
        redacted = tools._redact("sk_live_1234567890abcdef")
        self.assertTrue(redacted.startswith("sk_l…ef (sha256:"))
        self.assertIn("24 chars, redacted", redacted)


def _js_make(case):
    _name, body, expected = case

    def test(self):
        findings = tools.evaluate_js_bundle("http://x.example/app.js", body)
        self.assertEqual(sorted((f["title"], f["severity"]) for f in findings),
                         sorted(expected))
        self.assertTrue(all(f["check"] == "vibe-keys" for f in findings))

    return test


_param(JsBundleTests, [(c[0], c) for c in JS_CASES], _js_make)


SUPABASE_CASES = [
    ("rows_open", 200, '[{"id": 1, "email": "a@b.c"}]', True),
    ("empty_rows_closed", 200, "[]", False),
    ("unauthorized", 401, '[{"id": 1}]', False),
    ("invalid_json", 200, "nope", False),
    ("dict_not_list", 200, '{"id": 1}', False),
    ("empty_body", 200, "", False),
]

FIREBASE_CASES = [
    ("data_open", 200, '{"users": {"1": {"name": "a"}}}', True),
    ("null_closed", 200, "null", False),
    ("empty_object_closed", 200, "{}", False),
    ("unauthorized", 401, '{"error": "Permission denied"}', False),
    ("empty_body", 200, "", False),
    ("whitespace_null", 200, "  null  ", False),
]


class SupabaseFirebaseEvalTests(unittest.TestCase):
    def test_supabase_evidence_counts_rows(self):
        findings = tools.evaluate_supabase_response("users", 200, '[{"id":1},{"id":2}]')
        self.assertIn("2 row(s)", findings[0]["evidence"])
        self.assertEqual(findings[0]["target"], "users")


def _supa_make(case):
    _name, status, body, fires = case

    def test(self):
        findings = tools.evaluate_supabase_response("users", status, body)
        if fires:
            self.assertEqual([(f["check"], f["severity"]) for f in findings],
                             [("supabase-rls", "critical")])
        else:
            self.assertEqual(findings, [])

    return test


def _fire_make(case):
    _name, status, body, fires = case

    def test(self):
        findings = tools.evaluate_firebase_response("http://db.example/users.json", status, body)
        if fires:
            self.assertEqual([(f["check"], f["severity"]) for f in findings],
                             [("firebase-rules", "critical")])
            self.assertIn("bytes", findings[0]["evidence"])
        else:
            self.assertEqual(findings, [])

    return test


_param(SupabaseFirebaseEvalTests, [(f"supabase_{c[0]}", c) for c in SUPABASE_CASES], _supa_make)
_param(SupabaseFirebaseEvalTests, [(f"firebase_{c[0]}", c) for c in FIREBASE_CASES], _fire_make)


class VibeProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = serve_stub()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close()

    def setUp(self):
        StubHandler.routes = {}
        StubHandler.hits = []
        StubHandler.dynamic = None

    def test_js_secrets_via_homepage_bundle(self):
        StubHandler.routes = {
            ("GET", "/"): (200, {}, "<script src='/static/app.js'></script>"),
            ("GET", "/static/app.js"): (200, {}, "const k='sk_live_" + "A" * 20 + "';"),
        }
        findings = tools.check_js_secrets(self.base)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["target"], self.base + "/static/app.js")

    def test_js_secrets_fallback_bundle_path(self):
        StubHandler.routes = {
            ("GET", "/"): (200, {}, "<h1>no scripts</h1>"),
            ("GET", "/static/app.js"): (200, {}, "AKIA" + "B" * 16),
        }
        findings = tools.check_js_secrets(self.base)
        self.assertEqual(len(findings), 1)
        self.assertIn("AWS access key id", findings[0]["title"])

    def test_js_secrets_clean_bundle_silent(self):
        StubHandler.routes = {
            ("GET", "/"): (200, {}, "<script src='/a.js'></script>"),
            ("GET", "/a.js"): (200, {}, "console.log('ok')"),
        }
        self.assertEqual(tools.check_js_secrets(self.base), [])

    def test_supabase_rls_probe_sends_anon_key(self):
        seen = {}

        def dynamic(method, path, headers, body):
            seen[path] = headers
            if path == "/rest/v1/users":
                return 200, {}, '[{"id": 1}]'
            return 200, {}, "[]"

        StubHandler.dynamic = dynamic
        findings = tools.check_supabase_rls(self.base, "anon-key-123")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["target"], self.base + "/rest/v1/users")
        self.assertEqual(seen["/rest/v1/users"].get("Apikey") or seen["/rest/v1/users"].get("apikey"),
                         "anon-key-123")

    def test_supabase_rls_unconfigured_silent(self):
        self.assertEqual(tools.check_supabase_rls("", "key"), [])
        self.assertEqual(tools.check_supabase_rls(self.base, ""), [])

    def test_firebase_rules_probe_stops_at_first_hit(self):
        StubHandler.routes = {
            ("GET", "/users.json"): (200, {}, '{"a": 1}'),
            ("GET", "/.json"): (200, {}, '{"b": 2}'),
        }
        findings = tools.check_firebase_rules(self.base)
        self.assertEqual(len(findings), 1)
        self.assertEqual([p for _m, p in StubHandler.hits], ["/users.json"])

    def test_firebase_rules_falls_through_to_root(self):
        StubHandler.routes = {
            ("GET", "/users.json"): (200, {}, "null"),
            ("GET", "/.json"): (200, {}, '{"b": 2}'),
        }
        findings = tools.check_firebase_rules(self.base)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["target"], self.base + "/.json")

    def test_vibe_tasks_gated_on_config(self):
        plain = AegisAgent([self.base], passive=False, log=lambda *_: None)
        names = [n for n, _ in plain._probe_tasks(self.base, {})]
        self.assertIn("vibe-keys", names)
        self.assertNotIn("supabase-rls", names)
        self.assertNotIn("firebase-rules", names)
        configured = AegisAgent([self.base], passive=False, vibe={"supabase_url": self.base,
                                                   "anon_key": "k",
                                                   "firebase_url": self.base},
                                log=lambda *_: None)
        names = [n for n, _ in configured._probe_tasks(self.base, {})]
        self.assertIn("supabase-rls", names)
        self.assertIn("firebase-rules", names)

    def test_vibe_checks_annotated(self):
        from aegisops import compliance, owasp
        from aegisops.attackpath import build_paths

        f = F(check="vibe-keys", severity="critical", title="Stripe live secret key exposed")
        owasp.annotate([f])
        compliance.annotate_compliance([f])
        self.assertTrue(f["owasp"].startswith("A02:2021"))
        self.assertIn("CWE-798", f["cwe"])
        self.assertIn("CIS 3.3", f["cis"])
        path = build_paths([f])[0]
        self.assertEqual((path["impact"], path["blast_radius"]), ("credentials", 80))


# ---------------------------------------------------------------------------
# Evidence completeness + compliance report
# ---------------------------------------------------------------------------

class BundleCompletenessTests(unittest.TestCase):
    def test_empty_is_100(self):
        self.assertEqual(bundle_completeness([]),
                         {"complete": 0, "total": 0, "percent": 100.0, "missing": []})

    def test_complete_bundle(self):
        f = F(evidenceBundle={"exchanges": [{"method": "GET", "url": "http://x/"}],
                              "curl": ["curl -i http://x/"]})
        result = bundle_completeness([f])
        self.assertEqual(result["percent"], 100.0)
        self.assertEqual(result["missing"], [])

    def test_reproduce_key_accepted(self):
        f = F(evidenceBundle={"exchanges": [{"method": "GET", "url": "http://x/"}],
                              "reproduce": ["curl -i http://x/"]})
        self.assertEqual(bundle_completeness([f])["complete"], 1)

    def test_missing_bundle_listed(self):
        f = F()
        result = bundle_completeness([f])
        self.assertEqual(result["percent"], 0.0)
        self.assertEqual(result["missing"], ["ssrf|T|http://x.example/"])

    def test_bundle_without_reproduce_incomplete(self):
        f = F(evidenceBundle={"exchanges": [{"method": "GET", "url": "http://x/"}]})
        self.assertEqual(bundle_completeness([f])["complete"], 0)

    def test_partial_percent(self):
        good = F(evidenceBundle={"exchanges": [{"url": "http://x/"}], "curl": ["c"]})
        bad = F(title="B")
        self.assertEqual(bundle_completeness([good, bad])["percent"], 50.0)


class ComplianceReportTests(unittest.TestCase):
    def annotated(self):
        from aegisops import compliance, owasp

        findings = [F(check="ssrf"), F(check="ssrf", title="second"),
                    F(check="jwt-none", title="jwt")]
        owasp.annotate(findings)
        compliance.annotate_compliance(findings)
        return findings

    def test_control_rows_group_by_framework(self):
        rows = _control_rows(self.annotated())
        by_key = {(r["framework"], r["control"]): r for r in rows}
        owasp_row = by_key[("OWASP Top 10 (2021)", "A10:2021 Server-Side Request Forgery")]
        self.assertEqual(owasp_row["findings"], 2)
        self.assertEqual(owasp_row["status"], "attention required")
        self.assertIn("T", owasp_row["evidence"])
        self.assertIn(("CIS Controls v8", "CIS 13.4"), by_key)
        self.assertIn(("SOC 2", "SOC 2 CC6.6"), by_key)
        iso_rows = [r for r in rows if r["framework"] == "ISO/IEC 27001 Annex A"]
        self.assertTrue(iso_rows)

    def test_control_rows_empty(self):
        self.assertEqual(_control_rows([]), [])

    def test_html_report(self):
        result = {"score": 13, "findings": self.annotated()}
        html = render_compliance_html(result, org="Acme <Ltd>", date="2026-12-07")
        self.assertIn("Security Posture Compliance Evidence Report", html)
        self.assertIn("Acme &lt;Ltd&gt;", html)
        self.assertIn("not a compliance certification", html)
        self.assertIn("A10:2021 Server-Side Request Forgery", html)
        self.assertIn("@media print", html)

    def test_pdf_escape(self):
        self.assertEqual(_pdf_escape("a(b)c\\d"), "a\\(b\\)c\\\\d")

    def test_pdf_structure(self):
        pdf = render_compliance_pdf({"score": 13, "findings": self.annotated()})
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertIn(b"Security Posture Compliance Evidence Report", pdf)
        self.assertIn(b"/Type /Page", pdf)
        self.assertIn(b"%%EOF", pdf)

    def test_pdf_paginates(self):
        findings = []
        for i in range(40):
            f = F(check="ssrf", title=f"finding {i}", target=f"http://x.example/{i}")
            findings.append(f)
        from aegisops import compliance, owasp

        owasp.annotate(findings)
        compliance.annotate_compliance(findings)
        pdf = render_compliance_pdf({"score": 1, "findings": findings})
        self.assertGreaterEqual(pdf.count(b"/Type /Page"), 2)

    def test_write_compliance_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_compliance_report({"score": 13, "findings": self.annotated()}, tmp)
            self.assertEqual(len(paths), 2)
            for path in paths:
                self.assertTrue(os.path.isfile(path))
                self.assertGreater(os.path.getsize(path), 0)


# ---------------------------------------------------------------------------
# Jira payloads
# ---------------------------------------------------------------------------

class JiraTests(unittest.TestCase):
    def test_payload_shape(self):
        payload = jira.jira_payload(F(title="SSRF hole", owasp="A10:2021", cwe="CWE-918"))
        fields = payload["fields"]
        self.assertEqual(fields["project"], {"key": "SEC"})
        self.assertEqual(fields["summary"], "[AegisOps] SSRF hole")
        self.assertEqual(fields["issuetype"], {"name": "Bug"})
        self.assertEqual(fields["priority"], {"name": "Highest"})
        self.assertEqual(fields["labels"], ["aegisops", "sev-critical", "check-ssrf"])
        self.assertEqual(jira.validate_jira_payload(payload), [])

    def test_summary_truncated_to_240(self):
        payload = jira.jira_payload(F(title="x" * 300))
        self.assertEqual(len(payload["fields"]["summary"]), 240)

    def test_description_adf_and_content(self):
        f = F(title="Hole", evidenceBundle={"curl": ["curl -i http://x.example/"]})
        desc = jira.jira_payload(f)["fields"]["description"]
        self.assertEqual(desc["type"], "doc")
        self.assertEqual(desc["version"], 1)
        text = desc["content"][0]["content"][0]["text"]
        self.assertIn("Target: http://x.example/", text)
        self.assertIn("Reproduce: curl -i http://x.example/", text)
        self.assertIn("Filed by AegisOps", text)

    def test_reproduce_preferred_over_curl(self):
        f = F(evidenceBundle={"reproduce": ["curl REPRO"], "curl": ["curl OTHER"]})
        text = jira.jira_payload(f)["fields"]["description"]["content"][0]["content"][0]["text"]
        self.assertIn("Reproduce: curl REPRO", text)

    def test_custom_project_and_type(self):
        payload = jira.jira_payload(F(), project="APPSEC", issue_type="Task")
        self.assertEqual(payload["fields"]["project"], {"key": "APPSEC"})
        self.assertEqual(payload["fields"]["issuetype"], {"name": "Task"})


JIRA_PRIORITY_CASES = [("critical", "Highest"), ("high", "High"), ("medium", "Medium"),
                       ("low", "Low"), ("info", "Lowest"), ("bogus", "Medium")]


def _jira_prio_make(case):
    sev, expected = case

    def test(self):
        payload = jira.jira_payload(F(severity=sev))
        self.assertEqual(payload["fields"]["priority"], {"name": expected})

    return test


_param(JiraTests, [(f"priority_{s}", (s, p)) for s, p in JIRA_PRIORITY_CASES], _jira_prio_make)


JIRA_INVALID_CASES = [
    ("no_fields", {}, "payload.fields missing"),
    ("project_key_empty", lambda p: p["fields"]["project"].update(key=""),
     "fields.project.key"),
    ("project_key_nonstring", lambda p: p["fields"]["project"].update(key=7),
     "fields.project.key"),
    ("summary_empty", lambda p: p["fields"].update(summary=""), "fields.summary"),
    ("summary_too_long", lambda p: p["fields"].update(summary="x" * 256), "fields.summary"),
    ("description_not_adf", lambda p: p["fields"].update(description={"type": "x"}),
     "fields.description"),
    ("issuetype_missing", lambda p: p["fields"].update(issuetype={}), "fields.issuetype.name"),
    ("priority_invalid", lambda p: p["fields"]["priority"].update(name="Urgent"),
     "fields.priority.name"),
    ("labels_not_list", lambda p: p["fields"].update(labels="aegisops"), "fields.labels"),
    ("label_with_space", lambda p: p["fields"].update(labels=["has space"]), "fields.labels"),
]


def _jira_invalid_make(case):
    _name, mutate, needle = case

    def test(self):
        if isinstance(mutate, dict):
            errors = jira.validate_jira_payload(mutate)
        else:
            payload = jira.jira_payload(F())
            mutate(payload)
            errors = jira.validate_jira_payload(payload)
        self.assertTrue(any(needle in e for e in errors), errors)

    return test


_param(JiraTests, [(c[0], c) for c in JIRA_INVALID_CASES], _jira_invalid_make)


class JiraWriteTests(unittest.TestCase):
    def test_writes_numbered_valid_payloads(self):
        findings = [F(title="First Hole"), F(title="Second Hole", severity="low")]
        with tempfile.TemporaryDirectory() as tmp:
            written = jira.write_jira_payloads(findings, tmp, project="APPSEC")
            self.assertEqual([os.path.basename(p) for p in written],
                             ["001-first-hole.json", "002-second-hole.json"])
            payload = json.load(open(written[0]))
            self.assertEqual(jira.validate_jira_payload(payload), [])
            self.assertEqual(payload["fields"]["project"], {"key": "APPSEC"})

    def test_empty_findings_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(jira.write_jira_payloads([], tmp), [])

    def test_invalid_payload_raises(self):
        # A check id with a space produces a space-bearing label.
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                jira.write_jira_payloads([F(check="bad check")], tmp)


# ---------------------------------------------------------------------------
# Alerts, badge, PR loop
# ---------------------------------------------------------------------------

class AlertsTests(unittest.TestCase):
    def run_with(self, *titles):
        return {"findings": [{"title": t, "severity": s} for t, s in titles]}

    def test_no_history_no_alerts(self):
        self.assertEqual(alerts.detect_regressions([F()], []),
                         {"regressions": [], "new_critical_high": []})

    def test_regression_closed_then_reopened(self):
        history = [self.run_with(("Hole", "high")), self.run_with()]
        detected = alerts.detect_regressions([F(title="Hole", severity="high")], history)
        self.assertEqual([f["title"] for f in detected["regressions"]], ["Hole"])
        self.assertEqual(detected["new_critical_high"], [])

    def test_new_critical_first_appearance(self):
        history = [self.run_with(("Old", "low"))]
        detected = alerts.detect_regressions([F(title="Fresh", severity="critical")], history)
        self.assertEqual([f["title"] for f in detected["new_critical_high"]], ["Fresh"])

    def test_new_medium_not_alerted(self):
        history = [self.run_with()]
        detected = alerts.detect_regressions([F(title="Meh", severity="medium")], history)
        self.assertEqual(detected, {"regressions": [], "new_critical_high": []})

    def test_still_present_not_alerted(self):
        history = [self.run_with(("Hole", "high"))]
        detected = alerts.detect_regressions([F(title="Hole", severity="high")], history)
        self.assertEqual(detected, {"regressions": [], "new_critical_high": []})

    def test_finding_keys(self):
        keys = alerts.finding_keys([F(title="A", target="http://a/"), F(title="A", target="http://b/")])
        self.assertEqual(keys, {("A", "http://a/"), ("A", "http://b/")})

    def test_build_alert_summary_and_lines(self):
        detected = {"regressions": [F(title="Hole", severity="high")],
                    "new_critical_high": [F(title="Fresh", severity="critical")]}
        alert = alerts.build_alert("Acme", "http://x.example", 42, detected)
        self.assertIn("posture 42/100; 1 regression(s), 1 new critical/high", alert["summary"])
        self.assertIn("REGRESSION (closed→reopened) [HIGH] Hole", alert["lines"])
        self.assertIn("NEW [CRITICAL] Fresh", alert["lines"])

    def test_slack_payload_blocks(self):
        alert = alerts.build_alert("Acme", "http://x.example", 42,
                                   {"regressions": [F(title="Hole")], "new_critical_high": []})
        payload = alerts.slack_payload(alert)
        self.assertEqual(payload["text"], alert["summary"])
        self.assertEqual(payload["blocks"][0]["type"], "header")
        self.assertIn("Workspace: Acme", payload["blocks"][1]["text"]["text"])
        self.assertIn("• REGRESSION", payload["blocks"][2]["text"]["text"])

    def test_slack_payload_no_lines_no_third_block(self):
        alert = alerts.build_alert("Acme", "http://x.example", 100,
                                   {"regressions": [], "new_critical_high": []})
        self.assertEqual(len(alerts.slack_payload(alert)["blocks"]), 2)

    def test_email_artifact(self):
        alert = alerts.build_alert("Acme", "http://x.example", 42,
                                   {"regressions": [F(title="Hole")], "new_critical_high": []})
        eml = alerts.email_artifact(alert, to_addr="sec@acme.example")
        self.assertTrue(eml.startswith("To: sec@acme.example\n"))
        self.assertIn("Subject: [AegisOps] Posture alert — http://x.example (42/100)", eml)
        self.assertIn("- REGRESSION", eml)

    def test_email_artifact_empty_lines(self):
        alert = alerts.build_alert("Acme", "http://x.example", 100,
                                   {"regressions": [], "new_critical_high": []})
        self.assertIn("- No regressions or new critical/high findings.",
                      alerts.email_artifact(alert))

    def test_send_webhook_success_and_failure(self):
        server, base = serve_stub()
        try:
            StubHandler.routes = {("POST", "/hook"): (200, {}, "ok")}
            ok, status = alerts.send_webhook(base + "/hook", {"text": "hi"})
            self.assertEqual((ok, status), (True, 200))
            StubHandler.routes = {("POST", "/hook"): (500, {}, "err")}
            ok, _status = alerts.send_webhook(base + "/hook", {"text": "hi"})
            self.assertFalse(ok)
        finally:
            server.shutdown(); server.server_close()

    def test_send_webhook_unreachable(self):
        ok, error = alerts.send_webhook("http://127.0.0.1:1/hook", {"text": "hi"}, timeout=2)
        self.assertFalse(ok)
        self.assertIn("URLError", error)


COLOR_CASES = [(100, "#2f9e44"), (90, "#2f9e44"), (89, "#94d82d"), (70, "#94d82d"),
               (69, "#ffd43b"), (50, "#ffd43b"), (49, "#ffa94d"), (30, "#ffa94d"),
               (29, "#ff6b6b"), (0, "#ff6b6b")]


class BadgeTests(unittest.TestCase):
    def test_badge_svg_contents(self):
        svg = badge.render_badge_svg(13, date="2026-12-07")
        self.assertIn("13/100 · 2026-12-07", svg)
        self.assertIn("#ff6b6b", svg)
        self.assertIn("methodology: BENCHMARK.md", svg)
        self.assertIn('aria-label="AegisOps posture: 13/100 · 2026-12-07"', svg)

    def test_badge_custom_label(self):
        self.assertIn("Custom label", badge.render_badge_svg(80, label="Custom label"))

    def test_public_page(self):
        result = {"score": 42, "findings": [F(severity="high"), F(severity="low", title="B")]}
        page = badge.render_public_score_page("Shop <One>", result,
                                              history=[{"score": 10}, {"score": 42}])
        self.assertIn("Shop &lt;One&gt; — security posture", page)
        self.assertIn("42/100", page)
        self.assertIn("critical: 0 · high: 1 · medium: 0 · low: 1 · info: 0", page)
        self.assertIn("Last scan: 2026-12-07", page)
        self.assertIn("<polyline", page)
        self.assertIn("2 scans · latest 42/100", page)

    def test_public_page_no_sparkline_under_two_scans(self):
        page = badge.render_public_score_page("Shop", {"score": 1, "findings": []},
                                              history=[{"score": 1}])
        self.assertNotIn("<polyline", page)


def _color_make(case):
    score, expected = case

    def test(self):
        self.assertEqual(badge._score_color(score), expected)

    return test


_param(BadgeTests, [(f"color_{s}", (s, c)) for s, c in COLOR_CASES], _color_make)


class PrLoopTests(unittest.TestCase):
    def result(self):
        findings = [F(check="security-headers", severity="high",
                      title="Missing Content-Security-Policy header",
                      evidenceBundle={"reproduce": ["curl -i http://x.example/"]}),
                    F(check="exposed-files", title="Sensitive file publicly reachable: /.env")]
        return {"score": 13, "findings": findings, "targets": ["http://x.example"]}

    def test_branch_name(self):
        self.assertEqual(prloop.pr_branch_name(self.result()), "aegisops/fix-2-findings")
        self.assertEqual(prloop.pr_branch_name({"findings": []}), "aegisops/fix-0-findings")

    def test_pr_body(self):
        body = prloop.build_pr_body(self.result())
        self.assertIn("Posture before: **13/100**", body)
        self.assertIn("**[HIGH] Missing Content-Security-Policy header**", body)
        self.assertIn("Reproduce: `curl -i http://x.example/`", body)
        self.assertIn("### Retest plan", body)

    def test_fix_patch_from_artifacts(self):
        patch = prloop.build_fix_patch(self.result())
        self.assertIn("add_header Content-Security-Policy", patch)
        self.assertIn("location = /.env", patch)
        # No findings: canonical sensitive-path blocks only, no headers.
        empty_patch = prloop.build_fix_patch({"findings": []})
        self.assertIn("location = /.env", empty_patch)
        self.assertNotIn("add_header", empty_patch)

    def test_fixed_config_files(self):
        files = prloop.fixed_config_files(self.result())
        self.assertEqual(set(files), {"nginx.conf", "nginx-hardening.conf",
                                      "apache.conf", "apache-hardening.conf"})
        self.assertEqual(files["nginx.conf"], files["nginx-hardening.conf"])

    def test_write_pr_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = prloop.write_pr_package(self.result(), tmp)
            self.assertTrue(os.path.isfile(paths["patch"]))
            self.assertTrue(os.path.isfile(paths["pr_body"]))
            meta = json.load(open(paths["meta"]))
            self.assertEqual(meta["branch"], "aegisops/fix-2-findings")
            self.assertEqual(meta["score_before"], 13)
            self.assertEqual(len(meta["findings_addressed"]), 2)

    def test_verification_comment_closed(self):
        comment = prloop.verification_comment(
            13, 100, {"resolved": ["a"], "still_open": [], "new": [],
                      "fixSurvival": {"summary": "fixes survived 66/66 sibling mutations"}})
        self.assertIn("## AegisOps retest: ✅ CLOSED", comment)
        self.assertIn("**13/100 → 100/100**", comment)
        self.assertIn("Fix-survival self-test: fixes survived 66/66", comment)

    def test_verification_comment_still_open(self):
        comment = prloop.verification_comment(
            13, 40, {"resolved": [], "still_open": ["Hole A"], "new": ["Hole B"]})
        self.assertIn("⚠️ STILL OPEN", comment)
        self.assertIn("### Still open", comment)
        self.assertIn("- Hole A", comment)
        self.assertIn("### Newly introduced", comment)


# ---------------------------------------------------------------------------
# LLM layer + triage (evidence-bound contract)
# ---------------------------------------------------------------------------

class LlmTests(unittest.TestCase):
    def test_detect_stack_from_server_header(self):
        self.assertEqual(llm.detect_stack(F(), {"Server": "nginx/1.25"}), ["nginx"])
        self.assertEqual(llm.detect_stack(F(), {"Server": "Apache/2.4"}), ["apache"])

    def test_detect_stack_from_powered_by(self):
        self.assertEqual(llm.detect_stack(F(), {"X-Powered-By": "Express"}), ["express"])

    def test_detect_stack_from_evidence_text(self):
        self.assertEqual(llm.detect_stack(F(evidence="Django debug page")), ["django"])

    def test_detect_stack_generic_fallback(self):
        self.assertEqual(llm.detect_stack(F()), ["generic"])

    def test_detect_stack_signature_order(self):
        found = llm.detect_stack(F(evidence="nginx behind cloudflare"))
        self.assertEqual(found, ["nginx", "cloudflare"])

    def test_fallback_explanation_uses_finding_fields(self):
        text = llm.fallback_explanation(F(title="Hole", owasp="A10", cwe="CWE-918"))
        self.assertIn("Hole — why", text)
        self.assertIn("Evidence: ev", text)
        self.assertIn("Severity critical (A10, CWE-918)", text)

    def test_stack_fix_nginx_header(self):
        f = F(check="security-headers", title="Missing Content-Security-Policy header")
        fix = llm.stack_specific_fix(f, ["nginx"])
        self.assertIn("add_header Content-Security-Policy", fix)
        self.assertIn("default-src 'self'", fix)

    def test_stack_fix_apache_and_express(self):
        f = F(check="security-headers", title="Missing X-Frame-Options header")
        self.assertIn("Header always set X-Frame-Options", llm.stack_specific_fix(f, ["apache"]))
        self.assertIn("helmet", llm.stack_specific_fix(f, ["express"]))

    def test_stack_fix_unknown_stack_generic(self):
        f = F(check="security-headers", title="Missing Referrer-Policy header")
        self.assertIn("Add the Referrer-Policy response header",
                      llm.stack_specific_fix(f, ["rails"]))

    def test_stack_fix_exposed_files(self):
        f = F(check="exposed-files", title="Sensitive file publicly reachable: /.env")
        self.assertIn("location = /.env", llm.stack_specific_fix(f, ["nginx"]))
        self.assertIn("LocationMatch", llm.stack_specific_fix(f, ["apache"]))

    def test_stack_fix_dockerfile_appends_rebuild(self):
        f = F(check="config-dockerfile", fix="Add a non-root USER.")
        self.assertEqual(llm.stack_specific_fix(f, ["generic"]),
                         "Add a non-root USER. Then rebuild the image and re-run the config scan.")

    def test_stack_fix_other_check_verbatim(self):
        self.assertEqual(llm.stack_specific_fix(F(fix="do the thing"), ["nginx"]), "do the thing")

    def test_suggest_merges_groups_same_check_host(self):
        findings = [F(check="security-headers", title="Missing A", target="http://x.example/1"),
                    F(check="security-headers", title="Missing B", target="http://x.example/2"),
                    F(check="ssrf", title="SSRF", target="http://x.example/")]
        suggestions = llm.suggest_merges(findings)
        self.assertEqual(len(suggestions), 1)
        self.assertEqual(suggestions[0]["check"], "security-headers")
        self.assertEqual(suggestions[0]["host"], "x.example")
        self.assertEqual(suggestions[0]["titles"], ["Missing A", "Missing B"])

    def test_llm_input_only_finding_and_bundle(self):
        payload = llm.llm_input_for(F(priority=99, secret="nope"))
        self.assertEqual(set(payload), {"finding", "evidenceBundle"})
        self.assertNotIn("priority", payload["finding"])
        self.assertNotIn("secret", payload["finding"])

    def test_validate_rejects_invented_cve(self):
        ok, reasons = llm.validate_llm_output("This is CVE-2099-12345, patch now.", F())
        self.assertFalse(ok)
        self.assertIn("CVE-2099-12345", reasons[0])

    def test_validate_rejects_invented_url(self):
        ok, _ = llm.validate_llm_output("See https://evil.example/x", F())
        self.assertFalse(ok)

    def test_validate_accepts_facts_from_input(self):
        f = F(title="lodash affected by CVE-2021-44228", target="http://x.example/lib")
        ok, reasons = llm.validate_llm_output(
            "CVE-2021-44228 at http://x.example/lib needs an upgrade.", f)
        self.assertTrue(ok, reasons)

    def test_explain_without_client_is_fallback(self):
        result = llm.explain_finding(F())
        self.assertEqual(result["source"], "fallback")
        self.assertFalse(result["rejected"])

    def test_explain_with_clean_llm_output(self):
        result = llm.explain_finding(F(), llm_client=lambda payload: "Plain explanation.")
        self.assertEqual(result, {"explanation": "Plain explanation.", "source": "llm",
                                  "rejected": False, "reasons": []})

    def test_explain_rejects_hallucinated_output(self):
        result = llm.explain_finding(F(), llm_client=lambda payload: "It is CVE-2099-99999.")
        self.assertEqual(result["source"], "fallback")
        self.assertTrue(result["rejected"])

    def test_explain_llm_error_falls_back(self):
        def boom(payload):
            raise RuntimeError("down")

        result = llm.explain_finding(F(), llm_client=boom)
        self.assertTrue(result["rejected"])
        self.assertIn("LLM client error: RuntimeError", result["reasons"][0])

    def test_explain_empty_llm_output_falls_back(self):
        result = llm.explain_finding(F(), llm_client=lambda payload: "  ")
        self.assertTrue(result["rejected"])
        self.assertEqual(result["reasons"], ["empty LLM output"])


class TriageTests(unittest.TestCase):
    def findings(self):
        return [F(check="ssrf", severity="critical", title="SSRF hole", priority=115,
                  evidenceBundle={"reproduce": ["curl -i http://x.example/fetch"]}),
                F(check="cors", severity="medium", title="CORS wildcard", priority=42)]

    def test_why_answer(self):
        result = triage.answer_question("why is the SSRF hole critical?", self.findings())
        self.assertEqual(result["source"], "fallback")
        self.assertIn("**SSRF hole** is CRITICAL because:", result["answer"])
        self.assertIn("Reproduce: curl -i http://x.example/fetch", result["answer"])

    def test_why_falls_back_to_most_severe(self):
        result = triage.answer_question("why is this critical?", self.findings())
        self.assertIn("SSRF hole", result["answer"])

    def test_fastest_fix_priority_order(self):
        result = triage.answer_question("what is the fastest fix?", self.findings())
        self.assertIn("1. [CRITICAL] SSRF hole", result["answer"])
        self.assertIn("2. [MEDIUM] CORS wildcard", result["answer"])

    def test_ticket_github(self):
        result = triage.answer_question("write the dev ticket for SSRF", self.findings())
        self.assertEqual(result["finding"], "SSRF hole")
        self.assertIn("## SSRF hole", result["answer"])
        self.assertIn("### Reproduce", result["answer"])
        self.assertIn("### Retest", result["answer"])

    def test_ticket_jira(self):
        result = triage.answer_question("write a jira ticket for SSRF", self.findings())
        payload = json.loads(result["answer"])
        self.assertEqual(jira.validate_jira_payload(payload), [])

    def test_ticket_no_findings(self):
        result = triage.answer_question("write a ticket", [])
        self.assertEqual(result["answer"], "No findings to write a ticket for.")

    def test_summary_default_answer(self):
        result = triage.answer_question("how bad is it?", self.findings())
        self.assertIn("This run has 2 findings (critical: 1, medium: 1)", result["answer"])

    def test_llm_phrasing_accepted_when_clean(self):
        result = triage.answer_question("why is SSRF critical?", self.findings(),
                                        llm_client=lambda payload: "Because SSRF reaches internals.")
        self.assertEqual(result["source"], "llm")
        self.assertEqual(result["answer"], "Because SSRF reaches internals.")

    def test_llm_phrasing_rejected_when_inventing(self):
        result = triage.answer_question(
            "why is SSRF critical?", self.findings(),
            llm_client=lambda payload: "See https://invented.example/advisory")
        self.assertEqual(result["source"], "fallback")
        self.assertTrue(result["rejected"])
        self.assertIn("SSRF hole", result["answer"])

    def test_write_ticket_github_structure(self):
        ticket = triage.write_ticket(self.findings()[0])
        self.assertIn("**Severity:** critical · **Check:** ssrf", ticket)
        self.assertIn("```\ncurl -i http://x.example/fetch\n```", ticket)


# ---------------------------------------------------------------------------
# MCP server (JSON-RPC surface)
# ---------------------------------------------------------------------------

class McpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.weak_server, cls.weak = serve_handler(WeakHandler)
        cls.fixed_server, cls.fixed = serve_handler(FixedHandler)

    @classmethod
    def tearDownClass(cls):
        cls.weak_server.shutdown(); cls.weak_server.server_close()
        cls.fixed_server.shutdown(); cls.fixed_server.server_close()

    def test_initialize(self):
        resp = mcp_server.handle_request(mcp_server.MCPState(),
                                         {"method": "initialize", "id": 1})
        self.assertEqual(resp["jsonrpc"], "2.0")
        self.assertEqual(resp["id"], 1)
        self.assertEqual(resp["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(resp["result"]["serverInfo"]["name"], "aegisops")

    def test_tools_list(self):
        resp = mcp_server.handle_request(mcp_server.MCPState(),
                                         {"method": "tools/list", "id": 2})
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertEqual(names, ["scan_target", "get_findings", "explain_finding",
                                 "generate_fix", "retest"])
        for tool in resp["result"]["tools"]:
            self.assertIn("inputSchema", tool)

    def test_ping_and_unknown_method(self):
        state = mcp_server.MCPState()
        self.assertEqual(mcp_server.handle_request(state, {"method": "ping", "id": 3})["result"], {})
        resp = mcp_server.handle_request(state, {"method": "nope", "id": 4})
        self.assertEqual(resp["error"]["code"], -32601)

    def test_get_findings_before_scan(self):
        self.assertEqual(mcp_server.call_tool(mcp_server.MCPState(), "get_findings", {}),
                         {"error": "no scan yet in this session"})

    def test_unknown_tool(self):
        self.assertEqual(mcp_server.call_tool(mcp_server.MCPState(), "bogus", {}),
                         {"error": "unknown tool bogus"})

    def test_scan_explain_fix_retest_flow(self):
        state = mcp_server.MCPState()
        scan = mcp_server.call_tool(state, "scan_target", {"url": self.weak, "passive": True})
        self.assertLess(scan["score"], 100)
        self.assertTrue(scan["findings"])
        self.assertIn("evidenceCompleteness", scan)
        got = mcp_server.call_tool(state, "get_findings", {})
        self.assertEqual(got["score"], scan["score"])
        explained = mcp_server.call_tool(state, "explain_finding",
                                         {"title": "Content-Security-Policy"})
        self.assertEqual(explained["source"], "fallback")
        self.assertIn("Missing Content-Security-Policy header", explained["explanation"])
        fixed = mcp_server.call_tool(state, "generate_fix",
                                     {"title": "Content-Security-Policy"})
        self.assertIn("Content-Security-Policy", fixed["fix"])
        self.assertIn("## Missing Content-Security-Policy header", fixed["ticket"])
        retest = mcp_server.call_tool(state, "retest", {"target": self.fixed})
        self.assertEqual(retest["still_open"], [])
        self.assertTrue(retest["resolved"])

    def test_explain_missing_finding(self):
        state = mcp_server.MCPState()
        state.result = {"findings": [F()]}
        self.assertEqual(mcp_server.call_tool(state, "explain_finding", {"title": "nope"}),
                         {"error": "finding not found"})

    def test_tools_call_wraps_payload_and_errors(self):
        state = mcp_server.MCPState()
        resp = mcp_server.handle_request(state, {
            "method": "tools/call", "id": 9,
            "params": {"name": "get_findings", "arguments": {}}})
        self.assertTrue(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertIn("error", payload)


# ---------------------------------------------------------------------------
# CLI: new v10 flags
# ---------------------------------------------------------------------------

class CliSafetyFlagsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.weak_server, cls.weak = serve_handler(WeakHandler)
        cls.fixed_server, cls.fixed = serve_handler(FixedHandler)
        cls.stub_server, cls.stub = serve_stub()

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.weak_server, cls.fixed_server, cls.stub_server):
            srv.shutdown(); srv.server_close()

    def setUp(self):
        StubHandler.routes = {}
        StubHandler.hits = []
        StubHandler.dynamic = None

    def run_cli(self, argv):
        tmp = tempfile.mkdtemp(prefix="aegisops-cli2-")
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

    def test_safe_flag_is_passive(self):
        code, out, _ = self.run_cli([self.weak, "--safe"])
        self.assertEqual(code, 0)
        checks = {f["check"] for f in json.load(open(out))["findings"]}
        self.assertNotIn("ssrf", checks)

    def test_deep_flag_loopback_runs_full(self):
        # v14: --deep requires an authorization context (test owns fixture).
        authz = os.path.join(tempfile.mkdtemp(prefix="aegisops-authz-"), "ctx.json")
        with open(authz, "w") as fh:
            json.dump(context_for_targets([self.weak], "test-fixture").to_dict(), fh)
        code, out, _ = self.run_cli([self.weak, "--deep", "--authz-file", authz])
        self.assertEqual(code, 0)
        checks = {f["check"] for f in json.load(open(out))["findings"]}
        self.assertIn("ssrf", checks)

    def test_scope_refusal_exit_3(self):
        code, _out, stdout = self.run_cli([self.weak, "--scope", "other.example"])
        self.assertEqual(code, 3)
        self.assertIn("REFUSED: out-of-scope target(s) refused", stdout)

    def test_require_ownership_refusal_exit_3(self):
        code, _out, stdout = self.run_cli(
            [self.stub, "--deep", "--require-ownership", "--ownership-token", "aegisops-verify=0123456789abcdef0123456789abcdef"])
        self.assertEqual(code, 3)
        self.assertIn("ownership not verified", stdout)

    def test_audit_log_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            code, _out, _ = self.run_cli([self.weak, "--passive", "--audit-log", path])
            self.assertEqual(code, 0)
            ok, entries, _ = safety.verify_audit_log(path)
            self.assertTrue(ok)
            self.assertEqual(entries[0]["type"], "run_start")

    def test_kill_file_flag_halts(self):
        with tempfile.TemporaryDirectory() as tmp:
            kill_file = os.path.join(tmp, "STOP")
            open(kill_file, "w").write("stop")
            code, out, _ = self.run_cli([self.weak, "--kill-file", kill_file])
            self.assertEqual(code, 0)
            result = json.load(open(out))
            self.assertTrue(result["halted"])
            self.assertEqual(result["findings"], [])

    def test_jira_out_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _out, stdout = self.run_cli(
                [self.weak, "--passive", "--jira-out", tmp, "--jira-project", "APPSEC"])
            self.assertEqual(code, 0)
            self.assertIn("Jira issue payloads", stdout)
            files = sorted(os.listdir(tmp))
            self.assertTrue(files)
            payload = json.load(open(os.path.join(tmp, files[0])))
            self.assertEqual(jira.validate_jira_payload(payload), [])
            self.assertEqual(payload["fields"]["project"], {"key": "APPSEC"})

    def test_compliance_out_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _out, stdout = self.run_cli(
                [self.weak, "--passive", "--compliance-out", tmp])
            self.assertEqual(code, 0)
            self.assertIn("Wrote compliance report:", stdout)
            self.assertEqual(len(os.listdir(tmp)), 2)

    def test_auth_file_save_and_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            keyfile = os.path.join(tmp, "key.bin")
            auth_file = os.path.join(tmp, "creds.json")
            safety.create_keyfile(keyfile)
            code, _out, stdout = self.run_cli(
                [self.weak, "--passive", "--auth-user", "alice", "--auth-pass", "wonderland",
                 "--save-auth-file", auth_file, "--auth-keyfile", keyfile])
            self.assertEqual(code, 0)
            self.assertIn("Saved encrypted auth profile", stdout)
            self.assertNotIn("wonderland", open(auth_file).read())
            # Load it back: auth pack runs against the weak target.
            authz = os.path.join(tmp, "ctx.json")
            with open(authz, "w") as fh:
                json.dump(context_for_targets([self.weak], "test-fixture").to_dict(), fh)
            code, out, _ = self.run_cli(
                [self.weak, "--deep", "--authz-file", authz,
                 "--auth-file", auth_file, "--auth-keyfile", keyfile])
            self.assertEqual(code, 0)
            checks = {f["check"] for f in json.load(open(out))["findings"]}
            self.assertIn("auth-session", checks)

    def test_rate_limit_flag(self):
        code, _out, _ = self.run_cli([self.weak, "--passive", "--rate-limit", "500"])
        self.assertEqual(code, 0)
        self.assertIsNone(tools._RATE_LIMITER)



class EmptyTokenOwnershipRefusalTests(unittest.TestCase):
    """Regression: "" is a substring of every body, so an empty token
    passed the well-known gate against any host answering 200 on every
    path (SPA catch-alls). Ownership must refuse empty/short tokens."""

    def test_empty_token_refused_on_catchall_200(self):
        catchall = lambda u: (200, "<html>spa shell</html>")
        self.assertFalse(safety.verify_ownership_wellknown(
            "http://x.example", "", fetcher=catchall))
        ok, method = safety.verify_ownership(
            "http://x.example", "", resolver=lambda h: [],
            fetcher=catchall)
        self.assertEqual((ok, method), (False, ""))

    def test_whitespace_and_short_tokens_refused(self):
        catchall = lambda u: (200, "anything at all")
        for bad in ("   ", "tok", "aegisops-verify=abc", None):
            self.assertFalse(safety.verify_ownership_wellknown(
                "http://x.example", bad, fetcher=catchall))
            self.assertFalse(safety.verify_ownership_dns(
                "x.example", bad, resolver=lambda h: [bad] if bad else []))

    def test_generated_token_still_verifies(self):
        token = safety.generate_verification_token()
        self.assertTrue(safety.verify_ownership_wellknown(
            "http://x.example", token, fetcher=lambda u: (200, token)))

if __name__ == "__main__":
    unittest.main()
