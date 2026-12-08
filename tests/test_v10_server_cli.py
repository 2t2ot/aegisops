"""AegisOps v10 tests: SaaS TenantStore isolation, the HTTP API surface,
scheduled runs, and the CLI contract (formats, --fail-on exit codes,
passive mode, artifacts/evidence dirs, record/replay, auth flags).
"""
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import server as server_mod
from aegisops import tools
from aegisops.agent import main
from aegisops.authz import context_for_targets
from aegisops.evidence import verify_manifest
from aegisops.sarif import validate_sarif
from demo.fixed_target_server import FixedHandler
from demo.target_server import WeakHandler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _param(cls, cases, make):
    for name, case in cases:
        setattr(cls, f"test_{name}", make(case))
    return cls


def serve_ephemeral(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def fake_result(score=42):
    return {"score": score,
            "findings": [{"severity": "high"}, {"severity": "high"},
                         {"severity": "low"}],
            "trace": [], "actions": []}


# ---------------------------------------------------------------------------
# TenantStore
# ---------------------------------------------------------------------------

class TenantStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = server_mod.TenantStore(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_create_tenant_id_and_key_shape(self):
        tenant_id, api_key = self.store.create_tenant("Acme")
        self.assertTrue(tenant_id.startswith("t_"))
        self.assertTrue(api_key.startswith("ak_"))
        self.assertEqual(len(api_key), 3 + 32)

    def test_api_key_stored_only_as_hash(self):
        _tid, api_key = self.store.create_tenant("Acme")
        raw = open(os.path.join(self.tmp.name, "tenants.json")).read()
        self.assertNotIn(api_key, raw)
        self.assertIn(hashlib.sha256(api_key.encode()).hexdigest(), raw)

    def test_hash_key_helper(self):
        self.assertEqual(server_mod._hash_key("ak_x"),
                         hashlib.sha256(b"ak_x").hexdigest())

    def test_tenant_for_key_roundtrip(self):
        tenant_id, api_key = self.store.create_tenant("Acme")
        self.assertEqual(self.store.tenant_for_key(api_key), tenant_id)

    def test_tenant_for_key_rejects_wrong_and_empty(self):
        self.store.create_tenant("Acme")
        self.assertIsNone(self.store.tenant_for_key("ak_wrong"))
        self.assertIsNone(self.store.tenant_for_key(""))
        self.assertIsNone(self.store.tenant_for_key(None))

    def test_keys_are_tenant_specific(self):
        tid_a, key_a = self.store.create_tenant("A")
        tid_b, key_b = self.store.create_tenant("B")
        self.assertNotEqual(tid_a, tid_b)
        self.assertEqual(self.store.tenant_for_key(key_a), tid_a)
        self.assertEqual(self.store.tenant_for_key(key_b), tid_b)

    def test_tenant_info_excludes_hash(self):
        tenant_id, _key = self.store.create_tenant("Acme")
        info = self.store.tenant_info(tenant_id)
        self.assertEqual(info["name"], "Acme")
        self.assertEqual(info["tenant_id"], tenant_id)
        self.assertNotIn("key_hash", info)
        self.assertIsNone(self.store.tenant_info("t_missing"))

    def test_save_run_summary_counts(self):
        tenant_id, _ = self.store.create_tenant("Acme")
        summary = self.store.save_run(tenant_id, fake_result(), ["http://x.example"])
        self.assertTrue(summary["run_id"].startswith("run_"))
        self.assertEqual(summary["score"], 42)
        self.assertEqual(summary["finding_count"], 3)
        self.assertEqual(summary["counts"], {"high": 2, "low": 1})
        self.assertEqual(summary["targets"], ["http://x.example"])

    def test_list_and_get_run(self):
        tenant_id, _ = self.store.create_tenant("Acme")
        s1 = self.store.save_run(tenant_id, fake_result(10), ["http://a.example"])
        s2 = self.store.save_run(tenant_id, fake_result(20), ["http://b.example"])
        self.assertEqual([r["run_id"] for r in self.store.list_runs(tenant_id)],
                         [s1["run_id"], s2["run_id"]])
        run = self.store.get_run(tenant_id, s1["run_id"])
        self.assertEqual(run["summary"]["score"], 10)
        self.assertEqual(run["result"]["score"], 10)
        self.assertIsNone(self.store.get_run(tenant_id, "run_missing"))

    def test_cross_tenant_run_isolation(self):
        tid_a, _ = self.store.create_tenant("A")
        tid_b, _ = self.store.create_tenant("B")
        summary = self.store.save_run(tid_a, fake_result(), ["http://a.example"])
        self.assertIsNone(self.store.get_run(tid_b, summary["run_id"]))
        self.assertEqual(self.store.list_runs(tid_b), [])
        self.assertEqual(self.store.history(tid_b), [])

    def test_history_projection(self):
        tenant_id, _ = self.store.create_tenant("Acme")
        self.store.save_run(tenant_id, fake_result(77), ["http://a.example"])
        history = self.store.history(tenant_id)
        self.assertEqual(len(history), 1)
        self.assertEqual(set(history[0]), {"time", "targets", "score", "finding_count"})
        self.assertEqual(history[0]["score"], 77)

    def test_persistence_across_reload(self):
        tenant_id, api_key = self.store.create_tenant("Acme")
        self.store.add_schedule(tenant_id, "http://a.example", 3600)
        reloaded = server_mod.TenantStore(self.tmp.name)
        self.assertEqual(reloaded.tenant_for_key(api_key), tenant_id)
        self.assertEqual(len(reloaded.list_schedules(tenant_id)), 1)

    def test_corrupt_store_file_falls_back_empty(self):
        tenant_id, _ = self.store.create_tenant("Acme")
        with open(os.path.join(self.tmp.name, "tenants.json"), "w") as fh:
            fh.write("{corrupt")
        reloaded = server_mod.TenantStore(self.tmp.name)
        self.assertIsNone(reloaded.tenant_info(tenant_id))
        new_id, _ = reloaded.create_tenant("Fresh")
        self.assertTrue(new_id.startswith("t_"))

    def test_save_run_empty_findings(self):
        tenant_id, _ = self.store.create_tenant("Acme")
        summary = self.store.save_run(tenant_id, {"score": 100, "findings": []}, [])
        self.assertEqual(summary["counts"], {})
        self.assertEqual(summary["finding_count"], 0)

    def test_bug_get_run_path_traversal_escapes_tenant_dir(self):
        # BUG: TenantStore.get_run joins the caller-supplied run_id into a
        # filesystem path without sanitization, so "../../tenants" reads
        # the tenants.json store file (all tenants' key hashes) instead of
        # returning None. Correct: run ids are validated/sanitized and
        # any id escaping the tenant run directory returns None.
        tenant_id, _ = self.store.create_tenant("Acme")
        # A saved run creates runs/<tenant>/, which is what makes the
        # ".." components resolvable by the OS.
        self.store.save_run(tenant_id, fake_result(), ["http://a.example"])
        self.assertIsNone(self.store.get_run(tenant_id, "../../tenants"))


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = server_mod.TenantStore(self.tmp.name)
        self.tenant_id, _ = self.store.create_tenant("Acme")

    def tearDown(self):
        self.tmp.cleanup()

    def test_add_schedule_fields(self):
        schedule = self.store.add_schedule(self.tenant_id, "http://a.example", "3600", passive=1)
        self.assertTrue(schedule["schedule_id"].startswith("sch_"))
        self.assertEqual(schedule["interval_seconds"], 3600)
        self.assertIs(schedule["passive"], True)
        self.assertEqual(schedule["last_run"], 0)

    def test_list_schedules_is_copy(self):
        self.store.add_schedule(self.tenant_id, "http://a.example", 60)
        listed = self.store.list_schedules(self.tenant_id)
        listed.append({"schedule_id": "sch_fake"})
        self.assertEqual(len(self.store.list_schedules(self.tenant_id)), 1)
        self.assertEqual(self.store.list_schedules("t_missing"), [])

    def test_delete_schedule(self):
        schedule = self.store.add_schedule(self.tenant_id, "http://a.example", 60)
        self.assertTrue(self.store.delete_schedule(self.tenant_id, schedule["schedule_id"]))
        self.assertEqual(self.store.list_schedules(self.tenant_id), [])
        self.assertFalse(self.store.delete_schedule(self.tenant_id, schedule["schedule_id"]))

    def test_delete_other_tenants_schedule_refused(self):
        other_id, _ = self.store.create_tenant("Other")
        schedule = self.store.add_schedule(self.tenant_id, "http://a.example", 60)
        self.assertFalse(self.store.delete_schedule(other_id, schedule["schedule_id"]))
        self.assertEqual(len(self.store.list_schedules(self.tenant_id)), 1)

    def test_new_schedule_is_due_immediately(self):
        schedule = self.store.add_schedule(self.tenant_id, "http://a.example", 3600)
        due = self.store.due_schedules(now=10_000)
        self.assertEqual([(t, s["schedule_id"]) for t, s in due],
                         [(self.tenant_id, schedule["schedule_id"])])

    def test_not_due_before_interval_due_at_boundary(self):
        schedule = self.store.add_schedule(self.tenant_id, "http://a.example", 100)
        self.store.mark_schedule_run(self.tenant_id, schedule["schedule_id"], when=1000)
        self.assertEqual(self.store.due_schedules(now=1099), [])
        self.assertEqual(len(self.store.due_schedules(now=1100)), 1)

    def test_mark_schedule_run_persists(self):
        schedule = self.store.add_schedule(self.tenant_id, "http://a.example", 100)
        self.store.mark_schedule_run(self.tenant_id, schedule["schedule_id"], when=1234)
        reloaded = server_mod.TenantStore(self.tmp.name)
        self.assertEqual(reloaded.list_schedules(self.tenant_id)[0]["last_run"], 1234)


class RunScheduledOnceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = server_mod.TenantStore(self.tmp.name)
        self.tenant_id, _ = self.store.create_tenant("Acme")

    def tearDown(self):
        self.tmp.cleanup()

    def test_executes_due_schedule_and_marks_run(self):
        schedule = self.store.add_schedule(self.tenant_id, "http://a.example", 60, passive=True)
        captured = {}

        class FakeAgent:
            def __init__(self, targets, log=None, passive=False):
                captured["targets"] = targets
                captured["passive"] = passive

            def run(self):
                return fake_result(55)

        with mock.patch.object(server_mod, "AegisAgent", FakeAgent):
            executed = server_mod.run_scheduled_once(self.store)
        self.assertEqual(len(executed), 1)
        self.assertEqual(executed[0]["tenant_id"], self.tenant_id)
        self.assertEqual(executed[0]["score"], 55)
        self.assertEqual(captured, {"targets": ["http://a.example"], "passive": True})
        self.assertEqual(len(self.store.list_runs(self.tenant_id)), 1)
        self.assertGreater(self.store.list_schedules(self.tenant_id)[0]["last_run"], 0)
        self.assertEqual(schedule["schedule_id"],
                         self.store.list_schedules(self.tenant_id)[0]["schedule_id"])

    def test_nothing_due_executes_nothing(self):
        schedule = self.store.add_schedule(self.tenant_id, "http://a.example", 10_000)
        self.store.mark_schedule_run(self.tenant_id, schedule["schedule_id"])
        with mock.patch.object(server_mod, "AegisAgent",
                               side_effect=AssertionError("must not run")):
            self.assertEqual(server_mod.run_scheduled_once(self.store), [])


# ---------------------------------------------------------------------------
# HTTP API
# ---------------------------------------------------------------------------

class HttpApiTests(unittest.TestCase):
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
        cls.weak_server, cls.weak = serve_ephemeral(WeakHandler)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close()
        cls.weak_server.shutdown(); cls.weak_server.server_close()
        server_mod.STORE = cls._old_store
        cls.tmp.cleanup()

    def call(self, method, path, body=None, key=None):
        req = urllib.request.Request(self.base + path, method=method)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        if key:
            req.add_header("X-Api-Key", key)
        try:
            with urllib.request.urlopen(req, data=data, timeout=10) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def make_tenant(self, name="Acme"):
        status, body = self.call("POST", "/api/tenants", {"name": name})
        self.assertEqual(status, 201)
        return json.loads(body)

    def test_landing_page(self):
        status, body = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("AegisOps — Live Web Posture Agent", body)
        for price in ("$29", "$79", "$199"):
            self.assertIn(price, body)

    def test_create_tenant_response(self):
        data = self.make_tenant()
        self.assertTrue(data["tenant_id"].startswith("t_"))
        self.assertTrue(data["api_key"].startswith("ak_"))
        self.assertIn("shown once", data["note"])

    def test_create_tenant_default_and_truncated_name(self):
        status, body = self.call("POST", "/api/tenants", {})
        tenant_id = json.loads(body)["tenant_id"]
        self.assertEqual(self.store.tenant_info(tenant_id)["name"], "workspace")
        status, body = self.call("POST", "/api/tenants", {"name": "x" * 200})
        tenant_id = json.loads(body)["tenant_id"]
        self.assertEqual(len(self.store.tenant_info(tenant_id)["name"]), 80)

    def test_auth_required(self):
        for method, path in (("GET", "/api/tenants/me"), ("GET", "/api/runs"),
                             ("GET", "/api/history"), ("GET", "/api/schedules"),
                             ("POST", "/api/run"), ("POST", "/api/schedules"),
                             ("DELETE", "/api/schedules/sch_x")):
            status, body = self.call(method, path, {} if method == "POST" else None)
            self.assertEqual(status, 401, (method, path))
            self.assertIn("X-Api-Key", body)

    def test_bad_key_rejected(self):
        status, _ = self.call("GET", "/api/tenants/me", key="ak_nope")
        self.assertEqual(status, 401)

    def test_me_and_empty_collections(self):
        tenant = self.make_tenant("MeCo")
        status, body = self.call("GET", "/api/tenants/me", key=tenant["api_key"])
        self.assertEqual(json.loads(body)["name"], "MeCo")
        self.assertEqual(json.loads(self.call("GET", "/api/runs", key=tenant["api_key"])[1]),
                         {"runs": []})
        self.assertEqual(json.loads(self.call("GET", "/api/history", key=tenant["api_key"])[1]),
                         {"history": []})
        self.assertEqual(json.loads(self.call("GET", "/api/schedules", key=tenant["api_key"])[1]),
                         {"schedules": []})

    def test_run_requires_http_url(self):
        tenant = self.make_tenant()
        for payload in ({}, {"url": ""}, {"url": "ftp://x.example"}):
            status, body = self.call("POST", "/api/run", payload, key=tenant["api_key"])
            self.assertEqual(status, 400)
            self.assertIn("url required", body)

    def test_run_lifecycle_and_isolation(self):
        tenant = self.make_tenant("Runner")
        status, body = self.call("POST", "/api/run",
                                 {"url": self.weak, "passive": True}, key=tenant["api_key"])
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(data["run_id"].startswith("run_"))
        self.assertLess(data["score"], 100)
        self.assertTrue(data["findings"])
        self.assertTrue(data["trace"])
        # Listed + fetchable by the owner...
        runs = json.loads(self.call("GET", "/api/runs", key=tenant["api_key"])[1])["runs"]
        self.assertEqual([r["run_id"] for r in runs], [data["run_id"]])
        status, body = self.call("GET", f"/api/runs/{data['run_id']}", key=tenant["api_key"])
        self.assertEqual(json.loads(body)["summary"]["score"], data["score"])
        history = json.loads(self.call("GET", "/api/history", key=tenant["api_key"])[1])["history"]
        self.assertEqual(history[0]["finding_count"], len(data["findings"]))
        # ...and invisible to another tenant (404, not 403: no existence leak).
        other = self.make_tenant("Other")
        status, _ = self.call("GET", f"/api/runs/{data['run_id']}", key=other["api_key"])
        self.assertEqual(status, 404)

    def test_missing_run_404(self):
        tenant = self.make_tenant()
        status, body = self.call("GET", "/api/runs/run_nope", key=tenant["api_key"])
        self.assertEqual(status, 404)
        self.assertIn("run not found in this workspace", body)

    def test_schedule_lifecycle(self):
        tenant = self.make_tenant()
        status, body = self.call("POST", "/api/schedules",
                                 {"url": "http://a.example", "interval_seconds": 3600},
                                 key=tenant["api_key"])
        self.assertEqual(status, 201)
        schedule = json.loads(body)
        listed = json.loads(self.call("GET", "/api/schedules", key=tenant["api_key"])[1])
        self.assertEqual([s["schedule_id"] for s in listed["schedules"]],
                         [schedule["schedule_id"]])
        status, body = self.call("DELETE", f"/api/schedules/{schedule['schedule_id']}",
                                 key=tenant["api_key"])
        self.assertEqual((status, json.loads(body)), (200, {"deleted": True}))
        status, body = self.call("DELETE", f"/api/schedules/{schedule['schedule_id']}",
                                 key=tenant["api_key"])
        self.assertEqual((status, json.loads(body)), (404, {"deleted": False}))

    def test_unknown_paths_404(self):
        tenant = self.make_tenant()
        self.assertEqual(self.call("GET", "/api/nope", key=tenant["api_key"])[0], 404)
        self.assertEqual(self.call("POST", "/api/nope", {}, key=tenant["api_key"])[0], 404)
        self.assertEqual(self.call("DELETE", "/api/nope", key=tenant["api_key"])[0], 404)


# ---------------------------------------------------------------------------
# CLI contract
# ---------------------------------------------------------------------------

class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.weak_server, cls.weak = serve_ephemeral(WeakHandler)
        cls.fixed_server, cls.fixed = serve_ephemeral(FixedHandler)

    @classmethod
    def tearDownClass(cls):
        cls.weak_server.shutdown(); cls.weak_server.server_close()
        cls.fixed_server.shutdown(); cls.fixed_server.server_close()

    def run_cli(self, argv, out_name="report.json"):
        tmp = tempfile.mkdtemp(prefix="aegisops-cli-")
        out = os.path.join(tmp, out_name)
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

    def test_no_targets_usage_exit_2(self):
        code, _out, stdout = self.run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("usage: python -m aegisops.agent", stdout)

    def test_unknown_flag_only_exit_2(self):
        code, _out, _stdout = self.run_cli(["--bogus"])
        self.assertEqual(code, 2)

    def test_default_json_report(self):
        code, out, stdout = self.run_cli([self.weak, "--passive"])
        self.assertEqual(code, 0)
        self.assertIn("Report written to", stdout)
        result = json.load(open(out))
        self.assertLess(result["score"], 100)
        self.assertIn("Missing Content-Security-Policy header",
                      {f["title"] for f in result["findings"]})

    def test_format_markdown(self):
        code, out, _ = self.run_cli([self.weak, "--passive", "--format", "md"], "r.md")
        self.assertEqual(code, 0)
        self.assertTrue(open(out).read().startswith("# AegisOps Security Posture Report"))

    def test_format_html(self):
        code, out, _ = self.run_cli([self.weak, "--passive", "--format", "html"], "r.html")
        self.assertEqual(code, 0)
        self.assertTrue(open(out).read().startswith("<!doctype html>"))

    def test_format_sarif_validates(self):
        code, out, _ = self.run_cli([self.weak, "--passive", "--format", "sarif"], "r.sarif.json")
        self.assertEqual(code, 0)
        self.assertEqual(validate_sarif(json.load(open(out))), [])

    def test_unknown_format_falls_back_to_json(self):
        code, out, _ = self.run_cli([self.fixed, "--passive", "--format", "yaml"])
        self.assertEqual(code, 0)
        self.assertEqual(json.load(open(out))["score"], 100)

    def test_passive_excludes_intrusive_checks(self):
        _code, out, _ = self.run_cli([self.weak, "--passive"])
        checks = {f["check"] for f in json.load(open(out))["findings"]}
        self.assertTrue(checks <= {"security-headers", "info-leak", "cookies",
                                   "cache", "security-txt", "tls"})
        self.assertNotIn("ssrf", checks)

    def test_artifacts_dir_written(self):
        tmp = tempfile.mkdtemp(prefix="aegisops-art-")
        code, _out, stdout = self.run_cli(
            [self.weak, "--passive", "--artifacts-dir", tmp])
        self.assertEqual(code, 0)
        self.assertIn("remediation files", stdout)
        for name in ("aegisops-nginx-hardening.conf", "aegisops-hardening.patch",
                     "security.txt", "aegisops-fix-plan.md"):
            self.assertTrue(os.path.isfile(os.path.join(tmp, name)), name)

    def test_evidence_dir_manifest_verifies(self):
        tmp = tempfile.mkdtemp(prefix="aegisops-ev-")
        code, _out, stdout = self.run_cli(
            [self.weak, "--passive", "--evidence-dir", tmp])
        self.assertEqual(code, 0)
        self.assertIn("evidence bundles", stdout)
        doc = json.load(open(os.path.join(tmp, "manifest.json")))
        ok, errors = verify_manifest(doc["manifest"], doc["bundles"])
        self.assertTrue(ok, errors)
        self.assertGreater(doc["manifest"]["count"], 0)
        self.assertTrue(any(n.endswith(".http") for n in os.listdir(tmp)))

    def test_targets_file_skips_comments(self):
        tmp = tempfile.mkdtemp(prefix="aegisops-targets-")
        path = os.path.join(tmp, "targets.txt")
        with open(path, "w") as fh:
            fh.write(f"# estate\n\n{self.fixed}\nnot-a-url\n")
        code, out, _ = self.run_cli(["--targets", path, "--passive"])
        self.assertEqual(code, 0)
        self.assertEqual(json.load(open(out))["score"], 100)

    def test_parallel_flag_same_score(self):
        _c1, out1, _ = self.run_cli([self.weak, "--parallel", "1"])
        _c2, out2, _ = self.run_cli([self.weak, "--parallel", "4"])
        self.assertEqual(json.load(open(out1))["score"], json.load(open(out2))["score"])

    def test_plugins_flag_loads_example(self):
        _code, out, stdout = self.run_cli(
            [self.weak, "--passive", "--plugins", os.path.join(ROOT, "plugins")])
        self.assertIn("Loaded 1 plugin probe(s)", stdout)
        # Passive mode excludes plugins (frozen profile); full mode runs it.
        _code, out, _ = self.run_cli(
            [self.weak, "--plugins", os.path.join(ROOT, "plugins")])
        checks = {f["check"] for f in json.load(open(out))["findings"]}
        self.assertIn("server-banner", checks)

    def test_config_dir_flag_merges_config_findings(self):
        _code, out, stdout = self.run_cli(
            [self.fixed, "--passive", "--config-dir", os.path.join(ROOT, "demo", "configs")])
        self.assertIn("Config-as-code scan:", stdout)
        findings = json.load(open(out))["findings"]
        self.assertIn("config-dockerfile", {f["check"] for f in findings})

    def test_package_json_with_stubbed_osv(self):
        tmp = tempfile.mkdtemp(prefix="aegisops-pkg-")
        path = os.path.join(tmp, "package.json")
        with open(path, "w") as fh:
            json.dump({"dependencies": {"lodash": "4.17.20"}}, fh)
        osv = {"results": [{"vulns": [{"id": "GHSA-TEST-1", "summary": "stub vuln",
                                       "severity": [{"score": "9.8"}],
                                       "affected": [{"ranges": [{"events": [{"fixed": "4.17.21"}]}]}]}]}]}
        with mock.patch.object(tools, "_osv_querybatch", return_value=osv):
            code, out, _ = self.run_cli([self.fixed, "--passive", path])
        self.assertEqual(code, 0)
        findings = json.load(open(out))["findings"]
        deps = [f for f in findings if f["check"] == "dependencies"]
        self.assertEqual(len(deps), 1)
        self.assertEqual(deps[0]["severity"], "critical")
        self.assertIn("Upgrade lodash to 4.17.21", deps[0]["fix"])

    def test_requirements_with_stubbed_osv(self):
        tmp = tempfile.mkdtemp(prefix="aegisops-req-")
        path = os.path.join(tmp, "requirements.txt")
        with open(path, "w") as fh:
            fh.write("requests==2.19.0\n")
        osv = {"results": [{"vulns": [{"id": "PYSEC-TEST", "summary": "stub"}]}]}
        with mock.patch.object(tools, "_osv_querybatch", return_value=osv):
            _code, out, _ = self.run_cli([self.fixed, "--passive", path])
        deps = [f for f in json.load(open(out))["findings"] if f["check"] == "dependencies"]
        self.assertEqual(deps[0]["target"], "PyPI:requests@2.19.0")
        self.assertEqual(deps[0]["severity"], "high")  # default when no CVSS score

    def authz_file(self):
        # v14: deep CLI runs need an authorization context (test owns fixture).
        path = os.path.join(tempfile.mkdtemp(prefix="aegisops-authz-"), "ctx.json")
        with open(path, "w") as fh:
            json.dump(context_for_targets([self.weak, self.fixed], "test-fixture").to_dict(), fh)
        return path

    def test_auth_flags_enable_auth_pack(self):
        _code, out, _ = self.run_cli(
            [self.weak, "--deep", "--authz-file", self.authz_file(),
             "--auth-user", "alice", "--auth-pass", "wonderland",
             "--auth-other-user", "bob", "--auth-other-pass", "builder",
             "--victim-marker", "alice@example.com"])
        checks = {f["check"] for f in json.load(open(out))["findings"]}
        self.assertIn("auth-session", checks)
        self.assertIn("authz-boundary", checks)
        self.assertIn("auth-lockout", checks)

    def test_records_range_reaches_risk(self):
        _code, out, _ = self.run_cli(
            [self.weak, "--passive", "--records-low", "7", "--records-high", "70"])
        risk = json.load(open(out))["risk"]
        self.assertTrue(risk["paths"])
        self.assertEqual(risk["paths"][0]["records"], [7, 70])

    def test_record_then_replay_cli(self):
        tmp = tempfile.mkdtemp(prefix="aegisops-rec-")
        recording = os.path.join(tmp, "recording.json")
        code, _out, stdout = self.run_cli(
            [self.weak, "--passive", "--seed", "42", "--record", recording])
        self.assertEqual(code, 0)
        self.assertIn("Recording written to", stdout)
        code, _out, stdout = self.run_cli(["--replay", recording])
        self.assertEqual(code, 0)
        self.assertIn("hash match=True", stdout)
        self.assertIn("misses=0", stdout)


FAIL_ON_CASES = [
    ("weak_critical", "weak", "critical", 1),
    ("weak_high", "weak", "high", 1),
    ("weak_medium", "weak", "medium", 1),
    ("weak_low", "weak", "low", 1),
    ("weak_info", "weak", "info", 1),
    ("fixed_critical", "fixed", "critical", 0),
    ("fixed_low", "fixed", "low", 0),
    ("fixed_info", "fixed", "info", 0),
]


def _fail_on_make(case):
    _name, which, level, expected = case

    def test(self):
        target = self.weak if which == "weak" else self.fixed
        code, _out, stdout = self.run_cli(
            [target, "--deep", "--authz-file", self.authz_file(), "--fail-on", level])
        self.assertEqual(code, expected)
        if expected == 1:
            self.assertIn(f"FAIL: findings at or above '{level}' present", stdout)

    return test


_param(CliTests, [(c[0], c) for c in FAIL_ON_CASES], _fail_on_make)


if __name__ == "__main__":
    unittest.main()
