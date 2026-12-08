"""v14 server reliability: scheduler structured logging + error
accounting, health endpoint, idempotency, per-tenant concurrency,
scan cancellation."""
import json
import os
import tempfile
import threading
import unittest
import urllib.request

from aegisops import server
from aegisops.agent import AegisAgent


class SchedulerLoggingTests(unittest.TestCase):
    def setUp(self):
        with server._SCHEDULER_LOCK:
            server._SCHEDULER_STATE.update(
                {"errors": 0, "last_error": None, "last_error_time": None})

    def test_scheduler_error_recorded_and_logged_structured(self):
        with self.assertLogs("aegisops.server", level="ERROR") as cm:
            server._record_scheduler_error(
                RuntimeError("boom"), schedule_id="sch_1", tenant_id="t_1")
        health = server.scheduler_health()
        self.assertEqual(health["errors"], 1)
        self.assertIn("boom", health["last_error"])
        record = json.loads(cm.output[0].split(":", 2)[-1])
        self.assertEqual(record["component"], "scheduler")
        self.assertEqual(record["schedule_id"], "sch_1")
        self.assertIn("error", record)
        self.assertIn("ts", record)

    def test_scheduler_loop_survives_and_counts_errors(self):
        stop = threading.Event()
        calls = []

        def flaky():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("first pass fails")
            stop.set()
            return []

        orig = server.run_scheduled_once
        server.run_scheduled_once = flaky
        try:
            server._scheduler_loop(stop, interval=0.01)
        finally:
            server.run_scheduled_once = orig
        self.assertGreaterEqual(len(calls), 2)
        self.assertEqual(server.scheduler_health()["errors"], 1)

    def test_one_bad_schedule_does_not_block_others(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = server.TenantStore(data_dir=tmp.name)
        tid, _key = store.create_tenant("acme")
        store.add_schedule(tid, "http://127.0.0.1:9/dead", 1, passive=True)
        good = store.add_schedule(tid, "http://127.0.0.1:9/also-dead", 1,
                                  passive=True)
        orig = server._execute_schedule

        def explode_on_first(store_, tenant_id, schedule):
            if schedule["url"].endswith("/dead"):
                raise RuntimeError("kaboom")
            return orig(store_, tenant_id, schedule)

        server._execute_schedule = explode_on_first
        try:
            executed = server.run_scheduled_once(store)
        finally:
            server._execute_schedule = orig
        self.assertEqual(len(executed), 2)
        errors = [e for e in executed if "error" in e]
        self.assertEqual(len(errors), 1)
        self.assertIn("kaboom", errors[0]["error"])
        self.assertEqual(server.scheduler_health()["errors"], 1)
        self.assertIsNotNone(good)


class ConcurrencyLimiterTests(unittest.TestCase):
    def test_limit_enforced_and_released(self):
        limiter = server.TenantRunLimiter(max_per_tenant=2)
        self.assertTrue(limiter.acquire("t_1"))
        self.assertTrue(limiter.acquire("t_1"))
        self.assertFalse(limiter.acquire("t_1"))
        self.assertTrue(limiter.acquire("t_2"))  # other tenant unaffected
        limiter.release("t_1")
        self.assertTrue(limiter.acquire("t_1"))
        self.assertEqual(limiter.active("t_1"), 2)


class CancellationTests(unittest.TestCase):
    def test_agent_honors_should_cancel_between_probes(self):
        agent = AegisAgent(["http://127.0.0.1:9"], log=lambda *_: None,
                           passive=True, should_cancel=lambda: True)
        result = agent.run()
        self.assertTrue(result["cancelled"])
        self.assertTrue(result["halted"])

    def test_agent_without_cancel_runs_normally(self):
        agent = AegisAgent(["http://127.0.0.1:9"], log=lambda *_: None,
                           passive=True)
        result = agent.run()
        self.assertFalse(result["cancelled"])

    def test_cancel_run_registry(self):
        event = server._register_active_run("run_test123", "t_1")
        try:
            self.assertFalse(server.cancel_run("run_test123", "t_other"))
            self.assertTrue(server.cancel_run("run_test123", "t_1"))
            self.assertTrue(event.is_set())
        finally:
            server._unregister_active_run("run_test123")
        self.assertFalse(server.cancel_run("run_test123", "t_1"))


class HttpReliabilityTests(unittest.TestCase):
    """End-to-end over a real local server instance."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.orig_store = server.STORE
        server.STORE = server.TenantStore(data_dir=cls.tmp.name)
        cls.httpd, cls.stop = server.serve(port=0, with_scheduler=False)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        # tenant + key (retry: the shared CI box can starve the
        # handler thread briefly under parallel load)
        last_err = None
        for _attempt in range(5):
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{cls.port}/api/tenants",
                    data=json.dumps({"name": "acme"}).encode(),
                    headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=30) as r:
                    cls.tenant = json.loads(r.read())
                break
            except Exception as e:  # noqa: BLE001 - setup retry
                last_err = e
        else:
            raise AssertionError(f"tenant setup failed: {last_err}")

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        server.STORE = cls.orig_store
        cls.tmp.cleanup()

    def _post(self, path, payload, headers=None):
        h = {"Content-Type": "application/json",
             "X-Api-Key": self.tenant["api_key"]}
        h.update(headers or {})
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(payload).encode(), headers=h, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_healthz_public_and_reports_scheduler_errors(self):
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/healthz", timeout=10) as r:
            body = json.loads(r.read())
        self.assertEqual(body["status"], "ok")
        self.assertIn("errors", body["scheduler"])
        self.assertIn("max_concurrent_per_tenant", body)

    def test_idempotent_run_replays_same_run_id(self):
        payload = {"url": "http://127.0.0.1:9", "mode": "safe"}
        s1, r1 = self._post("/api/run", payload,
                            {"Idempotency-Key": "v14-test-key-1"})
        self.assertEqual(s1, 200, r1)
        s2, r2 = self._post("/api/run", payload,
                            {"Idempotency-Key": "v14-test-key-1"})
        self.assertEqual(s2, 200, r2)
        self.assertEqual(r1["run_id"], r2["run_id"])
        self.assertTrue(r2.get("idempotent_replay"))
        # Only one run stored for the two calls.
        runs = server.STORE.list_runs(self.tenant["tenant_id"])
        self.assertEqual(len([r for r in runs if r["run_id"] == r1["run_id"]]), 1)

    def test_distinct_idempotency_keys_run_separately(self):
        payload = {"url": "http://127.0.0.1:9", "mode": "safe"}
        _s1, r1 = self._post("/api/run", payload,
                             {"Idempotency-Key": "v14-test-key-2"})
        _s2, r2 = self._post("/api/run", payload,
                             {"Idempotency-Key": "v14-test-key-3"})
        self.assertNotEqual(r1["run_id"], r2["run_id"])

    def test_concurrency_limit_returns_429(self):
        tenant_id = self.tenant["tenant_id"]
        # Saturate the tenant's slots directly, then call the API.
        acquired = [server.RUN_LIMITER.acquire(tenant_id)
                    for _ in range(server.RUN_LIMITER.max_per_tenant)]
        try:
            status, body = self._post(
                "/api/run", {"url": "http://127.0.0.1:9", "mode": "safe"})
            self.assertEqual(status, 429)
            self.assertIn("concurrency limit", body["error"])
        finally:
            for _ in acquired:
                server.RUN_LIMITER.release(tenant_id)

    def test_cancel_unknown_run_404(self):
        status, body = self._post("/api/runs/run_nope/cancel", {})
        self.assertEqual(status, 404)

    def test_run_findings_carry_lifecycle_fields(self):
        _s, r = self._post("/api/run", {"url": "http://127.0.0.1:9",
                                        "mode": "safe"},
                           {"Idempotency-Key": "v14-test-key-lifecycle"})
        for f in r["findings"]:
            self.assertIn("fingerprint", f)
            self.assertIn("confidence", f)
            self.assertIn("verification_state", f)
        lifecycle_file = os.path.join(
            self.tmp.name, "runs", self.tenant["tenant_id"],
            "finding-lifecycle.json")
        self.assertTrue(os.path.isfile(lifecycle_file))


if __name__ == "__main__":
    unittest.main()
