"""Round 6: state-verified write-class BOLA confirmation.

Status codes never confirm a write: snapshot -> owner control canary
(verified + restored) -> attacker canary -> owner re-read -> restore.
Sandbox-only; refused before any request against a live target.
Lab app is ours and seeded; this proves the pipeline, not recall.
"""
import json
import os
import unittest

from aegisops import idor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "demo", "express_idor_lab")


def _ctx(base="http://127.0.0.1:18787"):
    link = idor.ProjectLink(repo_path=LAB, staging_url=base)
    return idor.prove_ownership(link, allow_loopback_lab=True)


class FakePool:
    """Stateful in-memory object store with per-user ownership rules."""

    def __init__(self, enforce_ownership=False, lie_on_write=False):
        self.base = "http://127.0.0.1:18787"
        self.obj = {"id": 1001, "ownerId": 1, "item": "alice-canary-order"}
        self.enforce = enforce_ownership
        self.lie = lie_on_write  # 200 but state never changes
        self.calls = []

    def request(self, acct, method, path, body=None):
        self.calls.append((acct.username, method, path))
        if self.obj is None:
            return 404, {}, json.dumps({"error": "not found"})
        is_owner = acct.username == "alice"
        if method == "GET":
            if self.enforce and not is_owner:
                return 403, {}, "{}"
            return 200, {}, json.dumps(self.obj)
        if self.enforce and not is_owner:
            return 403, {}, json.dumps({"error": "forbidden"})
        if method in ("PUT", "PATCH"):
            if not self.lie:
                self.obj["item"] = (body or {}).get("item", self.obj["item"])
            return 200, {}, json.dumps(self.obj)
        if method == "DELETE":
            self.obj = None
            return 200, {}, json.dumps({"deleted": True})
        return 405, {}, "{}"


ALICE = idor.Account("alice", "x")
BOB = idor.Account("bob", "x")


class WriteBolaUnitTest(unittest.TestCase):
    def test_refused_without_sandbox_before_any_request(self):
        pool = FakePool()
        f = idor.confirm_write_idor(_ctx(), pool, "/api/orders/:id",
                                    ALICE, BOB, 1001, sandbox=False)
        self.assertEqual(f.state, "not-tested")
        self.assertIn("refused", f.evidence)
        self.assertEqual(pool.calls, [])  # zero requests sent

    def test_put_confirmed_by_state_and_restored(self):
        pool = FakePool()
        f = idor.confirm_write_idor(_ctx(), pool, "/api/orders/:id",
                                    ALICE, BOB, 1001, sandbox=True)
        self.assertEqual(f.state, "confirmed")
        self.assertIn("attack-canary", f.evidence)
        self.assertIn("restore", f.evidence)
        self.assertIn("verified", f.evidence)
        self.assertEqual(pool.obj["item"], "alice-canary-order")  # restored

    def test_put_clean_when_ownership_enforced(self):
        pool = FakePool(enforce_ownership=True)
        f = idor.confirm_write_idor(_ctx(), pool, "/api/orders/:id",
                                    ALICE, BOB, 1001, sandbox=True)
        self.assertEqual(f.state, "clean")
        self.assertEqual(pool.obj["item"], "alice-canary-order")

    def test_success_status_without_state_change_is_suspected(self):
        pool = FakePool(lie_on_write=True)
        # owner control also lies -> control fails -> not-tested, never guessed
        f = idor.confirm_write_idor(_ctx(), pool, "/api/orders/:id",
                                    ALICE, BOB, 1001, sandbox=True)
        self.assertEqual(f.state, "not-tested")
        self.assertIn("control write failed", f.evidence)

    def test_delete_confirmed_object_gone(self):
        pool = FakePool()
        f = idor.confirm_write_idor(_ctx(), pool, "/api/invoices/:id",
                                    ALICE, BOB, 2001, method="DELETE",
                                    sandbox=True)
        self.assertEqual(f.state, "confirmed")
        self.assertEqual(f.severity, "critical")
        self.assertIn("no restore possible", f.evidence)

    def test_delete_clean_when_enforced(self):
        pool = FakePool(enforce_ownership=True)
        f = idor.confirm_write_idor(_ctx(), pool, "/api/invoices/:id",
                                    ALICE, BOB, 2001, method="DELETE",
                                    sandbox=True)
        self.assertEqual(f.state, "clean")
        self.assertIsNotNone(pool.obj)

    def test_post_is_not_write_object_method(self):
        pool = FakePool()
        f = idor.confirm_write_idor(_ctx(), pool, "/api/orders/:id",
                                    ALICE, BOB, 1001, method="POST",
                                    sandbox=True)
        self.assertEqual(f.state, "not-tested")
        self.assertEqual(pool.calls, [])


class WriteBolaLabTest(unittest.TestCase):
    """Integration on the seeded lab (ours): weak write fires, clean
    write control stays silent, state restored after confirmation."""

    @classmethod
    def setUpClass(cls):
        if not os.path.isdir(os.path.join(LAB, "node_modules")):
            raise unittest.SkipTest(
                "lab express deps not installed (node_modules absent); "
                "unit tests cover the logic, lab run is local-only")
        cls.proc, cls.base = idor._run_app(LAB, 18791)
        cls.ctx = _ctx(cls.base)
        cls.pool = idor.AccountPool(cls.base)
        cls.alice = cls.pool.add("alice", "alice-lab-pw")
        cls.bob = cls.pool.add("bob", "bob-lab-pw")

    @classmethod
    def tearDownClass(cls):
        cls.proc.kill()

    def test_lab_put_orders_confirmed_and_restored(self):
        f = idor.confirm_write_idor(self.ctx, self.pool, "/api/orders/:id",
                                    self.alice, self.bob, 1001, sandbox=True)
        self.assertEqual(f.state, "confirmed", f.evidence)
        s, _h, b = self.pool.request(self.alice, "GET", "/api/orders/1001")
        self.assertEqual(s, 200)
        self.assertIn("alice-canary-order", b)

    def test_lab_put_notes_clean(self):
        f = idor.confirm_write_idor(self.ctx, self.pool, "/api/notes/:id",
                                    self.alice, self.bob, 3001, sandbox=True)
        self.assertEqual(f.state, "clean", f.evidence)

    def test_lab_delete_invoices_confirmed(self):
        f = idor.confirm_write_idor(self.ctx, self.pool, "/api/invoices/:id",
                                    self.alice, self.bob, 2001,
                                    method="DELETE", sandbox=True)
        self.assertEqual(f.state, "confirmed", f.evidence)

    def test_lab_write_routes_in_code_map(self):
        eps = {(e.method, e.path): e for e in idor.read_express_code(LAB)}
        self.assertFalse(eps[("PUT", "/api/orders/:id")].has_ownership_check)
        self.assertTrue(eps[("PUT", "/api/notes/:id")].has_ownership_check)
        self.assertIn(("DELETE", "/api/invoices/:id"), eps)


if __name__ == "__main__":
    unittest.main()


class WriteBolaSafetyTest(unittest.TestCase):
    """Claude round-6 safety closures, verified in code before applying."""

    def test_public_host_refused_even_with_sandbox_flag(self):
        pool = FakePool()
        pool.base = "https://staging.example.com"
        # ctx built for loopback; host check must still refuse pre-request
        # authorization gate raises before any request (stronger than
        # a not-tested finding); either way zero requests are sent
        from aegisops import safety
        with self.assertRaises(safety.ScopeError):
            idor.confirm_write_idor(_ctx(), pool, "/api/orders/:id",
                                    ALICE, BOB, 1001, sandbox=True)
        self.assertEqual(pool.calls, [])

    def test_unstable_snapshot_is_inconclusive(self):
        pool = FakePool()
        orig = pool.request
        reads = {"n": 0}

        def flaky(acct, method, path, body=None):
            if method == "GET":
                reads["n"] += 1
                if reads["n"] == 2:
                    pool.obj["item"] = "changed-by-cron"
            return orig(acct, method, path, body)

        pool.request = flaky
        f = idor.confirm_write_idor(_ctx(), pool, "/api/orders/:id",
                                    ALICE, BOB, 1001, sandbox=True)
        self.assertEqual(f.state, "not-tested")
        self.assertIn("unstable", f.evidence)

    def test_restore_failure_reports_dirty(self):
        pool = FakePool()
        orig = pool.request
        state = {"attacked": False}

        def failing_restore(acct, method, path, body=None):
            if method == "PUT" and acct.username == "bob":
                state["attacked"] = True
            if (method == "PUT" and acct.username == "alice"
                    and state["attacked"]):
                return 500, {}, "{}"  # restore fails
            return orig(acct, method, path, body)

        pool.request = failing_restore
        f = idor.confirm_write_idor(_ctx(), pool, "/api/orders/:id",
                                    ALICE, BOB, 1001, sandbox=True)
        self.assertEqual(f.state, "confirmed")
        self.assertIn("DIRTY", f.evidence)
        self.assertIn("do not retry blindly", f.evidence)
