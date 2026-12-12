"""Round 6 claims ledger: local rows really run, artifact rows carry
hashes and are never presented as re-run."""
import unittest

from aegisops import verify


class ClaimsLedgerTest(unittest.TestCase):
    def test_ledger_rows_have_scope_and_kind(self):
        for claim, scope, kind, target in verify.LEDGER:
            self.assertTrue(claim and scope and target)
            self.assertIn(kind, ("local", "artifact"))

    def test_losses_are_rows(self):
        blob = " ".join(c for c, _s, _k, _t in verify.LEDGER)
        self.assertIn("0 confirmed", blob)
        self.assertIn("not held out", blob)
        self.assertIn("not a rate", blob)

    def test_run_verify_ok_and_not_rerun_labeled(self):
        result = verify.run_verify()
        self.assertTrue(result["ok"])
        statuses = [r[0] for r in result["rows"]]
        self.assertIn("NOT-RERUN", statuses)
        self.assertNotIn("FAIL", statuses)
