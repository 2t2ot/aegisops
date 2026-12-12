"""Round 5 ship rule: role restriction demotes ONLY when plainly
singleton/privileged (admin/internal). User-level role + object-ID
stays a visible candidate -- a role check is not ownership evidence,
and intra-role BOLA is the bug class this tool exists to find."""
import os
import tempfile
import unittest

from aegisops import idor


def only(code):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "app.js"), "w") as f:
            f.write(code)
        eps = [e for e in idor.read_express_code(d)
               if e.is_object_endpoint]
    assert len(eps) == 1, eps
    return eps[0]


def route(mw):
    return ("router.get('/orders/:id', requireAuth, %s, "
            "async (req, res) => { const o = await "
            "Order.findById(req.params.id); res.json(o); });" % mw)


class PrivilegedRoleDemotes(unittest.TestCase):
    def test_admin_array_demoted(self):
        e = only(route("roleAuthorization(['admin'])"))
        self.assertTrue(e.role_privileged)
        self.assertEqual(e.suppressed_reason, "privileged-role-restricted")

    def test_is_admin_name_demoted(self):
        e = only(route("AuthService.isAdmin()"))
        self.assertEqual(e.suppressed_reason, "privileged-role-restricted")

    def test_internal_role_demoted(self):
        e = only(route("requireRole('internal')"))
        self.assertEqual(e.suppressed_reason, "privileged-role-restricted")


class UserLevelRoleStaysCandidate(unittest.TestCase):
    def test_user_role_stays(self):
        e = only(route("requireRole('user')"))
        self.assertTrue(e.role_restricted)
        self.assertFalse(e.role_privileged)
        self.assertEqual(e.suppressed_reason, "")
        self.assertIn("not trusted", e.suppression_conflict)
        self.assertIn("intra-role", e.suppression_conflict)

    def test_company_role_stays(self):
        e = only(route("requireRole('company')"))
        self.assertEqual(e.suppressed_reason, "")

    def test_mixed_company_admin_stays(self):
        # 'company' accounts can reach it: not privileged-only.
        e = only(route("requireRole('company', 'admin')"))
        self.assertEqual(e.suppressed_reason, "")

    def test_unknown_roles_stay(self):
        e = only(route("authorize()"))
        self.assertEqual(e.suppressed_reason, "")

    def test_ownership_check_still_demotes_user_role(self):
        e = only("""
router.get('/orders/:id', requireAuth, requireRole('user'),
  async (req, res) => {
    const o = await Order.findById(req.params.id);
    if (o.ownerId !== req.user.id) return res.status(403).json({});
    res.json(o);
  });
""")
        self.assertEqual(e.suppressed_reason,
                         "ownership-check-in-handler")

    def test_static_report_counts_user_role_as_candidate(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.js"), "w") as f:
                f.write(route("requireRole('user')"))
            report = idor.static_report(d)
        self.assertEqual(report["counts"]["candidates"], 1)
        self.assertEqual(report["counts"]["suppressed"], 0)


if __name__ == "__main__":
    unittest.main()


class AuthNameBlindSpots(unittest.TestCase):
    """Seeded recall round 5: idiom auth names 0/4 before fix."""

    def _bare(self, mw):
        return only("router.get('/orders/:id', %s, async (req, res) "
                    "=> { const o = await Order.findById(req.params.id);"
                    " res.json(o); });" % mw)

    def test_idiom_names_recognized(self):
        for mw in ("verifyJWT", "userChecker", "validateUser",
                   "adminChecker", "isLoggedIn"):
            self.assertTrue(self._bare(mw).has_auth, mw)

    def test_generic_validate_not_auth(self):
        self.assertFalse(self._bare("validate").has_auth)
