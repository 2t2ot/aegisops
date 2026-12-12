"""Round 4: public-by-design suppression — demote, never delete;
positive evidence only; never route name alone; adversarial fixture
(public-looking route returning private data stays a candidate);
SARIF suppression entries."""
import os
import tempfile
import unittest

from aegisops import idor
from aegisops.sarif import render_static_sarif, validate_sarif


def endpoints_for(code):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "app.js"), "w") as f:
            f.write(code)
        return idor.read_express_code(d)


def only(code):
    eps = [e for e in endpoints_for(code) if e.is_object_endpoint]
    assert len(eps) == 1, eps
    return eps[0]


class PublicByDesignSuppression(unittest.TestCase):
    def test_optional_auth_positive_evidence_suppressed(self):
        e = only("""
router.get('/articles/:slug', auth.optional, async (req, res) => {
  const article = await Article.findOne({slug: req.params.slug});
  res.json({article: {title: article.title, body: article.body}});
});
""")
        self.assertEqual(e.suppressed_reason,
                         "public-by-design-positive-evidence")
        self.assertIn("auth.optional", e.suppressed_evidence)

    def test_public_comment_marker_suppressed(self):
        e = only("""
// @public profile pages are world-readable by design
router.get('/profiles/:username', requireAuth, async (req, res) => {
  const p = await Profile.findOne({username: req.params.username});
  res.json({username: p.username, bio: p.bio});
});
""")
        self.assertEqual(e.suppressed_reason,
                         "public-by-design-positive-evidence")

    def test_route_name_alone_never_suppresses(self):
        e = only("""
router.get('/public/orders/:id', requireAuth, async (req, res) => {
  const order = await Order.findById(req.params.id);
  res.json(order);
});
""")
        self.assertEqual(e.suppressed_reason, "")

    def test_absence_of_evidence_never_suppresses(self):
        e = only("""
router.get('/orders/:id', requireAuth, async (req, res) => {
  const order = await Order.findById(req.params.id);
  res.json(order);
});
""")
        self.assertEqual(e.suppressed_reason, "")

    def test_adversarial_public_marker_sensitive_handler_stays(self):
        e = only("""
// @public
router.get('/users/:id', auth.optional, async (req, res) => {
  const user = await User.findById(req.params.id);
  res.json({email: user.email, password: user.password});
});
""")
        self.assertEqual(e.suppressed_reason, "")
        self.assertIn("not trusted", e.suppression_conflict)

    def test_config_public_true_suppressed(self):
        eps = endpoints_for("""
const routes = [{method: 'get', path: '/posts/:id', public: true,
  handler: getPost}];
async function getPost(req, res) {
  const post = await Post.findById(req.params.id);
  res.json({title: post.title});
}
""")
        obj = [e for e in eps if e.is_object_endpoint]
        self.assertEqual(len(obj), 1)
        # config route has no auth middleware, so it is not a static
        # candidate either way; suppression evidence must be recorded
        self.assertEqual(obj[0].suppressed_reason,
                         "public-by-design-positive-evidence")


class SarifSuppressionEntries(unittest.TestCase):
    CODE = """
router.get('/articles/:slug', auth.optional, async (req, res) => {
  const a = await Article.findOne({slug: req.params.slug});
  res.json({title: a.title});
});
router.get('/orders/:id', requireAuth, async (req, res) => {
  const o = await Order.findById(req.params.id);
  res.json(o);
});
"""

    def test_suppressed_demoted_not_deleted_in_sarif(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.js"), "w") as f:
                f.write(self.CODE)
            report = idor.static_report(d)
        self.assertEqual(report["counts"]["candidates"], 1)
        self.assertEqual(report["counts"]["suppressed"], 1)
        self.assertEqual(report["confirmed"], [])
        doc = render_static_sarif(report)
        self.assertEqual(validate_sarif(doc), [])
        results = doc["runs"][0]["results"]
        self.assertEqual(len(results), 2)  # demoted, never deleted
        suppressed = [r for r in results if "suppressions" in r]
        self.assertEqual(len(suppressed), 1)
        just = suppressed[0]["suppressions"][0]["justification"]
        self.assertIn("public-by-design-positive-evidence", just)
        self.assertIn("auth.optional", just)
        cand = [r for r in results if "suppressions" not in r]
        self.assertEqual(len(cand), 1)
        self.assertIn("/orders/:id", cand[0]["message"]["text"])


if __name__ == "__main__":
    unittest.main()
