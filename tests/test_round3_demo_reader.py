"""v16.3.0 round 3: zero-setup demo, reader blind-spot fixtures
(paired vulnerable/safe), suppressed-reason codes, static-only tier."""
import inspect
import os
import tempfile
import unittest

from aegisops import demo, idor
from aegisops.agent import main as agent_main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_snippet(code):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "app.js"), "w") as fh:
            fh.write(code)
        return idor.read_express_code(d)


def only(code, path):
    eps = [e for e in read_snippet(code) if e.path == path]
    assert len(eps) == 1, eps
    return eps[0]


class BlindSpotFixtures(unittest.TestCase):
    # 1. auth name verifyAccessToken / VerifyToken (repos 2,3)
    def test_verify_access_token_vuln_is_candidate(self):
        e = only("app.get('/x/:id', verifyAccessToken, (req,res)=>{"
                 "const x=items[req.params.id]; res.json(x);});", "/x/:id")
        self.assertTrue(e.has_auth)
        self.assertEqual(e.suppressed_reason, "")

    def test_verify_access_token_safe_suppressed(self):
        e = only("app.get('/x/:id', VerifyToken, (req,res)=>{"
                 "const x=items[req.params.id];"
                 "if(x.ownerId!==req.user.id) return res.status(403).json({});"
                 "res.json(x);});", "/x/:id")
        self.assertTrue(e.has_auth)
        self.assertEqual(e.suppressed_reason, "ownership-check-in-handler")

    # 2. role middleware (repo 6: 6/6 FP)
    def test_role_restricted_suppressed(self):
        e = only("router.get('/:id', requireAuth, trimRequest.all,"
                 "roleAuthorization(['admin']), validateGet, getCity);",
                 "/:id")
        self.assertTrue(e.role_restricted)
        self.assertEqual(e.suppressed_reason, "role-restricted-middleware")

    def test_no_role_middleware_stays_candidate(self):
        e = only("router.get('/:id', requireAuth, getCity);", "/:id")
        self.assertEqual(e.suppressed_reason, "")

    # 3. controller ownership check (repo 9)
    def test_controller_check_suppressed(self):
        e = only(
            "const updateArticle = async (req, res) => {"
            "const { loggedUser } = req;"
            "const article = await Article.findOne({where:{slug:req.params.slug}});"
            "if (loggedUser.id !== article.author.id) throw new Error('no');"
            "res.json(article);};"
            "router.put('/:slug', verifyToken, updateArticle);", "/:slug")
        self.assertEqual(e.suppressed_reason,
                         "ownership-check-in-controller")

    def test_controller_without_check_stays_candidate(self):
        e = only(
            "const getTask = async (req, res) => {"
            "const task = await Task.findById(req.params.id);"
            "res.json(task);};"
            "router.get('/tasks/:id', auth, getTask);", "/tasks/:id")
        self.assertEqual(e.suppressed_reason, "")

    # 4. config-object routes (repo 1)
    def test_config_route_vuln_is_candidate(self):
        e = only(
            "function getThing(req,res){const t=items[req.params.id];"
            "res.json(t);}"
            "const routes=[{method:'get',path:'/things/:id',"
            "middleware:[verifyAccessToken],handler:getThing}];",
            "/things/:id")
        self.assertTrue(e.has_auth)
        self.assertEqual(e.suppressed_reason, "")

    def test_config_route_safe_suppressed(self):
        e = only(
            "function getThing(req,res){const t=items[req.params.id];"
            "if(t.ownerId!==req.user.id) return res.status(403).json({});"
            "res.json(t);}"
            "const routes=[{method:'get',path:'/things/:id',"
            "middleware:[verifyAccessToken],handler:getThing}];",
            "/things/:id")
        self.assertEqual(e.suppressed_reason,
                         "ownership-check-in-controller")

    def test_scoped_query_suppressed(self):
        e = only("app.get('/x/:id', requireAuth, async (req,res)=>{"
                 "const x=await Item.findOne({_id:req.params.id,"
                 "owner:req.user.id}); res.json(x);});", "/x/:id")
        self.assertEqual(e.suppressed_reason, "ownership-check-in-handler")


class StaticTier(unittest.TestCase):
    def test_static_report_label_and_separation(self):
        report = idor.static_report(
            os.path.join(ROOT, "demo", "express_idor_lab"))
        self.assertEqual(report["tier"], "static-only")
        self.assertEqual(report["label"],
                         "static candidates with reasons, not confirmed")
        self.assertEqual(report["confirmed"], [])
        self.assertEqual(report["counts"]["confirmed"], 0)
        self.assertTrue(all(c["state"] == "suspected"
                            for c in report["candidates"]))
        self.assertTrue(all(s["reason"] for s in report["suppressed"]))

    def test_action_has_separate_static_section(self):
        action = open(os.path.join(ROOT, "action.yml")).read()
        self.assertIn("static candidates with reasons, not confirmed",
                      action)
        self.assertIn("aegisops.agent static", action)


class Demo(unittest.TestCase):
    def test_demo_has_no_target_parameter(self):
        self.assertNotIn("target", inspect.signature(demo.run_demo)
                         .parameters)
        self.assertEqual(agent_main(["demo", "https://example.com"]), 2)

    def test_demo_full_loop(self):
        lines = []
        result = demo.run_demo(out=lines.append)
        self.assertIn("seeded app written by us", lines[0])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["confirmed"]), 1)
        self.assertEqual(result["decoy_false_confirmations"], 0)
        self.assertTrue(all(s == "clean"
                            for s in result["decoy_states"].values()))
        self.assertTrue(result["proof_all_pass"])
        self.assertLess(result["total_s"], 120)


if __name__ == "__main__":
    unittest.main()
