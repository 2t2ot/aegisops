"""v16.2.0: credential config + bootstrap helpers."""
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from aegisops import bootstrap, credentials


class CredentialConfigTest(unittest.TestCase):
    def test_password_pair(self):
        cfg = credentials.from_dict({
            "owner": {"username": "alice", "password": "pw1"},
            "attacker": {"username": "bob", "password": "pw2"}})
        self.assertEqual(cfg.owner.username, "alice")
        self.assertEqual(cfg.login_path, "/login")

    def test_bearer_pair_skips_login(self):
        cfg = credentials.from_dict({
            "owner": {"bearer_token": "tok-owner"},
            "attacker": {"bearer_token": "tok-attacker"}})
        pool, owner, attacker = credentials.build_pool(
            "http://127.0.0.1:9", cfg)
        self.assertEqual(owner.headers()["Authorization"], "Bearer tok-owner")
        self.assertEqual(attacker.token, "tok-attacker")

    def test_missing_attacker_rejected(self):
        with self.assertRaises(credentials.CredentialConfigError):
            credentials.from_dict(
                {"owner": {"username": "a", "password": "p"}})

    def test_half_pair_rejected_no_registration_guessing(self):
        with self.assertRaises(credentials.CredentialConfigError):
            credentials.from_dict({
                "owner": {"username": "alice"},
                "attacker": {"username": "bob", "password": "pw"}})

    def test_secrets_never_in_repr_or_errors(self):
        cfg = credentials.from_dict({
            "owner": {"username": "alice", "password": "s3cr3t-value"},
            "attacker": {"bearer_token": "tok-s3cr3t"}})
        self.assertNotIn("s3cr3t", repr(cfg))
        self.assertNotIn("s3cr3t", str(cfg.owner))
        try:
            credentials.from_dict({"owner": {"password": "s3cr3t-value"},
                                   "attacker": {"bearer_token": "x"}})
            self.fail("expected error")
        except credentials.CredentialConfigError as e:
            self.assertNotIn("s3cr3t", str(e))

    def test_env_and_file(self):
        env = {"AEGISOPS_OWNER_USERNAME": "alice",
               "AEGISOPS_OWNER_PASSWORD": "pw1",
               "AEGISOPS_ATTACKER_TOKEN": "tok",
               "AEGISOPS_LOGIN_PATH": "/api/login"}
        cfg = credentials.from_env(env)
        self.assertEqual(cfg.login_path, "/api/login")
        self.assertEqual(cfg.attacker.bearer_token, "tok")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "creds.json")
            json.dump({"owner": {"bearer_token": "a"},
                       "attacker": {"bearer_token": "b"}}, open(path, "w"))
            self.assertEqual(credentials.load(path).owner.bearer_token, "a")
        with self.assertRaises(credentials.CredentialConfigError):
            credentials.from_env({})


class BootstrapTest(unittest.TestCase):
    def _repo(self, files):
        d = tempfile.mkdtemp()
        for name, content in files.items():
            path = os.path.join(d, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(content)
        return d

    def test_detect_compose_first(self):
        d = self._repo({"docker-compose.yml": "services: {}",
                        "package.json": '{"scripts":{"start":"node app.js"}}'})
        plan = bootstrap.detect(d)
        self.assertEqual(plan["kind"], "docker-compose")

    def test_detect_npm_start_and_install_need(self):
        d = self._repo({"package.json":
                        '{"scripts":{"start":"node server.js"},'
                        '"dependencies":{"express":"^4"}}'})
        plan = bootstrap.detect(d)
        self.assertEqual(plan["command"], ["npm", "run", "start"])
        self.assertTrue(plan["needs_install"])
        self.assertEqual(plan["dependencies"], ["express"])

    def test_detect_entry_file(self):
        d = self._repo({"app.js": "console.log(1)"})
        self.assertEqual(bootstrap.detect(d)["command"], ["node", "app.js"])

    def test_couldnt_run_reasons_are_clear(self):
        d = self._repo({"README.md": "hi"})
        with self.assertRaises(bootstrap.BootstrapError) as cm:
            bootstrap.detect(d)
        self.assertIn("couldn't run", str(cm.exception))
        with self.assertRaises(bootstrap.BootstrapError):
            bootstrap.detect("/nonexistent/path/xyz")
        d2 = self._repo({"package.json": '{"scripts":{"test":"jest"}}'})
        with self.assertRaises(bootstrap.BootstrapError) as cm:
            bootstrap.detect(d2)
        self.assertIn("no start/dev script", str(cm.exception))

    def test_env_scrubbed_of_secrets(self):
        env = bootstrap.scrubbed_env(
            {"PORT": "3000"},
            base_env={"PATH": "/usr/bin", "AWS_SECRET_ACCESS_KEY": "x",
                      "GITHUB_TOKEN": "y", "HOME": "/home/u"})
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertEqual(env["PORT"], "3000")

    def test_wait_for_ready(self):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.end_headers()
            def log_message(self, *a):
                pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            self.assertTrue(bootstrap.wait_for_ready(
                f"http://127.0.0.1:{srv.server_address[1]}", timeout=5))
        finally:
            srv.shutdown()
        self.assertFalse(bootstrap.wait_for_ready(
            "http://127.0.0.1:9", timeout=1))


if __name__ == "__main__":
    unittest.main()
