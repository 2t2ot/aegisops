"""v14 GitHub Action hardening: no shell injection via inputs.

Runs integrations/github-action/run-scan.sh with a stub python that
records argv, under hostile env inputs. Injection payloads must be
rejected or arrive as inert argv — never executed.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, "integrations", "github-action", "run-scan.sh")
ACTION = os.path.join(REPO, "integrations", "github-action", "action.yml")

STUB = """#!/usr/bin/env bash
printf '%s\\n' "$@" > "$STUB_ARGV_FILE"
echo "stub scan ran"
exit "${STUB_EXIT:-0}"
"""


@unittest.skipUnless(shutil.which("bash"), "bash unavailable")
class RunScanScriptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.argv_file = os.path.join(self.tmp.name, "argv.txt")
        self.pwned = os.path.join(self.tmp.name, "pwned")
        stub = os.path.join(self.tmp.name, "stub-python")
        with open(stub, "w") as fh:
            fh.write(STUB)
        os.chmod(stub, 0o755)
        self.stub = stub

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, **env):
        full = {"PATH": os.environ["PATH"], "AEGISOPS_PYTHON": self.stub,
                "STUB_ARGV_FILE": self.argv_file,
                "AEGISOPS_TARGET": "https://staging.example.com",
                "AEGISOPS_MODE": "safe", "AEGISOPS_FAIL_ON": "high"}
        full.update(env)
        return subprocess.run(["bash", SCRIPT], env=full,
                              capture_output=True, text=True, timeout=30)

    def _argv(self):
        if not os.path.isfile(self.argv_file):
            return None
        return open(self.argv_file).read().splitlines()

    def test_happy_path_argv(self):
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stderr)
        argv = self._argv()
        self.assertIn("https://staging.example.com", argv)
        self.assertIn("--safe", argv)
        self.assertIn("high", argv)

    def test_command_substitution_target_rejected_not_executed(self):
        r = self._run(AEGISOPS_TARGET=f"$(touch {self.pwned})")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.pwned))
        self.assertIsNone(self._argv())

    def test_semicolon_injection_rejected(self):
        r = self._run(AEGISOPS_TARGET=f"https://x.example; touch {self.pwned}")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.pwned))

    def test_backtick_injection_rejected(self):
        self._run(AEGISOPS_TARGET=f"https://x.example/`touch {self.pwned}`")
        self.assertFalse(os.path.exists(self.pwned))
        # Either rejected, or passed as a single inert argv element.
        argv = self._argv()
        if argv is not None:
            self.assertTrue(any("`touch" in a for a in argv))

    def test_newline_injection_rejected(self):
        r = self._run(AEGISOPS_TARGET=f"https://x.example\ntouch {self.pwned}")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.pwned))

    def test_mode_allowlist(self):
        r = self._run(AEGISOPS_MODE=f"deep; touch {self.pwned}")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.pwned))
        r = self._run(AEGISOPS_MODE="deep")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--deep", self._argv())

    def test_fail_on_allowlist(self):
        r = self._run(AEGISOPS_FAIL_ON="high --evil")
        self.assertNotEqual(r.returncode, 0)
        self.assertIsNone(self._argv())

    def test_target_scheme_allowlist(self):
        for bad in ("ftp://x.example", "file:///etc/passwd",
                    "javascript:alert(1)", "//x.example"):
            r = self._run(AEGISOPS_TARGET=bad)
            self.assertNotEqual(r.returncode, 0, bad)

    def test_token_format_validated(self):
        r = self._run(AEGISOPS_OWNERSHIP_TOKEN=f"aegisops-verify=abc; touch {self.pwned}")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.pwned))
        r = self._run(AEGISOPS_OWNERSHIP_TOKEN="aegisops-verify=0123456789abcdef")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("aegisops-verify=0123456789abcdef", self._argv())

    def test_packages_path_validated(self):
        r = self._run(AEGISOPS_PACKAGES=f"package.json; touch {self.pwned}")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.pwned))
        r = self._run(AEGISOPS_PACKAGES="../secret.json")
        self.assertNotEqual(r.returncode, 0)
        r = self._run(AEGISOPS_PACKAGES="package.json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("package.json", self._argv())

    def test_scan_exit_code_propagates(self):
        r = self._run(STUB_EXIT="3")
        self.assertEqual(r.returncode, 3)

    def test_github_output_written(self):
        out_file = os.path.join(self.tmp.name, "ghout")
        r = self._run(GITHUB_OUTPUT=out_file)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("sarif=aegisops.sarif.json", open(out_file).read())


class ActionYamlTests(unittest.TestCase):
    def setUp(self):
        self.text = open(ACTION).read()

    def test_no_inputs_interpolated_into_run_blocks(self):
        for line in self.text.splitlines():
            stripped = line.strip()
            if stripped.startswith("run:") or stripped.startswith("run: |"):
                self.assertNotIn("inputs.", stripped)
        # inputs appear only in env: mappings
        for m in re.finditer(r"\$\{\{\s*inputs\.", self.text):
            line_start = self.text.rfind("\n", 0, m.start())
            line = self.text[line_start:m.start()]
            self.assertRegex(line, r"AEGISOPS_\w+:\s*$")

    def test_third_party_actions_pinned_to_shas(self):
        for m in re.finditer(r"uses:\s*(\S+)", self.text):
            ref = m.group(1)
            self.assertRegex(ref, r"@[0-9a-f]{40}$", ref)

    def test_action_yaml_parses(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("pyyaml unavailable")
        doc = yaml.safe_load(self.text)
        self.assertEqual(doc["runs"]["using"], "composite")
        self.assertIn("target", doc["inputs"])


if __name__ == "__main__":
    unittest.main()
