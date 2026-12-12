"""Safety-layer bypass + parser fuzz tests (threat model: docs/THREAT-MODEL.md).

The allowlist and kill switch are load-bearing: malformed URLs, scheme
tricks and host confusion must fail closed, and parsers fed mutated
untrusted input must degrade, never crash into a finding or a bypass.
"""
import json
import random
import string
import unittest

from aegisops import safety


class AllowlistBypassTest(unittest.TestCase):
    ALLOW = ["example.com", "*.example.com"]

    def test_in_scope_basics(self):
        self.assertTrue(safety.in_scope("https://example.com/", self.ALLOW))
        self.assertTrue(safety.in_scope("https://app.example.com/x", self.ALLOW))

    def test_host_confusion_fails_closed(self):
        attacks = [
            "https://example.com.evil.com/",          # suffix host
            "https://evilexample.com/",               # prefix host
            "https://example.com@evil.com/",          # userinfo confusion
            "https://evil.com#@example.com/",         # fragment confusion
            "https://example.com%2e%2e.evil.com/",    # encoded dots
            "https://sub.example.com.evil.com/",
            "https://example.com./",                  # trailing dot: fail closed
            "https://EXAMPLE.COM.evil.com/",
            "https://xn--xample-9ua.com/",            # punycode lookalike
            "ftp://evil.com/",
            "https://127.0.0.1/",
            "https://169.254.169.254/latest/meta-data/",
            "not a url",
            "",
            "https://",
            "https://example.com:80@evil.com/",
        ]
        for url in attacks:
            with self.subTest(url=url):
                self.assertFalse(safety.in_scope(url, self.ALLOW))

    def test_enforce_scope_refuses_mixed_batch(self):
        with self.assertRaises(safety.ScopeError):
            safety.enforce_scope(
                ["https://example.com/", "https://evil.com/"], self.ALLOW)

    def test_fuzzed_urls_never_crash_and_stay_closed(self):
        rng = random.Random(20261212)
        alphabet = string.printable
        for _ in range(500):
            junk = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
            result = safety.in_scope(junk, self.ALLOW)  # must not raise
            if result:  # only acceptable if hostname truly matches
                from urllib.parse import urlparse
                host = (urlparse(junk).hostname or "").lower()
                self.assertTrue(host == "example.com" or host.endswith(".example.com"))


class KillSwitchTest(unittest.TestCase):
    def test_event_halts(self):
        ks = safety.KillSwitch()
        self.assertFalse(ks.triggered())
        ks.stop()
        self.assertTrue(ks.triggered())

    def test_kill_file_halts(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "STOP")
            ks = safety.KillSwitch(kill_file=path)
            self.assertFalse(ks.triggered())
            open(path, "w").close()
            self.assertTrue(ks.triggered())


class ParserFuzzTest(unittest.TestCase):
    def test_audit_verify_on_garbage(self):
        import os
        import tempfile
        rng = random.Random(7)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.log")
            for _ in range(50):
                blob = bytes(rng.randrange(256) for _ in range(rng.randint(0, 512)))
                with open(path, "wb") as fh:
                    fh.write(blob)
                try:
                    ok = safety.verify_audit_log(path)
                except Exception:
                    ok = False  # raising on garbage is acceptable; passing is not
                self.assertFalse(ok)

    def test_ownership_token_short_never_valid(self):
        for token in ["", "tok", "aegisops-verify=abc", None, 123, " aegisops-verify=" + "a" * 32]:
            with self.subTest(token=token):
                self.assertFalse(safety._valid_ownership_token(token))

    def test_generated_token_valid_and_unique(self):
        a, b = safety.generate_verification_token(), safety.generate_verification_token()
        self.assertTrue(safety._valid_ownership_token(a))
        self.assertNotEqual(a, b)


if __name__ == "__main__":
    unittest.main()
