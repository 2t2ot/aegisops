"""AegisOps v10 tests: config-as-code scanning, evidence bundles +
hash-chained manifest, the plugin API, deterministic replay units, and
the fix-survival mutation registry.
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aegisops import evidence as ev
from aegisops import mutations, tools
from aegisops.configscan import (
    parse_apache_blocked_paths, parse_apache_headers, parse_dockerfile,
    parse_nginx_blocked_paths, parse_nginx_headers, scan_config_dir,
    scan_dockerfile, scan_server_config,
)
from aegisops.plugins import ProbeRegistry, load_plugins, run_plugin_probe
from aegisops.replay import build_recording, findings_hash, replay_recording

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _param(cls, cases, make):
    for name, case in cases:
        setattr(cls, f"test_{name}", make(case))
    return cls


def titles(findings):
    return [f["title"] for f in findings]


# ---------------------------------------------------------------------------
# Config parsers
# ---------------------------------------------------------------------------

class NginxParserTests(unittest.TestCase):
    def test_headers_parsed(self):
        text = 'add_header X-Frame-Options "DENY" always;\nadd_header Referrer-Policy "no-referrer";'
        self.assertEqual(parse_nginx_headers(text),
                         {"X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"})

    def test_header_value_with_spaces_and_semicolons(self):
        text = 'add_header Content-Security-Policy "default-src \'self\'; frame-ancestors \'none\'" always;'
        self.assertEqual(parse_nginx_headers(text)["Content-Security-Policy"],
                         "default-src 'self'; frame-ancestors 'none'")

    def test_non_header_lines_ignored(self):
        self.assertEqual(parse_nginx_headers("listen 80;\nroot /var/www;"), {})

    def test_empty_text(self):
        self.assertEqual(parse_nginx_headers(""), {})
        self.assertEqual(parse_nginx_headers(None), {})

    def test_blocked_exact_locations(self):
        text = "location = /.env { return 404; }\nlocation = /.git/config { return 404; }"
        self.assertEqual(parse_nginx_blocked_paths(text), {"/.env", "/.git/config"})

    def test_blocked_regex_sentinel(self):
        text = "location ~ /\\.(env|git) { return 404; }"
        self.assertIn("__regex_block__", parse_nginx_blocked_paths(text))

    def test_location_without_404_not_blocked(self):
        text = "location = /.env { return 200; }"
        self.assertEqual(parse_nginx_blocked_paths(text), set())

    def test_prefix_location_not_exact_block(self):
        text = "location /.env { return 404; }"
        self.assertNotIn("/.env", parse_nginx_blocked_paths(text))


class ApacheParserTests(unittest.TestCase):
    def test_headers_always_set(self):
        text = 'Header always set X-Content-Type-Options "nosniff"'
        self.assertEqual(parse_apache_headers(text), {"X-Content-Type-Options": "nosniff"})

    def test_headers_plain_set(self):
        text = 'Header set X-Frame-Options "DENY"'
        self.assertEqual(parse_apache_headers(text), {"X-Frame-Options": "DENY"})

    def test_blocked_location_match(self):
        text = '<LocationMatch "^/.env$">\n  Require all denied\n</LocationMatch>'
        self.assertEqual(parse_apache_blocked_paths(text), {"/.env"})

    def test_location_match_without_deny_not_blocked(self):
        text = '<LocationMatch "^/.env$">\n  Require all granted\n</LocationMatch>'
        self.assertEqual(parse_apache_blocked_paths(text), set())


# ---------------------------------------------------------------------------
# Server config scanning
# ---------------------------------------------------------------------------

WEAK_NGINX = open(os.path.join(ROOT, "demo", "configs", "nginx.conf")).read()
FIXED_NGINX = open(os.path.join(ROOT, "demo", "configs-fixed", "nginx.conf")).read()
WEAK_APACHE = open(os.path.join(ROOT, "demo", "configs", "apache.conf")).read()


class ServerConfigScanTests(unittest.TestCase):
    def test_fixed_nginx_is_clean(self):
        self.assertEqual(scan_server_config("nginx", FIXED_NGINX, "nginx.conf"), [])

    def test_weak_nginx_missing_headers(self):
        findings = scan_server_config("nginx", WEAK_NGINX, "nginx.conf")
        missing = [f for f in findings if f["title"].startswith("Missing ")]
        # X-Frame-Options present; the other five security headers missing.
        self.assertEqual(len(missing), 5)
        self.assertNotIn("Missing X-Frame-Options header", titles(findings))

    def test_weak_nginx_cors_wildcard(self):
        findings = scan_server_config("nginx", WEAK_NGINX, "nginx.conf")
        cors = [f for f in findings if f["check"] == "cors"]
        self.assertEqual(len(cors), 1)
        self.assertEqual(cors[0]["severity"], "medium")
        self.assertEqual(cors[0]["source"], "config")

    def test_weak_nginx_unblocked_sensitive_paths(self):
        findings = scan_server_config("nginx", WEAK_NGINX, "nginx.conf")
        exposed = [f for f in findings if f["check"] == "exposed-files"]
        self.assertEqual(len(exposed), 1)
        self.assertEqual(exposed[0]["severity"], "high")
        self.assertIn("/.env", exposed[0]["evidence"])

    def test_weak_apache_missing_headers(self):
        findings = scan_server_config("apache", WEAK_APACHE, "apache.conf")
        missing = [f for f in findings if f["title"].startswith("Missing ")]
        self.assertEqual(len(missing), 5)  # only X-Content-Type-Options set
        self.assertNotIn("Missing X-Content-Type-Options header", titles(findings))

    def test_config_header_values_checked(self):
        text = ('add_header Content-Security-Policy "script-src \'unsafe-inline\'" always;\n'
                'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
                'add_header X-Content-Type-Options "nosniff" always;\n'
                'add_header X-Frame-Options "DENY" always;\n'
                'add_header Referrer-Policy "no-referrer" always;\n'
                'add_header Permissions-Policy "camera=()" always;\n'
                'location ~ /\\. { return 404; }')
        findings = scan_server_config("nginx", text, "nginx.conf")
        self.assertEqual(titles(findings), ["CSP allows 'unsafe-inline' scripts"])
        self.assertEqual(findings[0]["source"], "config")
        self.assertTrue(findings[0]["evidence"].endswith("(config scan)"))

    def test_regex_block_covers_sensitive_paths(self):
        text = "location ~ /\\.(env|git|svn|aws) { return 404; }"
        findings = scan_server_config("nginx", text, "nginx.conf")
        self.assertNotIn("exposed-files", {f["check"] for f in findings})

    def test_partial_block_still_reports_remainder(self):
        text = "location = /.env { return 404; }"
        findings = scan_server_config("nginx", text, "nginx.conf")
        exposed = [f for f in findings if f["check"] == "exposed-files"]
        self.assertEqual(len(exposed), 1)
        self.assertNotIn("/.env,", exposed[0]["evidence"].split("for: ")[-1].split(", ")[0])

    def test_findings_carry_config_source_and_target(self):
        findings = scan_server_config("nginx", WEAK_NGINX, "nginx.conf")
        self.assertTrue(all(f["source"] == "config" for f in findings))
        self.assertTrue(all(f["target"] == "nginx.conf" for f in findings))


# ---------------------------------------------------------------------------
# Dockerfile parsing + scanning
# ---------------------------------------------------------------------------

DOCKER_CASES = [
    ("latest_unpinned", "FROM python:latest\nUSER app\n",
     [("Dockerfile base image unpinned: python:latest", "medium")]),
    ("no_tag_unpinned", "FROM python\nUSER app\n",
     [("Dockerfile base image unpinned: python", "medium")]),
    ("pinned_tag_clean", "FROM python:3.12.4-slim\nUSER app\n", []),
    ("digest_pinned_clean", "FROM python@sha256:abc123\nUSER app\n", []),
    ("registry_port_no_tag", "FROM localhost:5000/myimg\nUSER app\n",
     [("Dockerfile base image unpinned: localhost:5000/myimg", "medium")]),
    ("no_user_is_root", "FROM python:3.12\n",
     [("Dockerfile runs as root (no non-root USER)", "high")]),
    ("user_root", "FROM python:3.12\nUSER root\n",
     [("Dockerfile runs as root (no non-root USER)", "high")]),
    ("user_zero", "FROM python:3.12\nUSER 0\n",
     [("Dockerfile runs as root (no non-root USER)", "high")]),
    ("last_user_wins", "FROM python:3.12\nUSER root\nUSER appuser\n", []),
    ("copy_env_secret", "FROM python:3.12\nUSER app\nCOPY .env /app/.env\n",
     [("Dockerfile copies secrets into the image", "critical")]),
    ("copy_pem_secret", "FROM python:3.12\nUSER app\nCOPY cert.pem /app/\n",
     [("Dockerfile copies secrets into the image", "critical")]),
    ("copy_key_secret", "FROM python:3.12\nUSER app\nCOPY tls.key /app/\n",
     [("Dockerfile copies secrets into the image", "critical")]),
    ("copy_id_rsa", "FROM python:3.12\nUSER app\nCOPY id_rsa /root/.ssh/\n",
     [("Dockerfile copies secrets into the image", "critical")]),
    ("copy_credentials", "FROM python:3.12\nUSER app\nCOPY credentials /app/\n",
     [("Dockerfile copies secrets into the image", "critical")]),
    ("copy_app_clean", "FROM python:3.12\nUSER app\nCOPY app.py /app/app.py\n", []),
    ("copy_whole_context_clean", "FROM python:3.12\nUSER app\nCOPY . /app\n", []),
    ("curl_pipe_sh", "FROM python:3.12\nUSER app\nRUN curl -sL https://x.example/i.sh | sh\n",
     [("Dockerfile pipes remote script into a shell", "high")]),
    ("wget_pipe_bash", "FROM python:3.12\nUSER app\nRUN wget -qO- https://x.example/i.sh | bash\n",
     [("Dockerfile pipes remote script into a shell", "high")]),
    ("curl_download_only_clean", "FROM python:3.12\nUSER app\nRUN curl -o /tmp/i.sh https://x.example/i.sh\n", []),
    ("demo_weak_dockerfile", None, None),  # filled below from demo file
]


class DockerfileScanTests(unittest.TestCase):
    def test_parse_facts(self):
        facts = parse_dockerfile(
            "# comment\nFROM python:3.12 AS base\nFROM base\nUSER app\n"
            "COPY a.py /app/\nRUN pip install x\nEXPOSE 8765\n")
        self.assertEqual(facts["from"], ["python:3.12", "base"])
        self.assertEqual(facts["user"], "app")
        self.assertEqual(facts["copies"], ["a.py /app/"])
        self.assertEqual(facts["runs"], ["pip install x"])
        self.assertEqual(facts["expose"], ["8765"])

    def test_parse_lowercase_instructions(self):
        facts = parse_dockerfile("from python:3.12\nuser app\n")
        self.assertEqual(facts["from"], ["python:3.12"])
        self.assertEqual(facts["user"], "app")

    def test_parse_empty(self):
        facts = parse_dockerfile("")
        self.assertEqual(facts, {"from": [], "user": None, "copies": [], "runs": [], "expose": []})

    def test_demo_fixed_dockerfile_clean(self):
        text = open(os.path.join(ROOT, "demo", "configs-fixed", "Dockerfile")).read()
        self.assertEqual(scan_dockerfile(text, "Dockerfile"), [])


def _docker_make(case):
    _name, text, expected = case

    def test(self):
        body = text
        if body is None:
            body = open(os.path.join(ROOT, "demo", "configs", "Dockerfile")).read()
            expected_local = [("Dockerfile base image unpinned: python:latest", "medium"),
                              ("Dockerfile copies secrets into the image", "critical"),
                              ("Dockerfile pipes remote script into a shell", "high"),
                              ("Dockerfile runs as root (no non-root USER)", "high")]
        else:
            expected_local = expected
        findings = scan_dockerfile(body, "Dockerfile")
        self.assertEqual(sorted((f["title"], f["severity"]) for f in findings),
                         sorted(expected_local))
        self.assertTrue(all(f["check"] == "config-dockerfile" for f in findings))

    return test


_param(DockerfileScanTests, [(c[0], c) for c in DOCKER_CASES], _docker_make)


class ScanConfigDirTests(unittest.TestCase):
    def test_demo_configs_findings(self):
        findings = scan_config_dir(os.path.join(ROOT, "demo", "configs"))
        checks = {f["check"] for f in findings}
        self.assertIn("config-dockerfile", checks)
        self.assertIn("security-headers", checks)
        self.assertIn("cors", checks)
        self.assertIn("exposed-files", checks)
        self.assertTrue(all(f["source"] == "config" for f in findings))

    def test_demo_fixed_configs_clean(self):
        self.assertEqual(scan_config_dir(os.path.join(ROOT, "demo", "configs-fixed")), [])

    def test_missing_dir_empty(self):
        self.assertEqual(scan_config_dir("/nonexistent-dir-xyz"), [])
        self.assertEqual(scan_config_dir(None), [])
        self.assertEqual(scan_config_dir(""), [])

    def test_targets_are_filenames_not_paths(self):
        findings = scan_config_dir(os.path.join(ROOT, "demo", "configs"))
        self.assertTrue(all("/" not in f["target"] for f in findings))
        self.assertIn("Dockerfile", {f["target"] for f in findings})

    def test_unknown_files_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "README.md"), "w") as fh:
                fh.write("FROM python:latest\n")
            with open(os.path.join(tmp, "random.txt"), "w") as fh:
                fh.write("add_header X \"y\"")
            self.assertEqual(scan_config_dir(tmp), [])

    def test_dockerfile_variant_name_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "Dockerfile.dev"), "w") as fh:
                fh.write("FROM python:latest\n")
            findings = scan_config_dir(tmp)
            self.assertIn("Dockerfile base image unpinned: python:latest", titles(findings))


# ---------------------------------------------------------------------------
# Evidence bundles + manifest
# ---------------------------------------------------------------------------

REC = {"method": "GET", "url": "http://x.example/.env",
       "request_headers": {"User-Agent": "AegisOps-Agent/1.0", "X-Test": "1"},
       "request_body": "", "status": 200,
       "response_headers": {"Content-Type": "text/plain"},
       "response_body": "SECRET=1", "response_body_truncated": False}
REC_POST = {"method": "POST", "url": "http://x.example/api",
            "request_headers": {"Content-Type": "application/json"},
            "request_body": '{"a": 1}', "status": 201,
            "response_headers": {}, "response_body": "{}", "response_body_truncated": True}


def _finding(**kw):
    f = {"check": "exposed-files", "severity": "critical",
         "title": "Sensitive file publicly reachable: /.env",
         "target": "http://x.example/.env", "evidence": "HTTP 200"}
    f.update(kw)
    return f


class CurlCommandTests(unittest.TestCase):
    def test_get_has_no_method_flag(self):
        cmd = ev.curl_command(REC)
        self.assertTrue(cmd.startswith("curl -i "))
        self.assertNotIn("-X", cmd)
        # shlex.quote leaves shell-safe URLs bare.
        self.assertIn("http://x.example/.env", cmd)

    def test_post_adds_method_and_data(self):
        cmd = ev.curl_command(REC_POST)
        self.assertIn("-X POST", cmd)
        self.assertIn("--data", cmd)
        self.assertIn('\'{"a": 1}\'', cmd)

    def test_user_agent_skipped_other_headers_kept(self):
        cmd = ev.curl_command(REC)
        self.assertNotIn("User-Agent", cmd)
        self.assertIn("-H 'X-Test: 1'", cmd)

    def test_url_shell_quoted(self):
        rec = dict(REC, url="http://x.example/a'b")
        self.assertIn("'http://x.example/a'\"'\"'b'", ev.curl_command(rec))


class RawHttpTests(unittest.TestCase):
    def test_request_and_response_lines(self):
        raw = ev.raw_http(REC_POST)
        self.assertTrue(raw.startswith("POST http://x.example/api HTTP/1.1"))
        self.assertIn("Content-Type: application/json", raw)
        self.assertIn('{"a": 1}', raw)
        self.assertIn("HTTP/1.1 201", raw)

    def test_truncation_note(self):
        self.assertIn("[response body truncated at capture cap]", ev.raw_http(REC_POST))
        self.assertNotIn("truncated", ev.raw_http(REC))

    def test_finding_key_format(self):
        self.assertEqual(ev.finding_key(_finding()),
                         "exposed-files|Sensitive file publicly reachable: /.env|http://x.example/.env")


class BundleTests(unittest.TestCase):
    def test_exact_url_match_preferred(self):
        other = dict(REC, url="http://x.example/other")
        bundle = ev.bundle_for_finding(_finding(), [other, REC])
        # v14: bundles carry redacted records (REC body is secret-shaped).
        self.assertEqual(bundle["exchanges"], [ev.redact_record(REC)])

    def test_prefix_match_before_query(self):
        f = _finding(target="http://x.example/files?name=")
        rec = dict(REC, url="http://x.example/files?name=../secret.txt")
        bundle = ev.bundle_for_finding(f, [rec])
        self.assertEqual(bundle["exchanges"], [ev.redact_record(rec)])

    def test_fallback_to_all_records(self):
        f = _finding(target="http://x.example/api/orders/{id}")
        bundle = ev.bundle_for_finding(f, [REC, REC_POST])
        self.assertEqual(bundle["exchanges"],
                         [ev.redact_record(REC), ev.redact_record(REC_POST)])

    def test_bundle_fields_and_curl_parallel(self):
        bundle = ev.bundle_for_finding(_finding(), [REC])
        self.assertEqual(bundle["check"], "exposed-files")
        self.assertEqual(bundle["severity"], "critical")
        self.assertEqual(bundle["evidence"], "HTTP 200")
        self.assertEqual(len(bundle["curl"]), 1)
        self.assertTrue(bundle["curl"][0].startswith("curl -i"))

    def test_bundle_sha_recomputes(self):
        bundle = ev.bundle_for_finding(_finding(), [REC])
        recomputed = hashlib.sha256(json.dumps(
            {k: v for k, v in bundle.items() if k != "sha256"},
            sort_keys=True).encode()).hexdigest()
        self.assertEqual(bundle["sha256"], recomputed)


class ManifestTests(unittest.TestCase):
    def bundles(self):
        return [ev.bundle_for_finding(_finding(title="B title", target="http://x.example/b"), [REC]),
                ev.bundle_for_finding(_finding(title="A title", target="http://x.example/a"), [REC])]

    def test_empty_manifest_head_is_seed_hash(self):
        manifest = ev.build_manifest([])
        self.assertEqual(manifest["count"], 0)
        self.assertEqual(manifest["entries"], [])
        self.assertEqual(manifest["head"], hashlib.sha256(ev.CHAIN_SEED.encode()).hexdigest())

    def test_entries_sorted_by_finding_key(self):
        manifest = ev.build_manifest(self.bundles())
        keys = [e["finding"] for e in manifest["entries"]]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(manifest["count"], 2)

    def test_verify_roundtrip_ok(self):
        bundles = self.bundles()
        ok, errors = ev.verify_manifest(ev.build_manifest(bundles), bundles)
        self.assertTrue(ok)
        self.assertEqual(errors, [])

    def test_tampered_bundle_detected(self):
        bundles = self.bundles()
        manifest = ev.build_manifest(bundles)
        bundles[0]["evidence"] = "forged"
        ok, errors = ev.verify_manifest(manifest, bundles)
        self.assertFalse(ok)
        self.assertTrue(any("bundle hash mismatch" in e for e in errors))

    def test_tampered_chain_detected(self):
        bundles = self.bundles()
        manifest = ev.build_manifest(bundles)
        manifest["entries"][0]["chain"] = "0" * 64
        ok, errors = ev.verify_manifest(manifest, bundles)
        self.assertFalse(ok)
        self.assertTrue(any("chain mismatch" in e for e in errors))

    def test_missing_bundle_detected(self):
        bundles = self.bundles()
        manifest = ev.build_manifest(bundles)
        ok, errors = ev.verify_manifest(manifest, bundles[:1])
        self.assertFalse(ok)
        self.assertTrue(any("missing bundle" in e for e in errors))

    def test_tampered_head_detected(self):
        bundles = self.bundles()
        manifest = ev.build_manifest(bundles)
        manifest["head"] = "f" * 64
        ok, errors = ev.verify_manifest(manifest, bundles)
        self.assertFalse(ok)
        self.assertIn("chain head mismatch", errors)

    def test_wrong_seed_detected(self):
        bundles = self.bundles()
        manifest = ev.build_manifest(bundles)
        manifest["seed"] = "attacker-seed"
        ok, _errors = ev.verify_manifest(manifest, bundles)
        self.assertFalse(ok)


class WriteEvidenceDirTests(unittest.TestCase):
    def test_writes_receipts_manifest_and_readme(self):
        f = _finding()
        f["evidenceBundle"] = ev.bundle_for_finding(f, [REC])
        with tempfile.TemporaryDirectory() as tmp:
            manifest = ev.write_evidence_dir([f], tmp)
            self.assertEqual(manifest["count"], 1)
            names = os.listdir(tmp)
            http_files = [n for n in names if n.endswith(".http")]
            self.assertEqual(len(http_files), 1)
            body = open(os.path.join(tmp, http_files[0])).read()
            self.assertIn("# AegisOps evidence bundle", body)
            self.assertIn("GET http://x.example/.env HTTP/1.1", body)
            self.assertIn("--- reproducible curl ---", body)
            doc = json.load(open(os.path.join(tmp, "manifest.json")))
            self.assertEqual(doc["manifest"]["head"], manifest["head"])
            ok, _ = ev.verify_manifest(doc["manifest"], doc["bundles"])
            self.assertTrue(ok)
            readme = open(os.path.join(tmp, "README.md")).read()
            self.assertIn(manifest["head"], readme)

    def test_findings_without_bundles_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = ev.write_evidence_dir([_finding()], tmp)
            self.assertEqual(manifest["count"], 0)
            self.assertEqual([n for n in os.listdir(tmp) if n.endswith(".http")], [])


# ---------------------------------------------------------------------------
# Plugin API
# ---------------------------------------------------------------------------

class RegistryTests(unittest.TestCase):
    def test_register_returns_fn_and_stores_metadata(self):
        registry = ProbeRegistry()
        fn = lambda base: []
        self.assertIs(registry.register("p", fn, owasp="A05", cwe="CWE-200"), fn)
        probe = registry.probes()[0]
        self.assertEqual(probe["passive"], False)
        self.assertEqual(probe["auth"], False)
        self.assertEqual(probe["description"], "")

    def test_len_and_contains(self):
        registry = ProbeRegistry()
        registry.register("p", lambda b: [], owasp="A05", cwe="CWE-200")
        self.assertEqual(len(registry), 1)
        self.assertIn("p", registry)
        self.assertNotIn("q", registry)

    def test_probes_sorted_by_name(self):
        registry = ProbeRegistry()
        registry.register("zeta", lambda b: [], owasp="A05", cwe="CWE-200")
        registry.register("alpha", lambda b: [], owasp="A05", cwe="CWE-200")
        self.assertEqual([p["name"] for p in registry.probes()], ["alpha", "zeta"])

    def test_duplicate_name_rejected(self):
        registry = ProbeRegistry()
        registry.register("p", lambda b: [], owasp="A05", cwe="CWE-200")
        with self.assertRaises(ValueError):
            registry.register("p", lambda b: [], owasp="A05", cwe="CWE-200")

    def test_non_callable_rejected(self):
        registry = ProbeRegistry()
        with self.assertRaises(TypeError):
            registry.register("p", "not-a-function", owasp="A05", cwe="CWE-200")


class LoadPluginsTests(unittest.TestCase):
    def write(self, tmp, name, body):
        with open(os.path.join(tmp, name), "w") as fh:
            fh.write(body)

    def test_missing_directory(self):
        registry, errors = load_plugins("/nonexistent-plugins-xyz")
        self.assertEqual(len(registry), 0)
        self.assertEqual(len(errors), 1)
        self.assertIn("not found", errors[0])

    def test_none_directory(self):
        _registry, errors = load_plugins(None)
        self.assertIn("not found", errors[0])

    def test_good_plugin_loads(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "good.py",
                       "def check(base):\n    return []\n"
                       "def register(r):\n    r.register('good', check, owasp='A05', cwe='CWE-200')\n")
            registry, errors = load_plugins(tmp)
            self.assertEqual(errors, [])
            self.assertIn("good", registry)

    def test_missing_register_collected(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "noreg.py", "X = 1\n")
            registry, errors = load_plugins(tmp)
            self.assertEqual(len(registry), 0)
            self.assertIn("no register(registry) function", errors[0])

    def test_import_crash_collected_others_still_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "bad.py", "raise RuntimeError('boom')\n")
            self.write(tmp, "good.py",
                       "def register(r):\n    r.register('good', lambda b: [], owasp='A05', cwe='CWE-200')\n")
            registry, errors = load_plugins(tmp)
            self.assertIn("good", registry)
            self.assertEqual(len(errors), 1)
            self.assertIn("RuntimeError: boom", errors[0])

    def test_duplicate_registration_collected(self):
        with tempfile.TemporaryDirectory() as tmp:
            body = ("def register(r):\n"
                    "    r.register('dup', lambda b: [], owasp='A05', cwe='CWE-200')\n"
                    "    r.register('dup', lambda b: [], owasp='A05', cwe='CWE-200')\n")
            self.write(tmp, "dup.py", body)
            _registry, errors = load_plugins(tmp)
            self.assertIn("duplicate probe name", errors[0])

    def test_underscore_and_non_py_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "_hidden.py", "raise RuntimeError('should not load')\n")
            self.write(tmp, "notes.txt", "raise RuntimeError('should not load')\n")
            _registry, errors = load_plugins(tmp)
            self.assertEqual(errors, [])


class RunPluginProbeTests(unittest.TestCase):
    def probe(self, fn, name="p"):
        return {"name": name, "fn": fn, "owasp": "A05:2021", "cwe": "CWE-200",
                "passive": False, "auth": False, "description": ""}

    def test_defaults_annotated(self):
        findings = run_plugin_probe(self.probe(lambda b: [{"severity": "low", "title": "t"}]),
                                    "http://x.example")
        self.assertEqual(findings[0]["check"], "p")
        self.assertEqual(findings[0]["owasp"], "A05:2021")
        self.assertEqual(findings[0]["cwe"], "CWE-200")
        self.assertEqual(findings[0]["source"], "plugin")

    def test_preset_check_preserved(self):
        findings = run_plugin_probe(
            self.probe(lambda b: [{"check": "custom", "severity": "low", "title": "t"}]),
            "http://x.example")
        self.assertEqual(findings[0]["check"], "custom")

    def test_none_return_is_empty(self):
        self.assertEqual(run_plugin_probe(self.probe(lambda b: None), "http://x.example"), [])

    def test_crash_isolated_as_info(self):
        def boom(base):
            raise KeyError("nope")

        findings = run_plugin_probe(self.probe(boom, name="crasher"), "http://x.example")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "info")
        self.assertEqual(findings[0]["title"], "Plugin probe 'crasher' crashed")
        self.assertEqual(findings[0]["evidence"], "plugin probe raised an exception")
        self.assertIn("KeyError", findings[0]["detail"])


class ExamplePluginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry, cls.errors = load_plugins(os.path.join(ROOT, "plugins"))

    def tearDown(self):
        tools.clear_replay()

    def test_shipped_example_registers_clean(self):
        self.assertEqual(self.errors, [])
        self.assertIn("server-banner", self.registry)
        probe = self.registry.probes()[0]
        self.assertTrue(probe["passive"])
        self.assertIn("CWE-200", probe["cwe"])

    def run_banner(self, server_header, status=200):
        tools.set_replay([{"method": "GET", "url": "http://x.example/",
                           "request_headers": {}, "request_body": "",
                           "status": status, "response_headers": {"Server": server_header},
                           "response_body": "ok"}])
        probe = self.registry.probes()[0]
        return run_plugin_probe(probe, "http://x.example")

    def test_versioned_banner_fires(self):
        findings = self.run_banner("Apache/2.4.57 (Unix)")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "low")
        self.assertIn("Apache/2.4.57", findings[0]["evidence"])
        self.assertEqual(findings[0]["source"], "plugin")

    def test_generic_banner_silent(self):
        self.assertEqual(self.run_banner("cloudflare"), [])
        tools.clear_replay()
        self.assertEqual(self.run_banner("nginx"), [])

    def test_failed_fetch_silent(self):
        self.assertEqual(self.run_banner("Apache/2.4", status=0), [])


# ---------------------------------------------------------------------------
# Replay units
# ---------------------------------------------------------------------------

def _rf(check="ssrf", severity="critical", title="T", target="http://x.example/",
        evidence="ev", priority=115, **kw):
    f = {"check": check, "severity": severity, "title": title, "target": target,
         "evidence": evidence, "priority": priority}
    f.update(kw)
    return f


class FindingsHashTests(unittest.TestCase):
    def test_order_independent(self):
        a = [_rf(title="A"), _rf(title="B")]
        self.assertEqual(findings_hash(a), findings_hash(list(reversed(a))))

    def test_ignores_noncanonical_fields(self):
        self.assertEqual(findings_hash([_rf(why="one", fix="x")]),
                         findings_hash([_rf(why="two", fix="y")]))

    def test_hash_shape(self):
        digest = findings_hash([_rf()])
        self.assertEqual(len(digest), 64)
        int(digest, 16)


HASH_SENSITIVITY = [
    ("severity", {"severity": "high"}),
    ("title", {"title": "Other"}),
    ("target", {"target": "http://y.example/"}),
    ("evidence", {"evidence": "different"}),
    ("priority", {"priority": 1}),
    ("check", {"check": "cors"}),
]


def _hash_make(case):
    _name, change = case

    def test(self):
        self.assertNotEqual(findings_hash([_rf()]), findings_hash([_rf(**change)]))

    return test


_param(FindingsHashTests, [(c[0], c) for c in HASH_SENSITIVITY], _hash_make)


class RecordingTests(unittest.TestCase):
    def test_build_recording_structure(self):
        result = {"score": 42, "findings": [_rf(), _rf(title="B")]}
        tls_obs = [{"host": "a.example", "versions": {}}, {"host": "b.example", "versions": {}}]
        rec = build_recording(result, [REC], tls_obs, {"seed": 7})
        self.assertEqual(rec["format"], "aegisops-recording-v1")
        self.assertEqual(rec["score"], 42)
        self.assertEqual(rec["findingCount"], 2)
        self.assertEqual(set(rec["tlsObservations"]), {"a.example", "b.example"})
        self.assertEqual(rec["findingsHash"], findings_hash(result["findings"]))

    def test_replay_roundtrip_with_stub_agent(self):
        findings = [_rf()]
        recording = build_recording({"score": 42, "findings": findings}, [], [],
                                    {"seed": 7, "targets": ["http://x.example"]})

        class StubAgent:
            def run(self):
                return {"score": 42, "findings": [_rf()]}

        outcome = replay_recording(recording, lambda config: StubAgent())
        self.assertTrue(outcome["hashMatch"])
        self.assertTrue(outcome["scoreMatch"])
        self.assertEqual(outcome["misses"], [])

    def test_replay_mismatch_reported(self):
        recording = build_recording({"score": 42, "findings": [_rf()]}, [], [],
                                    {"seed": 7})

        class StubAgent:
            def run(self):
                return {"score": 99, "findings": [_rf(title="Different")]}

        outcome = replay_recording(recording, lambda config: StubAgent())
        self.assertFalse(outcome["hashMatch"])
        self.assertFalse(outcome["scoreMatch"])
        self.assertNotEqual(outcome["originalHash"], outcome["replayHash"])

    def test_replay_materializes_config_snapshot(self):
        recording = build_recording(
            {"score": 1, "findings": []}, [], [],
            {"seed": 7, "config_files": {"nginx.conf": "server {}", "../evil.conf": "x"}})
        seen = {}

        class StubAgent:
            def run(self):
                seen["config_dir"] = self.config_dir
                seen["files"] = sorted(os.listdir(self.config_dir))
                seen["body"] = open(os.path.join(self.config_dir, "nginx.conf")).read()
                return {"score": 1, "findings": []}

        def factory(config):
            agent = StubAgent()
            agent.config_dir = config["config_dir"]
            return agent

        replay_recording(recording, factory)
        self.assertEqual(seen["files"], ["evil.conf", "nginx.conf"])  # basename-sanitized
        self.assertEqual(seen["body"], "server {}")

    def test_replay_clears_transport_after(self):
        recording = build_recording({"score": 1, "findings": []}, [], [], {"seed": 7})

        class StubAgent:
            def run(self):
                return {"score": 1, "findings": []}

        replay_recording(recording, lambda config: StubAgent())
        self.assertIsNone(tools._REPLAY)
        self.assertIsNone(tools._SEED)


# ---------------------------------------------------------------------------
# Mutation registry units (live survival runs are in the integration file)
# ---------------------------------------------------------------------------

class MutationRegistryTests(unittest.TestCase):
    EXPECTED = {"exposed-files", "reflection", "open-redirect", "idor-bac",
                "jwt-none", "path-traversal", "mass-assignment", "ssrf",
                "state-machine", "race", "graphql-introspection",
                "reset-poisoning", "object-injection", "template-injection",
                "cache-key", "jwt-kid", "user-enumeration"}

    def test_registry_covers_seventeen_checks(self):
        self.assertEqual(set(mutations.MUTATIONS), self.EXPECTED)

    def test_unknown_check_skipped(self):
        result = mutations.run_fix_survival("http://x.example", ["security-headers"])
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["summary"], "fixes survived 0/0 sibling mutations")
        self.assertEqual(result["per_check"], {})

    def test_counts_and_breached_list(self):
        original = mutations.MUTATIONS["jwt-none"]
        mutations.MUTATIONS["jwt-none"] = lambda base: [
            ("held", False, "-> 401"), ("broke", True, "-> 200")]
        try:
            result = mutations.run_fix_survival("http://x.example/", ["jwt-none", "jwt-none"])
        finally:
            mutations.MUTATIONS["jwt-none"] = original
        self.assertEqual(result["total"], 2)  # duplicate check deduped
        self.assertEqual(result["survived"], 1)
        self.assertEqual(result["breached"],
                         [{"check": "jwt-none", "mutation": "broke", "detail": "-> 200"}])
        self.assertEqual(result["summary"], "fixes survived 1/2 sibling mutations")
        self.assertEqual(result["per_check"]["jwt-none"][0],
                         {"mutation": "held", "breached": False, "detail": "-> 401"})

    def test_trailing_slash_stripped_from_base(self):
        seen = {}

        def fake(base):
            seen["base"] = base
            return []

        original = mutations.MUTATIONS["race"]
        mutations.MUTATIONS["race"] = fake
        try:
            mutations.run_fix_survival("http://x.example/", ["race"])
        finally:
            mutations.MUTATIONS["race"] = original
        self.assertEqual(seen["base"], "http://x.example")



class OsvReplayHashStabilityTests(unittest.TestCase):
    """Regression: OSV-unavailable evidence carried the raw exception
    text, so a live run ("Tunnel connection failed: 403...") hashed
    differently from its replay ("OSV replay status 0"). Evidence is
    now a stable string; the volatile error lives in "detail", which
    the findings-hash canon excludes."""

    def _osv_findings_with_error(self, exc):
        original = tools._osv_querybatch

        def boom(queries):
            raise exc

        tools._osv_querybatch = boom
        try:
            return tools.check_dependencies_osv(
                [("requests", "2.19.0", "PyPI")])
        finally:
            tools._osv_querybatch = original

    def test_evidence_stable_across_live_and_replay_errors(self):
        live = self._osv_findings_with_error(
            RuntimeError("Tunnel connection failed: 403 Forbidden"))
        replay = self._osv_findings_with_error(
            RuntimeError("OSV replay status 0"))
        self.assertEqual(live[0]["evidence"], "OSV API unreachable")
        self.assertEqual(replay[0]["evidence"], "OSV API unreachable")
        self.assertIn("Tunnel connection failed", live[0]["detail"])
        self.assertIn("OSV replay status 0", replay[0]["detail"])
        self.assertEqual(findings_hash(live), findings_hash(replay))

if __name__ == "__main__":
    unittest.main()
