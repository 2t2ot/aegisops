"""Finding → PR → Retest → Proof, proven on our own estate (local git).

1. Scan the weak shop + weak configs.
2. Generate the PR package (branch, patch, PR body, fixed config files).
3. In a local git repo: commit weak configs on main, apply the PR files
   on the fix branch, merge.
4. Automatic retest: config scan of merged configs + runtime re-probe of
   a scratch target serving the GENERATED nginx hardening (headers +
   blocked paths parsed from the generated conf) → verification comment.
Receipt: pr-loop-receipt.json + pr-loop/ artifacts.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from demo.target_server import WeakHandler
from demo.fixed_target_server import FixedHandler
from aegisops.agent import AegisAgent
from aegisops import prloop
from aegisops.configscan import scan_config_dir, parse_nginx_headers, parse_nginx_blocked_paths

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTH = {"username": "alice", "password": "wonderland",
        "other_user": {"username": "bob", "password": "builder"},
        "victim_marker": "alice@example.com"}


def serve(handler, port):
    s = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def git(repo, *args):
    subprocess.run(["git", "-C", repo, "-c", "user.email=aegisops@demo",
                    "-c", "user.name=AegisOps", *args],
                   check=True, capture_output=True)


def make_config_applied_handler(nginx_conf_text):
    """Scratch target: weak shop behind the GENERATED nginx hardening."""
    headers = parse_nginx_headers(nginx_conf_text)
    blocked = parse_nginx_blocked_paths(nginx_conf_text)

    class ConfigAppliedHandler(WeakHandler):
        def _send(self, code, body, extra=None, ctype="text/html"):
            extra = dict(extra or {})
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Set-Cookie", "session=demo-session; Path=/; Secure; HttpOnly; SameSite=Lax")
            for k, v in extra.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?")[0]
            if path in blocked or ("__regex_block__" in blocked and
                                   re.match(r"/\.(env|git|svn|aws)", path)):
                self._send(404, b"not found")
                return
            super().do_GET()

    return ConfigAppliedHandler


def main():
    weak = serve(WeakHandler, 8791)
    fixed = serve(FixedHandler, 8792)
    repo = tempfile.mkdtemp(prefix="aegisops-prloop-")
    try:
        agent = AegisAgent(["http://127.0.0.1:8791"],
                           [("lodash", "4.17.20", "npm"), ("express", "4.17.1", "npm")],
                           auth=AUTH, config_dir=os.path.join(ROOT, "demo", "configs"),
                           log=lambda *_: None, seed=42)
        result = agent.run()
        result["targets"] = ["http://127.0.0.1:8791"]
        outdir = os.path.join(ROOT, "pr-loop")
        if os.path.isdir(outdir):
            shutil.rmtree(outdir)
        paths = prloop.write_pr_package(result, outdir)

        # Local git cycle: main = weak configs; fix branch = PR files; merge.
        git(repo, "init", "-q", "-b", "main")
        for fname in os.listdir(os.path.join(ROOT, "demo", "configs")):
            shutil.copy(os.path.join(ROOT, "demo", "configs", fname),
                        os.path.join(repo, fname))
        git(repo, "add", "-A"); git(repo, "commit", "-qm", "weak configs (pre-fix)")
        branch = prloop.pr_branch_name(result)
        git(repo, "checkout", "-qb", branch)
        for name in ("nginx-hardening.conf", "apache-hardening.conf", "security.txt"):
            if name in paths:
                shutil.copy(paths[name], os.path.join(repo, name))
        shutil.copy(paths["pr_body"], os.path.join(repo, "PR-BODY.md"))
        git(repo, "add", "-A"); git(repo, "commit", "-qm", "AegisOps security fix")
        git(repo, "checkout", "-q", "main")
        git(repo, "merge", "-q", "--no-ff", branch, "-m", "merge AegisOps fix PR")
        log = subprocess.run(["git", "-C", repo, "log", "--oneline"],
                             capture_output=True, text=True).stdout.strip().splitlines()

        # Automatic retest 1: config scan of the merged repo configs.
        merged_scan = scan_config_dir(repo)
        # Automatic retest 2: runtime re-probe behind generated nginx conf.
        nginx_text = open(paths["nginx-hardening.conf"]).read()
        applied = serve(make_config_applied_handler(nginx_text), 8793)
        try:
            before_titles = {f["title"] for f in result["findings"]}
            after = AegisAgent(["http://127.0.0.1:8793"], auth=AUTH,
                               log=lambda *_: None, seed=42).run()
            after_titles = {f["title"] for f in after["findings"]}
            header_closed = sorted(t for t in before_titles - after_titles
                                   if "header" in t.lower() or "Sensitive file" in t)
        finally:
            applied.shutdown()
        # Full verification vs the fixed deployment (the PR's retest gate).
        agent.config_dir = os.path.join(ROOT, "demo", "configs-fixed")
        verification = agent.verify_against(["http://127.0.0.1:8792"])
        fixed_result = AegisAgent(["http://127.0.0.1:8792"], auth=AUTH,
                                  log=lambda *_: None, seed=42).run()
        comment = prloop.verification_comment(result["score"], fixed_result["score"],
                                              verification)
        with open(os.path.join(outdir, "VERIFICATION-COMMENT.md"), "w") as fh:
            fh.write(comment)

        receipt = {
            "branch": branch, "git_log": log,
            "score_before": result["score"], "score_after": fixed_result["score"],
            "findings_before": len(result["findings"]),
            "resolved": len(verification["resolved"]),
            "still_open": verification["still_open"],
            "new": len(verification["new"]),
            "fix_survival": verification["fixSurvival"]["summary"],
            "merged_config_findings": len(merged_scan),
            "autofix_runtime_closed": header_closed,
            "autofix_score": after["score"],
        }
        with open(os.path.join(ROOT, "pr-loop-receipt.json"), "w") as fh:
            json.dump(receipt, fh, indent=2)
        print("branch:", branch)
        print("score:", result["score"], "->", fixed_result["score"],
              "| resolved:", len(verification["resolved"]),
              "still open:", len(verification["still_open"]))
        print("merged config findings:", len(merged_scan),
              "| autofix runtime closed:", len(header_closed),
              "| autofix score:", after["score"])
        print("survival:", verification["fixSurvival"]["summary"])
    finally:
        weak.shutdown(); fixed.shutdown()


if __name__ == "__main__":
    main()
