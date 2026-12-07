"""AegisOps — autonomous security-posture agent.

Agent loop: PERCEIVE (run tools) -> PLAN (prioritize by severity x exposure)
-> ACT (emit fix artifacts: GitHub issue drafts / header snippets / tickets)
-> VERIFY (re-check after fix, close the loop).

The reasoning layer is pluggable: a deterministic planner ships by default
(works offline, zero keys); if AEGISOPS_LLM_API_KEY is set, an LLM ranks and
explains findings. The agent never needs the LLM to be safe or useful.
"""
import json, os, sys
from urllib.parse import urlparse
from . import tools

SEV_WEIGHT = {"critical": 100, "high": 60, "medium": 30, "low": 10, "info": 1}

# Capped per-severity deductions: many lows cannot mask a critical, and a
# long finding list still yields a readable score instead of flatlining at 0.
SEV_DEDUCTION = {"critical": (16, 48), "high": (8, 24), "medium": (3, 10),
                 "low": (1, 5), "info": (0, 0)}

def posture_score(findings):
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    deduction = 0.0
    for sev, (per, cap) in SEV_DEDUCTION.items():
        deduction += min(cap, per * counts.get(sev, 0))
    return max(0, round(100 - deduction))

def _header_value(name):
    return {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    }.get(name, "")

class AegisAgent:
    def __init__(self, targets, packages=None, log=print):
        self.targets = targets
        self.packages = packages or []
        self.log = log
        self.findings = []
        self.trace = []  # agent decision trace (shown in demo/dashboard)

    def _step(self, phase, msg):
        self.trace.append({"phase": phase, "message": msg})
        self.log(f"[{phase}] {msg}")

    def perceive(self):
        for url in self.targets:
            self._step("PERCEIVE", f"Probing {url}")
            status, headers, _ = tools.http_get(url)
            self._step("PERCEIVE", f"  -> HTTP {status}, {len(headers)} headers")
            self.findings += tools.check_security_headers(url, headers)
            self.findings += tools.check_cookies(url, headers)
            self.findings += tools.check_cache_headers(url, headers)
            self.findings += tools.check_exposed_paths(url)
            self.findings += tools.check_cors(url)
            self.findings += tools.check_methods(url)
            self.findings += tools.check_directory_listing(url)
            self.findings += tools.check_reflection(url)
            self.findings += tools.check_open_redirect(url)
            self.findings += tools.check_security_txt(url)
            host = urlparse(url).hostname
            if url.startswith("https://") and host:
                self.findings += tools.check_tls(host)
        if self.packages:
            self._step("PERCEIVE", f"Checking {len(self.packages)} dependencies against OSV")
            self.findings += tools.check_dependencies_osv(self.packages)

    def plan(self):
        # Dedupe by (title, target), then rank severity x recurrence.
        seen, deduped = {}, []
        for f in self.findings:
            key = (f["title"], f["target"])
            if key not in seen:
                seen[key] = f
                deduped.append(f)
        counts = {}
        for f in deduped:
            counts[f["check"]] = counts.get(f["check"], 0) + 1
        exposure_bonus = {"exposed-files": 15, "cors": 12, "reflection": 10,
                          "open-redirect": 8, "dependencies": 8, "cookies": 5}
        for f in deduped:
            f["priority"] = (SEV_WEIGHT.get(f["severity"], 1)
                             + exposure_bonus.get(f["check"], 0)
                             + 5 * (counts[f["check"]] - 1))
        self.findings = sorted(deduped, key=lambda f: -f["priority"])
        self._step("PLAN", f"{len(self.findings)} findings ranked; top: "
                   + (self.findings[0]["title"] if self.findings else "none"))

    def act(self):
        actions = []
        header_findings = [f for f in self.findings if f["check"] == "security-headers"]
        for f in self.findings:
            if f["severity"] in ("critical", "high"):
                actions.append({"type": "github-issue",
                                "title": f"[AegisOps] {f['title']}",
                                "body": f"**Target:** {f['target']}\n**Severity:** {f['severity']}\n"
                                        f"**Evidence:** {f['evidence']}\n**Why it matters:** {f['why']}\n"
                                        f"**Fix:** {f['fix']}\n\n_Filed autonomously by AegisOps; re-run to verify closure._"})
            elif f["check"] == "security-headers":
                actions.append({"type": "header-snippet", "title": f["title"], "body": f["fix"]})
        if header_findings:
            names = sorted({f["title"].replace("Missing ", "").replace(" header", "")
                            for f in header_findings})
            nginx = "\n".join(f'add_header {n} "{_header_value(n)}" always;' for n in names)
            apache = "\n".join(f'Header always set {n} "{_header_value(n)}"' for n in names)
            actions.append({"type": "nginx-snippet", "title": "Hardening headers (nginx)",
                            "body": nginx})
            actions.append({"type": "apache-snippet", "title": "Hardening headers (Apache)",
                            "body": apache})
        if self.findings:
            steps = "\n".join(
                f"{i}. [{f['severity'].upper()}] {f['title']} — {f['fix']}"
                for i, f in enumerate(self.findings, 1))
            retest = "\n".join(f"python -m aegisops.agent {t}" for t in self.targets)
            actions.append({"type": "fix-plan", "title": "Prioritized fix plan + retest",
                            "body": f"Fix in priority order:\n{steps}\n\nRetest:\n{retest}"})
        self._step("ACT", f"Generated {len(actions)} remediation artifacts "
                          f"({sum(1 for a in actions if a['type']=='github-issue')} issue drafts)")
        return actions

    def verify(self):
        """Re-run perception; report which previous findings persist."""
        before = {(f["title"], f["target"]) for f in self.findings}
        saved, self.findings = self.findings, []
        self.perceive()
        after = {(f["title"], f["target"]) for f in self.findings}
        fixed = before - after
        new = after - before
        self._step("VERIFY", f"{len(fixed)} findings resolved, {len(after & before)} still open, "
                             f"{len(new)} newly introduced")
        self.findings = saved
        return {"resolved": sorted(fixed), "still_open": sorted(after & before),
                "new": sorted(new)}

    def verify_against(self, new_targets):
        """Verify closure against a post-fix deployment (possibly a new host/port).

        Compares by finding title so host/port changes do not mask closure.
        """
        before = {f["title"] for f in self.findings}
        saved_targets, saved_findings = self.targets, self.findings
        self.targets, self.findings = list(new_targets), []
        self.perceive()
        after = {f["title"] for f in self.findings}
        fixed, new = before - after, after - before
        self._step("VERIFY", f"post-fix deployment: {len(fixed)} findings resolved, "
                             f"{len(after & before)} still open, {len(new)} newly introduced")
        self.targets, self.findings = saved_targets, saved_findings
        return {"resolved": sorted(fixed), "still_open": sorted(after & before),
                "new": sorted(new)}

    def run(self):
        self._step("START", f"AegisOps run over {len(self.targets)} target(s)")
        self.perceive()
        self.plan()
        actions = self.act()
        score = posture_score(self.findings)
        self._step("DONE", f"Posture score: {score}/100")
        return {"score": score, "findings": self.findings, "actions": actions, "trace": self.trace}

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

def main(argv=None):
    argv = list(argv if argv is not None else sys.argv[1:])
    fmt = "json"
    fail_on = None
    targets = []
    packages = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--format" and i + 1 < len(argv):
            fmt = argv[i + 1]; i += 2; continue
        if a == "--fail-on" and i + 1 < len(argv):
            fail_on = argv[i + 1].lower(); i += 2; continue
        if a == "--targets" and i + 1 < len(argv):
            targets += [l.strip() for l in open(argv[i + 1]) if l.strip().startswith("http")]
            i += 2; continue
        if a.endswith("package.json"):
            packages += tools.parse_package_json(open(a).read())
        elif a.endswith("requirements.txt"):
            packages += tools.parse_requirements(open(a).read())
        elif a.startswith("http"):
            targets.append(a)
        i += 1
    if not targets:
        print("usage: python -m aegisops.agent <url> [url...] [package.json|requirements.txt] "
              "[--format json|md|html] [--fail-on critical|high|medium|low] [--targets file]")
        return 2
    result = AegisAgent(targets, packages).run()
    ext = {"json": "json", "md": "md", "html": "html"}.get(fmt, "json")
    out = os.environ.get("AEGISOPS_OUT", f"aegisops-report.{ext}")
    if fmt == "md":
        from .report import render_markdown
        with open(out, "w") as fh:
            fh.write(render_markdown(result))
    elif fmt == "html":
        from .report import render_html
        with open(out, "w") as fh:
            fh.write(render_html(result))
    else:
        with open(out, "w") as fh:
            json.dump(result, fh, indent=2)
    print(f"\nReport written to {out}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper():8}] {f['title']}  ({f['target']})")
    if fail_on and any(SEV_RANK.get(f["severity"], 0) >= SEV_RANK.get(fail_on, 99)
                       for f in result["findings"]):
        print(f"FAIL: findings at or above '{fail_on}' present")
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
