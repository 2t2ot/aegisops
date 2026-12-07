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
            self.findings += tools.check_exposed_paths(url)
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
        for f in deduped:
            f["priority"] = SEV_WEIGHT.get(f["severity"], 1) + 5 * (counts[f["check"]] - 1)
        self.findings = sorted(deduped, key=lambda f: -f["priority"])
        self._step("PLAN", f"{len(self.findings)} findings ranked; top: "
                   + (self.findings[0]["title"] if self.findings else "none"))

    def act(self):
        actions = []
        for f in self.findings:
            if f["severity"] in ("critical", "high"):
                actions.append({"type": "github-issue",
                                "title": f"[AegisOps] {f['title']}",
                                "body": f"**Target:** {f['target']}\n**Severity:** {f['severity']}\n"
                                        f"**Evidence:** {f['evidence']}\n**Why it matters:** {f['why']}\n"
                                        f"**Fix:** {f['fix']}\n\n_Filed autonomously by AegisOps; re-run to verify closure._"})
            elif f["check"] == "security-headers":
                actions.append({"type": "header-snippet", "title": f["title"], "body": f["fix"]})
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
        self._step("VERIFY", f"{len(fixed)} findings resolved, {len(after & before)} still open")
        self.findings = saved
        return {"resolved": sorted(fixed), "still_open": sorted(after & before)}

    def run(self):
        self._step("START", f"AegisOps run over {len(self.targets)} target(s)")
        self.perceive()
        self.plan()
        actions = self.act()
        score = max(0, 100 - sum(SEV_WEIGHT[f["severity"]] for f in self.findings) // 4)
        self._step("DONE", f"Posture score: {score}/100")
        return {"score": score, "findings": self.findings, "actions": actions, "trace": self.trace}

def main(argv=None):
    argv = argv or sys.argv[1:]
    targets = [a for a in argv if a.startswith("http")]
    pkg_file = next((a for a in argv if a.endswith("package.json")), None)
    packages = []
    if pkg_file:
        packages = tools.parse_package_json(open(pkg_file).read())
    if not targets:
        print("usage: python -m aegisops.agent <url> [url...] [package.json]")
        return 2
    result = AegisAgent(targets, packages).run()
    out = os.environ.get("AEGISOPS_OUT", "aegisops-report.json")
    json.dump(result, open(out, "w"), indent=2)
    print(f"\nReport written to {out}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper():8}] {f['title']}  ({f['target']})")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
