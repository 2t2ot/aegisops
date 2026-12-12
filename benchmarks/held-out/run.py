"""Held-out static run: shallow clone serial, static tier, delete clone.
Private raw output (gitignored). Aggregate goes to RESULTS.md."""
import json, os, shutil, subprocess, sys
sys.path.insert(0, ".")
from aegisops import idor

sel = json.load(open("benchmarks/held-out/raw/selection.json"))["selected"]
out = []
for i, repo in enumerate(sel, 1):
    dest = "benchmarks/held-out/work/clone"
    shutil.rmtree(dest, ignore_errors=True)
    r = subprocess.run(["git", "clone", "--depth", "1", "--quiet",
                        "https://github.com/%s.git" % repo, dest],
                       capture_output=True, text=True, timeout=240)
    if r.returncode != 0:
        out.append({"repo": repo, "clone_failed": r.stderr[:200]})
        print(i, repo, "CLONE FAIL"); continue
    sha = subprocess.run(["git", "-C", dest, "rev-parse", "HEAD"],
                         capture_output=True, text=True).stdout.strip()
    endpoints = idor.read_express_code(dest)
    cands, supp = idor.static_candidates(endpoints)
    def enrich(e):
        d = e.to_dict()
        # handler snippet for labeling (private raw only)
        try:
            text = open(os.path.join(dest, e.file), encoding="utf-8",
                        errors="replace").read()
            d["snippet"] = text[max(0, e.handler_start - 200):
                                e.handler_start + 1200]
        except OSError:
            d["snippet"] = ""
        return d
    out.append({"repo": repo, "sha": sha, "endpoints": len(endpoints),
                "candidates": [enrich(e) for e in cands],
                "suppressed": [enrich(e) for e in supp]})
    print(i, repo, "ep", len(endpoints), "cand", len(cands), "supp", len(supp))
    shutil.rmtree(dest, ignore_errors=True)
    json.dump(out, open("benchmarks/held-out/raw/run.json", "w"), indent=1)
print("TOTAL cand", sum(len(o.get("candidates", [])) for o in out),
      "supp", sum(len(o.get("suppressed", [])) for o in out))
