"""Phase 1 end-to-end demo on the Express IDOR lab (loopback only).

discovery -> confirmation -> fix -> 5-step sandbox proof -> PR package.
Writes evidence JSON + hashes to demo/express_idor_lab/evidence/.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from aegisops import idor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "demo", "express_idor_lab")
BASE = "http://127.0.0.1:18787"


def main():
    link = idor.ProjectLink(repo_path=LAB, staging_url=BASE)
    ctx = idor.prove_ownership(link, allow_loopback_lab=True)

    proc, base = idor._run_app(LAB, 18787)
    try:
        pool = idor.AccountPool(base)
        alice = pool.add("alice", "alice-lab-pw", "user")
        pool.add("alice2", "alice2-lab-pw", "user")
        bob = pool.add("bob", "bob-lab-pw", "user")
        pool.add("bob2", "bob2-lab-pw", "user")
        pool.add("admin", "admin-lab-pw", "admin")
        pool.add("admin2", "admin2-lab-pw", "admin")
        seeds = {
            "/api/orders/:id": {"owner": alice, "attacker": bob,
                                "object_id": 1001, "marker": "alice-canary-order"},
            "/api/invoices/:id": {"owner": alice, "attacker": bob,
                                  "object_id": 2001, "marker": "alice-canary-invoice"},
            "/api/notes/:id": {"owner": alice, "attacker": bob,
                               "object_id": 3001, "marker": "alice-canary-note"},
        }
        endpoints, findings = idor.discover_and_confirm(ctx, link, pool, seeds)
    finally:
        proc.kill(); proc.wait()

    for f in findings:
        print(f"[{f.state}] {f.title} — {f.evidence}")

    orders_ep = [e for e in endpoints if e.path == "/api/orders/:id"][0]
    orders_finding = [f for f in findings if f.endpoint["path"] == "/api/orders/:id"][0]
    fix = idor.generate_fix(LAB, orders_ep)
    siblings = idor.sibling_sweep(endpoints, orders_ep)
    print("fix source:", fix["source"], "| root cause:", fix["root_cause"])
    print("siblings:", [s.path for s in siblings])

    work = os.path.join(LAB, "evidence")
    os.makedirs(work, exist_ok=True)
    proof = idor.sandbox_proof(link, orders_ep, fix, seeds["/api/orders/:id"],
                               work)
    print("proof steps:", proof["steps"], "all_pass:", proof["all_pass"])
    pr = idor.write_pr_package(os.path.join(work, "pr-package"),
                               orders_finding, fix, proof, siblings)
    print("PR package:", pr)

    evidence_doc = {
        "endpoint_code_map": idor.endpoint_code_map(endpoints),
        "findings": [f.to_dict() for f in findings],
        "fix_source": fix["source"], "root_cause": fix["root_cause"],
        "siblings": [s.path for s in siblings],
        "proof_steps": proof["steps"], "proof_all_pass": proof["all_pass"],
        "pr": {k: v for k, v in pr.items()},
    }
    blob = json.dumps(evidence_doc, indent=2, sort_keys=True)
    with open(os.path.join(work, "phase1-evidence.json"), "w") as fh:
        fh.write(blob)
    print("evidence sha256:", hashlib.sha256(blob.encode()).hexdigest())
    return 0 if proof["all_pass"] and pr.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
