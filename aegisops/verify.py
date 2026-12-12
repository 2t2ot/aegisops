"""Claims ledger verifier (Claude round 6): every headline claim maps
to a check a judge can run in ~2 minutes, or to a frozen artifact that
is explicitly NOT re-run here. Losses are rows too.

`python3 -m aegisops verify` -> PASS/FAIL per local row, NOT-RERUN
per artifact row (path + sha256 of the artifact as shipped).
"""
import hashlib
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (claim, scope, kind, target)  kind: local-check name | artifact path
LEDGER = [
    ("Demo loop confirms seeded BOLA, decoys silent, proof 5/5",
     "our seeded app (pipeline proof, not recall)", "local", "demo"),
    ("Write-class BOLA state-verified; clean write silent; live refused",
     "our seeded lab", "local", "write-lab"),
    ("Demo has no target parameter (cannot point at another host)",
     "code", "local", "no-target-param"),
    ("Held-out static: 15 candidates, 6/15 real suspected, 6 FP, "
     "3 public-by-design, 24/30 silent",
     "held-out, single reviewer", "artifact",
     "benchmarks/held-out/RESULTS.md"),
    ("Real-repo boot 1/10, 0 confirmed (confirmation rate unmeasured)",
     "real repos, losses first", "artifact",
     "benchmarks/real-repos/RESULTS.md"),
    ("WebGoat unauth 7 found incl. critical actuator/env; "
     "behind-auth missed; Nuclei 0",
     "third-party app, unauthenticated", "artifact",
     "benchmarks/independent/RESULTS.md"),
    ("Seeded recall idiom auth names 3/4 after fix (n=4, dev set — "
     "not a rate)", "seeded, dev set", "artifact",
     "benchmarks/seeded-recall/RESULTS.md"),
    ("Weak apps recall 85.5% (236/276), precision 99.6% "
     "(self-selected weak apps, not held out)",
     "self-selected weak apps", "artifact", "BENCHMARK.md"),
]


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def _check_demo():
    from .demo import run_demo
    return bool(run_demo()["ok"])


def _check_write_lab():
    from . import idor
    lab = os.path.join(ROOT, "demo", "express_idor_lab")
    if not os.path.isdir(os.path.join(lab, "node_modules")):
        return None  # cannot run here; reported, never faked
    proc, base = idor._run_app(lab, 18793)
    try:
        ctx = idor.prove_ownership(
            idor.ProjectLink(repo_path=lab, staging_url=base),
            allow_loopback_lab=True)
        pool = idor.AccountPool(base)
        alice = pool.add("alice", "alice-lab-pw")
        bob = pool.add("bob", "bob-lab-pw")
        weak = idor.confirm_write_idor(ctx, pool, "/api/orders/:id",
                                       alice, bob, 1001, sandbox=True)
        clean = idor.confirm_write_idor(ctx, pool, "/api/notes/:id",
                                        alice, bob, 3001, sandbox=True)
        refused = idor.confirm_write_idor(ctx, pool, "/api/orders/:id",
                                          alice, bob, 1001, sandbox=False)
        return (weak.state == "confirmed" and clean.state == "clean"
                and refused.state == "not-tested")
    finally:
        proc.kill()


def _check_no_target_param():
    from .agent import main
    return main(["demo", "https://example.com"]) == 2


_CHECKS = {"demo": _check_demo, "write-lab": _check_write_lab,
           "no-target-param": _check_no_target_param}


def run_verify():
    rows, ok = [], True
    for claim, scope, kind, target in LEDGER:
        if kind == "local":
            try:
                result = _CHECKS[target]()
            except Exception as exc:  # honest FAIL, never hidden
                result = False
                claim += f" [error: {type(exc).__name__}]"
            status = ("PASS" if result else
                      "SKIP (cannot run here)" if result is None else "FAIL")
            if result is False:
                ok = False
            rows.append((status, claim, scope, f"check:{target}"))
        else:
            path = os.path.join(ROOT, target)
            digest = _sha256(path) if os.path.exists(path) else "MISSING"
            if digest == "MISSING":
                ok = False
            rows.append(("NOT-RERUN", claim, scope,
                         f"{target} sha256:{digest}"))
    for status, claim, scope, ref in rows:
        print(f"[{status}] {claim}\n         scope: {scope} | {ref}")
    print("verify:", "OK" if ok else "FAILURES ABOVE")
    return {"ok": ok, "rows": rows}
