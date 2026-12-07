# Static repo scanners vs AegisOps — Live Web Posture Agent

Most security agents in this field audit **code or repos statically**: they read
source, run rules, and report what *might* be wrong. AegisOps probes the
**live deployed site** and then **re-probes it after remediation** to prove
closure. That difference is structural, not cosmetic:

| Axis | Static repo scanners (PatchGuard / AegisPR style) | AegisOps — Live Web Posture Agent |
|---|---|---|
| What is examined | Source code, PR diffs, dependency manifests | The running deployment: real HTTP responses, headers, cookies, cache behavior, auth flows |
| Proof standard | Pattern/rule match + static verification | Canary read-back on the live target (SSRF canary, traversal canary, JWT admin acceptance, race wins) |
| Runtime-only bugs | Invisible (cache poisoning, races, state machines, host-header poisoning need a running server) | First-class probes: cache-key, race, state-transition, reset-poisoning |
| Fix verification | Filters false positives *before* reporting | **Re-probes after remediation**: 38 resolved / 5 open / 0 new on the recorded run |
| Remediation output | Findings list, sometimes patches | SARIF 2.1.0 + `.patch` + nginx/Apache configs + security.txt + 25 issue drafts + fix plan |
| Standards mapping | Severity labels | Every finding: OWASP Top 10 (2021) category + CWE id, in JSON, SARIF, and demo |
| Ongoing monitoring | One-shot scan | Drift mode: scheduled re-probes with run-to-run diffs (caught a seeded fix + a seeded new exposure) |
| Real-target evidence | Toy repos | 14 real public sites measured in passive mode + full suite on owned targets |
| Setup | API keys, GitHub app installs | Stdlib-only Python, zero keys: `python -m aegisops.agent <url>` |
| Judge experience | Screenshots of findings | Judge Mode: 60-second animated walkthrough + run-on-your-URL live checks |

**Where static scanners are genuinely stronger** (honest): deep code-level
taint analysis inside a repo (AegisPR's PR review), and findings that only
exist in source paths never deployed. AegisOps complements that layer: it
answers the question static analysis cannot — *is the deployed site actually
exploitable right now, and did the fix actually close it?*

Evidence for every AegisOps cell: `EVAL.md`, `OWASP-COVERAGE.md`,
`drift-report.md`, `aegisops-report-v9.json`, `tests/` (32 tests).
