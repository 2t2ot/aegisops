# Static repo scanners vs AegisOps — Live Web Posture Agent

Most security agents in this field audit **code or repos statically**: they read
source, run rules, and report what *might* be wrong. AegisOps probes the
**live deployed site**, chains findings into attack paths, and then
**re-probes it after remediation** to prove closure — with published
accuracy numbers. That difference is structural, not cosmetic:

| Axis | Static repo scanners (PatchGuard / AegisPR style) | AegisOps — Live Web Posture Agent |
|---|---|---|
| What is examined | Source code, PR diffs, dependency manifests | The running deployment: real HTTP responses, headers *and their values*, cookies, cache behavior, auth flows, server configs |
| Proof standard | Pattern/rule match + static verification | Canary read-back on the live target (SSRF canary, traversal canary, JWT admin acceptance, race wins) + a curl command that reproduces every finding |
| Runtime-only bugs | Invisible (cache poisoning, races, state machines, host-header poisoning need a running server) | First-class probes: cache-key, race, state-transition, reset-poisoning, two-account BAC/IDOR matrix |
| How findings combine | Flat list, severity labels | **Attack-path graph**: 24 causal chains with blast-radius scores, plain-language breach scenarios, and risk-in-money ranges (IBM 2024, labeled estimates) |
| Fix verification | Filters false positives *before* reporting | **Re-probes after remediation**: 60 resolved / 5 open / 0 new — then **mutation-tests its own fixes**: 74/74 sibling mutations resisted |
| Remediation output | Findings list, sometimes patches | SARIF 2.1.0 + `.patch` + nginx/Apache configs + security.txt + 36 issue drafts + **PR loop** (fix branch → merge → auto-retest → verification comment) |
| Measured accuracy | Unpublished | **Published benchmark**: 62/63 ground-truth recall, 0 findings on the fixed twin, precision 98.2% across 50 real sites (passive, adjudicated) — methodology in `BENCHMARK.md` |
| Standards mapping | Severity labels | Every finding: OWASP Top 10 (2021) + CWE + CIS Controls + SOC 2 CC + ISO 27001 Annex A + MITRE ATT&CK + CISA KEV class flags |
| Ongoing monitoring | One-shot scan | Scheduled re-probes, posture time machine, regression alerts (closed→reopened), deploy-webhook auto-retest |
| Reproducibility | Runs vary | Deterministic replay: seed + recorded responses reproduce the identical findings hash offline |
| Production safety | "Run at your own risk" | Safe Mode default; Deep Mode behind ownership verification; scope allowlist, rate limits, hash-chained audit log, kill switch |
| Test suite | Varies (field leaders: 319–322) | **1048 tests**, CI-gated, incl. detector, replay, safety, SaaS-isolation, and demo-data integrity tests |
| Setup | API keys, GitHub app installs | Stdlib-only Python, zero keys: `python -m aegisops.agent <url> --safe` |
| Judge experience | Screenshots of findings | Judge Mode: 60-second walkthrough + what-if simulator + run-on-your-URL live checks |

**Where static scanners are genuinely stronger** (honest): deep code-level
taint analysis inside a repo (AegisPR's PR review), and findings that only
exist in source paths never deployed. AegisOps complements that layer: it
answers the question static analysis cannot — *is the deployed site actually
exploitable right now, how do the holes combine into a breach, and did the
fix actually close it?* Its config-as-code scan also meets static tools on
their own axis: nginx/Apache/Dockerfile findings merge with runtime
findings, source-labeled.

Evidence for every AegisOps cell: `BENCHMARK.md`, `EVAL-V10.md`,
`aegisops-report-v10.json`, `verify-v10.json`, `estate-receipt.json`,
`pr-loop-receipt.json`, `safety-receipt.json`, `tests/` (1048 tests).
