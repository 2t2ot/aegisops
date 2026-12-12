# AegisOps v10 — build report

Build window: Dec 7, 2026, 12:07 EET → 17:25 EET (5h 18m).
Direction: ashly — "اقصى حاجه انت ممكن تعملها" (the absolute maximum),
"خارق من غير كدب ولا تحوير" (superhuman, zero lying/twisting), published
benchmark + FP measurement with proofs. **Nothing published** — preview
awaits ashly's approval (media gate).

## Headline numbers (recorded run, Dec 7 2026)

| Metric | v9 | v10 |
|---|---:|---:|
| Findings | 43 (7C/18H/11M/7L) | **67 (9C/29H/20M/9L)** |
| Probes | 26 | **42** |
| Posture | 13 → 100 | **13 → 100** (fixed twin 0 findings) |
| Remediation artifacts | 37 | **50** |
| Verify | 38/5/0 | **60/5/0** |
| Fix survival | — | **74/74 mutations resisted** |
| Attack paths | — | **24** (worst blast 100) |
| Evidence completeness | — | **100% (67/67)** |
| Estate | — | **29/100, 115 findings, 1.12× parallel speedup (median of 3, shared VM)** |
| Tests | 32 | **1048** (249.6s, 3× green) |
| Benchmark recall (seeded) | — | **62/63 = 98.4%** (63/63 with plugin) |
| Real-site precision (50, passive) | — | **98.2%** (333 TP / 6 FP) |
| Weak-apps recall | — | **69.2%** (8 apps) |

## What was built

**Detection (42 probes):** header-value analysis (weak CSP/HSTS/XFO values,
not just presence), deep TLS (protocol matrix + cert expiry/self-signed/
hostname), security.txt completeness (RFC 9116 fields + expiry),
authenticated pack (login flow, post-auth cookie flags, session fixation,
lockout, **two-account BAC/IDOR matrix** — both read directions +
reversible no-op write + own-object controls), monitoring signals
(request-correlation id, audit endpoints), robots/sourcemap/OpenAPI/
error-disclosure, config-as-code (nginx/Apache/Dockerfile), AI-app pack
(JS-bundle key exposure with redacted evidence, Supabase open-RLS,
Firebase open-rules), honeytoken canary, and the arsenal pack:
JWT `kid` path traversal (control-token distinguished from unverified
signatures), login user enumeration, CORS null-origin reflection,
cookie-prefix (`__Host-`/`__Secure-`) rules, HTTP→HTTPS redirect, and
a pre-connected-socket race detector (8/8 concurrent wins, deterministic
under load). Parallel execution with
per-probe timings and crash isolation; deterministic merge.

**Reasoning:** causal attack-path graph with blast-radius scoring and
plain-language breach scenarios; risk-in-money ranges (IBM Cost of a
Data Breach 2024, labeled estimates); compliance mapping (OWASP + CIS +
SOC 2 + ISO 27001 + ATT&CK + KEV classes); evidence-bound LLM layer
(validator rejects facts not in input; deterministic fallback); agentic
triage Q&A under the same contract.

**Action:** SARIF 2.1.0, patches, hardened configs, issue drafts, PR loop
(branch → merge → auto-retest → verification comment; generated nginx
closed 11 findings at runtime in the local proof), Jira payloads, GitHub
Action, compliance report (HTML + stdlib PDF), trust badge + public
score page, MCP server, REST API.

**Verification:** re-probe diff (60/5/0), 74-mutation fix-survival
self-test, deterministic replay (identical findings hash offline),
evidence bundles with hash-chained manifest (100% completeness).

**Operations:** estate mode (4 targets, worst-weighted score), tenant-
scoped SaaS core (hashed API keys, isolation proven), scheduled scans +
regression webhooks, deploy-webhook auto-retest, posture time machine,
agency rollup + white-label branding.

**Trust:** Safe Mode default; Deep Mode behind ownership verification
(DNS TXT + well-known, both proven); scope allowlist; per-target rate
limiting; hash-chained audit log (tamper detected in proof); kill
switch; encrypted credential store. Receipt: `safety-receipt.json`.

**Evaluation:** published benchmark — seeded ground truth (62/63),
50 real sites passive with per-finding TP/FP adjudication, 8
weak apps with recall/precision, FP fixes applied to core with
before/after counts (`EVAL-V10.md`).

**Arsenal provenance (full-arsenal directive, Dec 7 13:32 EET):** every
v10 detector draws on the studied corpus, not narrow defaults — cache-key
poisoning from the Kettle/wcvs cache-key model (unkeyed-header reflection
+ shared-cacheable control); exposed-path and config classes from nuclei
template categories; config-as-code patterns in the semgrep rule style;
the two-account BAC/IDOR matrix from the m0chan/xzemit42 access-control
ladder (read → write → state → tenant); fix-survival sibling mutations
from the joaxcar incomplete-fix doctrine (original blocked + sibling
breach + positive control, ledger R-150); JWT `kid` traversal and
user-enumeration from the auth-bypass primitives census; race detection
via pre-connected sockets (the Turbo Intruder technique). Techniques
without an honest probe model here (request smuggling, XXE, prototype
pollution, subdomain takeover) are listed as roadmap, not claimed.

**Demo/video:** static-demo-v10 (Judge Mode, what-if simulator, time
machine, estate/SaaS/benchmark panels), 10 screenshots, motion-free
video with the highlight fix (outlines 14px outside panels, no fill —
text never covered), SRT, thumbnail, 720p preview.

## Evidence hashes (recorded run)

| File | sha256 |
|---|---|
| aegisops-report-v10.json | `b8fb499f47743c66569f4f2b311272cae62e0500a69da6931f67135c11660bc0` |
| aegisops-report-v10.sarif.json | `6113aece303434d348e3a42ece923428e1c4740c00fa77e0065e975467dd6593` |
| recording-v10.json | `3cf11ebabdefa2592cb2c2c0523276e0486d6a8cebbe5ac03770c9a91dd1a983` |
| verify-v10.json | `74f2077a9b67bb0857060f9f0599911307cd262a1b81450c5a1d222450e116c4` |
| demo-video-v10.mp4 | `faf9122464347869a3b81b39c725aec5e3cffbc7a702ddc5232544daa7794412` |
| preview/preview-v10.mp4 | `1cd9f1c5677444572505a4198b0a3a7e58fa069d1db61bded182a5b62474723a` |

## FP fixes applied from adjudication

From the 50-site passive adjudication (before → after in EVAL-V10.md):
blocked/failed-response guard (403/429/503 or transport failure yields
one honest "inconclusive" info instead of posture claims drawn from a
block page); TLS handshakes routed through the proxy CONNECT with
byte-wise header reads (buffered reads swallowed TLS bytes); legacy
`/security.txt` fallback; CSP `'unsafe-inline'` not flagged when a
nonce/hash/`strict-dynamic` governs it; shared-cacheable excludes
private/no-store/no-cache.

From the weak-apps evaluation (45 FPs → 2 after fixes; S3 precision
9.1% → 75.0%, Juice Shop 30.0% → 100%, zero TPs lost): soft-404
baseline + content signatures for exposed files; differential
arithmetic for template injection; parsed admin markers + control
differential for JWT; persistence read-back for mass assignment;
JSON-structure proof for GraphQL; Vary-aware cache-key; privileged-
content markers for sibling sweep; write-acceptance + PII evidence
for IDOR; idempotent-replay markers for pay/race; session-like cookie
heuristic; reachable-endpoint guard for lockout; structural autoindex
/ robots-segment / error-signature / OpenAPI-UI markers. Regression
tests: `tests/test_v10_fpfixes.py` (27 tests) plus the arsenal suite.

## Honest limits / roadmap (not claimed)

- Route discovery is conventional-route based; crawl/OpenAPI import is
  roadmap (OpenAPI *exposure* is detected; import-driven probing is not).
- A09 logging coverage = observable signals only (request-ids, audit
  endpoints, drift monitoring); log pipelines are not black-box visible.
- TLS 1.0/1.1: the local target attempts legacy minimums but OpenSSL 3.0
  refuses them server-side; the matrix reports what handshakes prove.
- Weak-apps recall excludes classes black-box probing cannot reach
  (e.g., SQLi without an injection oracle) — listed per app in
  `EVAL-V10.md`, counted as misses.
- Hosted SaaS (workers/queue/Postgres/object storage, MoR billing) is
  roadmap; the tenant core is implemented and proven locally.
- Purple-team attacker/defender loop, self-improving detector lab, and
  board-ready PDF are post-competition phases in `SAAS-ROADMAP.md`.
- Real GitHub PR on the aegisops repo happens at publish time (parent,
  via browser); the PR machinery + local proof are in this build.

## Files

Core: `aegisops/` (agent, tools, attackpath, evidence, mutations, risk,
compliance, configscan, replay, safety, llm, alerts, jira, prloop,
badge, mcp_server, server, sarif, owasp). Demo: `demo/` runners +
`static-demo-v10/`. Docs: `README.md`, `BENCHMARK.md`, `EVAL-V10.md`,
`COMPARISON.md`, `SAAS-ROADMAP.md`, `PLUGINS.md`, `INTEGRATIONS.md`,
`submissions/SLAY-v10.md`, `submissions/ZYRELYX-v10.md`,
`V10-SELF-SCORING.md`. Receipts: `*-receipt.json`, `benchmark-results.json`,
`estate-receipt.json`, `history-v10.json`, `tls-receipt.json`.
