# AegisOps — Live Web Posture Agent (Zyrelyx Global AI submission, v11)

> **⏱ 60-second judge walkthrough (zero setup):** open the live demo →
> click **“Run full judge walkthrough”**. In ~19 seconds you will see the
> agent perceive a weak shop (posture **13/100**), rank **67 findings**
> (9 critical), chain them into **24 attack paths**, generate **50
> remediation artifacts**, then re-probe the fixed deployment and flip
> every probe to PASS as the score animates to **100/100** — **60 resolved
> · 5 still open (dependency advisories) · 0 new**, with every fix
> surviving **74 sibling mutations**. The demo fetches the latest
> published results at load and labels them **LIVE** with a timestamp;
> the bundled fallback is labeled a recorded snapshot, never passed off
> as live. The full agent trace is on screen and in the repo for
> inspection.
> Live demo: https://2t2ot.github.io/aegisops/ · Repo: https://github.com/2t2ot/aegisops
> Video demo: VIDEO_URL (v10 approved demo; numbers below are v11)

## Inspiration
Security scanners tell you what *might* be wrong. Nobody proves the fix
worked on the live site, nobody shows how the holes combine into a breach,
and nobody publishes their accuracy numbers. AegisOps does all three —
autonomously, with an auditable decision trace at every step.

## What it does
AegisOps is an autonomous security-posture agent running a
perceive → plan → act → verify → monitor loop. Perception starts with
**route discovery**: HTML links/forms, JS bundles (absolute, relative,
and `${host}/…` template paths), source maps, robots.txt, sitemap.xml,
and OpenAPI specs, plus a bounded same-origin crawl — so probes fire on
the routes the app actually exposes. It then runs **50 OWASP-mapped
checks** in parallel (header-*value* analysis, deep TLS, SQL injection
differentials, XXE, DOM-XSS source→sink, prototype pollution, subdomain
takeover, SSRF, IDOR, cache poisoning, races, template injection, JWT
alg=none/`kid`, traversal, mass assignment, object injection, GraphQL,
reset poisoning, a two-account authenticated BAC/IDOR matrix,
config-as-code scanning, an AI-generated-apps pack, OSV audit), ranks
findings by severity × exposure, **chains them into causal attack paths**
with blast-radius scores and breach scenarios, generates remediation
(SARIF, patches, hardened configs, a full **PR loop** with automatic
retest), then **re-probes the fixed deployment** and **mutation-tests its
own fixes**. Scheduled monitoring diffs runs, fires regression alerts,
and auto-retests on deploy webhooks. Every finding ships raw request +
raw response + a reproducing curl command in a hash-chained evidence
bundle (100% completeness).

Recorded run: **67 findings (9C/29H/20M/9L)**, posture **13 → 100**,
verify **60/5/0**, fix-survival **74/74**. Estate mode rolls 4
storefronts into one score (29/100, 115 findings).

## Innovation & AI integration
- **Agent trace as a first-class artifact**: every perceive/plan/act/
  verify step is recorded and replayable — `--replay` reproduces the
  identical findings hash offline from seed + recorded responses (v11
  recordings also store the probe set and discovered-route inventory).
- **Attack-path reasoning**: the planner composes findings into causal
  breach chains (later steps must require earlier capabilities), scored
  by blast radius and priced with labeled IBM-2024 risk ranges.
- **Evidence-bound LLM layer**: the LLM explains, tailors fixes to the
  detected stack, and suggests merges — input restricted to
  finding+evidence JSON, output validator rejecting any fact not in the
  input. Anti-hallucination by construction, deterministic fallback.
- **Agentic triage Q&A + MCP server**: `scan_target`, `get_findings`,
  `explain_finding`, `generate_fix`, `retest` — usable from Claude Code
  or Cursor, same evidence contract.
- **Published benchmark**: 62/63 seeded ground-truth recall, 0 fixed-twin
  findings, precision 98.23% across 50 real sites (passive,
  adjudicated), **recall 85.5% at 99.6% precision across 8 weak apps**
  (276 ground-truth items). Falsifiable superiority, methodology and
  hashes public.
- **Measured perception fix**: TLS cert-verify failures retry unverified
  with the exchange marked; HTTPError bodies count as evidence.
  Weak-apps TLS-untrusted recall: 20.8% → 92.4%.
- **Arsenal detectors + FP hardening**: SQLi boolean/error differentials
  (both legs required to confirm), XXE loopback canary, prototype-
  pollution read-back proof, subdomain-takeover DoH+fingerprint, JWT
  `kid` traversal, pre-connected-socket race detection. Weak-apps
  evaluation drove false positives to 1 across 266 verdicts — measured,
  not promised.
- **Fix-survival self-test**: 74 sibling mutations prove the fixes hold —
  verification competitors only describe.

## Responsible AI & safety
Safe Mode by default; Deep Mode behind ownership verification (DNS TXT /
well-known token). Scope allowlists, per-target rate limiting,
hash-chained audit log, kill switch. Active probing only on owned/local
targets; the 50-site benchmark was passive-only. Authenticated testing
uses encrypted-at-rest credentials and reversible writes only. Honest
gaps (dependency advisories left open, A09's observable-signal limits,
unpublished-route fuzzing not yet claimed) are reported, never hidden.

## SaaS path
Tenant-scoped core implemented and proven locally (isolation, hashed API
keys, schedules, regression webhooks, deploy auto-retest, agency rollup,
white-label branding). Hosted launch plan with pricing and unit
economics: `SAAS-ROADMAP.md`.

## How we built it
Stdlib-only Python, parallel probe DAG with per-probe timing and crash
isolation, deterministic merge, seeded demo estates (weak/fixed/partial/
legacy, AI-app, TLS), Piper TTS video, interactive GitHub Pages demo
(Judge Mode, what-if simulator, posture time machine, live results
fetch). **1,138 tests green across 3 consecutive full-suite runs.**

## Challenges
Deterministic proof of nondeterministic bugs (races), causal chaining
without severity inflation, discovering real route surfaces without
noise, and honest false-positive measurement at scale — adjudicating
every finding across 50 real sites and fixing the tool bugs it exposed.

## Accomplishments
50 checks · route discovery · 67 findings · 24 attack paths · 50 artifacts ·
60 verified closures · 74/74 mutations resisted · 100% evidence · published
benchmark (85.5% weak-apps recall @ 99.6% precision) · live-fetch demo ·
PR loop · estate + SaaS core · MCP server · 1,138 tests.

## What's next
Wordlist fuzzing for unpublished routes, POST-body SQLi, framework-aware
DOM-XSS dataflow, hosted SaaS launch, purple-team attacker/defender loop
(roadmap-documented, not claimed early).

## Built With
Python · SARIF 2.1.0 · OWASP · CWE · CIS · SOC 2 · ISO 27001 · ATT&CK ·
KEV · OSV.dev · GitHub Actions/Pages · Piper TTS · ffmpeg · HTML/JS

## Try it
- Live demo (Judge Mode): https://2t2ot.github.io/aegisops/
- Repo: https://github.com/2t2ot/aegisops
- Local: `python3 demo/run_demo_v11.py` (loopback only)
