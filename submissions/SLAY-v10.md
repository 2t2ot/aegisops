# AegisOps — Live Web Posture Agent (SLAY HACKS submission, v10)

> **⏱ 60-second judge walkthrough (zero setup):** open the live demo →
> click **“Run full judge walkthrough”**. In ~19 seconds you will see the
> agent perceive a weak shop (posture **13/100**), rank **67 findings**
> (9 critical), chain them into **24 attack paths**, generate **50
> remediation artifacts**, then re-probe the fixed deployment and flip
> every probe to PASS as the score animates to **100/100** — **60 resolved
> · 5 still open (dependency advisories) · 0 new**, with every fix
> surviving **66 sibling mutations**. Then toggle fixes in the what-if
> simulator and watch attack paths break.
> Live demo: https://2t2ot.github.io/aegisops/ · Repo: https://github.com/2t2ot/aegisops

## Inspiration
Security scanners tell you what *might* be wrong. Nobody proves the fix
worked on the live site, nobody shows how the holes combine into a breach,
and nobody publishes their accuracy numbers. AegisOps does all three.

## What it does
AegisOps is an autonomous security-posture agent. It probes a live web
deployment with **39 OWASP-mapped probes** running in parallel
(headers with *value* analysis, deep TLS, SSRF, IDOR, cache poisoning,
race conditions, template injection, JWT alg=none, path traversal, mass
assignment, object injection, GraphQL introspection, reset-link poisoning,
a two-account authenticated BAC/IDOR matrix, config-as-code scanning of
nginx/Apache/Dockerfiles, an AI-generated-apps pack for exposed keys and
open Supabase/Firebase rules, OSV dependency audit…), ranks findings by
severity × exposure, **chains them into causal attack paths** with
blast-radius scores and plain-language breach scenarios, generates
remediation (SARIF 2.1.0, a `.patch`, hardened server configs, a full
**PR loop**: fix branch → merge → automatic retest → verification
comment), then **re-probes the fixed deployment to verify closure** and
**mutation-tests its own fixes** — 66 sibling variants, all resisted.
Every finding ships reproducible evidence: raw request, raw response, a
curl command, and a hash-chained manifest (100% completeness, tested).

Recorded run (bundled weak shop): **67 findings (9C/29H/20M/9L)**, posture
**13 → 100**, verify **60 resolved / 5 open / 0 new**. The 5 open items are
OSV dependency advisories — shown honestly; they close by upgrading
packages, not by web config.

## Innovation & AI integration
- **Attack-path graph**: competitors list findings; AegisOps shows how
  they combine into breaches ("exposed .env + cross-account IDOR →
  customer-data theft"), scored and priced as labeled risk ranges.
- **Fix-survival proof**: verification doesn't stop at "the trigger died" —
  sibling mutations (encoding/case/order variants) prove the fix holds.
- **Published benchmark**: 62/63 ground-truth recall on seeded estates, 0
  findings on the fixed twin, precision 98.2% across 50 real
  sites measured passively and adjudicated finding-by-finding — with full
  methodology and raw-output hashes. The market is full of promises;
  published numbers answer the trust problem of automated scanning.
- **Arsenal detectors + FP hardening**: JWT `kid` traversal, login user
  enumeration, CORS null-origin reflection, cookie-prefix rules, and a
  pre-connected-socket race detector — each proven fire-on-weak /
  silent-on-fixed. The weak-apps evaluation found 45 false positives;
  differential/structural fixes cut them to 2 (S3 precision 9.1% → 75%,
  Juice Shop 30% → 100%) with zero true positives lost.
- **Evidence-bound LLM layer**: an LLM may only explain findings, tailor
  fixes to the detected stack, and suggest dedupe merges. Its input is
  finding+evidence JSON only, and a validator rejects any output that
  references facts not in the input — hallucination is structurally
  blocked, with a deterministic offline fallback.
- **Deterministic replay**: seed + recorded responses reproduce the
  identical findings hash offline, so any judge can re-derive our numbers.
- **Closed-loop PR automation**: code/dependency fixers leave live (DAST)
  findings manual; our loop generates the fix branch, merges, retests,
  and posts the verification proof automatically.

## Responsible AI & safety
- **Safe Mode is the default** for new targets (passive only, zero
  attack-shaped requests); **Deep Mode** unlocks behind ownership
  verification (DNS TXT / well-known token). Scope allowlists refuse
  out-of-scope targets before any probe; per-target rate limits, a
  hash-chained audit log, and a kill switch make it safe to run against
  production estates you own.
- Our 50-site real-world benchmark used passive mode only, sequentially
  and rate-limited; active probing ran exclusively on local weak apps.
- The demo never fakes live results: recorded runs are labeled,
  CORS-blocked checks say "requires local agent run", and the trust badge
  always shows its scan date with a methodology link.

## SaaS path
The tenant-scoped SaaS core is implemented and proven locally: per-tenant
isolation with hashed API keys, posture history, scheduled scans with
regression webhooks, auto-retest on deploy, white-label branding, and an
agency rollup across clients. `SAAS-ROADMAP.md` details the hosted launch
(SMBs/agencies without security staff, merchant-of-record billing,
$29/$79/$199 tiers, 90-day plan).

## How we built it
Stdlib-only Python (zero third-party dependencies), parallel probe
execution with per-probe timing, ThreadingHTTPServer demo estates
(weak/fixed/partial/legacy + AI-app + TLS targets), Piper TTS video
pipeline, GitHub Pages interactive demo with Judge Mode, what-if
simulator, and posture time machine. 1048 tests green in CI: unit,
per-detector fire/silent pairs, SARIF validation, replay determinism,
safety gates, tenant isolation, demo-data integrity.

## Challenges
Proving runtime bugs deterministically (barrier-synchronized race harness,
seed-pinned replay), chaining findings causally without inflating
severity (every path step must earn its place), and measuring false
positives honestly across 50 real sites and 8 weak apps —
then fixing the tool bugs the adjudication exposed.

## Accomplishments
42 probes · 67 findings · 24 attack paths · 50 artifacts · 60 verified
closures · 74/74 fix-survival mutations · 100% evidence completeness ·
published benchmark (98.4% seeded recall, 98.2% real-site
precision) · estate mode · PR loop · MCP server · 1048 tests.

## What's next
Route discovery (crawl/OpenAPI import) so every probe fires on real
estates, the hosted SaaS launch, and a purple-team attacker/defender loop
— each documented in the roadmap, none claimed before it is proven.

## Built With
Python · SARIF 2.1.0 · OWASP Top 10 · CWE · CIS Controls · SOC 2 · ISO
27001 · MITRE ATT&CK · CISA KEV · OSV.dev · GitHub Actions · GitHub Pages ·
Piper TTS · ffmpeg · Pillow · HTML/JS

## Try it
- Live demo (Judge Mode): https://2t2ot.github.io/aegisops/
- Repo: https://github.com/2t2ot/aegisops
- Local: `python3 demo/run_demo_v10.py` (loopback only)
