# AegisOps — Live Web Posture Agent (SLAY HACKS submission, v11)

> **⏱ 60-second judge walkthrough (zero setup):** open the live demo →
> click **“Run full judge walkthrough”**. In ~19 seconds you will see the
> agent perceive a weak shop (posture **13/100**), rank **67 findings**
> (9 critical), chain them into **24 attack paths**, generate **50
> remediation artifacts**, then re-probe the fixed deployment and flip
> every probe to PASS as the score animates to **100/100** — **60 resolved
> · 5 still open (dependency advisories) · 0 new**, with every fix
> surviving **74 sibling mutations**. The demo fetches the latest
> published results at load and labels them **LIVE** with a timestamp;
> if the fetch fails it falls back to the bundled recorded run and says
> so — static data is never presented as live. Then toggle fixes in the
> what-if simulator and watch attack paths break.
> Live demo: https://2t2ot.github.io/aegisops/ · Repo: https://github.com/2t2ot/aegisops
> Video demo: VIDEO_URL (v10 approved demo; numbers below are v11)

## Inspiration
Security scanners tell you what *might* be wrong. Nobody proves the fix
worked on the live site, nobody shows how the holes combine into a breach,
and nobody publishes their accuracy numbers. AegisOps does all three.

## What it does
AegisOps is an autonomous security-posture agent. It discovers the real
route surface first — HTML links/forms, JS bundles (including
`${host}/…` template paths), source maps, robots.txt, sitemap.xml,
OpenAPI specs, plus a bounded same-origin crawl — then probes the live
deployment with **50 OWASP-mapped checks** running in parallel (headers
with *value* analysis, deep TLS, SQL injection differentials, XXE,
DOM-XSS source→sink, prototype pollution, subdomain takeover, SSRF,
IDOR, cache poisoning, race conditions, template injection, JWT
alg=none and `kid` traversal, path traversal, mass assignment, object
injection, GraphQL introspection, reset-link poisoning, a two-account
authenticated BAC/IDOR matrix, config-as-code scanning of
nginx/Apache/Dockerfiles, an AI-generated-apps pack for exposed keys and
open Supabase/Firebase rules, OSV dependency audit…), ranks findings by
severity × exposure, **chains them into causal attack paths** with
blast-radius scores and plain-language breach scenarios, generates
remediation (SARIF 2.1.0, a `.patch`, hardened server configs, a full
**PR loop**: fix branch → merge → automatic retest → verification
comment), then **re-probes the fixed deployment to verify closure** and
**mutation-tests its own fixes** — 74 sibling variants, all resisted.
Every finding ships reproducible evidence: raw request, raw response, a
curl command, and a hash-chained manifest (100% completeness, tested).

Recorded run (bundled weak shop): **67 findings (9C/29H/20M/9L)**, posture
**13 → 100**, verify **60 resolved / 5 open / 0 new**. The 5 open items are
OSV dependency advisories — shown honestly; they close by upgrading
packages, not by web config.

## Innovation & AI integration
- **Route discovery → real-estate coverage**: probes fire on the routes
  the app actually exposes (JS-bundle and OpenAPI harvesting included),
  not just conventional paths. Parameterized API routes are prioritized
  under an 80-route cap; same-origin only.
- **Attack-path graph**: competitors list findings; AegisOps shows how
  they combine into breaches ("exposed .env + cross-account IDOR →
  customer-data theft"), scored and priced as labeled risk ranges.
- **Fix-survival proof**: verification doesn't stop at "the trigger died" —
  sibling mutations (encoding/case/order variants) prove the fix holds.
- **Published benchmark**: 62/63 ground-truth recall on seeded estates, 0
  findings on the fixed twin, precision 98.23% across 50 real
  sites measured passively and adjudicated finding-by-finding, and
  **85.5% recall at 99.6% precision across 8 intentionally vulnerable
  apps** (276 ground-truth items) — with full methodology and
  raw-output hashes. The market is full of promises; published numbers
  answer the trust problem of automated scanning.
- **TLS perception fix, measured**: a cert-verify failure now retries
  unverified with the exchange marked, and HTTPError bodies are read as
  evidence. Weak-apps TLS-untrusted recall: 20.8% → 92.4%.
- **Evidence-bound LLM layer**: an LLM may only explain findings, tailor
  fixes to the detected stack, and suggest dedupe merges. Its input is
  finding+evidence JSON only, and a validator rejects any output that
  references facts not in the input — hallucination is structurally
  blocked, with a deterministic offline fallback.
- **Deterministic replay**: seed + recorded responses (now including the
  probe set and discovered-route inventory) reproduce the identical
  findings hash offline, so any judge can re-derive our numbers.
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
- The demo never fakes live results: fetched results are labeled LIVE
  with a timestamp, the bundled fallback is labeled a recorded snapshot,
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
simulator, posture time machine, and live results fetch. **1,138 tests
green (3 consecutive full-suite runs)**: unit, per-detector fire/silent
pairs, discovery, SARIF validation, replay determinism, safety gates,
tenant isolation, demo-data integrity.

## Challenges
Proving runtime bugs deterministically (barrier-synchronized race harness,
seed-pinned replay), chaining findings causally without inflating
severity (every path step must earn its place), discovering real route
surfaces without noise, and measuring false positives honestly across
50 real sites and 8 weak apps — then fixing the tool bugs the
adjudication exposed.

## Accomplishments
50 checks · route discovery · 67 findings · 24 attack paths · 50 artifacts ·
60 verified closures · 74/74 fix-survival mutations · 100% evidence
completeness · published benchmark (98.4% seeded recall, 98.23% real-site
precision, 85.5% weak-apps recall @ 99.6% precision) · live-fetch demo ·
estate mode · PR loop · MCP server · 1,138 tests.

## What's next
Wordlist fuzzing for unpublished routes (explicit consent/noise tradeoff),
POST-body SQLi and framework-aware DOM-XSS dataflow, the hosted SaaS
launch, and a purple-team attacker/defender loop — each documented in
the roadmap, none claimed before it is proven.

## Built With
Python · SARIF 2.1.0 · OWASP Top 10 · CWE · CIS Controls · SOC 2 · ISO
27001 · MITRE ATT&CK · CISA KEV · OSV.dev · GitHub Actions · GitHub Pages ·
Piper TTS · ffmpeg · Pillow · HTML/JS

## Try it
- Live demo (Judge Mode): https://2t2ot.github.io/aegisops/
- Repo: https://github.com/2t2ot/aegisops
- Local: `python3 demo/run_demo_v11.py` (loopback only)
