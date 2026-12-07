# AegisOps — Live Web Posture Agent (SLAY HACKS submission, v9)

> **⏱ 60-second judge walkthrough (zero setup):** open the live demo →
> click **“Run full judge walkthrough”**. In ~19 seconds you will see the
> agent perceive a weak shop (posture **13/100**), rank **43 findings**
> (7 critical), generate **37 remediation artifacts**, then re-probe the
> fixed deployment and flip every probe to PASS as the score animates to
> **100/100** — **38 resolved · 5 still open (dependency advisories) · 0 new**.
> Then paste any URL into “Run on your URL” for live browser checks.
> Live demo: https://2t2ot.github.io/aegisops/ · Repo: https://github.com/2t2ot/aegisops

## Inspiration
Security scanners tell you what *might* be wrong. Nobody proves the fix
worked on the live site. AegisOps closes that loop autonomously.

## What it does
AegisOps is an autonomous security-posture agent. It probes a live web
deployment with **26 OWASP-mapped probes** (headers/TLS/cookies/CORS, SSRF,
IDOR, cache poisoning, race conditions, template injection, JWT alg=none,
path traversal, mass assignment, object injection, GraphQL introspection,
reset-link poisoning, OSV dependency audit…), ranks findings by
severity × exposure with OWASP Top 10 (2021) + CWE tags, generates
remediation artifacts (SARIF 2.1.0, a `.patch`, nginx/Apache hardening
configs, RFC 9116 security.txt, 25 GitHub issue drafts, a prioritized fix
plan), then **re-probes the fixed deployment to verify closure** — and keeps
watching with scheduled drift monitoring that diffs runs and alerts on new,
resolved, and drifted findings.

Recorded run (bundled weak shop): **43 findings (7C/18H/11M/7L)**, posture
**13 → 100**, verify **38 resolved / 5 open / 0 new**. The 5 open items are
OSV dependency advisories — shown honestly; they close by upgrading
packages, not by web config.

## Innovation & AI integration
- **Closed-loop verification**: the agent doesn't stop at the report — it
  re-probes the live deployment and proves each fix (canary read-backs, race
  re-tests, state-machine replays).
- **Runtime-only bug classes**: cache-key poisoning, single-use coupon
  races, spurious state transitions, host-header reset poisoning — invisible
  to static scanners, first-class here.
- **Drift monitoring**: scheduled re-probes diff runs; our seeded exercise
  caught an XSS fix *and* a newly exposed `/.aws/credentials` in one diff.
- **Standards-mapped evidence**: every finding carries OWASP + CWE; SARIF
  export is structurally validated in CI.
- The reasoning layer is pluggable (deterministic planner by default; an LLM
  can rank/explain when a key is present) — the agent is useful and safe
  with zero keys.

## Responsible AI & safety
- Full probing runs only on targets you own; **passive mode** (headers/
  cookies/cache/security.txt/TLS only) is the default for third-party
  posture snapshots — our 14-site real-target eval used passive mode only.
- The demo never fakes live results: recorded runs are labeled, CORS-blocked
  checks say “requires local agent run”.
- Honest gaps are reported, not hidden (OSV-unavailable states, A09 logging
  coverage limits, dependency findings left open until upgraded).

## How we built it
Stdlib-only Python (zero third-party dependencies), ThreadingHTTPServer demo
targets (weak + fixed twins), Piper TTS video pipeline, GitHub Pages
interactive demo with Judge Mode. 32 tests green in CI: unit, per-detector
fire/silent pairs, SARIF cross-reference validation, demo-data integrity.

## Challenges
Proving runtime bugs deterministically (barrier-synchronized race harness,
fresh coupon per run), keeping every claim test-backed, and making a
60-second judge experience that is honest about recorded vs live data.

## Accomplishments
26 probes · 43 findings · 37 artifacts · 38 verified closures · 14 real
targets evaluated · drift diff catching seeded changes · SARIF + patch
exports · 19-second judge walkthrough.

## What's next
Route discovery (crawl/OpenAPI import) so every probe fires on real estates,
scheduled drift alerts as a service, and multi-target estate scoring.

## Built With
Python · SARIF 2.1.0 · OWASP Top 10 · CWE · OSV.dev · GitHub Actions ·
GitHub Pages · Piper TTS · ffmpeg · Pillow · ThreadingHTTPServer · HTML/JS

## Try it
- Live demo (Judge Mode): https://2t2ot.github.io/aegisops/
- Repo: https://github.com/2t2ot/aegisops
- Local: `python3 demo/run_demo_v9.py` (60 seconds, loopback only)
