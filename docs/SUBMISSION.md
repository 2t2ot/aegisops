# Submission text (draft — SLAY Dec 26 / Zyrelyx Dec 31)

**One sentence:** For broken access control on Node/Express,
AegisOps goes from suspected bug to confirmed exploit to
sandbox-verified fix PR, with fewer false positives and less human
time than a scanner plus manual triage.

**Try it (30 seconds, nothing touches your code):**
`python3 -m aegisops demo` — seeded app we wrote, loopback only,
full loop in ~4s, decoy false-confirmations 0. Clean-room timing
Dec 12 (same VM, fresh venv): venv 10.9s + `pip install .` 9.4s +
demo output 3.1s ≈ 23s. Demo pinned to the frozen tag at freeze
(Dec 19) so what judges run matches what we describe.

## What's real
- IDOR/BOLA end-to-end on Express: ownership proof before offensive
  checks, code reading + endpoint↔code map, two accounts per role,
  confirmation with owner control, root-cause fix + sibling sweep,
  5-step sandbox proof before any PR; PR refused unless 5/5.
- Phase gate passed on an app not ours: authenticated IDOR
  confirmed on WebGoat 2023.4.
- Write-class BOLA confirmation (PUT/PATCH/DELETE), sandbox-only,
  state-verified with canary + restore; refused pre-request live.
- SARIF/Nuclei/ZAP importers confirm access-control candidates;
  GitHub Action (dry-run default), static-only tier visibly
  separate from confirmed, proof bundles redacted + hashed.

## What's measured (losses first)
- Held-out static run, 30 pre-registered Express repos: 15
  candidates, 6/15 labeled real suspected (candidate review rate
  40%, Wilson CI 20–64%), 6 FP, 3 public-by-design, 24/30 zero
  candidates. Suppression re-audit found 1/14 false negative;
  rule fixed (user-level role no longer demotes).
- Seeded recall: idiom auth names 0/4 surfaced before fix, 3/4
  after (dev set); canonical 4/4. Ownership-removal plants 0/12
  plantable.
- Real-repo boot: 1/10 booted, 0 confirmed. WebGoat unauth: 7
  found (1 critical), everything behind auth missed; Nuclei 0.
- Weak apps not ours: recall 85.5% (236/276), precision 99.6%.

## What's not
- No real-world recall claim; no confirmation rate on real apps
  (unmeasured); Express-only end-to-end; 0 users, 0 stars — early,
  benchmarked, looking for design partners.
- "Sandbox-verified", not production-proven. Ownership proof is
  technical evidence of control, not legal authorization.

Freeze: hard code freeze Dec 19, 2026; after that packaging only.
