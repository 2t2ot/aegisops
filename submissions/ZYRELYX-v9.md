# AegisOps — Live Web Posture Agent (Zyrelyx Global AI submission, v9)

> **⏱ 60-second judge walkthrough (zero setup):** open the live demo →
> click **“Run full judge walkthrough”**. In ~19 seconds: perceive (26
> probes) → plan (severity × exposure, OWASP/CWE) → act (37 artifacts) →
> verify (re-probe flips 25 probes to PASS, score **13 → 100**, **38
> resolved · 5 open · 0 new**). Then run live checks on a URL *you* choose.
> Live demo: https://2t2ot.github.io/aegisops/ · Repo: https://github.com/2t2ot/aegisops

## Technical Architecture (35%)
```
TARGETS → PERCEIVE (26 probes) → PLAN (rank + OWASP/CWE) → ACT (SARIF/patch/configs/issues)
                                                              ↓
JUDGE MODE ← DRIFT MONITOR (scheduled diffs) ← VERIFY (re-probe live deployment)
```
- **Perceive**: 26 probes in `aegisops/tools.py` — posture checks
  (headers/TLS/cookies/CORS/cache/security.txt) plus runtime detectors
  (SSRF fail-open, IDOR/BAC matrix, cache-key poisoning, state-machine
  transitions, barrier-synchronized race harness, template injection,
  incomplete-fix sibling sweep, JWT alg=none, path traversal, mass
  assignment, object-injection model, GraphQL introspection, reset-link
  host poisoning) and OSV dependency audit. Every detector fires on canary
  evidence, never on status codes alone.
- **Plan**: dedupe → severity × exposure priority → OWASP Top 10 (2021) +
  CWE annotation (`aegisops/owasp.py`). Full agent decision trace recorded
  (`agent-trace-v9.log`) for judge audit.
- **Act**: SARIF 2.1.0 with structural validator, downloadable `.patch` +
  nginx/Apache hardening configs + RFC 9116 security.txt, 25 GitHub issue
  drafts, prioritized fix plan with retest commands.
- **Verify**: re-probes the post-fix deployment and diffs by finding title —
  recorded run: **38 resolved · 5 still open (OSV dependency advisories) ·
  0 newly introduced**, posture **13 → 100**.
- **Drift monitor**: scheduled re-probes with run-to-run diffs
  (new/resolved/drifted). Seeded exercise: XSS fixed + `/.aws/credentials`
  newly exposed → both caught in one diff (`drift-report.md`).
- **Deployment verification**: demo targets are real ThreadingHTTPServer
  deployments (weak + fixed twins); the Pages demo replays the recorded run
  and labels recorded vs live/CORS-limited data honestly. CI runs 32 tests
  on every push (`.github/workflows/ci.yml`).

## Innovation (25%)
Static repo scanners report what *might* be wrong. AegisOps is, to our
knowledge, the only agent in this field that **probes the live deployment
and proves its fixes by re-probing it** — including runtime-only classes
(races, cache poisoning, state machines, host-header poisoning) that static
analysis structurally cannot see. Drift monitoring turns one-shot scanning
into continuous posture assurance.

## Real-World Utility (25%)
- 14 real public sites measured in passive mode (headers/cookies/cache/
  security.txt/TLS) with scores, finding counts, and runtimes (`EVAL.md`) —
  no probing of third-party systems.
- Outputs are apply-ready: a `.patch` and server configs a human can deploy
  today, SARIF for existing tooling, issue drafts for team workflow.
- Zero-setup operation: stdlib-only Python, no API keys, one command.

## Execution & Demo Clarity (15%)
- Judge Mode: ~19-second animated walkthrough (trace streaming, findings
  ranking, artifact generation, verify replay with per-probe flips).
- Run-on-your-URL: live browser checks on a judge-chosen site, CORS-blocked
  checks labeled with local-run fallback.
- Video: 10-second score-delta hook (13 → 100), judge-mode centerpiece,
  closing comparison frame. Captions as SRT sidecar.

## Numbers (recorded v9 run)
43 findings (7C/18H/11M/7L) · 26 probes · 37 artifacts · verify 38/5/0 ·
score 13 → 100 · 32 tests green · 14 real targets evaluated · drift diff
catches seeded changes.

## Built With
Python · SARIF 2.1.0 · OWASP Top 10 · CWE · OSV.dev · GitHub Actions ·
GitHub Pages · Piper TTS · ffmpeg · Pillow · ThreadingHTTPServer · HTML/JS

## Links
- Live demo: https://2t2ot.github.io/aegisops/
- Repo: https://github.com/2t2ot/aegisops
- Local run: `python3 demo/run_demo_v9.py`
